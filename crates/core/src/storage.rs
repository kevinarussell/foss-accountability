use std::fs;
use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::classifier::{ClassificationInput, Classifier, EventCategory};
use crate::config::PolicyFingerprint;
use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Dns,
    Extension,
    Pihole,
    Daemon,
}

impl EventSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Extension => "extension",
            Self::Pihole => "pihole",
            Self::Daemon => "daemon",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "dns" => Self::Dns,
            "extension" => Self::Extension,
            "pihole" => Self::Pihole,
            _ => Self::Daemon,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    Flagged,
    ConfigChanged,
    DaemonStarted,
    DaemonStopped,
}

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Flagged => "flagged",
            Self::ConfigChanged => "config_changed",
            Self::DaemonStarted => "daemon_started",
            Self::DaemonStopped => "daemon_stopped",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "flagged" => Self::Flagged,
            "config_changed" => Self::ConfigChanged,
            "daemon_started" => Self::DaemonStarted,
            "daemon_stopped" => Self::DaemonStopped,
            _ => Self::Flagged,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEvent {
    pub id: i64,
    pub created_at: DateTime<Utc>,
    pub source: EventSource,
    pub event_type: EventType,
    pub domain: Option<String>,
    pub category: EventCategory,
    pub confidence: f32,
    pub action: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DrainStats {
    pub processed: usize,
    pub flagged: usize,
    pub dismissed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageStats {
    pub pending_snippets: u64,
    pub total_events: u64,
    pub last_daemon_heartbeat: Option<DateTime<Utc>>,
    pub last_extension_heartbeat: Option<DateTime<Utc>>,
}

pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| CoreError::Io {
                path: Some(parent.to_path_buf()),
                source,
            })?;
        }
        let conn = Connection::open(path)?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_schema()?;
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Mutex::new(conn),
        };
        storage.init_schema()?;
        Ok(storage)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS pending_snippets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                domain TEXT NOT NULL,
                title TEXT NOT NULL,
                snippet TEXT NOT NULL,
                matched_keywords_json TEXT NOT NULL,
                on_watchlist INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                domain TEXT,
                category TEXT NOT NULL,
                confidence REAL NOT NULL,
                action TEXT NOT NULL,
                summary TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at);

            CREATE TABLE IF NOT EXISTS heartbeats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                component TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_heartbeats_component_time
                ON heartbeats(component, created_at);

            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn enqueue_snippet(
        &self,
        source: EventSource,
        domain: &str,
        title: &str,
        snippet: &str,
        matched_keywords: &[String],
        on_watchlist: bool,
    ) -> Result<i64> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let now = Utc::now().to_rfc3339();
        let kw_json = serde_json::to_string(matched_keywords)?;
        conn.execute(
            "INSERT INTO pending_snippets
             (created_at, source, domain, title, snippet, matched_keywords_json, on_watchlist)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                now,
                source.as_str(),
                domain,
                title,
                snippet,
                kw_json,
                i32::from(on_watchlist)
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Runs the Stage 2 classifier over all queued pending snippets, stores minimal flagged
    /// metadata in `events`, and unconditionally deletes every processed raw snippet.
    pub fn drain_and_classify(
        &self,
        classifier: &dyn Classifier,
        threshold: f32,
    ) -> Result<DrainStats> {
        let mut conn = self.conn.lock().expect("storage mutex poisoned");
        let tx = conn.transaction()?;

        let mut rows_to_process = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT id, created_at, source, domain, title, snippet, matched_keywords_json, on_watchlist
                 FROM pending_snippets
                 ORDER BY id ASC",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id: i64 = row.get(0)?;
                let created_at: String = row.get(1)?;
                let source: String = row.get(2)?;
                let domain: String = row.get(3)?;
                let title: String = row.get(4)?;
                let snippet: String = row.get(5)?;
                let kw_json: String = row.get(6)?;
                let on_watchlist: i32 = row.get(7)?;
                let matched_keywords: Vec<String> = serde_json::from_str(&kw_json)?;

                rows_to_process.push((
                    id,
                    created_at,
                    EventSource::parse(&source),
                    ClassificationInput {
                        domain,
                        title,
                        snippet,
                        matched_keywords,
                        on_watchlist: on_watchlist != 0,
                    },
                ));
            }
        }

        let mut stats = DrainStats::default();

        for (id, created_at, source, input) in rows_to_process {
            let result = classifier.classify(&input, threshold);
            stats.processed += 1;

            if result.flagged {
                stats.flagged += 1;
                tx.execute(
                    "INSERT INTO events
                     (created_at, source, event_type, domain, category, confidence, action, summary)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        created_at,
                        source.as_str(),
                        EventType::Flagged.as_str(),
                        input.domain,
                        result.category.as_str(),
                        result.confidence,
                        "flagged_stage2",
                        result.summary
                    ],
                )?;
            } else {
                stats.dismissed += 1;
            }

            // Privacy guarantee: unconditionally purge raw snippet immediately after classification.
            tx.execute("DELETE FROM pending_snippets WHERE id = ?1", params![id])?;
        }

        tx.commit()?;
        Ok(stats)
    }

    pub fn record_event(
        &self,
        source: EventSource,
        event_type: EventType,
        domain: Option<&str>,
        category: EventCategory,
        confidence: f32,
        action: &str,
        summary: &str,
    ) -> Result<i64> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO events
             (created_at, source, event_type, domain, category, confidence, action, summary)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                now,
                source.as_str(),
                event_type.as_str(),
                domain,
                category.as_str(),
                confidence,
                action,
                summary
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn record_heartbeat(&self, component: &str) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO heartbeats (created_at, component) VALUES (?1, ?2)",
            params![now, component],
        )?;
        Ok(())
    }

    /// Compares the current policy fingerprint against the stored fingerprint.
    /// If changed, records a transparent `ConfigChanged` audit event and returns the changed sections.
    pub fn check_and_update_policy_fingerprint(
        &self,
        current: &PolicyFingerprint,
    ) -> Result<Option<Vec<String>>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let prev_json: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'policy_fingerprint'",
                [],
                |row| row.get(0),
            )
            .optional()?;

        let changed = match prev_json {
            Some(raw) => {
                let previous: PolicyFingerprint = serde_json::from_str(&raw)?;
                let diff = current.diff_sections(&previous);
                if diff.is_empty() { None } else { Some(diff) }
            }
            None => None,
        };

        let current_json = serde_json::to_string(current)?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('policy_fingerprint', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![current_json],
        )?;

        if let Some(ref sections) = changed {
            let now = Utc::now().to_rfc3339();
            let summary = format!("policy sections modified: {}", sections.join(", "));
            conn.execute(
                "INSERT INTO events
                 (created_at, source, event_type, domain, category, confidence, action, summary)
                 VALUES (?1, ?2, ?3, NULL, ?4, 1.0, 'audit', ?5)",
                params![
                    now,
                    EventSource::Daemon.as_str(),
                    EventType::ConfigChanged.as_str(),
                    EventCategory::Unknown.as_str(),
                    summary
                ],
            )?;
        }

        Ok(changed)
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let val: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(val)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn prune_old_records(&self, retention_days: u32) -> Result<usize> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let cutoff = (Utc::now() - Duration::days(i64::from(retention_days))).to_rfc3339();
        let deleted_events = conn.execute(
            "DELETE FROM events WHERE created_at < ?1",
            params![cutoff],
        )?;
        let deleted_heartbeats = conn.execute(
            "DELETE FROM heartbeats WHERE created_at < ?1",
            params![cutoff],
        )?;
        Ok(deleted_events + deleted_heartbeats)
    }

    pub fn query_events_since(&self, since: DateTime<Utc>) -> Result<Vec<StoredEvent>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let since_str = since.to_rfc3339();
        let mut stmt = conn.prepare(
            "SELECT id, created_at, source, event_type, domain, category, confidence, action, summary
             FROM events
             WHERE created_at >= ?1
             ORDER BY created_at ASC",
        )?;

        let mut rows = stmt.query(params![since_str])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let created_raw: String = row.get(1)?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let source_str: String = row.get(2)?;
            let type_str: String = row.get(3)?;
            let cat_str: String = row.get(5)?;

            out.push(StoredEvent {
                id: row.get(0)?,
                created_at,
                source: EventSource::parse(&source_str),
                event_type: EventType::parse(&type_str),
                domain: row.get(4)?,
                category: EventCategory::parse(&cat_str),
                confidence: row.get(6)?,
                action: row.get(7)?,
                summary: row.get(8)?,
            });
        }

        Ok(out)
    }

    pub fn query_recent_events(&self, limit: usize) -> Result<Vec<StoredEvent>> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, created_at, source, event_type, domain, category, confidence, action, summary
             FROM events
             ORDER BY id DESC
             LIMIT ?1",
        )?;

        let mut rows = stmt.query(params![limit as i64])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let created_raw: String = row.get(1)?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let source_str: String = row.get(2)?;
            let type_str: String = row.get(3)?;
            let cat_str: String = row.get(5)?;

            out.push(StoredEvent {
                id: row.get(0)?,
                created_at,
                source: EventSource::parse(&source_str),
                event_type: EventType::parse(&type_str),
                domain: row.get(4)?,
                category: EventCategory::parse(&cat_str),
                confidence: row.get(6)?,
                action: row.get(7)?,
                summary: row.get(8)?,
            });
        }

        Ok(out)
    }

    pub fn count_heartbeats_since(&self, component: &str, since: DateTime<Utc>) -> Result<u64> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let since_str = since.to_rfc3339();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM heartbeats WHERE component = ?1 AND created_at >= ?2",
            params![component, since_str],
            |row| row.get(0),
        )?;
        Ok(count as u64)
    }

    pub fn stats(&self) -> Result<StorageStats> {
        let conn = self.conn.lock().expect("storage mutex poisoned");
        let pending: i64 =
            conn.query_row("SELECT COUNT(*) FROM pending_snippets", [], |r| r.get(0))?;
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;

        let last_daemon = latest_heartbeat(&conn, "daemon")?;
        let last_extension = latest_heartbeat(&conn, "extension")?;

        Ok(StorageStats {
            pending_snippets: pending as u64,
            total_events: total as u64,
            last_daemon_heartbeat: last_daemon,
            last_extension_heartbeat: last_extension,
        })
    }
}

fn latest_heartbeat(conn: &Connection, component: &str) -> Result<Option<DateTime<Utc>>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT created_at FROM heartbeats WHERE component = ?1 ORDER BY id DESC LIMIT 1",
            params![component],
            |row| row.get(0),
        )
        .optional()?;

    Ok(raw.and_then(|s| {
        DateTime::parse_from_rfc3339(&s)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::ContextAwareScorer;

    #[test]
    fn drain_classifies_and_purges_all_raw_snippets() {
        let storage = Storage::open_in_memory().unwrap();
        let scorer = ContextAwareScorer;

        // 1. Benign recovery article -> should be dismissed and purged.
        storage
            .enqueue_snippet(
                EventSource::Extension,
                "reddit.com",
                "Porn addiction recovery check-in",
                "Working with therapy and accountability support group for sobriety.",
                &["porn".into()],
                true,
            )
            .unwrap();

        // 2. Explicit content -> should be flagged as minimal metadata and purged.
        storage
            .enqueue_snippet(
                EventSource::Extension,
                "explicit-demo.invalid",
                "Watch free porn adult video",
                "Uncensored NSFW xxx stream",
                &["porn".into(), "xxx".into()],
                false,
            )
            .unwrap();

        assert_eq!(storage.stats().unwrap().pending_snippets, 2);

        let drain = storage.drain_and_classify(&scorer, 0.65).unwrap();
        assert_eq!(drain.processed, 2);
        assert_eq!(drain.flagged, 1);
        assert_eq!(drain.dismissed, 1);

        // Verify 0 raw snippets remain!
        assert_eq!(storage.stats().unwrap().pending_snippets, 0);

        let events = storage
            .query_events_since(Utc::now() - Duration::hours(1))
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].domain.as_deref(), Some("explicit-demo.invalid"));
        assert_eq!(events[0].category, EventCategory::Explicit);
        assert!(!events[0].summary.contains("Uncensored"));
    }

    #[test]
    fn policy_fingerprint_records_transparent_config_change() {
        let storage = Storage::open_in_memory().unwrap();
        let fp1 = PolicyFingerprint {
            exclusions_hash: "aaa".into(),
            blocklists_hash: "bbb".into(),
            keywords_hash: "ccc".into(),
            dns_policy_hash: "ddd".into(),
            classifier_hash: "eee".into(),
        };
        assert_eq!(
            storage.check_and_update_policy_fingerprint(&fp1).unwrap(),
            None
        );

        let mut fp2 = fp1.clone();
        fp2.exclusions_hash = "zzz".into();
        let diff = storage
            .check_and_update_policy_fingerprint(&fp2)
            .unwrap()
            .unwrap();
        assert_eq!(diff, vec!["exclusions"]);

        let events = storage
            .query_events_since(Utc::now() - Duration::hours(1))
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EventType::ConfigChanged);
    }
}
