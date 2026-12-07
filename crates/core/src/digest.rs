use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::classifier::EventCategory;
use crate::error::{CoreError, Result};
use crate::storage::{EventType, Storage};

pub const DIGEST_SCHEMA_V1: &str = "foss-accountability.digest.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigChangeItem {
    pub at: DateTime<Utc>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlaggedGroup {
    pub domain: String,
    pub category: EventCategory,
    pub action: String,
    pub count: usize,
    pub max_confidence: f32,
}

/// Compact, strongly-typed JSON payload transmitted (typically AES-256-GCM encrypted)
/// over ntfy so mobile/desktop clients render streamlined structured summaries instead of text blobs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuredPayloadV1 {
    pub schema: String,
    pub kind: String,
    pub generated_at: DateTime<Utc>,
    pub window_hours: i64,
    pub status: String,
    pub daemon_heartbeats: u64,
    pub extension_heartbeats: u64,
    pub daemon_starts: usize,
    pub daemon_stops: usize,
    pub pending_snippets_remaining: u64,
    pub config_changes: Vec<ConfigChangeItem>,
    pub flagged: Vec<FlaggedGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl StructuredPayloadV1 {
    pub fn from_digest(report: &DigestReport) -> Self {
        Self {
            schema: DIGEST_SCHEMA_V1.to_string(),
            kind: "digest".to_string(),
            generated_at: report.generated_at,
            window_hours: report.window_hours,
            status: if report.is_all_clear() {
                "all_clear".to_string()
            } else {
                "review".to_string()
            },
            daemon_heartbeats: report.daemon_heartbeats,
            extension_heartbeats: report.extension_heartbeats,
            daemon_starts: report.daemon_starts,
            daemon_stops: report.daemon_stops,
            pending_snippets_remaining: report.pending_snippets_remaining,
            config_changes: report.config_change_items.clone(),
            flagged: report.flagged_groups.clone(),
            note: None,
        }
    }

    pub fn test_ping() -> Self {
        Self {
            schema: DIGEST_SCHEMA_V1.to_string(),
            kind: "test_ping".to_string(),
            generated_at: Utc::now(),
            window_hours: 0,
            status: "all_clear".to_string(),
            daemon_heartbeats: 0,
            extension_heartbeats: 0,
            daemon_starts: 0,
            daemon_stops: 0,
            pending_snippets_remaining: 0,
            config_changes: Vec::new(),
            flagged: Vec::new(),
            note: Some("End-to-end connection verified.".to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestReport {
    pub generated_at: DateTime<Utc>,
    pub window_start: DateTime<Utc>,
    pub window_hours: i64,
    pub daemon_heartbeats: u64,
    pub extension_heartbeats: u64,
    pub daemon_starts: usize,
    pub daemon_stops: usize,
    pub config_changes: Vec<String>,
    #[serde(default)]
    pub config_change_items: Vec<ConfigChangeItem>,
    pub flagged_groups: Vec<FlaggedGroup>,
    pub pending_snippets_remaining: u64,
}

impl DigestReport {
    pub fn is_all_clear(&self) -> bool {
        self.flagged_groups.is_empty() && self.config_changes.is_empty()
    }

    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Accountability Digest\n\n");
        out.push_str(&format!(
            "- **Window:** last {}h (since {})\n",
            self.window_hours,
            self.window_start.format("%Y-%m-%d %H:%M UTC")
        ));
        out.push_str(&format!(
            "- **Status:** {}\n",
            if self.is_all_clear() {
                "All clear"
            } else {
                "Items to review"
            }
        ));
        out.push_str(&format!(
            "- **Daemon heartbeats:** {} (starts: {}, stops: {})\n",
            self.daemon_heartbeats, self.daemon_starts, self.daemon_stops
        ));
        out.push_str(&format!(
            "- **Browser extension heartbeats:** {}\n",
            self.extension_heartbeats
        ));
        out.push_str(&format!(
            "- **Unprocessed raw snippets remaining:** {}\n\n",
            self.pending_snippets_remaining
        ));

        if !self.config_changes.is_empty() {
            out.push_str("## Policy / Configuration Changes\n");
            for change in &self.config_changes {
                out.push_str(&format!("- {}\n", change));
            }
            out.push('\n');
        }

        if self.flagged_groups.is_empty() {
            out.push_str("## Flagged Activity\nNo flagged events in this window.\n");
        } else {
            out.push_str("## Flagged Activity (Metadata Summary Only)\n");
            out.push_str("| Domain | Category | Action | Count | Max Confidence |\n");
            out.push_str("| :--- | :--- | :--- | ---: | ---: |\n");
            for g in &self.flagged_groups {
                out.push_str(&format!(
                    "| `{}` | `{}` | `{}` | {} | {:.2} |\n",
                    g.domain,
                    g.category.as_str(),
                    g.action,
                    g.count,
                    g.max_confidence
                ));
            }
        }

        out
    }
}

pub fn build_digest(storage: &Storage, window_hours: i64) -> Result<DigestReport> {
    let generated_at = Utc::now();
    let window_start = generated_at - Duration::hours(window_hours);

    let events = storage.query_events_since(window_start)?;
    let daemon_heartbeats = storage.count_heartbeats_since("daemon", window_start)?;
    let extension_heartbeats = storage.count_heartbeats_since("extension", window_start)?;
    let stats = storage.stats()?;

    let mut daemon_starts = 0usize;
    let mut daemon_stops = 0usize;
    let mut config_changes = Vec::new();
    let mut config_change_items = Vec::new();
    let mut grouped: BTreeMap<(String, String, String), FlaggedGroup> = BTreeMap::new();

    for ev in events {
        match ev.event_type {
            EventType::DaemonStarted => daemon_starts += 1,
            EventType::DaemonStopped => daemon_stops += 1,
            EventType::ConfigChanged => {
                config_changes.push(format!(
                    "{} — {}",
                    ev.created_at.format("%Y-%m-%d %H:%M UTC"),
                    ev.summary
                ));
                config_change_items.push(ConfigChangeItem {
                    at: ev.created_at,
                    summary: ev.summary,
                });
            }
            EventType::Flagged => {
                let domain = ev.domain.unwrap_or_else(|| "<unknown>".to_string());
                let key = (
                    domain.clone(),
                    ev.category.as_str().to_string(),
                    ev.action.clone(),
                );
                grouped
                    .entry(key)
                    .and_modify(|g| {
                        g.count += 1;
                        if ev.confidence > g.max_confidence {
                            g.max_confidence = ev.confidence;
                        }
                    })
                    .or_insert(FlaggedGroup {
                        domain,
                        category: ev.category,
                        action: ev.action,
                        count: 1,
                        max_confidence: ev.confidence,
                    });
            }
        }
    }

    Ok(DigestReport {
        generated_at,
        window_start,
        window_hours,
        daemon_heartbeats,
        extension_heartbeats,
        daemon_starts,
        daemon_stops,
        config_changes,
        config_change_items,
        flagged_groups: grouped.into_values().collect(),
        pending_snippets_remaining: stats.pending_snippets,
    })
}

/// Pluggable delivery interface (stdout/file for POC; SMTP, Matrix, or Cloudflare Worker later).
pub trait Notifier {
    fn send(&self, report: &DigestReport) -> Result<()>;
}

pub struct StdoutNotifier {
    pub json: bool,
}

impl Notifier for StdoutNotifier {
    fn send(&self, report: &DigestReport) -> Result<()> {
        if self.json {
            println!("{}", serde_json::to_string_pretty(report)?);
        } else {
            print!("{}", report.render_markdown());
        }
        Ok(())
    }
}

pub struct FileNotifier {
    pub path: PathBuf,
    pub json: bool,
}

impl Notifier for FileNotifier {
    fn send(&self, report: &DigestReport) -> Result<()> {
        let content = if self.json {
            serde_json::to_string_pretty(report)?
        } else {
            report.render_markdown()
        };
        fs::write(&self.path, content).map_err(|source| CoreError::Io {
            path: Some(self.path.clone()),
            source,
        })?;
        Ok(())
    }
}
