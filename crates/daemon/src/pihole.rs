use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use foss_accountability_core::classifier::EventCategory;
use foss_accountability_core::config::PiholeConfig;
use foss_accountability_core::stage1::DnsDecision;
use foss_accountability_core::storage::{EventSource, EventType};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::interval;
use tracing::{debug, info, warn};

use crate::state::DaemonState;

const PIHOLE_LAST_ID_KEY: &str = "pihole_last_query_id";
const PIHOLE_AUDIT_STATE_KEY: &str = "pihole_audit_state";

#[derive(Debug, Clone)]
pub struct PiholeSession {
    pub sid: String,
    pub csrf: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PiholeQuery {
    pub id: i64,
    pub domain: String,
    pub client_ip: String,
    pub client_name: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct PiholeGroup {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct PiholeListEntry {
    pub address: String,
    pub enabled: bool,
    pub groups: Vec<i64>,
    pub list_type: String,
}

#[derive(Debug, Clone)]
pub struct PiholeClientEntry {
    pub client: String,
    pub name: Option<String>,
    pub groups: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PiholeAuditState {
    pub blocking_enabled: bool,
    pub group_present: bool,
    pub group_enabled: bool,
    pub group_blocklists: Vec<String>,
    pub group_clients: Vec<String>,
}

impl PiholeAuditState {
    pub fn diff_messages(&self, previous: &Self) -> Vec<String> {
        let mut msgs = Vec::new();
        if previous.blocking_enabled && !self.blocking_enabled {
            msgs.push("Pi-hole DNS blocking was disabled".to_string());
        } else if !previous.blocking_enabled && self.blocking_enabled {
            msgs.push("Pi-hole DNS blocking was re-enabled".to_string());
        }

        if previous.group_present && !self.group_present {
            msgs.push("Pi-hole accountability group was removed".to_string());
        } else if previous.group_enabled && !self.group_enabled {
            msgs.push("Pi-hole accountability group was disabled".to_string());
        }

        if previous.group_blocklists != self.group_blocklists {
            msgs.push(format!(
                "Pi-hole accountability blocklists changed ({} -> {})",
                previous.group_blocklists.len(),
                self.group_blocklists.len()
            ));
        }

        if previous.group_clients != self.group_clients {
            msgs.push(format!(
                "Pi-hole accountability group clients changed ({} -> {})",
                previous.group_clients.len(),
                self.group_clients.len()
            ));
        }
        msgs
    }
}

/// Pi-hole v6 REST API client (`POST /api/auth`, `X-FTL-SID`, `X-FTL-CSRF`).
pub struct PiholeClient {
    base_url: String,
    password: String,
    session: Option<PiholeSession>,
}

impl PiholeClient {
    pub fn new(base_url: &str, password: String) -> Self {
        Self {
            base_url: base_url.trim().trim_end_matches('/').to_string(),
            password,
            session: None,
        }
    }

    pub fn from_config(cfg: &PiholeConfig) -> Result<Self> {
        let password = cfg.resolve_password()?.unwrap_or_default();
        Ok(Self::new(&cfg.api_url, password))
    }

    pub fn authenticate(&mut self) -> Result<()> {
        let url = format!("{}/api/auth", self.base_url);
        let payload = serde_json::to_string(&json!({ "password": self.password }))?;
        let resp = ureq::post(&url)
            .header("Content-Type", "application/json")
            .send(&payload)
            .with_context(|| format!("Pi-hole v6 auth failed at {url}"))?;

        let raw = resp
            .into_body()
            .read_to_string()
            .context("failed reading Pi-hole /api/auth response")?;
        let body: Value =
            serde_json::from_str(&raw).context("invalid JSON response from Pi-hole /api/auth")?;

        let session = body.get("session").unwrap_or(&body);
        let valid = session
            .get("valid")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let sid = session
            .get("sid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let csrf = session
            .get("csrf")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        if !valid {
            bail!("Pi-hole rejected authentication (check your v6 App Password)");
        }

        // Pi-hole v6 with no password returns valid=true and an empty/null sid.
        self.session = Some(PiholeSession { sid, csrf });
        Ok(())
    }

    fn get_json(&mut self, path: &str) -> Result<Value> {
        if self.session.is_none() {
            self.authenticate()?;
        }

        match self.raw_get_json(path) {
            Ok(v) => Ok(v),
            Err(e) if e.to_string().contains("401") => {
                self.session = None;
                self.authenticate()?;
                self.raw_get_json(path)
            }
            Err(e) => Err(e),
        }
    }

    fn raw_get_json(&self, path: &str) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = ureq::get(&url);
        if let Some(ref sess) = self.session
            && !sess.sid.is_empty()
        {
            req = req.header("X-FTL-SID", &sess.sid);
        }
        let resp = req
            .call()
            .with_context(|| format!("Pi-hole GET {path} failed"))?;
        let raw = resp
            .into_body()
            .read_to_string()
            .with_context(|| format!("failed reading Pi-hole GET {path}"))?;
        serde_json::from_str(&raw).with_context(|| format!("invalid JSON from Pi-hole GET {path}"))
    }

    fn post_json(&mut self, path: &str, payload: &Value) -> Result<Value> {
        if self.session.is_none() {
            self.authenticate()?;
        }

        match self.raw_post_json(path, payload) {
            Ok(v) => Ok(v),
            Err(e) if e.to_string().contains("401") => {
                self.session = None;
                self.authenticate()?;
                self.raw_post_json(path, payload)
            }
            Err(e) => Err(e),
        }
    }

    fn raw_post_json(&self, path: &str, payload: &Value) -> Result<Value> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = ureq::post(&url).header("Content-Type", "application/json");
        if let Some(ref sess) = self.session {
            if !sess.sid.is_empty() {
                req = req.header("X-FTL-SID", &sess.sid);
            }
            if let Some(ref csrf) = sess.csrf {
                req = req.header("X-FTL-CSRF", csrf);
            }
        }
        let body_str = serde_json::to_string(payload)?;
        let resp = req
            .send(&body_str)
            .with_context(|| format!("Pi-hole POST {path} failed"))?;
        let text = resp
            .into_body()
            .read_to_string()
            .unwrap_or_else(|_| "{}".to_string());
        if text.trim().is_empty() {
            return Ok(json!({}));
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text })))
    }

    pub fn is_blocking_enabled(&mut self) -> Result<bool> {
        let v = self.get_json("/api/dns/blocking")?;
        let enabled = match v.get("blocking") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s.eq_ignore_ascii_case("enabled") || s == "true",
            _ => true,
        };
        Ok(enabled)
    }

    pub fn get_recent_queries(&mut self, length: usize) -> Result<Vec<PiholeQuery>> {
        let v = self.get_json(&format!("/api/queries?length={length}"))?;
        let Some(arr) = v.get("queries").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };

        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let id = item.get("id").and_then(Value::as_i64).unwrap_or(0);
            let domain = item
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
                .to_string();

            let (client_ip, client_name) = match item.get("client") {
                Some(Value::String(ip)) => (ip.clone(), None),
                Some(Value::Object(obj)) => (
                    obj.get("ip")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    obj.get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                ),
                _ => (String::new(), None),
            };

            if !domain.is_empty() {
                out.push(PiholeQuery {
                    id,
                    domain,
                    client_ip,
                    client_name,
                    status,
                });
            }
        }
        Ok(out)
    }

    pub fn get_groups(&mut self) -> Result<Vec<PiholeGroup>> {
        let v = self.get_json("/api/groups")?;
        let Some(arr) = v.get("groups").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let (Some(id), Some(name)) = (
                item.get("id").and_then(Value::as_i64),
                item.get("name").and_then(Value::as_str),
            ) {
                let enabled = item.get("enabled").and_then(Value::as_bool).unwrap_or(true);
                out.push(PiholeGroup {
                    id,
                    name: name.to_string(),
                    enabled,
                });
            }
        }
        Ok(out)
    }

    pub fn ensure_group(&mut self, name: &str) -> Result<i64> {
        for g in self.get_groups()? {
            if g.name.eq_ignore_ascii_case(name) {
                return Ok(g.id);
            }
        }
        let payload = json!({
            "name": name,
            "comment": "Opt-in foss-accountability group",
            "enabled": true
        });
        let _ = self.post_json("/api/groups", &payload)?;
        for g in self.get_groups()? {
            if g.name.eq_ignore_ascii_case(name) {
                return Ok(g.id);
            }
        }
        bail!("created Pi-hole group `{name}` but could not read back its ID");
    }

    pub fn get_lists(&mut self) -> Result<Vec<PiholeListEntry>> {
        let v = self.get_json("/api/lists")?;
        let Some(arr) = v.get("lists").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(address) = item.get("address").and_then(Value::as_str) else {
                continue;
            };
            let enabled = item.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let list_type = item
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("block")
                .to_string();
            let groups = item
                .get("groups")
                .and_then(Value::as_array)
                .map(|g| g.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default();
            out.push(PiholeListEntry {
                address: address.to_string(),
                enabled,
                groups,
                list_type,
            });
        }
        Ok(out)
    }

    pub fn ensure_blocklist(&mut self, url: &str, group_id: i64, comment: &str) -> Result<bool> {
        let existing = self.get_lists()?;
        if existing
            .iter()
            .any(|l| l.address == url && l.groups.contains(&group_id))
        {
            return Ok(false);
        }
        let payload = json!({
            "address": url,
            "comment": comment,
            "groups": [group_id],
            "enabled": true
        });
        let _ = self.post_json("/api/lists?type=block", &payload)?;
        Ok(true)
    }

    pub fn get_clients(&mut self) -> Result<Vec<PiholeClientEntry>> {
        let v = self.get_json("/api/clients")?;
        let Some(arr) = v.get("clients").and_then(Value::as_array) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(client) = item.get("client").and_then(Value::as_str) else {
                continue;
            };
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let groups = item
                .get("groups")
                .and_then(Value::as_array)
                .map(|g| g.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default();
            out.push(PiholeClientEntry {
                client: client.to_string(),
                name,
                groups,
            });
        }
        Ok(out)
    }

    pub fn assign_client_to_group(&mut self, client_id: &str, group_id: i64) -> Result<()> {
        let existing = self.get_clients()?;
        if let Some(found) = existing
            .iter()
            .find(|c| c.client.eq_ignore_ascii_case(client_id))
        {
            if found.groups.contains(&group_id) {
                return Ok(());
            }
            let mut groups = found.groups.clone();
            groups.push(group_id);
            groups.sort_unstable();
            groups.dedup();
            let payload = json!({
                "client": client_id,
                "comment": "Opt-in foss-accountability device",
                "groups": groups
            });
            let _ = self.post_json("/api/clients", &payload)?;
            return Ok(());
        }

        // Preserve Pi-hole's Default group (0) alongside the accountability group.
        let mut groups = vec![0, group_id];
        groups.sort_unstable();
        groups.dedup();
        let payload = json!({
            "client": client_id,
            "comment": "Opt-in foss-accountability device",
            "groups": groups
        });
        let _ = self.post_json("/api/clients", &payload)?;
        Ok(())
    }

    pub fn trigger_gravity(&mut self) -> Result<()> {
        let _ = self.post_json("/api/action/gravity", &json!({}))?;
        Ok(())
    }

    pub fn snapshot_audit_state(&mut self, group_name: &str) -> Result<PiholeAuditState> {
        let blocking_enabled = self.is_blocking_enabled()?;
        let groups = self.get_groups()?;
        let target_group = groups
            .iter()
            .find(|g| g.name.eq_ignore_ascii_case(group_name));

        let (group_present, group_enabled, group_id) = match target_group {
            Some(g) => (true, g.enabled, Some(g.id)),
            None => (false, false, None),
        };

        let mut group_blocklists = Vec::new();
        let mut group_clients = Vec::new();

        if let Some(gid) = group_id {
            for list in self.get_lists()? {
                if list.enabled
                    && list.list_type.eq_ignore_ascii_case("block")
                    && list.groups.contains(&gid)
                {
                    group_blocklists.push(list.address);
                }
            }
            group_blocklists.sort();
            group_blocklists.dedup();

            for c in self.get_clients()? {
                if c.groups.contains(&gid) {
                    group_clients.push(c.client);
                }
            }
            group_clients.sort();
            group_clients.dedup();
        }

        Ok(PiholeAuditState {
            blocking_enabled,
            group_present,
            group_enabled,
            group_blocklists,
            group_clients,
        })
    }

    /// Discovers recent active clients (combining configured `/api/clients` and recent queries)
    /// to present friendly choices during `pihole-setup`.
    pub fn discover_clients(&mut self) -> Result<Vec<(String, Option<String>)>> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();

        for c in self.get_clients().unwrap_or_default() {
            let key = c.client.to_ascii_lowercase();
            if seen.insert(key) {
                out.push((c.client, c.name));
            }
        }
        for q in self.get_recent_queries(100).unwrap_or_default() {
            if q.client_ip.is_empty() {
                continue;
            }
            let key = q.client_ip.to_ascii_lowercase();
            if seen.insert(key) {
                out.push((q.client_ip, q.client_name));
            }
        }
        Ok(out)
    }
}

pub async fn run_pihole_watcher(
    state: Arc<DaemonState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let poll_secs = state.config.pihole.poll_interval_secs.max(5);
    let mut ticker = interval(Duration::from_secs(poll_secs));

    info!(
        api_url = %state.config.pihole.api_url,
        group = %state.config.pihole.group_name,
        monitored_clients = state.config.pihole.monitored_clients.len(),
        monitor_all = state.config.pihole.monitor_all_clients,
        poll_secs,
        "Pi-hole v6 watcher sidecar started"
    );

    if !state.config.pihole.monitor_all_clients && state.config.pihole.monitored_clients.is_empty()
    {
        warn!(
            "pihole.monitored_clients is empty and monitor_all_clients=false; query monitoring is paused for household privacy (run `foss-accountability pihole-setup` to select opted-in devices)"
        );
    }

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let st = Arc::clone(&state);
                let res = tokio::task::spawn_blocking(move || poll_pihole_once(&st)).await;
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => warn!(error = %e, "Pi-hole v6 poll failed"),
                    Err(e) => warn!(error = %e, "Pi-hole v6 poll task panicked"),
                }
            }
        }
    }

    info!("Pi-hole v6 watcher sidecar stopped");
}

pub fn poll_pihole_once(state: &Arc<DaemonState>) -> Result<()> {
    let cfg = &state.config.pihole;
    let mut client = PiholeClient::from_config(cfg)?;

    // 1. Audit Pi-hole blocking status, accountability group, adlists, and group clients.
    let audit = client.snapshot_audit_state(&cfg.group_name)?;
    let prev_audit: Option<PiholeAuditState> = state
        .storage
        .get_meta(PIHOLE_AUDIT_STATE_KEY)?
        .and_then(|raw| serde_json::from_str(&raw).ok());

    if let Some(prev) = prev_audit {
        for msg in audit.diff_messages(&prev) {
            warn!(audit = %msg, "Pi-hole accountability policy change detected");
            state.storage.record_event(
                EventSource::Pihole,
                EventType::ConfigChanged,
                None,
                EventCategory::Unknown,
                1.0,
                "pihole_audit",
                &msg,
            )?;
        }
    } else if !audit.blocking_enabled {
        state.storage.record_event(
            EventSource::Pihole,
            EventType::ConfigChanged,
            None,
            EventCategory::Unknown,
            1.0,
            "pihole_audit",
            "Pi-hole DNS blocking is currently disabled",
        )?;
    }

    state
        .storage
        .set_meta(PIHOLE_AUDIT_STATE_KEY, &serde_json::to_string(&audit)?)?;

    // 2. Query monitoring (strictly scoped to opted-in clients!).
    if !cfg.monitor_all_clients && cfg.monitored_clients.is_empty() {
        return Ok(());
    }

    let queries = client.get_recent_queries(200)?;
    if queries.is_empty() {
        return Ok(());
    }

    let last_seen_id: Option<i64> = state
        .storage
        .get_meta(PIHOLE_LAST_ID_KEY)?
        .and_then(|s| s.parse().ok());

    let max_id = queries.iter().map(|q| q.id).max().unwrap_or(0);

    // On first run, anchor cursor to latest ID so we don't retroactively alert on historical logs.
    let Some(cursor) = last_seen_id else {
        state.storage.set_meta(PIHOLE_LAST_ID_KEY, &max_id.to_string())?;
        debug!(anchor_id = max_id, "anchored Pi-hole query cursor");
        return Ok(());
    };

    let mut new_queries: Vec<&PiholeQuery> = queries.iter().filter(|q| q.id > cursor).collect();
    new_queries.sort_by_key(|q| q.id);

    for q in new_queries {
        if !client_matches_policy(q, cfg) {
            continue;
        }

        match state.stage1.evaluate_dns(&q.domain) {
            DnsDecision::Excluded => continue,
            DnsDecision::Blocked { matched_domain } => {
                let action = if is_pihole_blocked_status(&q.status) {
                    "pihole_blocked"
                } else {
                    "pihole_allowed_flagged"
                };
                state.storage.record_event(
                    EventSource::Pihole,
                    EventType::Flagged,
                    Some(&matched_domain),
                    EventCategory::Blocklist,
                    1.0,
                    action,
                    &format!("Pi-hole query status={}", q.status),
                )?;
            }
            DnsDecision::KeywordHit { keywords } => {
                state.storage.enqueue_snippet(
                    EventSource::Pihole,
                    &q.domain,
                    "",
                    "",
                    &keywords,
                    false,
                )?;
            }
            DnsDecision::Watchlist { .. } | DnsDecision::Clean => {}
        }
    }

    if max_id > cursor {
        state.storage.set_meta(PIHOLE_LAST_ID_KEY, &max_id.to_string())?;
    }

    Ok(())
}

fn client_matches_policy(q: &PiholeQuery, cfg: &PiholeConfig) -> bool {
    if cfg.monitor_all_clients {
        return true;
    }
    cfg.monitored_clients.iter().any(|allowed| {
        let a = allowed.trim();
        !a.is_empty()
            && (q.client_ip.eq_ignore_ascii_case(a)
                || q.client_name
                    .as_deref()
                    .map(|n| n.eq_ignore_ascii_case(a))
                    .unwrap_or(false))
    })
}

fn is_pihole_blocked_status(status: &str) -> bool {
    let upper = status.to_ascii_uppercase();
    upper.contains("GRAVITY")
        || upper.contains("REGEX")
        || upper.contains("DENY")
        || upper.contains("BLACKLIST")
        || upper.contains("SPECIAL_DOMAIN")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use foss_accountability_core::classifier::ContextAwareScorer;
    use foss_accountability_core::config::Config;
    use foss_accountability_core::stage1::Stage1Engine;
    use foss_accountability_core::storage::Storage;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    #[test]
    fn watcher_filters_by_opted_in_client_and_detects_pihole_tampering() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let blocking_on = Arc::new(AtomicBool::new(true));
        let blocking_flag = Arc::clone(&blocking_on);
        let phase = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let phase_srv = Arc::clone(&phase);

        thread::spawn(move || {
            for stream_res in listener.incoming() {
                let Ok(mut stream) = stream_res else { break };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");

                let body = if first_line.starts_with("POST /api/auth") {
                    r#"{"session":{"valid":true,"sid":"sid-test-1","csrf":"csrf-1"}}"#.to_string()
                } else if first_line.starts_with("GET /api/dns/blocking") {
                    if blocking_flag.load(Ordering::Relaxed) {
                        r#"{"blocking":"enabled"}"#.to_string()
                    } else {
                        r#"{"blocking":"disabled"}"#.to_string()
                    }
                } else if first_line.starts_with("GET /api/groups") {
                    r#"{"groups":[{"id":2,"name":"accountability","enabled":true}]}"#.to_string()
                } else if first_line.starts_with("GET /api/lists") {
                    r#"{"lists":[{"address":"https://nsfw.oisd.nl/domainswild2","type":"block","enabled":true,"groups":[2]}]}"#.to_string()
                } else if first_line.starts_with("GET /api/clients") {
                    r#"{"clients":[{"client":"192.168.1.50","name":"my-phone","groups":[0,2]}]}"#.to_string()
                } else if first_line.starts_with("GET /api/queries") {
                    if phase_srv.load(Ordering::Relaxed) == 0 {
                        // Initial poll anchors cursor at id=10
                        r#"{"queries":[{"id":10,"domain":"example.com","client":{"ip":"192.168.1.50"},"status":"FORWARDED"}]}"#.to_string()
                    } else {
                        // Second poll:
                        // - id 11: opted-in device hits blocked porn domain -> SHOULD FLAG
                        // - id 12: spouse/guest device hits blocked domain -> MUST BE IGNORED
                        // - id 13: opted-in device hits excluded banking domain -> MUST BE IGNORED
                        // - id 14: opted-in device hits ad tracker blocked by Pi-hole -> MUST BE IGNORED
                        r#"{"queries":[
                            {"id":11,"domain":"blocked-demo.example","client":{"ip":"192.168.1.50"},"status":"GRAVITY"},
                            {"id":12,"domain":"blocked-demo.example","client":{"ip":"192.168.1.99"},"status":"GRAVITY"},
                            {"id":13,"domain":"chase.com","client":{"ip":"192.168.1.50"},"status":"FORWARDED"},
                            {"id":14,"domain":"ads.tracker.example","client":{"ip":"192.168.1.50"},"status":"GRAVITY"}
                        ]}"#.to_string()
                    }
                } else {
                    "{}".to_string()
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let mut cfg = Config::default();
        cfg.filters.blocklist_sources.clear();
        cfg.filters.blocked_domains = vec!["blocked-demo.example".into()];
        cfg.privacy.excluded_domains = vec!["chase.com".into()];
        cfg.pihole.enabled = true;
        cfg.pihole.api_url = format!("http://{addr}");
        cfg.pihole.password = Some("test-pass".into());
        cfg.pihole.monitored_clients = vec!["192.168.1.50".into()];

        let state = Arc::new(DaemonState {
            started_at: Utc::now(),
            stage1: Stage1Engine::from_config(&cfg).unwrap(),
            storage: Arc::new(Storage::open_in_memory().unwrap()),
            classifier: Arc::new(ContextAwareScorer),
            config: cfg,
            metrics: Default::default(),
        });

        // Poll 1: anchors query ID cursor & baseline audit state (0 events)
        poll_pihole_once(&state).unwrap();
        let ev1 = state
            .storage
            .query_recent_events(10)
            .unwrap();
        assert_eq!(ev1.len(), 0);

        // Poll 2: new queries + simulate Pi-hole blocking getting disabled!
        phase.store(1, Ordering::Relaxed);
        blocking_on.store(false, Ordering::Relaxed);
        poll_pihole_once(&state).unwrap();

        let ev2 = state.storage.query_recent_events(10).unwrap();
        assert_eq!(ev2.len(), 2, "expected 1 flagged query + 1 tamper audit event: {ev2:?}");

        let flagged = ev2.iter().find(|e| e.event_type == EventType::Flagged).unwrap();
        assert_eq!(flagged.source, EventSource::Pihole);
        assert_eq!(flagged.domain.as_deref(), Some("blocked-demo.example"));
        assert_eq!(flagged.action, "pihole_blocked");

        let tamper = ev2.iter().find(|e| e.event_type == EventType::ConfigChanged).unwrap();
        assert_eq!(tamper.source, EventSource::Pihole);
        assert!(tamper.summary.contains("Pi-hole DNS blocking was disabled"));
    }
}
