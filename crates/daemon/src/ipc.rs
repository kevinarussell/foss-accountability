use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use axum::extract::{Query, Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    AUTHORIZATION, ORIGIN,
};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use foss_accountability_core::classifier::EventCategory;
use foss_accountability_core::config::DnsMode;
use foss_accountability_core::digest::{DigestReport, build_digest};
use foss_accountability_core::domain::normalize_domain;
use foss_accountability_core::stage1::PageDecision;
use foss_accountability_core::storage::{
    DrainStats, EventSource, EventType, StorageStats, StoredEvent,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::state::{DaemonState, MetricsSnapshot};

#[derive(Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    pub started_at: DateTime<Utc>,
    pub uptime_secs: i64,
    pub dns_listen: String,
    pub dns_mode: DnsMode,
    pub excluded_domains_count: usize,
    pub blocked_domains_count: usize,
    pub classifier: String,
    pub metrics: MetricsSnapshot,
    pub storage: StorageStats,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClientPolicyResponse {
    pub excluded_domains: Vec<String>,
    pub watchlist_domains: Vec<String>,
    pub trigger_keywords: Vec<String>,
    pub pause_seconds: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    pub component: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PageEventRequest {
    pub domain: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub snippet: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PageEventResponse {
    pub decision: String,
    pub matched_domain: Option<String>,
    pub matched_keywords: Vec<String>,
    pub on_watchlist: bool,
    pub pause_seconds: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FrictionBypassRequest {
    pub domain: String,
}

#[derive(Debug, Deserialize)]
pub struct RecentEventsQuery {
    #[serde(default = "default_recent_limit")]
    pub limit: usize,
}

fn default_recent_limit() -> usize {
    20
}

#[derive(Debug, Deserialize)]
pub struct DigestQuery {
    #[serde(default = "default_digest_hours")]
    pub hours: i64,
}

fn default_digest_hours() -> i64 {
    24
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RecentEventsResponse {
    pub pending_snippets: u64,
    pub events: Vec<StoredEvent>,
}

pub fn build_router(state: Arc<DaemonState>) -> Router {
    let expected_token = state
        .config
        .ipc
        .resolve_auth_token()
        .ok()
        .flatten();

    Router::new()
        .route("/v1/status", get(handle_status))
        .route("/v1/policy/client", get(handle_client_policy))
        .route("/v1/events/recent", get(handle_recent_events))
        .route("/v1/digest", get(handle_digest))
        .route("/v1/heartbeat", post(handle_heartbeat))
        .route("/v1/events/page", post(handle_page_event))
        .route("/v1/events/friction-bypass", post(handle_friction_bypass))
        .route("/v1/worker/flush", post(handle_worker_flush))
        .layer(middleware::from_fn(move |req, next| {
            let token = expected_token.clone();
            origin_and_auth_guard(req, next, token)
        }))
        .with_state(state)
}

/// Prevents arbitrary web pages from calling the localhost IPC API while allowing
/// local CLI tools (no Origin header) and browser extensions (`chrome-extension://`,
/// `moz-extension://`, `safari-web-extension://`). Also enforces optional Bearer auth
/// when `[ipc] auth_token` or `auth_token_file` is configured.
async fn origin_and_auth_guard(
    req: Request,
    next: Next,
    expected_token: Option<String>,
) -> Response {
    let origin_header = req
        .headers()
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    if let Some(ref origin) = origin_header {
        let allowed = origin.starts_with("chrome-extension://")
            || origin.starts_with("moz-extension://")
            || origin.starts_with("safari-web-extension://");

        if !allowed {
            warn!(origin = %origin, "blocked disallowed web Origin on local IPC API");
            return StatusCode::FORBIDDEN.into_response();
        }

        if req.method() == Method::OPTIONS {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            attach_extension_cors_headers(&mut resp, origin);
            return resp;
        }
    }

    if let Some(ref expected) = expected_token {
        let provided = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim);

        if provided != Some(expected.as_str()) {
            let mut resp = StatusCode::UNAUTHORIZED.into_response();
            if let Some(ref origin) = origin_header {
                attach_extension_cors_headers(&mut resp, origin);
            }
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    if let Some(origin) = origin_header {
        attach_extension_cors_headers(&mut resp, &origin);
    }
    resp
}

fn attach_extension_cors_headers(resp: &mut Response, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        resp.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    resp.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    resp.headers_mut().insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
}

pub async fn run_ipc_server(
    state: Arc<DaemonState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listen_addr: SocketAddr = state
        .config
        .ipc
        .listen_addr
        .parse()
        .with_context(|| format!("invalid ipc.listen_addr: {}", state.config.ipc.listen_addr))?;

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("failed to bind IPC server on {listen_addr}"))?;

    let auth_enabled = state
        .config
        .ipc
        .resolve_auth_token()
        .ok()
        .flatten()
        .is_some();
    info!(listen = %listen_addr, auth_enabled, "local IPC API listening");

    let app = build_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        })
        .await
        .context("IPC server exited with error")?;

    info!("local IPC API stopped");
    Ok(())
}

async fn handle_status(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<StatusResponse>, StatusCode> {
    let storage = state
        .storage
        .stats()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let uptime_secs = (Utc::now() - state.started_at).num_seconds().max(0);

    Ok(Json(StatusResponse {
        started_at: state.started_at,
        uptime_secs,
        dns_listen: state.config.dns.listen_addr.clone(),
        dns_mode: state.config.dns.mode,
        excluded_domains_count: state.stage1.excluded_count(),
        blocked_domains_count: state.stage1.blocked_count(),
        classifier: state.classifier.name().to_string(),
        metrics: state.metrics.snapshot(),
        storage,
    }))
}

async fn handle_client_policy(
    State(state): State<Arc<DaemonState>>,
) -> Json<ClientPolicyResponse> {
    Json(ClientPolicyResponse {
        excluded_domains: state.stage1.excluded_domains_sorted(),
        watchlist_domains: state.stage1.watchlist_domains_sorted(),
        trigger_keywords: state.stage1.trigger_keywords().to_vec(),
        pause_seconds: state.config.friction.pause_seconds,
    })
}

async fn handle_recent_events(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<RecentEventsQuery>,
) -> Result<Json<RecentEventsResponse>, StatusCode> {
    let limit = q.limit.clamp(1, 100);
    let events = state
        .storage
        .query_recent_events(limit)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let stats = state
        .storage
        .stats()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(RecentEventsResponse {
        pending_snippets: stats.pending_snippets,
        events,
    }))
}

async fn handle_digest(
    State(state): State<Arc<DaemonState>>,
    Query(q): Query<DigestQuery>,
) -> Result<Json<DigestReport>, StatusCode> {
    let hours = q.hours.clamp(1, 24 * 30);
    let report = build_digest(&state.storage, hours)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(report))
}

async fn handle_heartbeat(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<HeartbeatRequest>,
) -> StatusCode {
    let component = if req.component.trim().is_empty() {
        "extension".to_string()
    } else {
        req.component.trim().to_ascii_lowercase()
    };

    match state.storage.record_heartbeat(&component) {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(e) => {
            warn!(error = %e, "failed to record heartbeat");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

async fn handle_friction_bypass(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<FrictionBypassRequest>,
) -> StatusCode {
    let Some(domain) = normalize_domain(&req.domain) else {
        return StatusCode::BAD_REQUEST;
    };

    match state.storage.record_event(
        EventSource::Extension,
        EventType::Flagged,
        Some(&domain),
        EventCategory::Blocklist,
        1.0,
        "friction_bypassed",
        "user waited out pause-and-reflect countdown and chose to continue",
    ) {
        Ok(_) => StatusCode::NO_CONTENT,
        Err(e) => {
            warn!(error = %e, "failed to record friction bypass event");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

async fn handle_page_event(
    State(state): State<Arc<DaemonState>>,
    Json(req): Json<PageEventRequest>,
) -> Result<Json<PageEventResponse>, StatusCode> {
    state
        .metrics
        .page_events_total
        .fetch_add(1, Ordering::Relaxed);

    let decision = state
        .stage1
        .evaluate_page(&req.domain, &req.url, &req.title, &req.snippet);
    let pause_seconds = state.config.friction.pause_seconds;

    match decision {
        PageDecision::Excluded => {
            state
                .metrics
                .page_events_excluded
                .fetch_add(1, Ordering::Relaxed);
            Ok(Json(PageEventResponse {
                decision: "excluded".to_string(),
                matched_domain: None,
                matched_keywords: Vec::new(),
                on_watchlist: false,
                pause_seconds,
            }))
        }
        PageDecision::Blocked { matched_domain } => {
            state
                .storage
                .record_event(
                    EventSource::Extension,
                    EventType::Flagged,
                    Some(&matched_domain),
                    EventCategory::Blocklist,
                    1.0,
                    "extension_blocked",
                    "matched local blocklist via page event",
                )
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

            Ok(Json(PageEventResponse {
                decision: "blocked".to_string(),
                matched_domain: Some(matched_domain),
                matched_keywords: Vec::new(),
                on_watchlist: false,
                pause_seconds,
            }))
        }
        PageDecision::QueueForStage2 {
            matched_keywords,
            on_watchlist,
        } => {
            state
                .metrics
                .page_events_queued
                .fetch_add(1, Ordering::Relaxed);

            state
                .storage
                .enqueue_snippet(
                    EventSource::Extension,
                    &req.domain,
                    &req.title,
                    &req.snippet,
                    &matched_keywords,
                    on_watchlist,
                )
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

            Ok(Json(PageEventResponse {
                decision: "queued_stage2".to_string(),
                matched_domain: None,
                matched_keywords,
                on_watchlist,
                pause_seconds,
            }))
        }
        PageDecision::Clean => Ok(Json(PageEventResponse {
            decision: "clean".to_string(),
            matched_domain: None,
            matched_keywords: Vec::new(),
            on_watchlist: false,
            pause_seconds,
        })),
    }
}

async fn handle_worker_flush(
    State(state): State<Arc<DaemonState>>,
) -> Result<Json<DrainStats>, StatusCode> {
    let stats = state
        .storage
        .drain_and_classify(
            state.classifier.as_ref(),
            state.config.classifier.confidence_threshold,
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(stats))
}

#[cfg(test)]
mod tests {
    use super::*;
    use foss_accountability_core::classifier::ContextAwareScorer;
    use foss_accountability_core::config::Config;
    use foss_accountability_core::stage1::Stage1Engine;
    use foss_accountability_core::storage::Storage;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        s.shutdown().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    #[tokio::test]
    async fn origin_guard_blocks_web_origins_and_allows_extensions() {
        let mut cfg = Config::default();
        cfg.filters.blocklist_sources.clear();
        let state = Arc::new(DaemonState {
            started_at: Utc::now(),
            stage1: Stage1Engine::from_config(&cfg).unwrap(),
            storage: Arc::new(Storage::open_in_memory().unwrap()),
            classifier: Arc::new(ContextAwareScorer),
            config: cfg,
            metrics: Default::default(),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Web origin -> 403 Forbidden
        let web_resp = send_raw(
            addr,
            "GET /v1/policy/client HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(web_resp.starts_with("HTTP/1.1 403"), "got: {web_resp}");

        // 2. Firefox extension origin -> 200 OK with CORS header and policy JSON
        let ext_resp = send_raw(
            addr,
            "GET /v1/policy/client HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: moz-extension://abc-123\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ext_resp.starts_with("HTTP/1.1 200"), "got: {ext_resp}");
        assert!(ext_resp.contains("access-control-allow-origin: moz-extension://abc-123"));
        assert!(ext_resp.contains("\"excluded_domains\""));
        assert!(ext_resp.contains("\"pause_seconds\":15"));
    }

    #[tokio::test]
    async fn optional_ipc_bearer_token_enforces_auth_when_configured() {
        let mut cfg = Config::default();
        cfg.filters.blocklist_sources.clear();
        cfg.ipc.auth_token = Some("local-secret-42".into());

        let state = Arc::new(DaemonState {
            started_at: Utc::now(),
            stage1: Stage1Engine::from_config(&cfg).unwrap(),
            storage: Arc::new(Storage::open_in_memory().unwrap()),
            classifier: Arc::new(ContextAwareScorer),
            config: cfg,
            metrics: Default::default(),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Missing token -> 401
        let unauth = send_raw(
            addr,
            "GET /v1/events/recent HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"), "got: {unauth}");

        // Valid token -> 200 OK
        let auth = send_raw(
            addr,
            "GET /v1/events/recent HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer local-secret-42\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(auth.starts_with("HTTP/1.1 200"), "got: {auth}");
        assert!(auth.contains("\"pending_snippets\":0"));
    }
}
