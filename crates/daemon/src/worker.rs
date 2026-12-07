use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use foss_accountability_core::digest::{Notifier, build_digest};
use tokio::sync::watch;
use tokio::time::interval;
use tracing::{debug, info, warn};

use crate::notify::NtfyNotifier;
use crate::state::DaemonState;

const LAST_DIGEST_META_KEY: &str = "last_digest_sent_at";

/// Periodic background worker:
/// 1. Drains pending Stage 1 snippets, runs the local Stage 2 classifier, and immediately purges raw text.
/// 2. Records local daemon heartbeats for uptime / tamper-evidence.
/// 3. Periodically prunes old resolved events according to `storage.event_retention_days`.
/// 4. Optionally delivers scheduled accountability digests via ntfy when enabled.
pub async fn run_background_worker(
    state: Arc<DaemonState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut classify_tick = interval(Duration::from_secs(
        state.config.classifier.worker_interval_secs,
    ));
    let mut heartbeat_tick = interval(Duration::from_secs(
        state.config.classifier.heartbeat_interval_secs,
    ));
    let mut prune_tick = interval(Duration::from_secs(3600));
    let mut digest_check_tick = interval(Duration::from_secs(300));

    info!(
        worker_interval_secs = state.config.classifier.worker_interval_secs,
        heartbeat_interval_secs = state.config.classifier.heartbeat_interval_secs,
        classifier = state.classifier.name(),
        ntfy_enabled = state.config.notifications.ntfy.enabled,
        digest_interval_hours = state.config.notifications.digest_interval_hours,
        "background classifier & heartbeat worker started"
    );

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = classify_tick.tick() => {
                run_drain_pass(&state);
            }
            _ = heartbeat_tick.tick() => {
                if let Err(e) = state.storage.record_heartbeat("daemon") {
                    warn!(error = %e, "failed to record daemon heartbeat");
                }
            }
            _ = prune_tick.tick() => {
                match state.storage.prune_old_records(state.config.storage.event_retention_days) {
                    Ok(pruned) if pruned > 0 => info!(pruned, "pruned expired accountability records"),
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "failed to prune old records"),
                }
            }
            _ = digest_check_tick.tick() => {
                maybe_send_scheduled_digest(&state).await;
            }
        }
    }

    // Final privacy sweep on graceful shutdown: classify & purge any queued raw snippets.
    run_drain_pass(&state);
    info!("background classifier worker stopped");
}

fn run_drain_pass(state: &Arc<DaemonState>) {
    match state.storage.drain_and_classify(
        state.classifier.as_ref(),
        state.config.classifier.confidence_threshold,
    ) {
        Ok(stats) if stats.processed > 0 => {
            info!(
                processed = stats.processed,
                flagged = stats.flagged,
                dismissed = stats.dismissed,
                "Stage 2 classifier drained pending queue and purged raw snippets"
            );
        }
        Ok(_) => {
            debug!("Stage 2 classifier queue empty");
        }
        Err(e) => {
            warn!(error = %e, "Stage 2 classifier pass failed");
        }
    }
}

async fn maybe_send_scheduled_digest(state: &Arc<DaemonState>) {
    let notif = &state.config.notifications;
    if !notif.ntfy.enabled || notif.digest_interval_hours == 0 {
        return;
    }

    let interval_hours = notif.digest_interval_hours as i64;
    let now = Utc::now();

    let last_sent = match state.storage.get_meta(LAST_DIGEST_META_KEY) {
        Ok(Some(raw)) => DateTime::parse_from_rfc3339(&raw)
            .ok()
            .map(|dt| dt.with_timezone(&Utc)),
        Ok(None) => None,
        Err(e) => {
            warn!(error = %e, "failed to read last_digest_sent_at");
            return;
        }
    };

    // On very first run, anchor the schedule to now so we don't fire an empty digest immediately.
    let Some(last) = last_sent else {
        let _ = state
            .storage
            .set_meta(LAST_DIGEST_META_KEY, &now.to_rfc3339());
        return;
    };

    if (now - last).num_hours() < interval_hours {
        return;
    }

    // Ensure pending snippets are classified & purged before sending the scheduled digest.
    run_drain_pass(state);

    let report = match build_digest(&state.storage, interval_hours) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "failed to build scheduled digest");
            return;
        }
    };

    if notif.only_on_alert && report.is_all_clear() {
        debug!("skipping scheduled all-clear digest (notifications.only_on_alert = true)");
        let _ = state
            .storage
            .set_meta(LAST_DIGEST_META_KEY, &now.to_rfc3339());
        return;
    }

    let ntfy_cfg = notif.ntfy.clone();
    let send_res = tokio::task::spawn_blocking(move || {
        let notifier = NtfyNotifier::from_config(&ntfy_cfg)?;
        notifier.send(&report)
    })
    .await;

    match send_res {
        Ok(Ok(())) => {
            info!(window_hours = interval_hours, "sent scheduled accountability digest via ntfy");
            let _ = state
                .storage
                .set_meta(LAST_DIGEST_META_KEY, &now.to_rfc3339());
        }
        Ok(Err(e)) => warn!(error = %e, "scheduled ntfy digest delivery failed"),
        Err(e) => warn!(error = %e, "scheduled ntfy digest task panicked"),
    }
}
