use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use foss_accountability_core::classifier::Classifier;
use foss_accountability_core::config::Config;
use foss_accountability_core::stage1::Stage1Engine;
use foss_accountability_core::storage::Storage;

pub struct DaemonMetrics {
    pub dns_queries_total: AtomicU64,
    pub dns_queries_blocked: AtomicU64,
    pub dns_queries_excluded: AtomicU64,
    pub page_events_total: AtomicU64,
    pub page_events_queued: AtomicU64,
    pub page_events_excluded: AtomicU64,
}

impl Default for DaemonMetrics {
    fn default() -> Self {
        Self {
            dns_queries_total: AtomicU64::new(0),
            dns_queries_blocked: AtomicU64::new(0),
            dns_queries_excluded: AtomicU64::new(0),
            page_events_total: AtomicU64::new(0),
            page_events_queued: AtomicU64::new(0),
            page_events_excluded: AtomicU64::new(0),
        }
    }
}

impl DaemonMetrics {
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            dns_queries_total: self.dns_queries_total.load(Ordering::Relaxed),
            dns_queries_blocked: self.dns_queries_blocked.load(Ordering::Relaxed),
            dns_queries_excluded: self.dns_queries_excluded.load(Ordering::Relaxed),
            page_events_total: self.page_events_total.load(Ordering::Relaxed),
            page_events_queued: self.page_events_queued.load(Ordering::Relaxed),
            page_events_excluded: self.page_events_excluded.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MetricsSnapshot {
    pub dns_queries_total: u64,
    pub dns_queries_blocked: u64,
    pub dns_queries_excluded: u64,
    pub page_events_total: u64,
    pub page_events_queued: u64,
    pub page_events_excluded: u64,
}

pub struct DaemonState {
    pub started_at: DateTime<Utc>,
    pub config: Config,
    pub stage1: Stage1Engine,
    pub storage: Arc<Storage>,
    pub classifier: Arc<dyn Classifier>,
    pub metrics: DaemonMetrics,
}
