use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::normalize_domain;
use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub dns: DnsConfig,
    pub ipc: IpcConfig,
    pub friction: FrictionConfig,
    pub storage: StorageConfig,
    pub privacy: PrivacyConfig,
    pub filters: FiltersConfig,
    pub classifier: ClassifierConfig,
    pub notifications: NotificationsConfig,
    pub pihole: PiholeConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PiholeConfig {
    /// Enable the Pi-hole v6 REST API watcher sidecar.
    pub enabled: bool,
    /// Base URL of the Pi-hole v6 web/API interface (e.g. "http://127.0.0.1:80" or "http://pihole").
    pub api_url: String,
    /// Optional inline Pi-hole v6 App Password (prefer `password_file` or `password_env`).
    pub password: Option<String>,
    /// Path to a `chmod 600` file containing the Pi-hole v6 App Password.
    pub password_file: Option<PathBuf>,
    /// Environment variable holding the Pi-hole v6 App Password.
    pub password_env: String,
    /// Dedicated Pi-hole Group name used for opt-in accountability blocking & auditing.
    pub group_name: String,
    /// Strict opt-in list of client IPs/hostnames/MACs to monitor on shared networks.
    /// Leave empty ONLY if `monitor_all_clients = true` (single-user / dedicated Tailscale network).
    pub monitored_clients: Vec<String>,
    /// Explicitly allow monitoring all Pi-hole clients (for single-user networks only).
    pub monitor_all_clients: bool,
    /// Polling interval in seconds for Pi-hole queries and tamper checks.
    pub poll_interval_secs: u64,
}

impl Default for PiholeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_url: "http://127.0.0.1:80".to_string(),
            password: None,
            password_file: None,
            password_env: "FOSS_ACCOUNTABILITY_PIHOLE_PASSWORD".to_string(),
            group_name: "accountability".to_string(),
            monitored_clients: Vec::new(),
            monitor_all_clients: false,
            poll_interval_secs: 30,
        }
    }
}

impl PiholeConfig {
    pub fn default_password_path() -> PathBuf {
        if let Some(dirs) = ProjectDirs::from("org", "foss-accountability", "foss-accountability") {
            dirs.config_dir().join("pihole.password")
        } else {
            PathBuf::from("pihole.password")
        }
    }

    /// Resolves Pi-hole v6 App Password in precedence order:
    /// 1. `password` in config
    /// 2. `password_file` contents
    /// 3. default file `~/.config/foss-accountability/pihole.password` if present
    /// 4. environment variable `password_env`
    pub fn resolve_password(&self) -> Result<Option<String>> {
        if let Some(ref p) = self.password {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        if let Some(ref path) = self.password_file {
            let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
                path: Some(path.clone()),
                source,
            })?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        let default_file = Self::default_password_path();
        if default_file.is_file() {
            let raw = fs::read_to_string(&default_file).map_err(|source| CoreError::Io {
                path: Some(default_file),
                source,
            })?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        if !self.password_env.trim().is_empty()
            && let Ok(val) = std::env::var(self.password_env.trim())
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationsConfig {
    /// Automatic digest interval in hours while the daemon runs (0 = manual only).
    pub digest_interval_hours: u64,
    /// When true, scheduled digests are only sent if there are flagged events or policy changes.
    pub only_on_alert: bool,
    pub ntfy: NtfyConfig,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            digest_interval_hours: 24,
            only_on_alert: false,
            ntfy: NtfyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NtfyConfig {
    pub enabled: bool,
    /// Base ntfy server URL (default: https://ntfy.sh; also supports self-hosted ntfy).
    pub server_url: String,
    /// Topic name shared with your accountability partner.
    pub topic: String,
    /// Direct Bearer token (e.g. `tk_...`). Prefer `token_file` or `token_env` if sharing config.
    pub token: Option<String>,
    /// Path to a local file containing the ntfy Bearer token.
    pub token_file: Option<PathBuf>,
    /// Environment variable name holding the ntfy Bearer token.
    pub token_env: String,
    /// Optional inline 256-bit base64url symmetric key for AES-256-GCM E2EE over ntfy.
    pub e2ee_key: Option<String>,
    /// Optional path to a `chmod 600` file containing the 256-bit E2EE symmetric key.
    pub e2ee_key_file: Option<PathBuf>,
    /// Environment variable name holding the 256-bit E2EE symmetric key.
    pub e2ee_key_env: String,
    pub priority_clear: String,
    pub priority_alert: String,
}

impl Default for NtfyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_url: "https://ntfy.sh".to_string(),
            topic: String::new(),
            token: None,
            token_file: None,
            token_env: "FOSS_ACCOUNTABILITY_NTFY_TOKEN".to_string(),
            e2ee_key: None,
            e2ee_key_file: None,
            e2ee_key_env: "FOSS_ACCOUNTABILITY_E2EE_KEY".to_string(),
            priority_clear: "low".to_string(),
            priority_alert: "high".to_string(),
        }
    }
}

/// Generates a cryptographically random, high-entropy ntfy topic (160 bits = `fa-` + 40 hex chars,
/// well under ntfy's 64-character topic limit).
pub fn generate_ntfy_topic() -> Result<String> {
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).map_err(|e| {
        CoreError::InvalidConfig(format!("failed to generate cryptographic randomness: {e}"))
    })?;
    Ok(format!("fa-{}", hex::encode(bytes)))
}

impl NtfyConfig {
    /// Default location for a `chmod 600` ntfy Bearer token file alongside `config.toml`.
    pub fn default_token_path() -> PathBuf {
        if let Some(dirs) = ProjectDirs::from("org", "foss-accountability", "foss-accountability") {
            dirs.config_dir().join("ntfy.token")
        } else {
            PathBuf::from("ntfy.token")
        }
    }

    /// Default location for a `chmod 600` 256-bit AES-256-GCM symmetric key file alongside `config.toml`.
    pub fn default_e2ee_key_path() -> PathBuf {
        if let Some(dirs) = ProjectDirs::from("org", "foss-accountability", "foss-accountability") {
            dirs.config_dir().join("e2ee.key")
        } else {
            PathBuf::from("e2ee.key")
        }
    }

    /// Resolves the 256-bit symmetric E2EE key in precedence order:
    /// 1. `e2ee_key` in config
    /// 2. `e2ee_key_file` contents
    /// 3. default file `~/.config/foss-accountability/e2ee.key` if present
    /// 4. environment variable `e2ee_key_env`
    pub fn resolve_e2ee_key(&self) -> Result<Option<String>> {
        if let Some(ref k) = self.e2ee_key {
            let trimmed = k.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        if let Some(ref path) = self.e2ee_key_file {
            let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
                path: Some(path.clone()),
                source,
            })?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        let default_file = Self::default_e2ee_key_path();
        if default_file.is_file() {
            let raw = fs::read_to_string(&default_file).map_err(|source| CoreError::Io {
                path: Some(default_file),
                source,
            })?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        if !self.e2ee_key_env.trim().is_empty()
            && let Ok(val) = std::env::var(self.e2ee_key_env.trim())
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Ok(None)
    }

    pub fn subscribe_url(&self) -> Option<String> {
        let server = self.server_url.trim().trim_end_matches('/');
        let topic = self.topic.trim().trim_start_matches('/');
        if server.is_empty() || topic.is_empty() {
            None
        } else {
            Some(format!("{server}/{topic}"))
        }
    }

    /// Resolves the ntfy Bearer token in precedence order:
    /// 1. `token` in config
    /// 2. `token_file` contents (trimmed)
    /// 3. default token file (`~/.config/foss-accountability/ntfy.token`) if present
    /// 4. environment variable named by `token_env`
    pub fn resolve_token(&self) -> Result<Option<String>> {
        if let Some(ref t) = self.token {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        if let Some(ref path) = self.token_file {
            let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
                path: Some(path.clone()),
                source,
            })?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        let default_token_file = Self::default_token_path();
        if default_token_file.is_file() {
            let raw = fs::read_to_string(&default_token_file).map_err(|source| CoreError::Io {
                path: Some(default_token_file),
                source,
            })?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        if !self.token_env.trim().is_empty()
            && let Ok(val) = std::env::var(self.token_env.trim())
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FrictionConfig {
    /// Seconds the browser extension pause-and-reflect overlay counts down on blocked domains.
    pub pause_seconds: u64,
}

impl Default for FrictionConfig {
    fn default() -> Self {
        Self { pause_seconds: 15 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// Set to false when running purely as a Pi-hole v6 sidecar.
    pub enabled: bool,
    pub listen_addr: String,
    pub upstream_addr: String,
    pub upstream_timeout_ms: u64,
    pub mode: DnsMode,
    pub block_response: BlockResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    Block,
    LogOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockResponse {
    ZeroIp,
    Nxdomain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcConfig {
    pub listen_addr: String,
    /// Optional Bearer token required on localhost IPC endpoints (in addition to Origin checks).
    pub auth_token: Option<String>,
    /// Optional path to a local file containing the IPC Bearer token.
    pub auth_token_file: Option<PathBuf>,
}

impl IpcConfig {
    pub fn resolve_auth_token(&self) -> Result<Option<String>> {
        if let Some(ref t) = self.auth_token {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        if let Some(ref path) = self.auth_token_file {
            let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
                path: Some(path.clone()),
                source,
            })?;
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_string()));
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub db_path: Option<PathBuf>,
    pub event_retention_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    pub excluded_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistSource {
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FiltersConfig {
    /// Directory where managed community blocklists are cached by `update-lists`.
    pub blocklist_dir: Option<PathBuf>,
    /// Managed remote blocklist sources downloaded locally via `update-lists`.
    pub blocklist_sources: Vec<BlocklistSource>,
    /// Additional static local blocklist files.
    pub blocklist_files: Vec<PathBuf>,
    pub blocked_domains: Vec<String>,
    pub watchlist_domains: Vec<String>,
    pub trigger_keywords: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifierBackend {
    /// Use the local neural embedding model if downloaded; otherwise fall back to heuristic scorer.
    Auto,
    /// Require the local neural embedding model (error if not downloaded).
    Embedding,
    /// Always use the zero-dependency heuristic context scorer.
    Heuristic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassifierPrototypes {
    pub explicit: Vec<String>,
    pub gambling: Vec<String>,
    pub benign: Vec<String>,
}

impl Default for ClassifierPrototypes {
    fn default() -> Self {
        Self {
            explicit: vec![
                "explicit pornography adult video streaming nude sex clips".to_string(),
                "nsfw erotica camgirl onlyfans adult content xxx".to_string(),
            ],
            gambling: vec![
                "online casino real money slots sportsbook betting odds parlay".to_string(),
                "gambling poker blackjack roulette wager deposit bonus".to_string(),
            ],
            benign: vec![
                "pornography addiction recovery support group therapy sobriety quitting".to_string(),
                "medical health clinical research biology cancer education wikipedia".to_string(),
                "news journalism legislation public policy software documentation".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClassifierConfig {
    pub backend: ClassifierBackend,
    pub model_repo: String,
    pub model_dir: Option<PathBuf>,
    pub temperature: f32,
    pub worker_interval_secs: u64,
    pub confidence_threshold: f32,
    pub heartbeat_interval_secs: u64,
    pub prototypes: ClassifierPrototypes,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dns: DnsConfig::default(),
            ipc: IpcConfig::default(),
            friction: FrictionConfig::default(),
            storage: StorageConfig::default(),
            privacy: PrivacyConfig::default(),
            filters: FiltersConfig::default(),
            classifier: ClassifierConfig::default(),
            notifications: NotificationsConfig::default(),
            pihole: PiholeConfig::default(),
        }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "127.0.0.1:5353".to_string(),
            upstream_addr: "1.1.1.1:53".to_string(),
            upstream_timeout_ms: 3000,
            mode: DnsMode::Block,
            block_response: BlockResponse::ZeroIp,
        }
    }
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:38421".to_string(),
            auth_token: None,
            auth_token_file: None,
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: None,
            event_retention_days: 30,
        }
    }
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            excluded_domains: vec![
                "1password.com".to_string(),
                "bitwarden.com".to_string(),
                "chase.com".to_string(),
                "vanguard.com".to_string(),
                "mychart.com".to_string(),
            ],
        }
    }
}

impl Default for FiltersConfig {
    fn default() -> Self {
        Self {
            blocklist_dir: None,
            blocklist_sources: vec![
                BlocklistSource {
                    name: "oisd-nsfw".to_string(),
                    url: "https://nsfw.oisd.nl/domainswild2".to_string(),
                    enabled: true,
                },
                BlocklistSource {
                    name: "stevenblack-porn".to_string(),
                    url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts".to_string(),
                    enabled: true,
                },
                BlocklistSource {
                    name: "hagezi-nsfw".to_string(),
                    url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt".to_string(),
                    enabled: false,
                },
            ],
            blocklist_files: Vec::new(),
            blocked_domains: Vec::new(),
            watchlist_domains: vec![
                "reddit.com".to_string(),
                "x.com".to_string(),
                "twitter.com".to_string(),
            ],
            trigger_keywords: vec![
                "nsfw".to_string(),
                "explicit".to_string(),
                "porn".to_string(),
                "xxx".to_string(),
                "onlyfans".to_string(),
                "adult video".to_string(),
                "casino".to_string(),
                "sportsbook".to_string(),
            ],
        }
    }
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            backend: ClassifierBackend::Auto,
            model_repo: "sentence-transformers/all-MiniLM-L6-v2".to_string(),
            model_dir: None,
            temperature: 0.08,
            worker_interval_secs: 30,
            confidence_threshold: 0.65,
            heartbeat_interval_secs: 60,
            prototypes: ClassifierPrototypes::default(),
        }
    }
}

/// Cryptographic hashes of policy sections used for tamper-evident audit logging
/// without recording private excluded domain names in audit logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFingerprint {
    pub exclusions_hash: String,
    pub blocklists_hash: String,
    pub keywords_hash: String,
    pub dns_policy_hash: String,
    pub classifier_hash: String,
}

impl PolicyFingerprint {
    pub fn diff_sections(&self, previous: &Self) -> Vec<String> {
        let mut changed = Vec::new();
        if self.exclusions_hash != previous.exclusions_hash {
            changed.push("exclusions".to_string());
        }
        if self.blocklists_hash != previous.blocklists_hash {
            changed.push("blocklists".to_string());
        }
        if self.keywords_hash != previous.keywords_hash {
            changed.push("keywords".to_string());
        }
        if self.dns_policy_hash != previous.dns_policy_hash {
            changed.push("dns_policy".to_string());
        }
        if self.classifier_hash != previous.classifier_hash {
            changed.push("classifier".to_string());
        }
        changed
    }
}

impl Config {
    pub fn default_config_path() -> PathBuf {
        if let Some(dirs) = ProjectDirs::from("org", "foss-accountability", "foss-accountability") {
            dirs.config_dir().join("config.toml")
        } else {
            PathBuf::from("config.toml")
        }
    }

    pub fn resolved_db_path(&self) -> PathBuf {
        if let Some(ref p) = self.storage.db_path {
            return p.clone();
        }
        if let Some(dirs) = ProjectDirs::from("org", "foss-accountability", "foss-accountability") {
            dirs.data_local_dir().join("state.db")
        } else {
            PathBuf::from("foss-accountability.db")
        }
    }

    pub fn resolved_model_dir(&self) -> PathBuf {
        if let Some(ref p) = self.classifier.model_dir {
            return p.clone();
        }
        let repo_slug = self.classifier.model_repo.replace('/', "--");
        if let Some(dirs) = ProjectDirs::from("org", "foss-accountability", "foss-accountability") {
            dirs.data_local_dir().join("models").join(repo_slug)
        } else {
            PathBuf::from("models").join(repo_slug)
        }
    }

    pub fn resolved_blocklist_dir(&self) -> PathBuf {
        if let Some(ref p) = self.filters.blocklist_dir {
            return p.clone();
        }
        if let Some(dirs) = ProjectDirs::from("org", "foss-accountability", "foss-accountability") {
            dirs.data_local_dir().join("blocklists")
        } else {
            PathBuf::from("blocklists")
        }
    }

    pub fn blocklist_cache_path(&self, source_name: &str) -> PathBuf {
        let safe_name: String = source_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        self.resolved_blocklist_dir().join(format!("{safe_name}.txt"))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| CoreError::Io {
            path: Some(path.to_path_buf()),
            source,
        })?;
        let cfg: Self = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_or_default(path: Option<&Path>) -> Result<Self> {
        match path {
            Some(p) => Self::load(p),
            None => {
                let default_path = Self::default_config_path();
                if default_path.exists() {
                    Self::load(&default_path)
                } else {
                    Ok(Self::default())
                }
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !(0.0..=1.0).contains(&self.classifier.confidence_threshold) {
            return Err(CoreError::InvalidConfig(
                "classifier.confidence_threshold must be between 0.0 and 1.0".to_string(),
            ));
        }
        if self.classifier.worker_interval_secs == 0 {
            return Err(CoreError::InvalidConfig(
                "classifier.worker_interval_secs must be >= 1".to_string(),
            ));
        }
        if self.classifier.temperature <= 0.0 || !self.classifier.temperature.is_finite() {
            return Err(CoreError::InvalidConfig(
                "classifier.temperature must be > 0.0".to_string(),
            ));
        }
        if self.classifier.heartbeat_interval_secs == 0 {
            return Err(CoreError::InvalidConfig(
                "classifier.heartbeat_interval_secs must be >= 1".to_string(),
            ));
        }
        Ok(())
    }

    pub fn to_toml_string(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    pub fn policy_fingerprint(&self, resolved_blocked_domains: &[String]) -> PolicyFingerprint {
        let mut exclusions: Vec<String> = self
            .privacy
            .excluded_domains
            .iter()
            .filter_map(|d| normalize_domain(d))
            .collect();
        exclusions.sort();
        exclusions.dedup();

        let mut blocked: Vec<String> = resolved_blocked_domains.to_vec();
        blocked.sort();
        blocked.dedup();

        let mut keywords: Vec<String> = self
            .filters
            .trigger_keywords
            .iter()
            .map(|k| k.trim().to_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        keywords.sort();
        keywords.dedup();

        let dns_policy = format!("{:?}|{:?}", self.dns.mode, self.dns.block_response);
        let classifier_policy = format!(
            "{:.4}|{}",
            self.classifier.confidence_threshold, self.classifier.worker_interval_secs
        );

        PolicyFingerprint {
            exclusions_hash: hash_strings(&exclusions),
            blocklists_hash: hash_strings(&blocked),
            keywords_hash: hash_strings(&keywords),
            dns_policy_hash: hash_strings(&[dns_policy]),
            classifier_hash: hash_strings(&[classifier_policy]),
        }
    }
}

fn hash_strings(items: &[String]) -> String {
    let mut hasher = Sha256::new();
    for item in items {
        hasher.update(item.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_detects_exclusion_and_mode_changes() {
        let cfg1 = Config::default();
        let mut cfg2 = cfg1.clone();
        cfg2.privacy.excluded_domains.push("example-bank.com".into());
        cfg2.dns.mode = DnsMode::LogOnly;

        let fp1 = cfg1.policy_fingerprint(&[]);
        let fp2 = cfg2.policy_fingerprint(&[]);
        let diff = fp2.diff_sections(&fp1);

        assert_eq!(diff, vec!["exclusions", "dns_policy"]);
    }

    #[test]
    fn validate_rejects_out_of_range_threshold() {
        let mut cfg = Config::default();
        cfg.classifier.confidence_threshold = 1.5;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn generates_unique_high_entropy_ntfy_topics() {
        let t1 = generate_ntfy_topic().unwrap();
        let t2 = generate_ntfy_topic().unwrap();
        assert!(t1.starts_with("fa-"));
        assert_eq!(t1.len(), 43); // "fa-" + 40 hex chars (160 bits)
        assert_ne!(t1, t2);
        assert!(t1[3..].chars().all(|c| c.is_ascii_hexdigit()));
    }
}
