mod client;
mod dns;
mod ipc;
mod notify;
mod pihole;
mod qr;
mod state;
mod worker;

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use foss_accountability_core::classifier::{
    ClassificationInput, EventCategory, build_classifier,
};
use foss_accountability_core::config::{Config, NtfyConfig, PiholeConfig, generate_ntfy_topic};
use foss_accountability_core::crypto::generate_symmetric_key;
use foss_accountability_core::digest::{FileNotifier, Notifier, StdoutNotifier, build_digest};
use foss_accountability_core::domain::DomainSet;
use foss_accountability_core::stage1::{PageDecision, Stage1Engine};
use foss_accountability_core::storage::{DrainStats, EventSource, EventType, Storage};
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::ipc::{PageEventRequest, PageEventResponse, StatusResponse};
use crate::notify::NtfyNotifier;
use crate::pihole::PiholeClient;
use crate::state::DaemonState;

#[derive(Debug, Parser)]
#[command(
    name = "foss-accountability",
    version,
    about = "FOSS, privacy-focused, opt-in accountability daemon (POC)"
)]
struct Cli {
    /// Path to config.toml (defaults to OS standard config directory)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the local DNS proxy, IPC API, and periodic Stage 2 classifier daemon
    Run,

    /// Streamlined one-command setup: generate config, high-entropy ntfy topic & E2EE key, fetch porn blocklists & neural model, and verify delivery
    Setup {
        /// Generate a brand-new high-entropy ntfy topic even if config already has one
        #[arg(long)]
        rotate_topic: bool,

        /// Generate a brand-new 256-bit AES-256-GCM symmetric E2EE key
        #[arg(long)]
        rotate_key: bool,

        /// Skip downloading community blocklists
        #[arg(long)]
        skip_lists: bool,

        /// Skip downloading the local neural classifier model
        #[arg(long)]
        skip_model: bool,

        /// Skip sending the live ntfy test notification
        #[arg(long)]
        skip_notify: bool,
    },

    /// Write a default config.toml with an auto-generated high-entropy ntfy topic
    InitConfig {
        /// Destination path (defaults to OS standard config path)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Overwrite existing file if present
        #[arg(long)]
        force: bool,
    },

    /// Inspect live daemon status (or local storage summary if daemon is stopped)
    Status,

    /// Generate a privacy-preserving accountability digest
    Digest {
        /// Time window in hours to summarize
        #[arg(long, default_value_t = 24)]
        hours: i64,

        /// Output JSON instead of Markdown
        #[arg(long)]
        json: bool,

        /// Write digest to a file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Also deliver the digest via the configured ntfy notification topic
        #[arg(long)]
        send: bool,
    },

    /// Send a test ping to your configured ntfy topic to verify token & delivery
    NotifyTest {
        /// Override ntfy topic from config
        #[arg(long)]
        topic: Option<String>,

        /// Override ntfy server URL from config (default: https://ntfy.sh)
        #[arg(long)]
        server: Option<String>,

        /// Override Bearer token (prefer FOSS_ACCOUNTABILITY_NTFY_TOKEN env var to avoid shell history)
        #[arg(long)]
        token: Option<String>,
    },

    /// Interactive setup wizard for Pi-hole v6 sidecar mode (bare-metal or Docker)
    PiholeSetup {
        /// Pi-hole v6 base URL (e.g. http://127.0.0.1:80 or http://pihole)
        #[arg(long)]
        api_url: Option<String>,

        /// Dedicated Pi-hole group name for opt-in accountability blocking
        #[arg(long, default_value = "accountability")]
        group: String,

        /// Comma-separated list of opted-in client IPs/hostnames (skips interactive client prompt)
        #[arg(long)]
        clients: Option<String>,

        /// Monitor all Pi-hole clients (use ONLY on single-user or dedicated Tailscale networks)
        #[arg(long)]
        all_clients: bool,

        /// Keep local DNS proxy enabled alongside the Pi-hole watcher
        #[arg(long)]
        keep_local_dns: bool,

        /// Skip pushing porn blocklists & triggering Gravity on Pi-hole
        #[arg(long)]
        skip_pihole_lists: bool,
    },

    /// Print a scannable terminal QR code for in-person pairing (topic + 256-bit E2EE symmetric key)
    PairQr {
        /// Display name embedded in the pairing QR code (e.g. your first name or device name)
        #[arg(long)]
        name: Option<String>,

        /// Generate a QR code for your own outgoing transparency mirror (`role=self`)
        #[arg(long = "self")]
        is_self: bool,

        /// Generate and save a fresh 256-bit E2EE symmetric key before rendering the QR code
        #[arg(long)]
        rotate_key: bool,

        /// Include your ntfy Bearer token in the QR code (warning: do not screenshot or share publicly)
        #[arg(long)]
        include_token: bool,

        /// Encode the raw https://ntfy.sh/<topic> link instead of a fossacct://pair URI
        #[arg(long)]
        raw_url: bool,
    },

    /// Download or refresh all enabled community porn/NSFW blocklists locally
    UpdateLists,

    /// Send a simulated browser-extension page event to the running daemon
    SimulatePage {
        #[arg(long)]
        domain: String,

        #[arg(long, default_value = "")]
        url: String,

        #[arg(long, default_value = "")]
        title: String,

        #[arg(long, default_value = "")]
        snippet: String,

        /// Immediately trigger Stage 2 classification & snippet purge after sending
        #[arg(long)]
        flush: bool,
    },

    /// Run Stage 1 + Stage 2 classification offline on sample text without touching storage
    Classify {
        #[arg(long)]
        domain: String,

        #[arg(long, default_value = "")]
        url: String,

        #[arg(long, default_value = "")]
        title: String,

        #[arg(long, default_value = "")]
        snippet: String,
    },

    /// Download the lightweight local neural embedding model from Hugging Face for offline Stage 2 classification
    DownloadModel {
        /// Re-download files even if they already exist locally
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::InitConfig { output, force } => cmd_init_config(output, force),
        Commands::Setup {
            rotate_topic,
            rotate_key,
            skip_lists,
            skip_model,
            skip_notify,
        } => cmd_setup(
            cli.config.as_deref(),
            rotate_topic,
            rotate_key,
            skip_lists,
            skip_model,
            skip_notify,
        ),
        Commands::Run => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_run(cfg).await
        }
        Commands::Status => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_status(&cfg).await
        }
        Commands::Digest {
            hours,
            json,
            output,
            send,
        } => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_digest(&cfg, hours, json, output, send)
        }
        Commands::NotifyTest {
            topic,
            server,
            token,
        } => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_notify_test(&cfg, topic, server, token)
        }
        Commands::PiholeSetup {
            api_url,
            group,
            clients,
            all_clients,
            keep_local_dns,
            skip_pihole_lists,
        } => cmd_pihole_setup(
            cli.config.as_deref(),
            api_url,
            group,
            clients,
            all_clients,
            keep_local_dns,
            skip_pihole_lists,
        ),
        Commands::PairQr {
            name,
            is_self,
            rotate_key,
            include_token,
            raw_url,
        } => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_pair_qr(&cfg, name, is_self, rotate_key, include_token, raw_url)
        }
        Commands::UpdateLists => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_update_lists(&cfg)
        }
        Commands::SimulatePage {
            domain,
            url,
            title,
            snippet,
            flush,
        } => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_simulate_page(&cfg, domain, url, title, snippet, flush).await
        }
        Commands::Classify {
            domain,
            url,
            title,
            snippet,
        } => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_classify(&cfg, &domain, &url, &title, &snippet)
        }
        Commands::DownloadModel { force } => {
            let cfg = Config::load_or_default(cli.config.as_deref())?;
            cmd_download_model(&cfg, force)
        }
    }
}

fn ensure_local_e2ee_key(cfg: &NtfyConfig, rotate: bool) -> Result<String> {
    if !rotate
        && let Some(existing) = cfg.resolve_e2ee_key()?
    {
        return Ok(existing);
    }

    let key = generate_symmetric_key()?;
    let dest = cfg
        .e2ee_key_file
        .clone()
        .unwrap_or_else(NtfyConfig::default_e2ee_key_path);
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&dest, format!("{key}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
    }
    println!(
        "==> Generated 256-bit AES-256-GCM E2EE key (chmod 600) at {}",
        dest.display()
    );
    Ok(key)
}

fn cmd_init_config(output: Option<PathBuf>, force: bool) -> Result<()> {
    let dest = output.unwrap_or_else(Config::default_config_path);
    if dest.exists() && !force {
        bail!(
            "config file already exists at {} (pass --force to overwrite)",
            dest.display()
        );
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut cfg = Config::default();
    cfg.notifications.ntfy.topic = generate_ntfy_topic()?;
    cfg.notifications.ntfy.enabled = true;
    let _ = ensure_local_e2ee_key(&cfg.notifications.ntfy, false)?;

    let toml_str = cfg.to_toml_string()?;
    fs::write(&dest, toml_str)?;
    println!("Wrote config to {}", dest.display());
    if let Some(url) = cfg.notifications.ntfy.subscribe_url() {
        println!("Generated high-entropy ntfy topic: {}", cfg.notifications.ntfy.topic);
        println!("Partner subscribe link:            {url}");
    }
    Ok(())
}

fn cmd_setup(
    config_path_opt: Option<&std::path::Path>,
    rotate_topic: bool,
    rotate_key: bool,
    skip_lists: bool,
    skip_model: bool,
    skip_notify: bool,
) -> Result<()> {
    let config_path = config_path_opt
        .map(PathBuf::from)
        .unwrap_or_else(Config::default_config_path);

    let mut cfg = if config_path.exists() {
        println!("==> Loaded existing config at {}", config_path.display());
        Config::load(&config_path)?
    } else {
        println!("==> Creating new config at {}", config_path.display());
        Config::default()
    };

    let mut config_dirty = !config_path.exists();
    if cfg.notifications.ntfy.topic.trim().is_empty() || rotate_topic {
        cfg.notifications.ntfy.topic = generate_ntfy_topic()?;
        cfg.notifications.ntfy.enabled = true;
        config_dirty = true;
        println!(
            "==> Generated high-entropy ntfy topic: {}",
            cfg.notifications.ntfy.topic
        );
    }

    let e2ee_key = ensure_local_e2ee_key(&cfg.notifications.ntfy, rotate_key)?;

    if config_dirty {
        if let Some(parent) = config_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&config_path, cfg.to_toml_string()?)?;
        println!("==> Saved config to {}", config_path.display());
    }

    if !skip_lists {
        println!("\n==> Updating community porn/NSFW blocklists...");
        cmd_update_lists(&cfg)?;
    }

    if !skip_model {
        println!("\n==> Ensuring local neural classifier model is downloaded...");
        cmd_download_model(&cfg, false)?;
    }

    if !skip_notify && cfg.notifications.ntfy.enabled {
        println!("\n==> Sending encrypted test notification via ntfy...");
        let notifier = NtfyNotifier::from_config(&cfg.notifications.ntfy)?;
        notifier.send_test_ping()?;
        println!(
            "==> Test notification delivered ({})!",
            if notifier.is_encrypted() {
                "AES-256-GCM E2EE"
            } else {
                "plaintext"
            }
        );
    }

    println!("\nSetup complete!");
    if let Some(url) = cfg.notifications.ntfy.subscribe_url() {
        println!("  Partner web listen link: {url}");
        println!(
            "  Partner ntfy topic:      {}",
            cfg.notifications.ntfy.topic
        );
        let pairing_uri = qr::build_pairing_uri(&url, None, false, Some(&e2ee_key), None);
        if let Ok(rendered) = qr::render_terminal_qr(&pairing_uri) {
            println!("\nIn-person partner handshake — scan with the FOSS Accountability Android app:\n{rendered}");
        }
        println!("  (Run `foss-accountability pair-qr --name \"Your Name\"` anytime to reprint.)");
    }
    println!("  Start daemon:            foss-accountability run");
    Ok(())
}

fn cmd_pair_qr(
    config: &Config,
    name: Option<String>,
    is_self: bool,
    rotate_key: bool,
    include_token: bool,
    raw_url: bool,
) -> Result<()> {
    let Some(url) = config.notifications.ntfy.subscribe_url() else {
        bail!("no ntfy topic configured yet; run `foss-accountability setup` first");
    };

    let e2ee_key = ensure_local_e2ee_key(&config.notifications.ntfy, rotate_key)?;
    let token = if include_token {
        config.notifications.ntfy.resolve_token()?
    } else {
        None
    };

    let payload = if raw_url {
        url.clone()
    } else {
        qr::build_pairing_uri(
            &url,
            name.as_deref(),
            is_self,
            Some(&e2ee_key),
            token.as_deref(),
        )
    };

    let rendered = qr::render_terminal_qr(&payload)?;
    println!("{rendered}\n");
    println!(
        "Mode:    {}",
        if raw_url {
            "raw ntfy URL (no E2EE key)"
        } else if is_self {
            "Android Control Plane — My Outgoing Feed (AES-256-GCM E2EE)"
        } else {
            "Android Control Plane — In-Person Partner Handshake (AES-256-GCM E2EE)"
        }
    );
    println!("Web URL: {url}");
    if !raw_url {
        println!("Note:    This QR contains your symmetric E2EE key for an in-person scan — do not post publicly.");
    }
    if include_token && token.is_some() {
        println!("Warning: This QR also contains your ntfy Bearer token.");
    }
    Ok(())
}

async fn cmd_run(config: Config) -> Result<()> {
    let db_path = config.resolved_db_path();
    let stage1 = Stage1Engine::from_config(&config)?;
    let storage = Arc::new(Storage::open(&db_path)?);
    let classifier = build_classifier(&config)?;

    // Tamper-evident policy audit on startup.
    let fp = config.policy_fingerprint(&stage1.blocked_domains_sorted());
    if let Some(changed) = storage.check_and_update_policy_fingerprint(&fp)? {
        warn!(
            sections = ?changed,
            "accountability policy changed since last run (recorded in audit log)"
        );
    }

    storage.record_event(
        EventSource::Daemon,
        EventType::DaemonStarted,
        None,
        EventCategory::Unknown,
        1.0,
        "started",
        "daemon started",
    )?;
    storage.record_heartbeat("daemon")?;

    info!(
        db = %db_path.display(),
        excluded = stage1.excluded_count(),
        blocked = stage1.blocked_count(),
        "foss-accountability daemon initialized"
    );

    let state = Arc::new(DaemonState {
        started_at: Utc::now(),
        config,
        stage1,
        storage: Arc::clone(&storage),
        classifier,
        metrics: Default::default(),
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let dns_handle = if state.config.dns.enabled {
        Some(tokio::spawn(dns::run_dns_server(
            Arc::clone(&state),
            shutdown_rx.clone(),
        )))
    } else {
        info!("local DNS listener disabled (dns.enabled = false; sidecar mode)");
        None
    };

    let pihole_handle = if state.config.pihole.enabled {
        Some(tokio::spawn(pihole::run_pihole_watcher(
            Arc::clone(&state),
            shutdown_rx.clone(),
        )))
    } else {
        None
    };

    let ipc_handle = tokio::spawn(ipc::run_ipc_server(
        Arc::clone(&state),
        shutdown_rx.clone(),
    ));
    let worker_handle = tokio::spawn(worker::run_background_worker(
        Arc::clone(&state),
        shutdown_rx.clone(),
    ));

    wait_for_shutdown_signal().await;
    info!("shutdown signal received; draining pending snippets and stopping cleanly");
    let _ = shutdown_tx.send(true);

    if let Some(h) = dns_handle
        && let Ok(Err(e)) = h.await
    {
        warn!(error = %e, "DNS server exited with error");
    }
    if let Some(h) = pihole_handle {
        let _ = h.await;
    }
    let (ipc_res, _worker_res) = tokio::join!(ipc_handle, worker_handle);
    if let Ok(Err(e)) = ipc_res {
        warn!(error = %e, "IPC server exited with error");
    }

    let _ = storage.record_event(
        EventSource::Daemon,
        EventType::DaemonStopped,
        None,
        EventCategory::Unknown,
        1.0,
        "stopped",
        "daemon stopped gracefully",
    );

    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn cmd_status(config: &Config) -> Result<()> {
    let auth_token = config.ipc.resolve_auth_token().ok().flatten();
    match client::get_json::<StatusResponse>(
        &config.ipc.listen_addr,
        "/v1/status",
        auth_token.as_deref(),
    )
    .await
    {
        Ok(status) => {
            println!("Daemon:      RUNNING (uptime: {}s)", status.uptime_secs);
            println!("DNS Proxy:   {} (mode: {:?})", status.dns_listen, status.dns_mode);
            println!("Classifier:  {}", status.classifier);
            println!(
                "Policy:      {} excluded domains, {} blocked domains",
                status.excluded_domains_count, status.blocked_domains_count
            );
            println!(
                "DNS Metrics: {} total, {} blocked, {} excluded",
                status.metrics.dns_queries_total,
                status.metrics.dns_queries_blocked,
                status.metrics.dns_queries_excluded
            );
            println!(
                "IPC Pages:   {} total, {} queued for Stage 2, {} excluded",
                status.metrics.page_events_total,
                status.metrics.page_events_queued,
                status.metrics.page_events_excluded
            );
            println!(
                "Storage:     {} pending snippets, {} recorded events",
                status.storage.pending_snippets, status.storage.total_events
            );
            println!(
                "Heartbeats:  daemon={:?}, extension={:?}",
                status.storage.last_daemon_heartbeat, status.storage.last_extension_heartbeat
            );
        }
        Err(_) => {
            let db_path = config.resolved_db_path();
            println!("Daemon:      STOPPED (IPC unreachable at {})", config.ipc.listen_addr);
            if db_path.exists() {
                let storage = Storage::open(&db_path)?;
                let stats = storage.stats()?;
                println!(
                    "Storage ({}): {} pending snippets, {} recorded events",
                    db_path.display(),
                    stats.pending_snippets,
                    stats.total_events
                );
                println!(
                    "Last heartbeats: daemon={:?}, extension={:?}",
                    stats.last_daemon_heartbeat, stats.last_extension_heartbeat
                );
            } else {
                println!("Storage:     not initialized yet ({})", db_path.display());
            }
        }
    }
    Ok(())
}

fn cmd_digest(
    config: &Config,
    hours: i64,
    json: bool,
    output: Option<PathBuf>,
    send: bool,
) -> Result<()> {
    let db_path = config.resolved_db_path();
    let storage = Storage::open(&db_path)
        .with_context(|| format!("failed to open storage at {}", db_path.display()))?;
    let report = build_digest(&storage, hours)?;

    match output {
        Some(path) => {
            let notifier = FileNotifier {
                path: path.clone(),
                json,
            };
            notifier.send(&report)?;
            println!("Wrote digest to {}", path.display());
        }
        None => {
            let notifier = StdoutNotifier { json };
            notifier.send(&report)?;
        }
    }

    if send {
        let ntfy = NtfyNotifier::from_config(&config.notifications.ntfy)?;
        ntfy.send(&report)?;
        println!(
            "Delivered digest to ntfy ({}) [{}]",
            ntfy.endpoint_url(),
            if ntfy.is_encrypted() {
                "AES-256-GCM E2EE"
            } else {
                "plaintext structured JSON"
            }
        );
    }
    Ok(())
}

fn cmd_notify_test(
    config: &Config,
    topic: Option<String>,
    server: Option<String>,
    token: Option<String>,
) -> Result<()> {
    let mut ntfy_cfg = config.notifications.ntfy.clone();
    if let Some(t) = topic {
        ntfy_cfg.topic = t;
    }
    if let Some(s) = server {
        ntfy_cfg.server_url = s;
    }
    if let Some(tok) = token {
        ntfy_cfg.token = Some(tok);
    }

    let notifier = NtfyNotifier::from_config(&ntfy_cfg)?;
    notifier.send_test_ping()?;
    println!("Sent test notification to {}", notifier.endpoint_url());
    Ok(())
}

fn prompt_line(label: &str, default_val: &str) -> Result<String> {
    if default_val.is_empty() {
        print!("{label}: ");
    } else {
        print!("{label} [{default_val}]: ");
    }
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default_val.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn cmd_pihole_setup(
    config_path_opt: Option<&std::path::Path>,
    api_url_arg: Option<String>,
    group_name: String,
    clients_arg: Option<String>,
    all_clients: bool,
    keep_local_dns: bool,
    skip_pihole_lists: bool,
) -> Result<()> {
    let config_path = config_path_opt
        .map(PathBuf::from)
        .unwrap_or_else(Config::default_config_path);

    let mut cfg = if config_path.exists() {
        Config::load(&config_path)?
    } else {
        let mut c = Config::default();
        c.notifications.ntfy.topic = generate_ntfy_topic()?;
        c.notifications.ntfy.enabled = true;
        c
    };

    println!("=== foss-accountability Pi-hole v6 Sidecar Setup Wizard ===\n");

    let api_url = match api_url_arg {
        Some(u) => u,
        None => prompt_line("Pi-hole v6 URL", &cfg.pihole.api_url)?,
    };

    let existing_pw = cfg.pihole.resolve_password().ok().flatten();
    let password = if let Some(pw) = existing_pw {
        println!("Using existing Pi-hole password from configured file/env.");
        pw
    } else {
        let pw_input = prompt_line(
            "Pi-hole v6 App Password (from Settings > API; leave blank if none)",
            "",
        )?;
        if !pw_input.is_empty() {
            let pw_path = PiholeConfig::default_password_path();
            if let Some(parent) = pw_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&pw_path, format!("{pw_input}\n"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&pw_path, fs::Permissions::from_mode(0o600));
            }
            println!("Saved App Password (chmod 600) to {}", pw_path.display());
        }
        pw_input
    };

    println!("\n==> Authenticating with Pi-hole v6 at {api_url}...");
    let mut client = PiholeClient::new(&api_url, password);
    client.authenticate()?;
    let blocking = client.is_blocking_enabled()?;
    println!(
        "Connected! Pi-hole DNS blocking is currently: {}",
        if blocking { "ENABLED" } else { "DISABLED" }
    );

    println!("\n==> Ensuring Pi-hole group `{group_name}` exists...");
    let group_id = client.ensure_group(&group_name)?;
    println!("Group `{group_name}` ready (id={group_id}).");

    if !skip_pihole_lists {
        let mut added_any = false;
        for src in cfg.filters.blocklist_sources.iter().filter(|s| s.enabled) {
            match client.ensure_blocklist(
                &src.url,
                group_id,
                &format!("foss-accountability: {}", src.name),
            ) {
                Ok(true) => {
                    println!("  [added]  {} -> Pi-hole group `{group_name}`", src.name);
                    added_any = true;
                }
                Ok(false) => {
                    println!("  [exists] {} already in Pi-hole group `{group_name}`", src.name);
                }
                Err(e) => {
                    warn!(source = %src.name, error = %e, "could not add blocklist to Pi-hole");
                }
            }
        }
        if added_any {
            println!("==> Triggering Pi-hole Gravity update (may take a moment)...");
            if let Err(e) = client.trigger_gravity() {
                warn!(error = %e, "Gravity trigger returned an error; you can run `pihole -g` manually");
            } else {
                println!("Gravity updated.");
            }
        }
    }

    let mut monitor_all = all_clients;
    let selected_clients: Vec<String> = if monitor_all {
        Vec::new()
    } else if let Some(csv) = clients_arg {
        csv.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        println!("\n==> Discovering active LAN clients from Pi-hole...");
        let discovered = client.discover_clients().unwrap_or_default();
        if !discovered.is_empty() {
            println!("Discovered clients (pick ONLY your own opt-in devices):");
            for (idx, (ip, name)) in discovered.iter().enumerate() {
                match name {
                    Some(n) => println!("  [{}] {} ({})", idx + 1, ip, n),
                    None => println!("  [{}] {}", idx + 1, ip),
                }
            }
            let choice = prompt_line(
                "Enter comma-separated numbers or IPs/hostnames (or 'all' for single-user networks)",
                "",
            )?;
            if choice.eq_ignore_ascii_case("all") {
                monitor_all = true;
                Vec::new()
            } else {
                choice
                    .split(',')
                    .filter_map(|tok| {
                        let t = tok.trim();
                        if t.is_empty() {
                            return None;
                        }
                        if let Ok(n) = t.parse::<usize>()
                            && n >= 1
                            && n <= discovered.len()
                        {
                            return Some(discovered[n - 1].0.clone());
                        }
                        Some(t.to_string())
                    })
                    .collect()
            }
        } else {
            let choice = prompt_line(
                "Enter comma-separated opted-in client IPs/hostnames (leave blank to configure later)",
                "",
            )?;
            choice
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        }
    };

    for dev in &selected_clients {
        match client.assign_client_to_group(dev, group_id) {
            Ok(()) => println!("  [assigned] {dev} -> Pi-hole groups [Default, {group_name}]"),
            Err(e) => warn!(client = %dev, error = %e, "could not assign client in Pi-hole"),
        }
    }

    cfg.pihole.enabled = true;
    cfg.pihole.api_url = api_url;
    cfg.pihole.group_name = group_name;
    cfg.pihole.monitor_all_clients = monitor_all;
    cfg.pihole.monitored_clients = selected_clients;
    if !keep_local_dns {
        cfg.dns.enabled = false;
    }

    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&config_path, cfg.to_toml_string()?)?;

    println!("\nPi-hole v6 sidecar configured in {}!", config_path.display());
    println!("  Local DNS listener: {}", if cfg.dns.enabled { "enabled" } else { "disabled (Pi-hole handles DNS)" });
    println!(
        "  Client scope:       {}",
        if cfg.pihole.monitor_all_clients {
            "ALL clients (single-user mode)".to_string()
        } else if cfg.pihole.monitored_clients.is_empty() {
            "none yet (edit pihole.monitored_clients before running)".to_string()
        } else {
            cfg.pihole.monitored_clients.join(", ")
        }
    );
    if let Some(url) = cfg.notifications.ntfy.subscribe_url() {
        println!("  Partner ntfy link:  {url}");
    }
    println!("\nNext: run `foss-accountability update-lists` (if not cached yet), then `foss-accountability run`!");
    Ok(())
}

fn cmd_update_lists(config: &Config) -> Result<()> {
    let dest_dir = config.resolved_blocklist_dir();
    fs::create_dir_all(&dest_dir)
        .with_context(|| format!("failed to create blocklist directory {}", dest_dir.display()))?;

    let enabled: Vec<_> = config
        .filters
        .blocklist_sources
        .iter()
        .filter(|s| s.enabled)
        .collect();

    if enabled.is_empty() {
        println!("No enabled blocklist sources configured under `[filters.blocklist_sources]`.");
        return Ok(());
    }

    println!(
        "Updating {} community blocklist(s) into {}...",
        enabled.len(),
        dest_dir.display()
    );

    let mut combined = DomainSet::new();
    let mut succeeded = 0usize;

    for source in enabled {
        let dest_path = config.blocklist_cache_path(&source.name);
        let tmp_path = dest_path.with_extension("txt.part");
        println!("  [fetch]  {} ({})", source.name, source.url);

        match fetch_blocklist_to_file(&source.url, &tmp_path) {
            Ok(bytes) => {
                let mut check_set = DomainSet::new();
                let count = check_set.load_file(&tmp_path).with_context(|| {
                    format!("downloaded blocklist `{}` failed to parse", source.name)
                })?;
                if count == 0 {
                    let _ = fs::remove_file(&tmp_path);
                    warn!(source = %source.name, "downloaded blocklist had 0 valid domains; keeping previous copy");
                    continue;
                }
                fs::rename(&tmp_path, &dest_path)?;
                combined.load_file(&dest_path)?;
                succeeded += 1;
                println!(
                    "  [saved]  {} — {} domains ({:.2} MB)",
                    dest_path.file_name().unwrap_or_default().to_string_lossy(),
                    count,
                    bytes as f64 / 1_048_576.0
                );
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                warn!(source = %source.name, error = %e, "failed to download blocklist; keeping previous cached copy if present");
            }
        }
    }

    if succeeded == 0 {
        bail!("all blocklist downloads failed");
    }

    println!(
        "Updated {succeeded} list(s): {} unique blocked domains ready. Restart the daemon to load updates.",
        combined.len()
    );
    Ok(())
}

fn fetch_blocklist_to_file(url: &str, tmp_path: &PathBuf) -> Result<u64> {
    let response = ureq::get(url)
        .header("User-Agent", "foss-accountability/0.1")
        .call()
        .with_context(|| format!("HTTP GET {url} failed"))?;

    let mut reader = response.into_body().into_reader();
    let mut file = fs::File::create(tmp_path)
        .with_context(|| format!("failed to create {}", tmp_path.display()))?;
    let bytes = io::copy(&mut reader, &mut file)
        .with_context(|| format!("failed writing {}", tmp_path.display()))?;
    file.sync_all()?;
    Ok(bytes)
}

async fn cmd_simulate_page(
    config: &Config,
    domain: String,
    url: String,
    title: String,
    snippet: String,
    flush: bool,
) -> Result<()> {
    let auth_token = config.ipc.resolve_auth_token().ok().flatten();
    let req = PageEventRequest {
        domain,
        url,
        title,
        snippet,
    };
    let resp: PageEventResponse = client::post_json(
        &config.ipc.listen_addr,
        "/v1/events/page",
        &req,
        auth_token.as_deref(),
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);

    if flush {
        let stats: DrainStats = client::post_json(
            &config.ipc.listen_addr,
            "/v1/worker/flush",
            &serde_json::json!({}),
            auth_token.as_deref(),
        )
        .await?;
        println!("Stage 2 flush: {}", serde_json::to_string_pretty(&stats)?);
    }

    Ok(())
}

fn cmd_classify(
    config: &Config,
    domain: &str,
    url: &str,
    title: &str,
    snippet: &str,
) -> Result<()> {
    let stage1 = Stage1Engine::from_config(config)?;
    let decision = stage1.evaluate_page(domain, url, title, snippet);
    println!("Stage 1 decision: {decision:?}");

    if let PageDecision::QueueForStage2 {
        matched_keywords,
        on_watchlist,
    } = decision
    {
        let classifier = build_classifier(config)?;
        let input = ClassificationInput {
            domain: domain.to_string(),
            title: title.to_string(),
            snippet: snippet.to_string(),
            matched_keywords,
            on_watchlist,
        };
        let result = classifier.classify(&input, config.classifier.confidence_threshold);
        println!("Classifier:       {}", classifier.name());
        println!("Stage 2 result:   {}", serde_json::to_string_pretty(&result)?);
    }

    Ok(())
}

fn cmd_download_model(config: &Config, force: bool) -> Result<()> {
    const MODEL_FILES: &[&str] = &["config.json", "tokenizer.json", "model.safetensors"];
    let repo = &config.classifier.model_repo;
    let dest_dir = config.resolved_model_dir();
    fs::create_dir_all(&dest_dir)
        .with_context(|| format!("failed to create model directory {}", dest_dir.display()))?;

    println!("Downloading local model `{repo}` into {}", dest_dir.display());

    for filename in MODEL_FILES {
        let dest_path = dest_dir.join(filename);
        if dest_path.exists() && !force {
            let size = fs::metadata(&dest_path).map(|m| m.len()).unwrap_or(0);
            if size > 0 {
                println!("  [cached] {filename} ({:.2} MB)", size as f64 / 1_048_576.0);
                continue;
            }
        }

        let url = format!("https://huggingface.co/{repo}/resolve/main/{filename}");
        println!("  [fetch]  {url}");

        let response = ureq::get(&url)
            .call()
            .with_context(|| format!("failed to download {url}"))?;

        let tmp_path = dest_dir.join(format!("{filename}.part"));
        let mut reader = response.into_body().into_reader();
        let mut file = fs::File::create(&tmp_path)
            .with_context(|| format!("failed to create {}", tmp_path.display()))?;
        let bytes = io::copy(&mut reader, &mut file)
            .with_context(|| format!("failed writing {}", tmp_path.display()))?;
        file.sync_all()?;
        fs::rename(&tmp_path, &dest_path)?;

        println!(
            "  [saved]  {filename} ({:.2} MB)",
            bytes as f64 / 1_048_576.0
        );
    }

    println!("Model ready! The daemon will automatically use it in `backend = \"auto\"` mode.");
    Ok(())
}
