use foss_accountability_core::config::NtfyConfig;
use foss_accountability_core::digest::{DigestReport, Notifier};
use foss_accountability_core::error::{CoreError, Result};

/// Delivers privacy-preserving Markdown accountability digests to an ntfy topic
/// (works with https://ntfy.sh or any self-hosted ntfy server).
pub struct NtfyNotifier {
    server_url: String,
    topic: String,
    token: Option<String>,
    priority_clear: String,
    priority_alert: String,
}

impl NtfyNotifier {
    pub fn from_config(cfg: &NtfyConfig) -> Result<Self> {
        let server_url = cfg.server_url.trim().trim_end_matches('/').to_string();
        let topic = cfg.topic.trim().trim_start_matches('/').to_string();
        if server_url.is_empty() {
            return Err(CoreError::InvalidConfig(
                "notifications.ntfy.server_url cannot be empty".to_string(),
            ));
        }
        if topic.is_empty() {
            return Err(CoreError::InvalidConfig(
                "notifications.ntfy.topic must be set before sending ntfy notifications"
                    .to_string(),
            ));
        }

        let token = cfg.resolve_token()?;
        Ok(Self {
            server_url,
            topic,
            token,
            priority_clear: cfg.priority_clear.clone(),
            priority_alert: cfg.priority_alert.clone(),
        })
    }

    pub fn endpoint_url(&self) -> String {
        format!("{}/{}", self.server_url, self.topic)
    }

    pub fn send_test_ping(&self) -> Result<()> {
        self.post_message(
            "foss-accountability: Test Notification",
            &self.priority_clear,
            "shield,white_check_mark",
            "Connection to **foss-accountability** works! Digests will be delivered here with metadata summaries only (no raw browsing history or screenshots).",
        )
    }

    fn post_message(&self, title: &str, priority: &str, tags: &str, body: &str) -> Result<()> {
        let url = self.endpoint_url();
        let mut req = ureq::post(&url)
            .header("Title", title)
            .header("Priority", priority)
            .header("Tags", tags)
            .header("Markdown", "yes");

        if let Some(ref token) = self.token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }

        req.send(body)
            .map_err(|e| CoreError::Notification(format!("ntfy POST {url} failed: {e}")))?;

        Ok(())
    }
}

impl Notifier for NtfyNotifier {
    fn send(&self, report: &DigestReport) -> Result<()> {
        let (title, priority, tags) = if report.is_all_clear() {
            (
                format!("foss-accountability: All clear ({}h)", report.window_hours),
                self.priority_clear.as_str(),
                "white_check_mark,shield",
            )
        } else {
            (
                format!(
                    "foss-accountability: {} flagged, {} policy change(s) ({}h)",
                    report.flagged_groups.len(),
                    report.config_changes.len(),
                    report.window_hours
                ),
                self.priority_alert.as_str(),
                "warning,shield",
            )
        };

        let body = report.render_markdown();
        self.post_message(&title, priority, tags, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn sends_bearer_auth_headers_and_markdown_digest_to_ntfy() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&received);
                if let Some((hdrs, body)) = text.split_once("\r\n\r\n") {
                    let expected_len: usize = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if body.len() >= expected_len {
                        break;
                    }
                }
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            String::from_utf8_lossy(&received).to_string()
        });

        let cfg = NtfyConfig {
            enabled: true,
            server_url: format!("http://{addr}"),
            topic: "my-private-topic".to_string(),
            token: Some("tk_test_secret_123".to_string()),
            token_file: None,
            token_env: String::new(),
            priority_clear: "low".to_string(),
            priority_alert: "high".to_string(),
        };

        let notifier = NtfyNotifier::from_config(&cfg).unwrap();
        let report = DigestReport {
            generated_at: Utc::now(),
            window_start: Utc::now(),
            window_hours: 24,
            daemon_heartbeats: 10,
            extension_heartbeats: 8,
            daemon_starts: 1,
            daemon_stops: 0,
            config_changes: vec![],
            flagged_groups: vec![],
            pending_snippets_remaining: 0,
        };

        notifier.send(&report).unwrap();
        let raw_http = server.join().unwrap();

        assert!(raw_http.starts_with("POST /my-private-topic HTTP/1.1"), "got: {raw_http}");
        let lower = raw_http.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer tk_test_secret_123"), "got: {raw_http}");
        assert!(lower.contains("markdown: yes"), "got: {raw_http}");
        assert!(lower.contains("priority: low"), "got: {raw_http}");
        assert!(raw_http.contains("# Accountability Digest"), "got: {raw_http}");
    }
}
