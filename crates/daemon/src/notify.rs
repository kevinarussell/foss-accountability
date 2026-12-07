use foss_accountability_core::config::NtfyConfig;
use foss_accountability_core::crypto;
use foss_accountability_core::digest::{DigestReport, Notifier, StructuredPayloadV1};
use foss_accountability_core::error::{CoreError, Result};

/// Delivers compact structured JSON accountability payloads to an ntfy topic.
/// When an E2EE symmetric key is configured (`~/.config/foss-accountability/e2ee.key` or config/env),
/// payloads are encrypted end-to-end with AES-256-GCM and sent with neutral headers so the ntfy
/// relay learns zero metadata about alert status, domains, or counts.
pub struct NtfyNotifier {
    server_url: String,
    topic: String,
    token: Option<String>,
    e2ee_key: Option<String>,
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
        let e2ee_key = cfg.resolve_e2ee_key()?;
        if let Some(ref k) = e2ee_key {
            // Validate key length/encoding eagerly before attempting delivery.
            crypto::decode_symmetric_key(k)?;
        }

        Ok(Self {
            server_url,
            topic,
            token,
            e2ee_key,
            priority_clear: cfg.priority_clear.clone(),
            priority_alert: cfg.priority_alert.clone(),
        })
    }

    pub fn endpoint_url(&self) -> String {
        format!("{}/{}", self.server_url, self.topic)
    }

    pub fn is_encrypted(&self) -> bool {
        self.e2ee_key.is_some()
    }

    pub fn send_test_ping(&self) -> Result<()> {
        let payload = StructuredPayloadV1::test_ping();
        self.send_structured(&payload, false)
    }

    fn send_structured(&self, payload: &StructuredPayloadV1, is_alert: bool) -> Result<()> {
        let plaintext_json = serde_json::to_string(payload)?;

        let (title, priority, tags, wire_body) = if let Some(ref key) = self.e2ee_key {
            let envelope = crypto::encrypt_json(key, &plaintext_json)?;
            let env_json = serde_json::to_string(&envelope)?;
            // Zero-knowledge relay: neutral title & priority so ntfy never sees alert status or counts.
            (
                "foss-accountability".to_string(),
                "default".to_string(),
                "lock".to_string(),
                env_json,
            )
        } else {
            let (title, priority, tags) = if payload.kind == "test_ping" {
                (
                    "foss-accountability: Test Ping".to_string(),
                    self.priority_clear.clone(),
                    "shield,white_check_mark".to_string(),
                )
            } else if !is_alert {
                (
                    format!("foss-accountability: All clear ({}h)", payload.window_hours),
                    self.priority_clear.clone(),
                    "white_check_mark,shield".to_string(),
                )
            } else {
                (
                    format!(
                        "foss-accountability: {} flagged, {} policy change(s) ({}h)",
                        payload.flagged.len(),
                        payload.config_changes.len(),
                        payload.window_hours
                    ),
                    self.priority_alert.clone(),
                    "warning,shield".to_string(),
                )
            };
            (title, priority, tags, plaintext_json)
        };

        let url = self.endpoint_url();
        let mut req = ureq::post(&url)
            .header("Title", &title)
            .header("Priority", &priority)
            .header("Tags", &tags);

        if let Some(ref token) = self.token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }

        req.send(&wire_body)
            .map_err(|e| CoreError::Notification(format!("ntfy POST {url} failed: {e}")))?;

        Ok(())
    }
}

impl Notifier for NtfyNotifier {
    fn send(&self, report: &DigestReport) -> Result<()> {
        let payload = StructuredPayloadV1::from_digest(report);
        self.send_structured(&payload, !report.is_all_clear())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use foss_accountability_core::classifier::EventCategory;
    use foss_accountability_core::crypto::{EncryptedEnvelope, decrypt_json, generate_symmetric_key};
    use foss_accountability_core::digest::FlaggedGroup;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn spawn_capture_server() -> (std::net::SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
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
        (addr, handle)
    }

    #[test]
    fn sends_encrypted_structured_payload_with_zero_metadata_leakage() {
        let (addr, server) = spawn_capture_server();
        let sym_key = generate_symmetric_key().unwrap();

        let cfg = NtfyConfig {
            enabled: true,
            server_url: format!("http://{addr}"),
            topic: "my-private-topic".to_string(),
            token: Some("tk_test_secret_123".to_string()),
            token_file: None,
            token_env: String::new(),
            e2ee_key: Some(sym_key.clone()),
            e2ee_key_file: None,
            e2ee_key_env: String::new(),
            priority_clear: "low".to_string(),
            priority_alert: "high".to_string(),
        };

        let notifier = NtfyNotifier::from_config(&cfg).unwrap();
        assert!(notifier.is_encrypted());

        let report = DigestReport {
            generated_at: Utc::now(),
            window_start: Utc::now(),
            window_hours: 24,
            daemon_heartbeats: 10,
            extension_heartbeats: 8,
            daemon_starts: 1,
            daemon_stops: 0,
            config_changes: vec![],
            config_change_items: vec![],
            flagged_groups: vec![FlaggedGroup {
                domain: "secret-domain.invalid".into(),
                category: EventCategory::Blocklist,
                action: "dns_blocked".into(),
                count: 2,
                max_confidence: 1.0,
            }],
            pending_snippets_remaining: 0,
        };

        notifier.send(&report).unwrap();
        let raw_http = server.join().unwrap();

        // Relay must NOT see the flagged domain or alert count in headers or body!
        assert!(!raw_http.contains("secret-domain.invalid"), "domain leaked to relay: {raw_http}");
        assert!(!raw_http.contains("flagged"), "alert status leaked to relay: {raw_http}");
        assert!(raw_http.to_ascii_lowercase().contains("authorization: bearer tk_test_secret_123"));

        let (_, body) = raw_http.split_once("\r\n\r\n").unwrap();
        let envelope: EncryptedEnvelope = serde_json::from_str(body).unwrap();
        let decrypted = decrypt_json(&sym_key, &envelope).unwrap();
        let parsed: StructuredPayloadV1 = serde_json::from_str(&decrypted).unwrap();

        assert_eq!(parsed.schema, "foss-accountability.digest.v1");
        assert_eq!(parsed.status, "review");
        assert_eq!(parsed.flagged.len(), 1);
        assert_eq!(parsed.flagged[0].domain, "secret-domain.invalid");
        assert_eq!(parsed.flagged[0].count, 2);
    }
}
