use anyhow::{Context, Result};
use qrcode::QrCode;
use qrcode::render::unicode;

/// Builds a `fossacct://pair?...` URI recognized by the Android control-plane QR scanner.
/// Includes the 256-bit symmetric E2EE key for an effortless in-person partner handshake.
/// ntfy Bearer tokens are omitted unless explicitly requested via `--include-token`.
pub fn build_pairing_uri(
    subscribe_url: &str,
    name: Option<&str>,
    is_self: bool,
    e2ee_key: Option<&str>,
    token: Option<&str>,
) -> String {
    let mut parts = vec![format!("url={}", percent_encode(subscribe_url))];
    if let Some(n) = name.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("name={}", percent_encode(n)));
    }
    parts.push(format!("role={}", if is_self { "self" } else { "partner" }));
    if let Some(k) = e2ee_key.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("key={}", percent_encode(k)));
    }
    if let Some(t) = token.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("token={}", percent_encode(t)));
    }
    format!("fossacct://pair?{}", parts.join("&"))
}

/// Renders a compact half-block UTF-8 QR code suitable for any terminal emulator.
pub fn render_terminal_qr(payload: &str) -> Result<String> {
    let code = QrCode::new(payload.as_bytes()).context("failed to encode QR code payload")?;
    let rendered = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Ok(rendered)
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_encoded_pairing_uri_with_e2ee_key_and_renders_qr() {
        let uri = build_pairing_uri(
            "https://ntfy.sh/fa-abcdef0123456789",
            Some("Kevin's Linux"),
            false,
            Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
            None,
        );
        assert!(uri.starts_with("fossacct://pair?url=https%3A%2F%2Fntfy.sh%2Ffa-abcdef0123456789"));
        assert!(uri.contains("name=Kevin%27s%20Linux"));
        assert!(uri.contains("role=partner"));
        assert!(uri.contains("key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"));
        assert!(!uri.contains("token="));

        let qr = render_terminal_qr(&uri).unwrap();
        assert!(qr.lines().count() >= 10);
    }
}
