use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Minimal zero-dependency HTTP/1.1 JSON client for talking to the localhost daemon IPC API.
pub async fn get_json<T: DeserializeOwned>(
    addr: &str,
    path: &str,
    auth_token: Option<&str>,
) -> Result<T> {
    let auth_line = auth_token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let raw_req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept: application/json\r\n{auth_line}\r\n"
    );
    let (status, body) = send_http(addr, &raw_req).await?;
    if !(200..300).contains(&status) {
        bail!("daemon IPC GET {path} failed with HTTP {status}: {body}");
    }
    serde_json::from_str(&body).context("failed to parse JSON response from daemon IPC")
}

pub async fn post_json<B: Serialize, T: DeserializeOwned>(
    addr: &str,
    path: &str,
    payload: &B,
    auth_token: Option<&str>,
) -> Result<T> {
    let json_body = serde_json::to_string(payload)?;
    let auth_line = auth_token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let raw_req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\n{auth_line}Content-Length: {}\r\n\r\n{json_body}",
        json_body.len()
    );
    let (status, body) = send_http(addr, &raw_req).await?;
    if !(200..300).contains(&status) {
        bail!("daemon IPC POST {path} failed with HTTP {status}: {body}");
    }
    serde_json::from_str(&body).context("failed to parse JSON response from daemon IPC")
}

async fn send_http(addr: &str, request: &str) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("could not connect to running daemon at {addr}"))?;
    stream.write_all(request.as_bytes()).await?;
    stream.shutdown().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let response = String::from_utf8_lossy(&raw);

    let (headers, body) = response
        .split_once("\r\n\r\n")
        .context("malformed HTTP response from daemon IPC")?;

    let status_line = headers.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .context("missing HTTP status code in daemon IPC response")?;

    Ok((status, body.to_string()))
}
