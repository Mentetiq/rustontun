//! Local HTTP proxy handler: CONNECT tunnels and plain `http://` requests.

use crate::inbound::fragment;
use crate::model::{format_host_port, split_host_port};
use crate::net::{relay, TargetAddr};
use crate::state::{AppState, ConnectError};
use crate::stats::ActiveGuard;
use anyhow::Result;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

const MAX_HEADER: usize = 64 * 1024;

fn http_error(status: u16, reason: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn error_response(err: &ConnectError) -> Vec<u8> {
    match err {
        ConnectError::Blocked => http_error(403, "Forbidden", "Blocked by a routing rule\n"),
        ConnectError::NotConnected(m) => http_error(503, "Service Unavailable", &format!("{m}\n")),
        ConnectError::Failed(e) => http_error(502, "Bad Gateway", &format!("{e:#}\n")),
    }
}

async fn read_header_block(stream: &mut TcpStream) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return Ok(Some((head, rest)));
        }
        if buf.len() > MAX_HEADER {
            return Ok(None);
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

pub async fn handle(mut stream: TcpStream, state: Arc<AppState>) -> Result<()> {
    let Some((head, leftover)) = read_header_block(&mut stream).await? else {
        let _ = stream
            .write_all(&http_error(400, "Bad Request", "Bad HTTP request\n"))
            .await;
        return Ok(());
    };
    let head_str = String::from_utf8_lossy(&head);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target_str), Some(version)) =
        (parts.next(), parts.next(), parts.next())
    else {
        let _ = stream
            .write_all(&http_error(400, "Bad Request", "Invalid request line\n"))
            .await;
        return Ok(());
    };

    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect();

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = TargetAddr::parse(target_str, 443) else {
            let _ = stream
                .write_all(&http_error(400, "Bad Request", "Invalid CONNECT target\n"))
                .await;
            return Ok(());
        };
        match state.open_target(&target).await {
            Ok(mut remote) => {
                stream
                    .write_all(
                        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: RustonTun\r\n\r\n",
                    )
                    .await?;
                stream.flush().await?;
                let _guard = ActiveGuard::new(&state.traffic);
                let frag = state.fragment_tls_enabled();
                let delay = state.fragment_delay();
                if let Err(e) = fragment::relay(
                    &mut stream,
                    remote.as_mut(),
                    &leftover,
                    frag,
                    delay,
                    &state.traffic,
                )
                .await
                {
                    tracing::debug!("http connect relay {}: {e}", target.display());
                }
            }
            Err(e) => {
                tracing::debug!("http connect {}: {e}", target.display());
                let _ = stream.write_all(&error_response(&e)).await;
            }
        }
        return Ok(());
    }

    // Plain HTTP proxy request.
    let (target, origin_path) =
        if target_str.starts_with("http://") || target_str.starts_with("https://") {
            let Ok(url) = Url::parse(target_str) else {
                let _ = stream
                    .write_all(&http_error(400, "Bad Request", "Invalid URL\n"))
                    .await;
                return Ok(());
            };
            if url.scheme() != "http" {
                let _ = stream
                    .write_all(&http_error(400, "Bad Request", "Use CONNECT for HTTPS\n"))
                    .await;
                return Ok(());
            }
            let Some(host) = url.host_str() else {
                let _ = stream
                    .write_all(&http_error(400, "Bad Request", "URL has no host\n"))
                    .await;
                return Ok(());
            };
            let host = host.trim_matches(['[', ']']).to_string();
            let port = url.port().unwrap_or(80);
            let path = match url.query() {
                Some(q) => format!("{}?{q}", url.path()),
                None => url.path().to_string(),
            };
            (
                TargetAddr::new(host, port),
                if path.is_empty() { "/".into() } else { path },
            )
        } else if target_str.starts_with('/') {
            let host_header = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone());
            let Some(host_header) = host_header else {
                let _ = stream
                    .write_all(&http_error(400, "Bad Request", "Missing Host header\n"))
                    .await;
                return Ok(());
            };
            let Some((host, port)) = split_host_port(&host_header) else {
                let _ = stream
                    .write_all(&http_error(400, "Bad Request", "Invalid Host header\n"))
                    .await;
                return Ok(());
            };
            (
                TargetAddr::new(host, port.unwrap_or(80)),
                target_str.to_string(),
            )
        } else {
            let _ = stream
                .write_all(&http_error(
                    400,
                    "Bad Request",
                    "Unsupported request format\n",
                ))
                .await;
            return Ok(());
        };

    match state.open_target(&target).await {
        Ok(mut remote) => {
            let mut out = Vec::with_capacity(head.len() + 64);
            out.extend_from_slice(format!("{method} {origin_path} {version}\r\n").as_bytes());
            let mut has_host = false;
            for (k, v) in &headers {
                let lk = k.to_ascii_lowercase();
                if lk == "proxy-connection" || lk == "proxy-authorization" || lk == "connection" {
                    continue;
                }
                if lk == "host" {
                    has_host = true;
                }
                out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
            if !has_host {
                let host_val = match (&target.host[..], target.port) {
                    ("", _) => String::new(),
                    (h, 80) => h.to_string(),
                    (h, p) => format_host_port(h, p),
                };
                out.extend_from_slice(format!("Host: {host_val}\r\n").as_bytes());
            }
            out.extend_from_slice(b"Connection: close\r\n\r\n");
            remote.write_all(&out).await?;
            if !leftover.is_empty() {
                remote.write_all(&leftover).await?;
            }
            remote.flush().await?;
            let _guard = ActiveGuard::new(&state.traffic);
            if let Err(e) = relay(&mut stream, remote.as_mut(), Some(&state.traffic)).await {
                tracing::debug!("http relay {}: {e}", target.display());
            }
        }
        Err(e) => {
            tracing::debug!("http connect {}: {e}", target.display());
            let _ = stream.write_all(&error_response(&e)).await;
        }
    }
    Ok(())
}
