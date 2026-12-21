//! Outbound data plane: dials transports and speaks VLESS / Trojan / Shadowsocks / Hysteria2.

pub mod hysteria2;
pub mod shadowsocks;
pub mod trojan;
pub mod vision;
pub mod vless;
pub mod ws;

use crate::model::{format_host_port, Protocol, Security, ServerConfig, Transport};
use crate::net::{BoxStream, TargetAddr};
use crate::tls;
use anyhow::{anyhow, bail, Context, Result};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

pub type DialResult<T> = Result<T>;

/// Last address that completed the transport handshake for a host:port.
/// Re-trying it first turns every new connection from "walk the dead records
/// until a working one is found" into a single fast handshake.
fn preferred_addrs() -> &'static Mutex<HashMap<(String, u16), SocketAddr>> {
    static PREFERRED: OnceLock<Mutex<HashMap<(String, u16), SocketAddr>>> = OnceLock::new();
    PREFERRED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn prefer_known_addr(host: &str, port: u16, addrs: &mut Vec<SocketAddr>) {
    let key = (host.to_string(), port);
    let known = preferred_addrs()
        .lock()
        .ok()
        .and_then(|m| m.get(&key).copied());
    if let Some(addr) = known {
        if let Some(pos) = addrs.iter().position(|a| *a == addr) {
            let addr = addrs.remove(pos);
            addrs.insert(0, addr);
        }
    }
}

fn remember_addr(host: &str, port: u16, addr: SocketAddr) {
    if let Ok(mut map) = preferred_addrs().lock() {
        map.insert((host.to_string(), port), addr);
    }
}

async fn resolve_for_dial(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>> {
    let clean = host.trim_matches(['[', ']']);
    let mut addrs: Vec<SocketAddr> = if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((clean, port)))
            .await
            .map_err(|_| anyhow!("DNS lookup for {host} timed out"))?;
        lookup
            .with_context(|| format!("DNS lookup for {host} failed"))?
            .collect()
    };
    if addrs.is_empty() {
        bail!("no addresses found for {host}");
    }
    addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
    addrs.dedup();
    Ok(addrs)
}

/// TLS / REALITY handshake on an already connected TCP socket.
async fn secure_transport(
    tcp: TcpStream,
    server: &ServerConfig,
    timeout: Duration,
) -> Result<BoxStream> {
    let _ = tcp.set_nodelay(true);
    match &server.security {
        Security::None => Ok(Box::new(tcp)),
        Security::Tls {
            sni,
            alpn,
            allow_insecure,
            ..
        } => {
            let use_ws = matches!(server.transport, Transport::Ws { .. });
            let sni_value = sni.clone().unwrap_or_else(|| server.address.clone());
            let mut alpn = alpn.clone();
            if alpn.is_empty() && use_ws {
                alpn.push("http/1.1".to_string());
            }
            let tls_stream = tls::tls_connect(tcp, &sni_value, &alpn, *allow_insecure).await?;
            Ok(Box::new(tls_stream))
        }
        Security::Reality {
            sni,
            public_key,
            short_id,
            ..
        } => crate::proxy::reality::connect(tcp, sni, public_key, short_id, timeout)
            .await
            .context("REALITY handshake failed"),
    }
}

/// Dial the transport stream (TCP + TLS/REALITY, before WebSocket).
///
/// Provider domains often resolve to a dozen addresses and only a few of them
/// actually complete the REALITY handshake (the rest accept TCP and then stay
/// silent). Race full "connect + handshake" attempts with a small stagger so a
/// dead or mismatched node cannot burn the whole timeout.
async fn dial_stream(server: &ServerConfig, timeout: Duration) -> Result<BoxStream> {
    let mut addrs = resolve_for_dial(&server.address, server.port, timeout).await?;
    prefer_known_addr(&server.address, server.port, &mut addrs);
    if addrs.len() == 1 || matches!(server.security, Security::None) {
        let addr = addrs[0];
        let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("connection to {addr} timed out"))?
            .with_context(|| format!("failed to connect to {addr}"))?;
        let stream = secure_transport(tcp, server, timeout).await?;
        remember_addr(&server.address, server.port, addr);
        return Ok(stream);
    }

    let deadline = Instant::now() + timeout;
    let attempt_timeout = timeout.min(Duration::from_secs(3));
    let mut racing = FuturesUnordered::new();
    for (i, addr) in addrs.iter().copied().enumerate() {
        let server = server.clone();
        racing.push(async move {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(250 * i as u64)).await;
            }
            let tcp = tokio::time::timeout(attempt_timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| anyhow!("connection to {addr} timed out"))??;
            let stream = tokio::time::timeout(
                attempt_timeout,
                secure_transport(tcp, &server, attempt_timeout),
            )
            .await
            .map_err(|_| anyhow!("handshake with {addr} timed out"))??;
            Ok::<(SocketAddr, BoxStream), anyhow::Error>((addr, stream))
        });
    }
    let mut last_err: Option<anyhow::Error> = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, racing.next()).await {
            Ok(Some(Ok((addr, stream)))) => {
                remember_addr(&server.address, server.port, addr);
                return Ok(stream);
            }
            Ok(Some(Err(e))) => last_err = Some(e),
            Ok(None) => break,
            Err(_) => break,
        }
    }
    Err(last_err
        .unwrap_or_else(|| anyhow!("connection to {}:{} timed out", server.address, server.port)))
}

/// Establish the transport layer (TCP -> TLS -> WebSocket) for a server.
async fn dial_transport(server: &ServerConfig, timeout: Duration) -> Result<BoxStream> {
    let mut stream = dial_stream(server, timeout).await?;
    let _use_ws = matches!(server.transport, Transport::Ws { .. });

    match &server.transport {
        Transport::Tcp => {}
        Transport::Ws { path, host } => {
            let host_header = match host {
                Some(h) if !h.is_empty() => h.clone(),
                _ => {
                    let base = server
                        .security
                        .sni()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| server.address.clone());
                    let default_port = match &server.security {
                        Security::Tls { .. } | Security::Reality { .. } => server.port == 443,
                        Security::None => server.port == 80,
                    };
                    if default_port {
                        base
                    } else {
                        format_host_port(&base, server.port)
                    }
                }
            };
            stream = ws::client_ws(stream, &host_header, path).await?;
        }
        Transport::Unsupported { kind } => {
            bail!("transport “{kind}” is not supported");
        }
    }

    Ok(stream)
}

/// Open a stream to `target` through `server`. Bounded by `timeout` as a whole.
pub async fn open_stream(
    server: &ServerConfig,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<BoxStream> {
    tokio::time::timeout(timeout, open_stream_inner(server, target, timeout))
        .await
        .map_err(|_| {
            anyhow!(
                "connection through server “{}” timed out ({})",
                server.name,
                target.display()
            )
        })?
}

async fn open_stream_inner(
    server: &ServerConfig,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<BoxStream> {
    if !server.is_supported() {
        bail!(
            "server “{}” is not supported: {}",
            server.name,
            server
                .unsupported_reason()
                .unwrap_or_else(|| "unknown reason".into())
        );
    }
    if let Protocol::Hysteria2 { .. } = &server.protocol {
        return hysteria2::connect(server, target, timeout).await;
    }
    if let Security::Reality { .. } = &server.security {
        // REALITY only makes sense on raw TCP with VLESS/Trojan in our build.
        if let Protocol::Vless { flow, .. } = &server.protocol {
            if !flow.is_empty() {
                // Vision is applied inside vless::connect; REALITY itself is handled in dial_transport.
            }
        }
    }
    let stream = dial_transport(server, timeout).await?;
    match &server.protocol {
        Protocol::Vless { .. } => vless::connect(stream, server, target).await,
        Protocol::Trojan { .. } => trojan::connect(stream, server, target).await,
        Protocol::Shadowsocks { .. } => shadowsocks::connect(stream, server, target).await,
        Protocol::Vmess { .. } => bail!("VMess is not supported yet"),
        Protocol::Hysteria2 { .. } => unreachable!("обработано выше"),
    }
}

/// Measure the time until the probe target answers through the tunnel.
///
/// For plain HTTP probe targets the check is end-to-end: a tiny request is sent
/// and the first response byte is awaited. A server that completes the
/// handshake but cannot actually carry traffic (dead exit, rejected auth) is
/// therefore reported as failed instead of showing a fake low latency.
pub async fn probe(
    server: &ServerConfig,
    probe_target: &TargetAddr,
    timeout: Duration,
) -> Result<u64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let start = std::time::Instant::now();
    let fut = async {
        let mut stream = open_stream(server, probe_target, timeout).await?;
        if probe_target.port == 80 {
            let req = format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: RustonTun/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                probe_target.host
            );
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                bail!("server closed the probe stream without a response");
            }
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("probe timed out"))??;
    Ok(start.elapsed().as_millis() as u64)
}

pub mod reality;
