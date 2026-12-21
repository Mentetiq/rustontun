//! Hysteria2 client outbound, powered by the `rsteria2` (quinn-based) library.

use super::Result;
use crate::model::{format_host_port, Protocol, Security, ServerConfig};
use crate::net::{BoxStream, TargetAddr};
use anyhow::{anyhow, bail};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::ReadBuf;

struct HysteriaStream {
    // Keeps the QUIC connection alive for as long as the stream exists.
    _client: Arc<rsteria2::HysteriaClient>,
    inner: rsteria2::DuplexStream,
}

impl tokio::io::AsyncRead for HysteriaStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for HysteriaStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type ClientCache = Mutex<HashMap<String, Arc<rsteria2::HysteriaClient>>>;

fn cache() -> &'static ClientCache {
    static CACHE: OnceLock<ClientCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_config(server: &ServerConfig) -> Result<(rsteria2::Config, String)> {
    let (password, obfs, obfs_password, up_mbps, down_mbps, pin_sha256) = match &server.protocol {
        Protocol::Hysteria2 {
            password,
            obfs,
            obfs_password,
            up_mbps,
            down_mbps,
            pin_sha256,
        } => (
            password.clone(),
            obfs.clone(),
            obfs_password.clone(),
            *up_mbps,
            *down_mbps,
            pin_sha256.clone(),
        ),
        _ => bail!("expected a Hysteria2 server"),
    };
    if let Some(o) = &obfs {
        if !o.is_empty() && !o.eq_ignore_ascii_case("salamander") {
            bail!("Hysteria2: obfs “{o}” is not supported (only salamander is available)");
        }
    }
    let (sni, insecure) = match &server.security {
        Security::Tls {
            sni,
            allow_insecure,
            ..
        } => (
            sni.clone().unwrap_or_else(|| server.address.clone()),
            *allow_insecure,
        ),
        _ => (server.address.clone(), false),
    };
    // With a certificate pin, rsteria2 checks the leaf SHA-256 and only adds
    // WebPKI chain validation when `insecure` is false. Panels commonly pin a
    // self-signed certificate, so a pin must skip chain verification while the
    // leaf is still verified byte-for-byte against the pin.
    let insecure = insecure || pin_sha256.is_some();
    let key = format!(
        "{}|{}|{}|{}|{}",
        format_host_port(&server.address, server.port),
        sni,
        password,
        obfs.as_deref().unwrap_or(""),
        obfs_password.as_deref().unwrap_or("")
    );
    let cfg = rsteria2::Config {
        server_addr: format_host_port(&server.address, server.port),
        server_name: sni,
        auth: password,
        insecure,
        rx_bps: down_mbps.map(|m| m as u64 * 125_000).unwrap_or(0),
        tx_bps: up_mbps.map(|m| m as u64 * 125_000).unwrap_or(0),
        obfs_password: if obfs
            .as_deref()
            .map(|o| o.eq_ignore_ascii_case("salamander"))
            .unwrap_or(false)
        {
            obfs_password.unwrap_or_default()
        } else {
            String::new()
        },
        pin_sha256: pin_sha256.unwrap_or_default(),
        ..Default::default()
    };
    Ok((cfg, key))
}

async fn get_client(cfg: &rsteria2::Config, key: &str) -> Result<Arc<rsteria2::HysteriaClient>> {
    if let Some(c) = cache().lock().unwrap().get(key).cloned() {
        if c.connection().close_reason().is_none() {
            return Ok(c);
        }
        cache().lock().unwrap().remove(key);
    }
    let client = rsteria2::connect(cfg)
        .await
        .map_err(|e| anyhow!("Hysteria2: connection failed: {e}"))?;
    let client = Arc::new(client);
    cache()
        .lock()
        .unwrap()
        .insert(key.to_string(), client.clone());
    Ok(client)
}

/// Open a proxied TCP stream through a Hysteria2 server.
pub async fn connect(
    server: &ServerConfig,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<BoxStream> {
    let (cfg, key) = build_config(server)?;
    let target_str = target.display();
    let fut = async {
        let client = get_client(&cfg, &key).await?;
        match client.tcp_connect(&target_str).await {
            Ok(stream) => Ok::<_, anyhow::Error>(HysteriaStream {
                _client: client,
                inner: stream,
            }),
            Err(_) => {
                // The cached connection may be stale: reconnect once.
                cache().lock().unwrap().remove(&key);
                let client = get_client(&cfg, &key).await?;
                let stream = client
                    .tcp_connect(&target_str)
                    .await
                    .map_err(|e| anyhow!("Hysteria2: failed to open a stream: {e}"))?;
                Ok(HysteriaStream {
                    _client: client,
                    inner: stream,
                })
            }
        }
    };
    let stream = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("Hysteria2: connection timed out"))??;
    Ok(Box::new(stream))
}
