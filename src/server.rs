//! Server side (`rtund`): VLESS / Trojan / Shadowsocks inbounds over TCP or WebSocket, with optional TLS.

use crate::config::{DaemonConfig, InboundConfig};
use crate::model::{Protocol, Security, ServerConfig, Transport};
use crate::net::{connect_direct, relay, BoxStream};
use crate::proxy::{shadowsocks, trojan, vless, ws};
use crate::route;
use crate::tls;
use anyhow::{anyhow, bail, Context, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proto {
    Vless,
    Trojan,
    Shadowsocks,
}

struct InboundRuntime {
    config: InboundConfig,
    proto: Proto,
    listen: std::net::SocketAddr,
    tls: Option<TlsAcceptor>,
    ws: bool,
    ss_method: Option<String>,
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound for TLS/WebSocket handshakes, authentication and the outbound
/// dial. Without it an unauthenticated peer can hold a task (and its socket)
/// open indefinitely by connecting and sending nothing.
const SETUP_TIMEOUT: Duration = Duration::from_secs(20);

fn build_runtime(cfg: InboundConfig) -> Result<InboundRuntime> {
    let proto = match cfg.protocol.to_ascii_lowercase().as_str() {
        "vless" => Proto::Vless,
        "trojan" => Proto::Trojan,
        "shadowsocks" | "ss" => Proto::Shadowsocks,
        other => bail!("неизвестный протокол входящего «{other}» (vless|trojan|shadowsocks)"),
    };
    if cfg.users.is_empty() {
        bail!(
            "входящий «{}»: список users пуст",
            cfg.name.as_deref().unwrap_or(&cfg.protocol)
        );
    }
    let listen = route::parse_listen(&cfg.listen, 443).map_err(|e| anyhow!(e))?;
    let ws = match cfg
        .transport
        .as_deref()
        .unwrap_or("tcp")
        .to_ascii_lowercase()
        .as_str()
    {
        "tcp" | "raw" => false,
        "ws" | "websocket" => true,
        other => bail!(
            "входящий «{}»: транспорт «{other}» не поддерживается (tcp|ws)",
            cfg.listen
        ),
    };
    let tls = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert), Some(key)) => {
            let sc = tls::load_tls_server_config(
                std::path::Path::new(cert),
                std::path::Path::new(key),
                &cfg.alpn,
            )?;
            Some(tls::tls_acceptor(sc))
        }
        (None, None) => None,
        _ => bail!(
            "входящий «{}»: укажите оба поля tls_cert и tls_key",
            cfg.listen
        ),
    };
    let ss_method = if proto == Proto::Shadowsocks {
        let method = cfg
            .method
            .clone()
            .ok_or_else(|| anyhow!("Shadowsocks-входящий «{}»: не указан method", cfg.listen))?;
        Some(method)
    } else {
        None
    };
    if proto == Proto::Shadowsocks && cfg.users.len() > 1 {
        tracing::warn!(
            "Shadowsocks-входящий {}: поддерживается один пароль (users[0]), остальные игнорируются",
            cfg.listen
        );
    }
    Ok(InboundRuntime {
        config: cfg,
        proto,
        listen,
        tls,
        ws,
        ss_method,
    })
}

async fn prepare_session(rt: &InboundRuntime, tcp: TcpStream) -> Result<(BoxStream, TcpStream)> {
    let _ = tcp.set_nodelay(true);
    let mut stream: BoxStream = if let Some(acceptor) = &rt.tls {
        let tls_stream = acceptor
            .accept(tcp)
            .await
            .map_err(|e| anyhow!("TLS-рукопожатие: {e}"))?;
        Box::new(tls_stream)
    } else {
        Box::new(tcp)
    };
    if rt.ws {
        stream = ws::accept_ws(stream).await?;
    }

    let users = &rt.config.users;
    match rt.proto {
        Proto::Vless => {
            let (accepted, stream) = vless::accept(stream, users).await?;
            let remote = connect_direct(&accepted.target, DIAL_TIMEOUT)
                .await
                .with_context(|| format!("подключение к {}", accepted.target.display()))?;
            tracing::debug!(
                "vless{} → {}",
                if accepted.flow.is_empty() {
                    String::new()
                } else {
                    format!("+{}", accepted.flow)
                },
                accepted.target.display()
            );
            Ok((stream, remote))
        }
        Proto::Trojan => {
            let accepted = trojan::accept(&mut stream, users).await?;
            let remote = connect_direct(&accepted.target, DIAL_TIMEOUT)
                .await
                .with_context(|| format!("подключение к {}", accepted.target.display()))?;
            tracing::debug!("trojan → {}", accepted.target.display());
            Ok((stream, remote))
        }
        Proto::Shadowsocks => {
            let method = rt.ss_method.clone().unwrap_or_default();
            let synthetic = ServerConfig {
                name: "inbound".into(),
                protocol: Protocol::Shadowsocks {
                    method,
                    password: users[0].clone(),
                    plugin: None,
                },
                address: "0.0.0.0".into(),
                port: rt.listen.port(),
                transport: Transport::Tcp,
                security: Security::None,
                group: None,
                raw_link: None,
            };
            let acc = shadowsocks::accept(stream, &synthetic).await?;
            let mut remote = connect_direct(&acc.target, DIAL_TIMEOUT)
                .await
                .with_context(|| format!("подключение к {}", acc.target.display()))?;
            if !acc.leftover.is_empty() {
                remote.write_all(&acc.leftover).await?;
                remote.flush().await?;
            }
            tracing::debug!("shadowsocks → {}", acc.target.display());
            Ok((acc.stream, remote))
        }
    }
}

async fn handle_client(rt: Arc<InboundRuntime>, tcp: TcpStream) -> Result<()> {
    // Bound only the setup phase: an established tunnel may stay open for hours.
    let (mut stream, mut remote) = tokio::time::timeout(SETUP_TIMEOUT, prepare_session(&rt, tcp))
        .await
        .map_err(|_| anyhow!("connection setup timed out"))??;
    let _ = relay(&mut stream, &mut remote, None).await;
    Ok(())
}

async fn accept_loop(rt: Arc<InboundRuntime>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let listener = TcpListener::bind(rt.listen)
        .await
        .with_context(|| format!("не удалось занять {}", rt.listen))?;
    let proto = match rt.proto {
        Proto::Vless => "vless",
        Proto::Trojan => "trojan",
        Proto::Shadowsocks => "shadowsocks",
    };
    tracing::info!(
        "входящий {} ({}{}, {}) слушает {}",
        rt.config.name.as_deref().unwrap_or(proto),
        proto,
        if rt.ws { "+ws" } else { "" },
        if rt.tls.is_some() {
            "TLS"
        } else {
            "без TLS"
        },
        rt.listen
    );
    println!(
        "Сервер {} ({}{}, {}) слушает {}",
        rt.config.name.as_deref().unwrap_or(proto),
        proto,
        if rt.ws { "+ws" } else { "" },
        if rt.tls.is_some() {
            "TLS"
        } else {
            "без TLS"
        },
        rt.listen
    );
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((tcp, peer)) => {
                        let rt = rt.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(rt.clone(), tcp).await {
                                tracing::debug!("{peer} ({}): {e:#}", rt.config.name.as_deref().unwrap_or(&rt.config.protocol));
                            }
                        });
                    }
                    Err(e) => tracing::warn!("accept {}: {e}", rt.listen),
                }
            }
        }
    }
    Ok(())
}

/// Start all configured inbounds. Blocks until shutdown or until every inbound fails to bind.
pub async fn run(cfg: DaemonConfig, shutdown: watch::Receiver<bool>) -> Result<()> {
    if cfg.inbounds.is_empty() {
        bail!("в конфиге нет ни одного входящего ([inbounds])");
    }
    tls::install_crypto_provider();
    let mut runtimes = Vec::new();
    for inbound in cfg.inbounds {
        runtimes.push(Arc::new(build_runtime(inbound)?));
    }
    let mut tasks = Vec::new();
    for rt in runtimes {
        let sd = shutdown.clone();
        tasks.push(tokio::spawn(async move { accept_loop(rt, sd).await }));
    }
    for task in tasks {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!("входящий остановлен: {e:#}");
                return Err(e);
            }
            Err(e) => return Err(anyhow!("задача входящего упала: {e}")),
        }
    }
    Ok(())
}

/// Validate a daemon config without binding sockets.
pub fn validate(cfg: &DaemonConfig) -> Result<()> {
    if cfg.inbounds.is_empty() {
        bail!("в конфиге нет ни одного входящего ([inbounds])");
    }
    for inbound in cfg.inbounds.clone() {
        build_runtime(inbound)?;
    }
    Ok(())
}
