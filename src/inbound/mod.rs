//! Local mixed proxy listener (SOCKS5 + HTTP on one port).

pub mod fragment;
pub mod http;
pub mod socks5;

use crate::route;
use crate::state::AppState;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn handle_connection(stream: TcpStream, peer: SocketAddr, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    let mut first = [0u8; 1];
    let is_socks = match stream.peek(&mut first).await {
        Ok(1) => first[0] == 0x05,
        _ => return,
    };
    let res = if is_socks {
        socks5::handle(stream, state).await
    } else {
        http::handle(stream, state).await
    };
    if let Err(e) = res {
        tracing::debug!("соединение {peer}: {e}");
    }
}

/// Run the mixed inbound until `shutdown` becomes true.
pub async fn run_mixed(state: Arc<AppState>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let addr = route::parse_listen(&state.local_listen, 1080).map_err(|e| anyhow::anyhow!(e))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind local address {addr}"))?;
    tracing::info!("локальный SOCKS5+HTTP прокси слушает {addr}");
    println!("Локальный SOCKS5/HTTP прокси: {addr}");
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let st = state.clone();
                        tokio::spawn(async move { handle_connection(stream, peer, st).await });
                    }
                    Err(e) => {
                        tracing::warn!("accept: {e}");
                    }
                }
            }
        }
    }
    Ok(())
}
