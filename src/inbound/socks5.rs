//! Local SOCKS5 (CONNECT only) handler.

use crate::inbound::fragment;
use crate::net::TargetAddr;
use crate::state::{AppState, ConnectError};
use crate::stats::ActiveGuard;
use anyhow::Result;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub fn socks5_code(err: &ConnectError) -> u8 {
    match err {
        ConnectError::Blocked | ConnectError::NotConnected(_) => 0x02,
        ConnectError::Failed(e) => {
            for cause in e.chain() {
                if let Some(io_err) = cause.downcast_ref::<io::Error>() {
                    return match io_err.kind() {
                        io::ErrorKind::ConnectionRefused => 0x05,
                        io::ErrorKind::TimedOut => 0x04,
                        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => 0x04,
                        _ => 0x01,
                    };
                }
                if let Some(io_err) = cause.downcast_ref::<tokio::time::error::Elapsed>() {
                    let _ = io_err;
                    return 0x04;
                }
            }
            0x01
        }
    }
}

async fn reply_error(stream: &mut TcpStream, code: u8) {
    let _ = stream
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await;
    let _ = stream.flush().await;
}

pub async fn handle(mut stream: TcpStream, state: Arc<AppState>) -> Result<()> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    stream.read_exact(&mut methods).await?;
    // No authentication (listener is bound to loopback by default).
    stream.write_all(&[0x05, 0x00]).await?;
    stream.flush().await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Ok(());
    }
    let cmd = req[1];
    let host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let len = stream.read_u8().await? as usize;
            if len == 0 {
                reply_error(&mut stream, 0x08).await;
                return Ok(());
            }
            let mut b = vec![0u8; len];
            stream.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            reply_error(&mut stream, 0x08).await;
            return Ok(());
        }
    };
    let port = stream.read_u16().await?;
    let target = TargetAddr::new(host, port);

    if cmd != 0x01 {
        // Only CONNECT is implemented (UDP ASSOCIATE / BIND are not).
        reply_error(&mut stream, 0x07).await;
        return Ok(());
    }

    match state.open_target(&target).await {
        Ok(mut remote) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            stream.flush().await?;
            let _guard = ActiveGuard::new(&state.traffic);
            let frag = state.fragment_tls_enabled();
            let delay = state.fragment_delay();
            if let Err(e) = fragment::relay(
                &mut stream,
                remote.as_mut(),
                &[],
                frag,
                delay,
                &state.traffic,
            )
            .await
            {
                tracing::debug!("socks5 relay {}: {e}", target.display());
            }
        }
        Err(e) => {
            tracing::debug!("socks5 connect {}: {e}", target.display());
            reply_error(&mut stream, socks5_code(&e)).await;
        }
    }
    Ok(())
}
