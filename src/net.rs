//! Network helpers: address encoding (SOCKS5 style), TCP dialing, relaying, traffic accounting.

use crate::model::format_host_port;
use crate::stats::Traffic;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

/// A destination address. `host` can be a domain name (resolved remotely) or an IP literal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TargetAddr {
    pub host: String,
    pub port: u16,
}

impl TargetAddr {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub fn parse(s: &str, default_port: u16) -> Option<Self> {
        let (host, port) = crate::model::split_host_port(s)?;
        if host.is_empty() {
            return None;
        }
        Some(Self {
            host,
            port: port.unwrap_or(default_port),
        })
    }

    pub fn display(&self) -> String {
        format_host_port(&self.host, self.port)
    }

    pub fn ip(&self) -> Option<IpAddr> {
        self.host.parse().ok()
    }

    /// SOCKS5 / VLESS / Trojan address encoding.
    pub fn encode_socks(&self, out: &mut Vec<u8>) {
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                out.push(1);
                out.extend_from_slice(&v4.octets());
            }
            Ok(IpAddr::V6(v6)) => {
                out.push(4);
                out.extend_from_slice(&v6.octets());
            }
            Err(_) => {
                out.push(3);
                let bytes = self.host.as_bytes();
                let len = bytes.len().min(255);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
            }
        }
        out.extend_from_slice(&self.port.to_be_bytes());
    }

    pub fn encoded_socks(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + 1 + self.host.len() + 2);
        self.encode_socks(&mut v);
        v
    }
}

/// Decode an address from the start of `buf`. Returns the address and bytes consumed.
pub fn decode_addr_slice(buf: &[u8]) -> Option<(TargetAddr, usize)> {
    let atyp = *buf.first()?;
    match atyp {
        1 => {
            if buf.len() < 1 + 4 + 2 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((TargetAddr::new(ip.to_string(), port), 7))
        }
        4 => {
            if buf.len() < 1 + 16 + 2 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((TargetAddr::new(ip.to_string(), port), 19))
        }
        3 => {
            let len = *buf.get(1)? as usize;
            if len == 0 || buf.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&buf[2..2 + len]).to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Some((TargetAddr::new(host, port), 4 + len))
        }
        _ => None,
    }
}

/// Read a SOCKS-style address from an async reader.
pub async fn read_addr<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> io::Result<TargetAddr> {
    let atyp = r.read_u8().await?;
    let host = match atyp {
        1 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        4 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        3 => {
            let len = r.read_u8().await? as usize;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty domain name",
                ));
            }
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "domain is not UTF-8"))?
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown address type {other}"),
            ))
        }
    };
    let port = r.read_u16().await?;
    Ok(TargetAddr { host, port })
}

/// Connect directly (resolving domain names locally).
///
/// Domains often resolve to several A/AAAA records and one of them may be
/// dead. Trying them strictly one by one lets a blackholed first address burn
/// the whole timeout, so resolve once and race the addresses with a short
/// stagger (IPv4 preferred, like browsers do) — the first working one wins.
pub async fn connect_tcp(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    use std::time::Instant;

    let clean_host = host.trim_matches(['[', ']']);
    let mut addrs: Vec<SocketAddr> = if let Ok(ip) = clean_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let lookup = tokio::net::lookup_host((clean_host, port));
        let resolved = tokio::time::timeout(timeout, lookup).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS lookup for {host} timed out"),
            )
        })??;
        resolved.collect()
    };
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no addresses found for {host}"),
        ));
    }
    addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
    addrs.dedup();

    let deadline = Instant::now() + timeout;
    let timed_out = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connection to {host}:{port} timed out"),
        )
    };

    let mut racing = FuturesUnordered::new();
    for (i, addr) in addrs.iter().copied().enumerate() {
        racing.push(async move {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(200 * i as u64)).await;
            }
            TcpStream::connect(addr).await
        });
    }
    let mut last_err: Option<io::Error> = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, racing.next()).await {
            Ok(Some(Ok(stream))) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Some(Err(e))) => last_err = Some(e),
            Ok(None) => break,
            Err(_) => break,
        }
    }
    Err(last_err.unwrap_or_else(timed_out))
}

pub async fn connect_direct(target: &TargetAddr, timeout: Duration) -> io::Result<TcpStream> {
    connect_tcp(&target.host, target.port, timeout).await
}

/// Stream wrapper that accounts for bytes read from / written to the wrapped side.
pub struct CountingStream<S> {
    inner: S,
    traffic: Arc<Traffic>,
}

impl<S> CountingStream<S> {
    pub fn new(inner: S, traffic: Arc<Traffic>) -> Self {
        Self { inner, traffic }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                self.traffic.add_down(n as u64);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.traffic.add_up(*n as u64);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Bidirectional copy with optional traffic accounting.
pub async fn relay(
    client: &mut dyn AsyncStream,
    remote: &mut dyn AsyncStream,
    traffic: Option<&Arc<Traffic>>,
) -> io::Result<(u64, u64)> {
    match traffic {
        Some(t) => {
            // Wrap remote side: bytes written to remote = upload, bytes read from remote = download.
            let mut counting = CountingStream::new(remote, t.clone());
            tokio::io::copy_bidirectional(client, &mut counting).await
        }
        None => tokio::io::copy_bidirectional(client, remote).await,
    }
}

pub fn socket_addr_to_target(a: SocketAddr) -> TargetAddr {
    TargetAddr::new(a.ip().to_string(), a.port())
}

/// Does this IP belong to a private / loopback / link-local range?
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_roundtrip_v4_domain_v6() {
        for t in [
            TargetAddr::new("1.2.3.4", 80),
            TargetAddr::new("example.com", 443),
            TargetAddr::new("2001:db8::1", 8443),
        ] {
            let enc = t.encoded_socks();
            let (dec, used) = decode_addr_slice(&enc).unwrap();
            assert_eq!(dec, t);
            assert_eq!(used, enc.len());
        }
    }
}
