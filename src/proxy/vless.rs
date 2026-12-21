//! VLESS protocol (TCP command, optional `xtls-rprx-vision` flow) — client and server.

use super::{vision, Result};
use crate::model::{Protocol, ServerConfig};
use crate::net::{BoxStream, TargetAddr};
use anyhow::{anyhow, bail};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

pub fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    if let Ok(u) = Uuid::parse_str(s.trim()) {
        return Ok(*u.as_bytes());
    }
    let clean = s.trim().trim_matches(|c| c == '{' || c == '}');
    if clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(u) = Uuid::parse_str(clean) {
            return Ok(*u.as_bytes());
        }
    }
    Err(anyhow!("некорректный UUID VLESS: «{s}»"))
}

/// VLESS address encoding differs from SOCKS5:
/// 1 = IPv4, 2 = domain (length-prefixed), 3 = IPv6.
fn encode_vless_addr(host: &str, out: &mut Vec<u8>) {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            out.push(3);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            out.push(2);
            let bytes = host.as_bytes();
            let len = bytes.len().min(255);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
    }
}

/// Read a VLESS-style address (port comes first, then ATYP+ADDR).
async fn read_vless_addr<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr> {
    let port = r.read_u16().await?;
    let atyp = r.read_u8().await?;
    let host = match atyp {
        1 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        2 => {
            let len = r.read_u8().await? as usize;
            if len == 0 {
                bail!("VLESS: пустое доменное имя");
            }
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            String::from_utf8(b).map_err(|_| anyhow!("VLESS: домен не UTF-8"))?
        }
        3 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        other => bail!("VLESS: неизвестный тип адреса {other}"),
    };
    Ok(TargetAddr::new(host, port))
}

/// Encode the VLESS addons protobuf: field 1 (flow), wire type 2 (length-delimited).
fn encode_flow_addons(flow: &str) -> Vec<u8> {
    let bytes = flow.as_bytes();
    let len = bytes.len().min(255);
    let mut out = Vec::with_capacity(2 + len);
    out.push(0x0a);
    out.push(len as u8);
    out.extend_from_slice(&bytes[..len]);
    out
}

fn decode_flow_addons(addons: &[u8]) -> Option<String> {
    let mut i = 0usize;
    while i + 2 <= addons.len() {
        let tag = addons[i];
        let len = addons[i + 1] as usize;
        i += 2;
        if i + len > addons.len() {
            break;
        }
        let val = &addons[i..i + len];
        i += len;
        if tag >> 3 == 1 {
            return String::from_utf8(val.to_vec()).ok();
        }
    }
    None
}

/// Build a VLESS TCP request header.
pub fn build_request_with_flow(
    uuid: &str,
    target: &TargetAddr,
    flow: Option<&str>,
) -> Result<Vec<u8>> {
    let uuid_bytes = parse_uuid(uuid)?;
    let addons = flow.map(encode_flow_addons).unwrap_or_default();
    let mut req = Vec::with_capacity(1 + 16 + 1 + addons.len() + 1 + 2 + 1 + 1 + target.host.len());
    req.push(0u8); // version
    req.extend_from_slice(&uuid_bytes);
    if addons.len() > 255 {
        bail!("VLESS: addons слишком большие");
    }
    req.push(addons.len() as u8);
    req.extend_from_slice(&addons);
    req.push(1u8); // command: TCP
    req.extend_from_slice(&target.port.to_be_bytes());
    encode_vless_addr(&target.host, &mut req);
    Ok(req)
}

/// Build a VLESS TCP request header without addons.
pub fn build_request(uuid: &str, target: &TargetAddr) -> Result<Vec<u8>> {
    build_request_with_flow(uuid, target, None)
}

/// Client: send the VLESS request over an established transport and return a payload stream.
pub async fn connect(
    mut stream: BoxStream,
    server: &ServerConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let (uuid, flow, encryption) = match &server.protocol {
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        } => (uuid.as_str(), flow.as_str(), encryption.as_str()),
        _ => bail!("ожидался VLESS-сервер"),
    };
    if !encryption.is_empty() && encryption != "none" {
        bail!("VLESS encryption «{encryption}» не поддерживается");
    }
    let use_vision = !flow.is_empty();
    if use_vision && !Protocol::vision_flow(flow) {
        bail!("VLESS flow «{flow}» не поддерживается");
    }
    let req = build_request_with_flow(uuid, target, if use_vision { Some(flow) } else { None })?;
    stream.write_all(&req).await?;
    stream.flush().await?;

    if use_vision {
        let uuid_bytes = parse_uuid(uuid)?;
        // Vision consumes the VLESS response header itself, then unpads frames.
        return Ok(vision::wrap(stream, uuid_bytes, true));
    }

    // VLESS servers (Xray included) may send the response header lazily, together
    // with the first downlink payload. Do not block on it here: expose a stream
    // that consumes the header on its first read so application data (e.g. an
    // HTTP request that will trigger the response) can be written immediately.
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut app_r, mut app_w) = tokio::io::split(bridge);
        let (mut inner_r, mut inner_w) = tokio::io::split(stream);

        let upload = async {
            let _ = tokio::io::copy(&mut app_r, &mut inner_w).await;
            let _ = inner_w.shutdown().await;
        };
        let download = async {
            let res: Result<()> = async {
                let version = inner_r.read_u8().await?;
                if version != 0 {
                    bail!("VLESS-сервер ответил несовместимой версией {version}");
                }
                let addons_len = inner_r.read_u8().await?;
                if addons_len > 0 {
                    let mut addons = vec![0u8; addons_len as usize];
                    inner_r.read_exact(&mut addons).await?;
                }
                tokio::io::copy(&mut inner_r, &mut app_w).await?;
                let _ = app_w.shutdown().await;
                Ok(())
            }
            .await;
            if let Err(e) = res {
                tracing::debug!("vless download: {e:#}");
            }
        };
        tokio::join!(upload, download);
    });
    Ok(Box::new(app))
}

pub struct Accepted {
    pub target: TargetAddr,
    pub flow: String,
}

/// Server: read the VLESS request header, validate the UUID, send the response header,
/// and return a stream already wrapped in Vision if the client requested that flow.
pub async fn accept(stream: BoxStream, users: &[String]) -> Result<(Accepted, BoxStream)> {
    let mut stream = stream;
    let version = stream.read_u8().await?;
    if version != 0 {
        bail!("VLESS: неподдерживаемая версия {version}");
    }
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    let addons_len = stream.read_u8().await?;
    let mut flow = String::new();
    if addons_len > 0 {
        let mut addons = vec![0u8; addons_len as usize];
        stream.read_exact(&mut addons).await?;
        flow = decode_flow_addons(&addons).unwrap_or_default();
    }
    let authorized = users.iter().any(|u| {
        parse_uuid(u)
            .map(|b| bool::from(b.as_slice().ct_eq(uuid.as_slice())))
            .unwrap_or(false)
    });
    if !authorized {
        bail!("VLESS: неизвестный UUID клиента");
    }
    let command = stream.read_u8().await?;
    if command != 1 {
        bail!("VLESS: поддерживается только команда TCP (получено {command})");
    }
    let target = read_vless_addr(&mut stream).await?;
    // Response header: version 0, addons length 0.
    stream.write_all(&[0u8, 0u8]).await?;
    stream.flush().await?;

    let stream: BoxStream = if flow.is_empty() {
        stream
    } else if Protocol::vision_flow(&flow) {
        vision::wrap(stream, uuid, false)
    } else {
        bail!("VLESS: flow «{flow}» не поддерживается сервером");
    };
    Ok((Accepted { target, flow }, stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_vless_header_domain() {
        let t = TargetAddr::new("example.com", 80);
        let req = build_request("11111111-2222-3333-4444-555555555555", &t).unwrap();
        assert_eq!(req[0], 0);
        assert_eq!(req[17], 0);
        assert_eq!(req[18], 1); // TCP
        assert_eq!(&req[19..21], &[0, 80]);
        assert_eq!(req[21], 2); // VLESS domain type
        assert_eq!(req[22], 11);
        assert_eq!(&req[23..34], b"example.com");
        assert_eq!(req.len(), 34);
    }

    #[test]
    fn builds_vless_header_ipv4() {
        let t = TargetAddr::new("1.2.3.4", 443);
        let req = build_request("11111111-2222-3333-4444-555555555555", &t).unwrap();
        assert_eq!(&req[19..21], &[1, 187]);
        assert_eq!(req[21], 1);
        assert_eq!(&req[22..26], &[1, 2, 3, 4]);
        assert_eq!(req.len(), 26);
    }

    #[test]
    fn flow_addons_roundtrip() {
        let flow = "xtls-rprx-vision";
        let addons = encode_flow_addons(flow);
        assert_eq!(addons[0], 0x0a);
        assert_eq!(decode_flow_addons(&addons).as_deref(), Some(flow));

        let t = TargetAddr::new("example.com", 443);
        let req = build_request_with_flow("11111111-2222-3333-4444-555555555555", &t, Some(flow))
            .unwrap();
        assert_eq!(req[17] as usize, addons.len());
        assert_eq!(&req[18..18 + addons.len()], addons.as_slice());
        assert_eq!(req[18 + addons.len()], 1); // command TCP
    }
}
