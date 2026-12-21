//! Parsing of proxy share links (vless://, trojan://, ss://, vmess://, hysteria2://)
//! and subscription payloads.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use std::collections::HashMap;
use url::Url;

use crate::model::{
    format_host_port, split_host_port, Protocol, Security, ServerConfig, Transport,
};

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("empty link")]
    Empty,
    #[error("unsupported scheme: {0}")]
    UnsupportedScheme(String),
    #[error("invalid link: {0}")]
    Invalid(String),
}

/// Decode base64 leniently: ignores whitespace, accepts URL-safe and unpadded input.
pub fn base64_decode_loose(input: &str) -> Result<Vec<u8>, LinkError> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(LinkError::Invalid("empty base64 data".into()));
    }
    let normalized = cleaned.replace('-', "+").replace('_', "/");
    let trimmed = normalized.trim_end_matches('=');
    let mut padded = trimmed.to_string();
    while padded.len() % 4 != 0 {
        padded.push('=');
    }
    STANDARD
        .decode(&padded)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(&padded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| LinkError::Invalid(format!("base64: {e}")))
}

fn dec(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().to_string()
}

fn userinfo(url: &Url) -> String {
    let user = dec(url.username());
    match url.password() {
        Some(pass) => format!("{user}:{}", dec(pass)),
        None => user,
    }
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect()
}

fn q<'a>(m: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    m.get(key).map(|s| s.as_str()).filter(|s| !s.is_empty())
}

fn truthy(v: Option<&str>) -> bool {
    matches!(v.map(|s| s.to_ascii_lowercase()), Some(ref s) if s == "1" || s == "true" || s == "yes")
}

fn link_name(url: &Url, fallback: String) -> String {
    let name = url
        .fragment()
        .map(dec)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if name.is_empty() {
        fallback
    } else {
        name
    }
}

fn parse_transport(m: &HashMap<String, String>, allow_ws: bool) -> Result<Transport, LinkError> {
    let kind = q(m, "type").unwrap_or("tcp").to_ascii_lowercase();
    match kind.as_str() {
        "" | "tcp" | "raw" | "none" => {
            let header = q(m, "headertype").unwrap_or("none").to_ascii_lowercase();
            if header == "http" {
                Ok(Transport::Unsupported {
                    kind: "tcp-http-header".into(),
                })
            } else {
                Ok(Transport::Tcp)
            }
        }
        "ws" | "websocket" if allow_ws => {
            let path = q(m, "path").map(dec).unwrap_or_else(|| "/".into());
            let path = if path.is_empty() { "/".into() } else { path };
            let host = q(m, "host").map(dec).filter(|h| !h.is_empty());
            Ok(Transport::Ws { path, host })
        }
        other => Ok(Transport::Unsupported {
            kind: other.to_string(),
        }),
    }
}

/// Parse a single share link. `group` is attached to the resulting server.
pub fn parse_link(link: &str, group: Option<&str>) -> Result<ServerConfig, LinkError> {
    let link = link.trim();
    if link.is_empty() {
        return Err(LinkError::Empty);
    }
    let scheme = link
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .ok_or_else(|| LinkError::Invalid("missing scheme (://)".into()))?;
    let mut server = match scheme.as_str() {
        "vless" => parse_vless(link)?,
        "trojan" => parse_trojan(link)?,
        "ss" => parse_ss(link)?,
        "vmess" => parse_vmess(link)?,
        "hysteria2" | "hy2" => parse_hysteria2(link)?,
        other => return Err(LinkError::UnsupportedScheme(other.to_string())),
    };
    if let Some(g) = group.filter(|g| !g.is_empty()) {
        server.group = Some(g.to_string());
    }
    server.raw_link = Some(link.to_string());
    Ok(server)
}

fn base_server(
    url: &Url,
    protocol: Protocol,
    transport: Transport,
    security: Security,
) -> Result<ServerConfig, LinkError> {
    let host = url
        .host_str()
        .ok_or_else(|| LinkError::Invalid("missing server address".into()))?
        .to_string();
    let port = url.port().unwrap_or(443);
    Ok(ServerConfig {
        name: link_name(url, format_host_port(&host, port)),
        protocol,
        address: host,
        port,
        transport,
        security,
        group: None,
        raw_link: None,
    })
}

fn parse_vless(link: &str) -> Result<ServerConfig, LinkError> {
    let url = Url::parse(link).map_err(|e| LinkError::Invalid(e.to_string()))?;
    let uuid = userinfo(&url);
    if uuid.is_empty() {
        return Err(LinkError::Invalid("vless: missing UUID".into()));
    }
    let m = query_map(&url);
    let flow = q(&m, "flow").unwrap_or("").to_string();
    let encryption = q(&m, "encryption").unwrap_or("none").to_string();
    let transport = parse_transport(&m, true)?;
    let sec = q(&m, "security").unwrap_or("none").to_ascii_lowercase();
    let sni = q(&m, "sni").or_else(|| q(&m, "peer")).map(dec);
    let host = url.host_str().unwrap_or("").to_string();
    let security = match sec.as_str() {
        "" | "none" => Security::None,
        "tls" | "xtls" => Security::Tls {
            sni: Some(sni.unwrap_or_else(|| host.clone())),
            alpn: q(&m, "alpn")
                .map(|a| {
                    a.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            allow_insecure: truthy(q(&m, "allowinsecure")) || truthy(q(&m, "insecureskipverify")),
            fingerprint: q(&m, "fp").map(String::from),
        },
        "reality" => {
            let pbk = q(&m, "pbk")
                .ok_or_else(|| LinkError::Invalid("vless/reality: missing publicKey (pbk)".into()))?
                .to_string();
            let sni = sni.unwrap_or_else(|| host.clone());
            Security::Reality {
                sni,
                public_key: pbk,
                short_id: q(&m, "sid").unwrap_or("").to_string(),
                fingerprint: q(&m, "fp").map(String::from),
                spider_x: q(&m, "spx").map(dec),
            }
        }
        other => {
            return Err(LinkError::Invalid(format!(
                "vless: unknown security “{other}”"
            )))
        }
    };
    base_server(
        &url,
        Protocol::Vless {
            uuid,
            flow,
            encryption,
        },
        transport,
        security,
    )
}

fn parse_trojan(link: &str) -> Result<ServerConfig, LinkError> {
    let url = Url::parse(link).map_err(|e| LinkError::Invalid(e.to_string()))?;
    let password = userinfo(&url);
    if password.is_empty() {
        return Err(LinkError::Invalid("trojan: missing password".into()));
    }
    let m = query_map(&url);
    let transport = parse_transport(&m, true)?;
    let sec = q(&m, "security").unwrap_or("tls").to_ascii_lowercase();
    let sni = q(&m, "sni").or_else(|| q(&m, "peer")).map(dec);
    let host = url.host_str().unwrap_or("").to_string();
    let security = match sec.as_str() {
        "" | "none" => Security::None,
        "tls" | "xtls" => Security::Tls {
            sni: Some(sni.unwrap_or_else(|| host.clone())),
            alpn: q(&m, "alpn")
                .map(|a| {
                    a.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            allow_insecure: truthy(q(&m, "allowinsecure")) || truthy(q(&m, "insecureskipverify")),
            fingerprint: q(&m, "fp").map(String::from),
        },
        "reality" => {
            let pbk = q(&m, "pbk")
                .ok_or_else(|| {
                    LinkError::Invalid("trojan/reality: missing publicKey (pbk)".into())
                })?
                .to_string();
            Security::Reality {
                sni: sni.unwrap_or_else(|| host.clone()),
                public_key: pbk,
                short_id: q(&m, "sid").unwrap_or("").to_string(),
                fingerprint: q(&m, "fp").map(String::from),
                spider_x: q(&m, "spx").map(dec),
            }
        }
        other => {
            return Err(LinkError::Invalid(format!(
                "trojan: unknown security “{other}”"
            )))
        }
    };
    base_server(&url, Protocol::Trojan { password }, transport, security)
}

fn parse_hysteria2(link: &str) -> Result<ServerConfig, LinkError> {
    let url = Url::parse(link).map_err(|e| LinkError::Invalid(e.to_string()))?;
    let password = userinfo(&url);
    if password.is_empty() {
        return Err(LinkError::Invalid("hysteria2: missing password".into()));
    }
    let m = query_map(&url);
    let sni = q(&m, "sni").or_else(|| q(&m, "peer")).map(dec);
    let host = url.host_str().unwrap_or("").to_string();
    let obfs = q(&m, "obfs")
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s != "none");
    let obfs_password = q(&m, "obfs-password")
        .or_else(|| q(&m, "obfspassword"))
        .map(String::from);
    let up_mbps = q(&m, "upmbps")
        .or_else(|| q(&m, "up"))
        .and_then(|s| s.parse().ok());
    let down_mbps = q(&m, "downmbps")
        .or_else(|| q(&m, "down"))
        .and_then(|s| s.parse().ok());
    let pin_sha256 = q(&m, "pinsha256").map(String::from);
    let security = Security::Tls {
        sni: Some(sni.unwrap_or(host)),
        alpn: vec!["h3".into()],
        allow_insecure: truthy(q(&m, "insecure")) || truthy(q(&m, "allowinsecure")),
        fingerprint: None,
    };
    base_server(
        &url,
        Protocol::Hysteria2 {
            password,
            obfs,
            obfs_password,
            up_mbps,
            down_mbps,
            pin_sha256,
        },
        Transport::Tcp,
        security,
    )
}

fn parse_ss(link: &str) -> Result<ServerConfig, LinkError> {
    let rest = link
        .strip_prefix("ss://")
        .or_else(|| link.strip_prefix("SS://"))
        .ok_or_else(|| LinkError::Invalid("ss: missing scheme".into()))?;

    // Fragment (display name) and query are outside of the base64 payload.
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (r, dec(f)),
        None => (rest, String::new()),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((r, qs)) => (r, qs),
        None => (rest, ""),
    };
    let rest = rest.trim_end_matches('/');

    let (method, password, hostport) = if let Some((userinfo_raw, hostport)) = rest.rsplit_once('@')
    {
        // SIP002: userinfo is either base64(method:password) or percent-encoded method:password.
        let userinfo_dec = dec(userinfo_raw);
        let decoded = if userinfo_dec.contains(':') {
            userinfo_dec
        } else {
            let bytes = base64_decode_loose(&userinfo_dec)
                .map_err(|e| LinkError::Invalid(format!("ss: userinfo: {e}")))?;
            String::from_utf8(bytes)
                .map_err(|_| LinkError::Invalid("ss: userinfo не UTF-8".into()))?
        };
        let (method, password) = decoded
            .split_once(':')
            .ok_or_else(|| LinkError::Invalid("ss: expected method:password".into()))?;
        (
            method.to_string(),
            password.to_string(),
            hostport.to_string(),
        )
    } else {
        // Legacy: ss://base64(method:password@host:port)
        let bytes = base64_decode_loose(rest)?;
        let decoded =
            String::from_utf8(bytes).map_err(|_| LinkError::Invalid("ss: не UTF-8".into()))?;
        let (creds, hostport) = decoded
            .rsplit_once('@')
            .ok_or_else(|| LinkError::Invalid("ss: missing @ separator".into()))?;
        let (method, password) = creds
            .split_once(':')
            .ok_or_else(|| LinkError::Invalid("ss: expected method:password".into()))?;
        (
            method.to_string(),
            password.to_string(),
            hostport.to_string(),
        )
    };

    let (host, port) = split_host_port(&hostport)
        .ok_or_else(|| LinkError::Invalid("ss: invalid address".into()))?;
    let port = port.ok_or_else(|| LinkError::Invalid("ss: missing port".into()))?;

    let mut plugin = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("plugin") {
                plugin = Some(dec(v));
            }
        }
    }

    let name = if fragment.trim().is_empty() {
        format_host_port(&host, port)
    } else {
        fragment.trim().to_string()
    };

    Ok(ServerConfig {
        name,
        protocol: Protocol::Shadowsocks {
            method,
            password,
            plugin,
        },
        address: host,
        port,
        transport: Transport::Tcp,
        security: Security::None,
        group: None,
        raw_link: None,
    })
}

fn parse_vmess(link: &str) -> Result<ServerConfig, LinkError> {
    let raw = link
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(link)
        .trim();
    let (payload, fragment) = match raw.split_once('#') {
        Some((p, f)) => (p, Some(dec(f))),
        None => (raw, None),
    };
    let bytes = base64_decode_loose(payload)?;
    let json: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| LinkError::Invalid(format!("vmess json: {e}")))?;

    let s = |key: &str| -> Option<String> {
        match json.get(key) {
            Some(serde_json::Value::String(v)) if !v.is_empty() => Some(v.clone()),
            Some(serde_json::Value::Number(n)) => Some(n.to_string()),
            _ => None,
        }
    };
    let add = s("add").ok_or_else(|| LinkError::Invalid("vmess: missing add".into()))?;
    let port: u16 = s("port")
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| LinkError::Invalid("vmess: invalid port".into()))?;
    let uuid = s("id").ok_or_else(|| LinkError::Invalid("vmess: missing id".into()))?;
    let alter_id = s("aid").and_then(|a| a.parse().ok()).unwrap_or(0);
    let cipher = s("scy")
        .or_else(|| s("security"))
        .unwrap_or_else(|| "auto".into());
    let net = s("net")
        .unwrap_or_else(|| "tcp".into())
        .to_ascii_lowercase();
    let host = s("host").unwrap_or_default();
    let path = s("path").unwrap_or_default();
    let transport = match net.as_str() {
        "" | "tcp" | "raw" => {
            if s("type").map(|t| t == "http").unwrap_or(false) {
                Transport::Unsupported {
                    kind: "tcp-http-header".into(),
                }
            } else {
                Transport::Tcp
            }
        }
        "ws" | "websocket" => Transport::Ws {
            path: if path.is_empty() { "/".into() } else { path },
            host: if host.is_empty() { None } else { Some(host) },
        },
        other => Transport::Unsupported {
            kind: other.to_string(),
        },
    };
    let tls_on = s("tls").map(|t| t == "tls").unwrap_or(false);
    let sni = s("sni")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| add.clone());
    let security = if tls_on {
        Security::Tls {
            sni: Some(sni),
            alpn: s("alpn")
                .map(|a| {
                    a.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            allow_insecure: false,
            fingerprint: s("fp"),
        }
    } else {
        Security::None
    };
    let name = fragment
        .filter(|n| !n.trim().is_empty())
        .or_else(|| s("ps").filter(|n| !n.trim().is_empty()))
        .unwrap_or_else(|| format_host_port(&add, port))
        .trim()
        .to_string();
    Ok(ServerConfig {
        name,
        protocol: Protocol::Vmess {
            uuid,
            alter_id,
            cipher,
        },
        address: add,
        port,
        transport,
        security,
        group: None,
        raw_link: None,
    })
}

fn jstr<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn ju16(v: &serde_json::Value, key: &str) -> Option<u16> {
    v.get(key)
        .and_then(|x| {
            x.as_u64()
                .or_else(|| x.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        })
        .and_then(|n| u16::try_from(n).ok())
}

fn jfirst<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    v.get(key)
        .and_then(serde_json::Value::as_array)
        .and_then(|a| a.first())
}

fn xray_stream(
    stream: Option<&serde_json::Value>,
    host: &str,
) -> Result<(Transport, Security), String> {
    let network = stream
        .and_then(|s| jstr(s, "network"))
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let transport = match network.as_str() {
        "" | "tcp" | "raw" => Transport::Tcp,
        "ws" | "websocket" => {
            let ws = stream.and_then(|s| s.get("wsSettings"));
            let path = ws.and_then(|w| jstr(w, "path")).unwrap_or("/").to_string();
            let host_hdr = ws
                .and_then(|w| w.get("headers"))
                .and_then(|h| jstr(h, "Host").or_else(|| jstr(h, "host")))
                .or_else(|| ws.and_then(|w| jstr(w, "host")))
                .map(String::from);
            Transport::Ws {
                path: if path.is_empty() { "/".into() } else { path },
                host: host_hdr,
            }
        }
        other => Transport::Unsupported {
            kind: other.to_string(),
        },
    };
    let sec = stream
        .and_then(|s| jstr(s, "security"))
        .unwrap_or("none")
        .to_ascii_lowercase();
    let security = match sec.as_str() {
        "" | "none" => Security::None,
        "tls" | "xtls" => {
            let ts = stream.and_then(|s| s.get("tlsSettings"));
            let sni = ts
                .and_then(|t| jstr(t, "serverName"))
                .unwrap_or(host)
                .to_string();
            let alpn = ts
                .and_then(|t| t.get("alpn"))
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let allow_insecure = ts
                .and_then(|t| t.get("allowInsecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let fingerprint = ts.and_then(|t| jstr(t, "fingerprint")).map(String::from);
            Security::Tls {
                sni: Some(sni),
                alpn,
                allow_insecure,
                fingerprint,
            }
        }
        "reality" => {
            let rs = stream.and_then(|s| s.get("realitySettings"));
            let pbk = rs
                .and_then(|r| jstr(r, "publicKey"))
                .ok_or("reality: missing publicKey")?
                .to_string();
            let sni = rs
                .and_then(|r| jstr(r, "serverName"))
                .unwrap_or(host)
                .to_string();
            Security::Reality {
                sni,
                public_key: pbk,
                short_id: rs
                    .and_then(|r| jstr(r, "shortId"))
                    .unwrap_or("")
                    .to_string(),
                fingerprint: rs.and_then(|r| jstr(r, "fingerprint")).map(String::from),
                spider_x: rs.and_then(|r| jstr(r, "spiderX")).map(String::from),
            }
        }
        other => return Err(format!("unknown security “{other}”")),
    };
    Ok((transport, security))
}

fn parse_xray_config(cfg: &serde_json::Value) -> Result<ServerConfig, String> {
    let outbounds = cfg
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or("missing outbounds")?;
    let is_proxy_proto = |o: &&serde_json::Value| {
        matches!(
            jstr(o, "protocol")
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
            "vless" | "trojan" | "shadowsocks" | "hysteria" | "hysteria2" | "vmess"
        )
    };
    let ob = outbounds
        .iter()
        .find(|o| {
            jstr(o, "tag")
                .map(|t| t.eq_ignore_ascii_case("proxy"))
                .unwrap_or(false)
                && is_proxy_proto(o)
        })
        .or_else(|| outbounds.iter().find(is_proxy_proto))
        .ok_or("no supported proxy outbound")?;
    let proto = jstr(ob, "protocol").unwrap_or("").to_ascii_lowercase();
    let settings = ob.get("settings").unwrap_or(&serde_json::Value::Null);
    let stream = ob.get("streamSettings");

    let (address, port, transport, security, protocol) = match proto.as_str() {
        "vless" => {
            let vnext = jfirst(settings, "vnext").ok_or("vless: missing vnext")?;
            let addr = jstr(vnext, "address").ok_or("vless: missing address")?;
            let port = ju16(vnext, "port").ok_or("vless: invalid port")?;
            let user = jfirst(vnext, "users").ok_or("vless: missing user")?;
            let uuid = jstr(user, "id").ok_or("vless: missing id")?;
            let flow = jstr(user, "flow").unwrap_or("").to_string();
            let encryption = jstr(user, "encryption").unwrap_or("none").to_string();
            let (transport, security) = xray_stream(stream, addr)?;
            (
                addr.to_string(),
                port,
                transport,
                security,
                Protocol::Vless {
                    uuid: uuid.to_string(),
                    flow,
                    encryption,
                },
            )
        }
        "trojan" => {
            let server = jfirst(settings, "servers").ok_or("trojan: missing servers")?;
            let addr = jstr(server, "address").ok_or("trojan: missing address")?;
            let port = ju16(server, "port").ok_or("trojan: invalid port")?;
            let password = jstr(server, "password").ok_or("trojan: missing password")?;
            let (transport, security) = xray_stream(stream, addr)?;
            (
                addr.to_string(),
                port,
                transport,
                security,
                Protocol::Trojan {
                    password: password.to_string(),
                },
            )
        }
        "shadowsocks" => {
            let server = jfirst(settings, "servers").ok_or("shadowsocks: missing servers")?;
            let addr = jstr(server, "address").ok_or("shadowsocks: missing address")?;
            let port = ju16(server, "port").ok_or("shadowsocks: invalid port")?;
            let method = jstr(server, "method").ok_or("shadowsocks: missing method")?;
            let password = jstr(server, "password").ok_or("shadowsocks: missing password")?;
            let _ = xray_stream(stream, addr)?;
            (
                addr.to_string(),
                port,
                Transport::Tcp,
                Security::None,
                Protocol::Shadowsocks {
                    method: method.to_string(),
                    password: password.to_string(),
                    plugin: None,
                },
            )
        }
        "hysteria" | "hysteria2" => {
            let addr = jstr(settings, "address").ok_or("hysteria: missing address")?;
            let port = ju16(settings, "port").ok_or("hysteria: invalid port")?;
            let hs = stream.and_then(|s| s.get("hysteriaSettings"));
            let version = ju16(settings, "version")
                .or_else(|| hs.and_then(|h| ju16(h, "version")))
                .unwrap_or(2);
            if version != 2 {
                return Err(format!("hysteria v{version} is not supported (only v2)"));
            }
            let auth = hs
                .and_then(|h| jstr(h, "auth"))
                .or_else(|| jstr(settings, "auth"))
                .ok_or("hysteria2: missing auth")?;
            let ts = stream.and_then(|s| s.get("tlsSettings"));
            let sni = ts
                .and_then(|t| jstr(t, "serverName"))
                .unwrap_or(addr)
                .to_string();
            let alpn: Vec<String> = ts
                .and_then(|t| t.get("alpn"))
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .map(String::from)
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| vec!["h3".to_string()]);
            let allow_insecure = ts
                .and_then(|t| t.get("allowInsecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pin = ts
                .and_then(|t| t.get("pinnedPeerCertSha256"))
                .and_then(|v| {
                    v.as_str().map(String::from).or_else(|| {
                        v.as_array()
                            .and_then(|a| a.first())
                            .and_then(|x| x.as_str())
                            .map(String::from)
                    })
                })
                .map(|s| s.replace(':', "").to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            (
                addr.to_string(),
                port,
                Transport::Tcp,
                Security::Tls {
                    sni: Some(sni),
                    alpn,
                    allow_insecure,
                    fingerprint: None,
                },
                Protocol::Hysteria2 {
                    password: auth.to_string(),
                    obfs: None,
                    obfs_password: None,
                    up_mbps: None,
                    down_mbps: None,
                    pin_sha256: pin,
                },
            )
        }
        "vmess" => {
            let vnext = jfirst(settings, "vnext").ok_or("vmess: missing vnext")?;
            let addr = jstr(vnext, "address").ok_or("vmess: missing address")?;
            let port = ju16(vnext, "port").ok_or("vmess: invalid port")?;
            let user = jfirst(vnext, "users").ok_or("vmess: missing user")?;
            let uuid = jstr(user, "id").ok_or("vmess: missing id")?;
            let alter_id = ju16(user, "alterId").unwrap_or(0);
            let cipher = jstr(user, "security").unwrap_or("auto").to_string();
            let (transport, security) = xray_stream(stream, addr)?;
            (
                addr.to_string(),
                port,
                transport,
                security,
                Protocol::Vmess {
                    uuid: uuid.to_string(),
                    alter_id,
                    cipher,
                },
            )
        }
        other => return Err(format!("unsupported protocol “{other}”")),
    };

    let name = jstr(cfg, "remarks")
        .or_else(|| jstr(cfg, "name"))
        .map(String::from)
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| format_host_port(&address, port));

    Ok(ServerConfig {
        name,
        protocol,
        address,
        port,
        transport,
        security,
        group: None,
        raw_link: None,
    })
}

/// Parse a Remnawave/Happ-style Xray JSON subscription (an array of client
/// configs or a single config object) into servers. Returns `None` when the
/// text is not valid JSON at all.
pub fn parse_xray_json_subscription(text: &str) -> Option<(Vec<ServerConfig>, Vec<String>)> {
    let root: serde_json::Value = serde_json::from_str(text).ok()?;
    let configs: Vec<&serde_json::Value> = match &root {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(map) if map.contains_key("outbounds") => vec![&root],
        _ => {
            return Some((
                Vec::new(),
                vec!["JSON subscription has an unknown format".into()],
            ))
        }
    };
    let mut servers = Vec::new();
    let mut errors = Vec::new();
    for (i, cfg) in configs.iter().enumerate() {
        match parse_xray_config(cfg) {
            Ok(s) => servers.push(s),
            Err(e) => {
                let label = jstr(cfg, "remarks").unwrap_or("");
                errors.push(if label.is_empty() {
                    format!("config #{}: {e}", i + 1)
                } else {
                    format!("{label}: {e}")
                });
            }
        }
    }
    if servers.is_empty() && errors.is_empty() {
        errors.push("JSON subscription contains no configs".into());
    }
    Some((servers, errors))
}

/// Parse a plain list of links (one per line).
pub fn parse_links(text: &str) -> (Vec<ServerConfig>, Vec<String>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        match parse_link(line, None) {
            Ok(s) => out.push(s),
            Err(e) => errors.push(format!("{}: {}", short_line(line), e)),
        }
    }
    (out, errors)
}

fn short_line(s: &str) -> String {
    if s.chars().count() > 48 {
        let t: String = s.chars().take(45).collect();
        format!("{t}...")
    } else {
        s.to_string()
    }
}

/// Decode subscription payload (Xray JSON, base64 or plain text) into servers.
pub fn parse_subscription_content(content: &str) -> (Vec<ServerConfig>, Vec<String>) {
    let trimmed = content.trim_start_matches('\u{feff}').trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Some(result) = parse_xray_json_subscription(trimmed) {
            return result;
        }
    }
    if trimmed.contains("://") {
        return parse_links(trimmed);
    }
    match base64_decode_loose(trimmed) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) if text.contains("://") => parse_links(&text),
            _ => (Vec::new(), vec!["subscription contains no links".into()]),
        },
        Err(_) => (Vec::new(), vec!["could not decode subscription".into()]),
    }
}

/// Make server names unique by appending ` 2`, ` 3`, ...
pub fn make_unique_names(servers: &mut [ServerConfig]) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    for s in servers.iter_mut() {
        let base = if s.name.trim().is_empty() {
            s.endpoint()
        } else {
            s.name.trim().to_string()
        };
        let count = seen.entry(base.clone()).or_insert(0);
        *count += 1;
        s.name = if *count == 1 {
            base
        } else {
            format!("{base} {}", *count)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abcDEF123&sid=1a2b&type=tcp&headerType=none#%D0%A1%D0%B5%D1%80%D0%B2%D0%B5%D1%80%20DE";
        let s = parse_link(link, None).unwrap();
        assert_eq!(s.name, "Сервер DE");
        assert_eq!(s.address, "example.com");
        assert_eq!(s.port, 443);
        assert!(
            matches!(&s.protocol, Protocol::Vless { uuid, flow, .. } if uuid == "11111111-2222-3333-4444-555555555555" && flow == "xtls-rprx-vision")
        );
        assert!(
            matches!(&s.security, Security::Reality { sni, public_key, short_id, .. } if sni == "www.microsoft.com" && public_key == "abcDEF123" && short_id == "1a2b")
        );
        // REALITY + xtls-rprx-vision is fully supported by the built-in TLS 1.3 + Vision stack.
        assert!(s.is_supported());

        // REALITY without a flow is supported too.
        let plain_reality = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=reality&sni=www.microsoft.com&pbk=abcDEF123&sid=1a2b#R";
        let s2 = parse_link(plain_reality, None).unwrap();
        assert!(s2.is_supported());

        // Unknown flows are rejected cleanly.
        let bad_flow = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls&flow=xtls-rprx-direct#F";
        let s3 = parse_link(bad_flow, None).unwrap();
        assert!(!s3.is_supported());
        assert!(s3
            .unsupported_reason()
            .unwrap()
            .contains("xtls-rprx-direct"));
    }

    #[test]
    fn parses_vless_ws_tls() {
        let link = "vless://11111111-2222-3333-4444-555555555555@example.org:443?encryption=none&security=tls&sni=cdn.example.org&type=ws&host=cdn.example.org&path=%2Fws%3Fed%3D2048#WS";
        let s = parse_link(link, Some("Sub")).unwrap();
        assert_eq!(s.group.as_deref(), Some("Sub"));
        assert_eq!(s.security.kind(), "tls");
        assert!(
            matches!(&s.transport, Transport::Ws { path, host } if path == "/ws?ed=2048" && host.as_deref() == Some("cdn.example.org"))
        );
    }

    #[test]
    fn parses_trojan() {
        let link =
            "trojan://p%40ssw0rd@t.example.com:8443?security=tls&sni=t.example.com&type=tcp#Trojan";
        let s = parse_link(link, None).unwrap();
        assert_eq!(s.name, "Trojan");
        assert!(matches!(&s.protocol, Protocol::Trojan { password } if password == "p@ssw0rd"));
        assert!(
            matches!(&s.security, Security::Tls { sni: Some(sni), .. } if sni == "t.example.com")
        );
    }

    #[test]
    fn parses_ss_sip002_and_legacy() {
        let link = "ss://YWVzLTI1Ni1nY206c2VjcmV0@1.2.3.4:8388#SS1";
        let s = parse_link(link, None).unwrap();
        assert!(
            matches!(&s.protocol, Protocol::Shadowsocks { method, password, .. } if method == "aes-256-gcm" && password == "secret")
        );
        assert_eq!((s.address.as_str(), s.port), ("1.2.3.4", 8388));

        let legacy = "ss://YWVzLTEyOC1nY206cGFzc0AxLjIuMy40OjgzODg=#SS2";
        let s2 = parse_link(legacy, None).unwrap();
        assert!(
            matches!(&s2.protocol, Protocol::Shadowsocks { method, password, .. } if method == "aes-128-gcm" && password == "pass")
        );
        assert_eq!((s2.address.as_str(), s2.port), ("1.2.3.4", 8388));
        assert_eq!(s2.name, "SS2");

        // Plain (non-base64) userinfo form and IPv6 host.
        let plain = "ss://2022-blake3-aes-128-gcm:abc%3D%3D@[2001:db8::1]:443#V6";
        let s3 = parse_link(plain, None).unwrap();
        assert!(
            matches!(&s3.protocol, Protocol::Shadowsocks { method, password, .. } if method == "2022-blake3-aes-128-gcm" && password == "abc==")
        );
        assert_eq!(s3.address, "2001:db8::1");
    }

    #[test]
    fn parses_vmess() {
        let json = r#"{"v":"2","ps":"VM","add":"v.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"v.example.com","path":"/vm","tls":"tls","sni":"v.example.com"}"#;
        let link = format!("vmess://{}", STANDARD.encode(json));
        let s = parse_link(&link, None).unwrap();
        assert_eq!(s.name, "VM");
        assert_eq!(s.security.kind(), "tls");
        assert!(matches!(&s.transport, Transport::Ws { path, .. } if path == "/vm"));
        assert!(!s.is_supported());
        assert_eq!(s.protocol.kind(), "vmess");
    }

    #[test]
    fn parses_hysteria2() {
        let link = "hy2://s3cret@hy.example.com:443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=xyz&upmbps=50&downmbps=200#HY2";
        let s = parse_link(link, None).unwrap();
        assert_eq!(s.name, "HY2");
        assert!(
            matches!(&s.protocol, Protocol::Hysteria2 { password, obfs, obfs_password, up_mbps, down_mbps, .. } if password == "s3cret" && obfs.as_deref() == Some("salamander") && obfs_password.as_deref() == Some("xyz") && *up_mbps == Some(50) && *down_mbps == Some(200))
        );
        assert!(matches!(
            &s.security,
            Security::Tls {
                allow_insecure: true,
                ..
            }
        ));
        assert!(s.is_supported());
    }

    #[test]
    fn parses_base64_subscription() {
        let links = "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A\ntrojan://pw@b.example:443?sni=b.example#B\n";
        let sub = STANDARD.encode(links);
        let (servers, errors) = parse_subscription_content(&sub);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].name, "A");
        assert_eq!(servers[1].name, "B");
    }

    #[test]
    fn unique_names() {
        let mut v = vec![
            parse_link("vless://u@a.example:443#Same", None).unwrap(),
            parse_link("vless://u@b.example:443#Same", None).unwrap(),
            parse_link("vless://u@c.example:443#Same", None).unwrap(),
        ];
        make_unique_names(&mut v);
        assert_eq!(v[0].name, "Same");
        assert_eq!(v[1].name, "Same 2");
        assert_eq!(v[2].name, "Same 3");
    }

    #[test]
    fn parses_xray_json_subscription() {
        let json = r#"[
          {"remarks":"DE TCP","outbounds":[
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"rub.example.com","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","encryption":"none","flow":"xtls-rprx-vision"}]}]},
             "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"mail.google.com","publicKey":"pubKEY","shortId":"df52","fingerprint":"firefox"}}},
            {"tag":"direct","protocol":"freedom"}]},
          {"remarks":"CH UDP","outbounds":[
            {"tag":"proxy","protocol":"hysteria","settings":{"address":"hy.example.com","port":23443,"version":2},
             "streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"auth":"secret-auth"},"security":"tls","tlsSettings":{"serverName":"disk.example.net","alpn":["h3"],"pinnedPeerCertSha256":"db46d4e59bdc3e52f9ee6a4ea1fb33d9f7129c44bf2779066041c32dbc5411e1"}}},
            {"tag":"direct","protocol":"freedom"}]}
        ]"#;
        let (servers, errors) = parse_subscription_content(json);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(servers.len(), 2);
        let a = &servers[0];
        assert_eq!(a.name, "DE TCP");
        assert_eq!((a.address.as_str(), a.port), ("rub.example.com", 443));
        assert!(matches!(
            &a.protocol,
            Protocol::Vless { uuid, flow, .. }
                if uuid == "11111111-2222-3333-4444-555555555555" && flow == "xtls-rprx-vision"
        ));
        assert!(matches!(
            &a.security,
            Security::Reality { sni, public_key, short_id, .. }
                if sni == "mail.google.com" && public_key == "pubKEY" && short_id == "df52"
        ));
        assert!(a.is_supported());

        let b = &servers[1];
        assert_eq!(b.protocol.kind(), "hysteria2");
        assert!(matches!(
            &b.protocol,
            Protocol::Hysteria2 { password, pin_sha256, .. }
                if password == "secret-auth"
                    && pin_sha256.as_deref()
                        == Some("db46d4e59bdc3e52f9ee6a4ea1fb33d9f7129c44bf2779066041c32dbc5411e1")
        ));
        assert!(matches!(
            &b.security,
            Security::Tls { sni: Some(sni), alpn, allow_insecure: false, .. }
                if sni == "disk.example.net" && alpn == &vec!["h3".to_string()]
        ));
        assert!(b.is_supported());
    }

    #[test]
    fn json_subscription_without_proxy_outbound_reports_error() {
        let json = r#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#;
        let (servers, errors) = parse_subscription_content(json);
        assert!(servers.is_empty());
        assert!(!errors.is_empty());
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(matches!(
            parse_link("tuic://x@h:1", None),
            Err(LinkError::UnsupportedScheme(_))
        ));
    }
}
