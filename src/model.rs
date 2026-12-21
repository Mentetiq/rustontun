//! Core data model: servers, protocols, transports and security layers.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Protocol {
    Vless {
        uuid: String,
        #[serde(default)]
        flow: String,
        #[serde(default = "default_encryption")]
        encryption: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
        #[serde(default)]
        plugin: Option<String>,
    },
    Vmess {
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default = "default_vmess_cipher")]
        cipher: String,
    },
    Hysteria2 {
        password: String,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default)]
        obfs_password: Option<String>,
        #[serde(default)]
        up_mbps: Option<u32>,
        #[serde(default)]
        down_mbps: Option<u32>,
        #[serde(default)]
        pin_sha256: Option<String>,
    },
}

fn default_encryption() -> String {
    "none".to_string()
}
fn default_vmess_cipher() -> String {
    "auto".to_string()
}

impl Protocol {
    pub fn kind(&self) -> &'static str {
        match self {
            Protocol::Vless { .. } => "vless",
            Protocol::Trojan { .. } => "trojan",
            Protocol::Shadowsocks { .. } => "shadowsocks",
            Protocol::Vmess { .. } => "vmess",
            Protocol::Hysteria2 { .. } => "hysteria2",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Protocol::Vless { .. } => "VLESS",
            Protocol::Trojan { .. } => "Trojan",
            Protocol::Shadowsocks { .. } => "Shadowsocks",
            Protocol::Vmess { .. } => "VMess",
            Protocol::Hysteria2 { .. } => "Hysteria2",
        }
    }

    pub fn vision_flow(flow: &str) -> bool {
        flow == "xtls-rprx-vision" || flow == "xtls-rprx-vision-udp443"
    }

    /// Whether the data plane can actually carry traffic with this build.
    pub fn is_supported(&self) -> bool {
        match self {
            Protocol::Vless { flow, .. } => flow.is_empty() || Self::vision_flow(flow),
            Protocol::Trojan { .. } => true,
            Protocol::Shadowsocks { method, plugin, .. } => {
                plugin.as_deref().map(|p| p.is_empty()).unwrap_or(true)
                    && ss_method_supported(method)
            }
            Protocol::Vmess { .. } => false,
            Protocol::Hysteria2 { .. } => true,
        }
    }
}

pub fn ss_method_supported(method: &str) -> bool {
    matches!(
        method,
        "aes-128-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "plain"
            | "none"
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Ws {
        #[serde(default = "default_ws_path")]
        path: String,
        #[serde(default)]
        host: Option<String>,
    },
    /// Anything we can parse but cannot carry yet (grpc, xhttp, h2, kcp...).
    Unsupported {
        kind: String,
    },
}

fn default_ws_path() -> String {
    "/".to_string()
}

impl Transport {
    pub fn kind(&self) -> &str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Ws { .. } => "ws",
            Transport::Unsupported { kind } => kind,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Security {
    None,
    Tls {
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        allow_insecure: bool,
        #[serde(default)]
        fingerprint: Option<String>,
    },
    Reality {
        sni: String,
        public_key: String,
        #[serde(default)]
        short_id: String,
        #[serde(default)]
        fingerprint: Option<String>,
        #[serde(default)]
        spider_x: Option<String>,
    },
}

impl Security {
    pub fn kind(&self) -> &'static str {
        match self {
            Security::None => "none",
            Security::Tls { .. } => "tls",
            Security::Reality { .. } => "reality",
        }
    }

    pub fn sni(&self) -> Option<&str> {
        match self {
            Security::Tls { sni, .. } => sni.as_deref(),
            Security::Reality { sni, .. } => Some(sni),
            Security::None => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerConfig {
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    #[serde(default = "default_transport")]
    pub transport: Transport,
    #[serde(default = "default_security")]
    pub security: Security,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_link: Option<String>,
}

fn default_transport() -> Transport {
    Transport::Tcp
}
fn default_security() -> Security {
    Security::None
}

impl ServerConfig {
    pub fn endpoint(&self) -> String {
        format_host_port(&self.address, self.port)
    }

    pub fn is_supported(&self) -> bool {
        self.unsupported_reason().is_none()
    }

    /// Short reason why this server cannot be used, if any.
    pub fn unsupported_reason(&self) -> Option<String> {
        if let Transport::Unsupported { kind } = &self.transport {
            return Some(format!("transport “{kind}” is not supported yet"));
        }
        match &self.protocol {
            Protocol::Vmess { .. } => Some("VMess is not supported by this core yet".into()),
            Protocol::Vless { flow, .. } if !flow.is_empty() && !Protocol::vision_flow(flow) => {
                Some(format!(
                    "VLESS flow “{flow}” is not supported (only xtls-rprx-vision is available)"
                ))
            }
            Protocol::Shadowsocks { method, plugin, .. } => {
                if plugin.as_deref().map(|p| !p.is_empty()).unwrap_or(false) {
                    Some("Shadowsocks plugins (obfs/v2ray-plugin) are not supported".into())
                } else if !ss_method_supported(method) {
                    Some(format!("Shadowsocks cipher “{method}” is not supported"))
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// Format `host:port`, wrapping IPv6 literals in brackets.
pub fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Split `host:port`, `[v6]:port` or a bare host into (host, optional port).
pub fn split_host_port(s: &str) -> Option<(String, Option<u16>)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) if !p.is_empty() => Some(p.parse().ok()?),
            Some(_) | None => None,
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.contains(':') && !port.is_empty() {
            if let Ok(p) = port.parse::<u16>() {
                return Some((host.to_string(), Some(p)));
            }
        }
    }
    Some((s.trim_matches(['[', ']']).to_string(), None))
}
