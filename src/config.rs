//! Client and server configuration files (TOML).

use crate::route::RouteMode;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn default_listen() -> String {
    "127.0.0.1:1080".to_string()
}
fn default_api() -> String {
    "127.0.0.1:9090".to_string()
}
fn default_timeout() -> u64 {
    10
}
fn default_check_url() -> Option<String> {
    Some("http://api.ipify.org".to_string())
}
fn default_user_agent() -> String {
    // Many Remnawave/Happ-style panels only serve real configs to known
    // clients and require HWID headers; the "Happ/" prefix plus the
    // RustonTun suffix keeps the request compatible and honest.
    "Happ/4.6.1 RustonTun/0.1".to_string()
}
fn default_device_os() -> String {
    "Windows".to_string()
}
fn default_device_ver() -> String {
    "10".to_string()
}
fn default_device_model() -> String {
    "PC".to_string()
}
fn default_probe_target() -> String {
    "cp.cloudflare.com:80".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientConfig {
    /// Mixed SOCKS5 + HTTP proxy listen address.
    pub listen: String,
    /// Dashboard / control API address. Use "off" to disable.
    pub api: String,
    /// Preferred server name. Empty string means "pick automatically".
    pub server: String,
    /// Pick the fastest server when `server` is empty.
    pub auto: bool,
    /// Enable the Windows system proxy together with the tunnel.
    pub system_proxy: bool,
    pub mode: RouteMode,
    /// Subscription URLs or local files (http(s)://, file path, file://).
    pub subscriptions: Vec<String>,
    /// Individual share links.
    pub links: Vec<String>,
    /// Routing rules: "DOMAIN-SUFFIX,example.com,DIRECT", "IP-CIDR,10.0.0.0/8,DIRECT", "MATCH,PROXY".
    pub rules: Vec<String>,
    /// URL used to detect the external IP.
    pub check_url: Option<String>,
    /// Per-connection timeout in seconds.
    pub timeout_secs: u64,
    pub user_agent: String,
    /// Stable device identifier sent as `x-hwid` (needed by HWID-enabled subscriptions).
    pub hwid: String,
    pub device_os: String,
    pub device_ver: String,
    pub device_model: String,
    /// Path used to store the subscription/server cache (defaults to `rustonos-tunnel.cache.json` next to the config).
    pub cache_file: Option<String>,
    /// Destination used to probe server latency through the tunnel.
    pub probe_target: String,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            api: default_api(),
            server: String::new(),
            auto: true,
            system_proxy: false,
            mode: RouteMode::Rule,
            subscriptions: Vec::new(),
            links: Vec::new(),
            rules: Vec::new(),
            check_url: default_check_url(),
            timeout_secs: default_timeout(),
            user_agent: default_user_agent(),
            hwid: String::new(),
            device_os: default_device_os(),
            device_ver: default_device_ver(),
            device_model: default_device_model(),
            cache_file: None,
            probe_target: default_probe_target(),
        }
    }
}

impl ClientConfig {
    pub fn api_enabled(&self) -> bool {
        !self.api.trim().is_empty() && !self.api.eq_ignore_ascii_case("off")
    }

    /// Load config from `path`, or discover a default config file in the current directory.
    pub fn load(path: Option<&Path>) -> anyhow::Result<(Self, Option<PathBuf>)> {
        if let Some(p) = path {
            let text = std::fs::read_to_string(p)
                .map_err(|e| anyhow::anyhow!("не удалось прочитать конфиг {}: {e}", p.display()))?;
            let cfg: ClientConfig = toml::from_str(&text)
                .map_err(|e| anyhow::anyhow!("ошибка в конфиге {}: {e}", p.display()))?;
            return Ok((cfg, Some(p.to_path_buf())));
        }
        for name in ["rustonos-tunnel.toml", "config.toml"] {
            let p = Path::new(name);
            if p.exists() {
                let text = std::fs::read_to_string(p)?;
                let cfg: ClientConfig = toml::from_str(&text)
                    .map_err(|e| anyhow::anyhow!("ошибка в конфиге {}: {e}", p.display()))?;
                return Ok((cfg, Some(p.to_path_buf())));
            }
        }
        Ok((ClientConfig::default(), None))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboundConfig {
    #[serde(default)]
    pub name: Option<String>,
    pub listen: String,
    /// "vless" | "trojan" | "shadowsocks"
    pub protocol: String,
    /// VLESS UUIDs, Trojan passwords or Shadowsocks passwords.
    #[serde(default)]
    pub users: Vec<String>,
    /// Shadowsocks cipher (required for protocol = "shadowsocks").
    #[serde(default)]
    pub method: Option<String>,
    /// "tcp" (default) or "ws".
    #[serde(default)]
    pub transport: Option<String>,
    #[serde(default)]
    pub ws_path: Option<String>,
    /// TLS certificate / key in PEM format. When omitted the inbound is plaintext.
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default)]
    pub alpn: Vec<String>,
}

impl DaemonConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("не удалось прочитать конфиг {}: {e}", path.display()))?;
        let cfg: DaemonConfig = toml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("ошибка в конфиге {}: {e}", path.display()))?;
        Ok(cfg)
    }
}
