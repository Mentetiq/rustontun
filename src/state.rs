//! Shared runtime state: servers, active selection, subscriptions, traffic counters.

use crate::config::ClientConfig;
use crate::fetch::{self, SubscriptionInfo};
use crate::link::{make_unique_names, parse_link};
use crate::model::ServerConfig;
use crate::net::TargetAddr;
use crate::proxy;
use crate::route::{self, Action, RouteMode, Rule};
use crate::stats::Traffic;
use anyhow::{anyhow, bail, Result};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerEntry {
    #[serde(flatten)]
    pub config: ServerConfig,
    #[serde(default)]
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ServerCache {
    #[serde(default)]
    servers: Vec<ServerEntry>,
    #[serde(default)]
    subscriptions: Vec<SubscriptionInfo>,
    #[serde(default)]
    active: Option<String>,
    #[serde(default)]
    auto: Option<bool>,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    links: Vec<String>,
}

pub enum ConnectError {
    Blocked,
    NotConnected(String),
    Failed(anyhow::Error),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Blocked => write!(f, "connection blocked by a routing rule"),
            ConnectError::NotConnected(m) => write!(f, "{m}"),
            ConnectError::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

pub struct AppState {
    pub config: ClientConfig,
    pub config_dir: PathBuf,
    pub cache_path: PathBuf,
    pub backup_path: PathBuf,
    pub rules: RwLock<Vec<Rule>>,
    pub mode: RwLock<RouteMode>,
    /// Split the first TLS ClientHello chunk on direct connections (basic DPI bypass).
    pub fragment_tls: AtomicBool,
    /// Pause between fragmented TLS ClientHello parts, in milliseconds.
    pub fragment_delay_ms: AtomicU64,
    /// Built-in direct routing for private/localhost destinations in Rules mode.
    pub bypass_lan: AtomicBool,
    pub servers: RwLock<Vec<ServerEntry>>,
    /// Subscription sources: config entries first, then runtime-added ones.
    pub sources: RwLock<Vec<String>>,
    /// Manual share links (config entries first, then runtime-added ones).
    pub links: RwLock<Vec<String>>,
    pub active_server: RwLock<Option<String>>,
    pub auto: AtomicBool,
    pub enabled: AtomicBool,
    pub external_ip: RwLock<Option<String>>,
    pub traffic: Arc<Traffic>,
    pub subscriptions: RwLock<Vec<SubscriptionInfo>>,
    pub timeout: Duration,
    pub local_listen: String,
    pub start_time: u64,
    pub last_error: RwLock<Option<String>>,
    pub probe_target: TargetAddr,
    pub system_proxy_active: AtomicBool,
    /// Serialises server-list refreshes.
    pub refresh_lock: tokio::sync::Mutex<()>,
}

/// End-to-end probe with one retry: provider nodes occasionally drop a fresh
/// connection, so a single hiccup should not mark a working server as failed.
async fn probe_with_retry(
    cfg: &ServerConfig,
    target: &TargetAddr,
    timeout: Duration,
) -> Result<u64, String> {
    let attempt = timeout.min(Duration::from_secs(6));
    match proxy::probe(cfg, target, attempt).await {
        Ok(ms) => Ok(ms),
        Err(_) => proxy::probe(cfg, target, attempt)
            .await
            .map_err(|e| format!("{e:#}")),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl AppState {
    pub fn new(config: ClientConfig, config_path: Option<&Path>) -> Result<Arc<Self>> {
        let config_dir = config_path
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let cache_path = match &config.cache_file {
            Some(p) => {
                let p = PathBuf::from(p);
                if p.is_absolute() {
                    p
                } else {
                    config_dir.join(p)
                }
            }
            None => config_dir.join("rustonos-tunnel.cache.json"),
        };
        let backup_path = config_dir.join("system_proxy_backup.json");
        let rules = route::parse_rules(&config.rules).map_err(|e| anyhow!(e))?;
        let probe_target = TargetAddr::parse(&config.probe_target, 80)
            .unwrap_or_else(|| TargetAddr::new("cp.cloudflare.com", 80));

        let state = Arc::new(AppState {
            timeout: Duration::from_secs(config.timeout_secs.max(1)),
            local_listen: config.listen.clone(),
            mode: RwLock::new(config.mode),
            config,
            config_dir,
            cache_path,
            backup_path,
            rules: RwLock::new(rules),
            servers: RwLock::new(Vec::new()),
            sources: RwLock::new(Vec::new()),
            links: RwLock::new(Vec::new()),
            active_server: RwLock::new(None),
            auto: AtomicBool::new(true),
            enabled: AtomicBool::new(false),
            external_ip: RwLock::new(None),
            traffic: Arc::new(Traffic::default()),
            subscriptions: RwLock::new(Vec::new()),
            start_time: unix_now(),
            last_error: RwLock::new(None),
            probe_target,
            system_proxy_active: AtomicBool::new(false),
            fragment_tls: AtomicBool::new(false),
            fragment_delay_ms: AtomicU64::new(crate::inbound::fragment::DEFAULT_DELAY_MS),
            bypass_lan: AtomicBool::new(true),
            refresh_lock: tokio::sync::Mutex::new(()),
        });

        // Load cache (servers, subscriptions, selection).
        let mut sources: Vec<String> = state.config.subscriptions.clone();
        let mut links: Vec<String> = state.config.links.clone();
        if let Ok(bytes) = std::fs::read(&state.cache_path) {
            if let Ok(cache) = serde_json::from_slice::<ServerCache>(&bytes) {
                *state.servers.write().unwrap() = cache.servers;
                *state.subscriptions.write().unwrap() = cache.subscriptions;
                if let Some(active) = cache.active {
                    *state.active_server.write().unwrap() = Some(active);
                }
                if let Some(auto) = cache.auto {
                    state.auto.store(auto, Ordering::Relaxed);
                }
                for s in cache.sources {
                    if !sources.contains(&s) {
                        sources.push(s);
                    }
                }
                for l in cache.links {
                    if !links.contains(&l) {
                        links.push(l);
                    }
                }
            }
        }
        *state.sources.write().unwrap() = sources;
        *state.links.write().unwrap() = links;
        // Initial selection from config.
        if !state.config.server.trim().is_empty() {
            *state.active_server.write().unwrap() = Some(state.config.server.trim().to_string());
            state.auto.store(false, Ordering::Relaxed);
        } else if !state.config.auto {
            state.auto.store(false, Ordering::Relaxed);
        } else {
            state.auto.store(true, Ordering::Relaxed);
        }
        if let Some(err) = state.validate_selection() {
            tracing::warn!("{err}");
        }
        Ok(state)
    }

    pub fn save_cache(&self) {
        let cache = ServerCache {
            servers: self.servers.read().unwrap().clone(),
            subscriptions: self.subscriptions.read().unwrap().clone(),
            active: self.active_server.read().unwrap().clone(),
            auto: Some(self.auto.load(Ordering::Relaxed)),
            sources: self.sources.read().unwrap().clone(),
            links: self.links.read().unwrap().clone(),
        };
        if let Some(parent) = self.cache_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_vec_pretty(&cache) {
            let tmp = self.cache_path.with_extension("json.tmp");
            if std::fs::write(&tmp, &json).is_ok() {
                let _ = std::fs::rename(&tmp, &self.cache_path);
            }
        }
    }

    fn validate_selection(&self) -> Option<String> {
        if self.auto.load(Ordering::Relaxed) {
            return None;
        }
        let active = self.active_server.read().unwrap().clone();
        match active {
            None => Some("no server selected".into()),
            Some(name) => {
                let servers = self.servers.read().unwrap();
                match servers.iter().find(|s| s.config.name == name) {
                    Some(entry) if !entry.config.is_supported() => Some(format!(
                        "server “{name}” is not supported: {}",
                        entry
                            .config
                            .unsupported_reason()
                            .unwrap_or_else(|| "unknown reason".into())
                    )),
                    Some(_) => None,
                    None => Some(format!("server “{name}” not found in the list")),
                }
            }
        }
    }

    pub fn servers_snapshot(&self) -> Vec<ServerEntry> {
        self.servers.read().unwrap().clone()
    }

    pub fn effective_server_name(&self) -> Option<String> {
        if self.auto.load(Ordering::Relaxed) {
            let servers = self.servers.read().unwrap();
            let best = pick_best(&servers)?;
            Some(best.config.name.clone())
        } else {
            self.active_server.read().unwrap().clone()
        }
    }

    /// Server used for new connections.
    pub fn current_server(&self) -> Result<ServerConfig, ConnectError> {
        if !self.enabled.load(Ordering::Relaxed) {
            return Err(ConnectError::NotConnected("tunnel is disabled".into()));
        }
        let servers = self.servers.read().unwrap();
        let chosen: Option<&ServerEntry> = if self.auto.load(Ordering::Relaxed) {
            pick_best(&servers)
        } else {
            let active = self.active_server.read().unwrap();
            match active.as_ref() {
                Some(name) => servers.iter().find(|s| &s.config.name == name),
                None => None,
            }
        };
        match chosen {
            None => Err(ConnectError::NotConnected(
                "no available servers: add a subscription or link".into(),
            )),
            Some(entry) => {
                if !entry.config.is_supported() {
                    return Err(ConnectError::NotConnected(format!(
                        "server “{}” is not supported: {}",
                        entry.config.name,
                        entry
                            .config
                            .unsupported_reason()
                            .unwrap_or_else(|| "unknown reason".into())
                    )));
                }
                Ok(entry.config.clone())
            }
        }
    }

    /// Select an explicit server (Some) or enable automatic best-server mode (None).
    pub fn select(&self, name: Option<String>) {
        match name {
            Some(name) if !name.trim().is_empty() => {
                *self.active_server.write().unwrap() = Some(name.trim().to_string());
                self.auto.store(false, Ordering::Relaxed);
            }
            _ => {
                *self.active_server.write().unwrap() = None;
                self.auto.store(true, Ordering::Relaxed);
            }
        }
        self.save_cache();
    }

    pub fn connect(&self, name: Option<String>) {
        if let Some(n) = name {
            self.select(Some(n));
        }
        self.enabled.store(true, Ordering::Relaxed);
        *self.last_error.write().unwrap() = None;
    }

    pub fn disconnect(&self) {
        self.enabled.store(false, Ordering::Relaxed);
    }

    /// Change the routing mode at runtime (takes effect for new connections).
    pub fn set_mode(&self, mode: RouteMode) {
        *self.mode.write().unwrap() = mode;
    }

    /// Replace the custom routing rules at runtime.
    pub fn set_rules(&self, rules: Vec<Rule>) {
        *self.rules.write().unwrap() = rules;
    }

    pub fn fragment_tls_enabled(&self) -> bool {
        self.fragment_tls.load(Ordering::Relaxed)
    }

    /// Pause between TLS ClientHello fragments, in milliseconds.
    pub fn fragment_delay(&self) -> u64 {
        self.fragment_delay_ms.load(Ordering::Relaxed)
    }

    /// Whether private/localhost destinations bypass the tunnel in Rules mode.
    pub fn bypass_lan_enabled(&self) -> bool {
        self.bypass_lan.load(Ordering::Relaxed)
    }

    /// Route decision + dial for a local proxy request.
    pub async fn open_target(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn crate::net::AsyncStream>, ConnectError> {
        let action = {
            let mode = *self.mode.read().unwrap();
            let rules = self.rules.read().unwrap();
            let bypass_lan = self.bypass_lan_enabled();
            if self.enabled.load(Ordering::Relaxed) {
                route::decide_opts(mode, &rules, target, bypass_lan)
            } else {
                // When the tunnel is off, only DIRECT rules still work.
                match route::decide_opts(mode, &rules, target, bypass_lan) {
                    Action::Direct => Action::Direct,
                    _ => return Err(ConnectError::NotConnected("tunnel is disabled".into())),
                }
            }
        };
        match action {
            Action::Block => Err(ConnectError::Blocked),
            Action::Direct => {
                let tcp = crate::net::connect_direct(target, self.timeout)
                    .await
                    .map_err(|e| {
                        ConnectError::Failed(anyhow!(
                            "direct connection to {}: {e}",
                            target.display()
                        ))
                    })?;
                Ok(Box::new(tcp))
            }
            Action::Proxy => {
                let server = self.current_server()?;
                let stream = proxy::open_stream(&server, target, self.timeout)
                    .await
                    .map_err(ConnectError::Failed)?;
                Ok(stream)
            }
        }
    }

    /// Reload links and subscriptions, update the server list, persist cache.
    pub async fn refresh_servers(self: &Arc<Self>, with_ping: bool) {
        let _guard = self.refresh_lock.lock().await;
        let old_servers = self.servers_snapshot();
        let old_subs = self.subscriptions.read().unwrap().clone();
        let mut servers: Vec<ServerConfig> = Vec::new();

        let links = self.links.read().unwrap().clone();
        for line in &links {
            match parse_link(line, None) {
                Ok(s) => servers.push(s),
                Err(e) => tracing::warn!("link skipped: {e}"),
            }
        }

        let mut infos: Vec<SubscriptionInfo> = Vec::new();
        let sources = self.sources.read().unwrap().clone();
        for source in &sources {
            let (mut fetched, info) =
                fetch::fetch_subscription(source, &self.config, self.timeout * 2).await;
            if fetched.is_empty() && info.error.is_some() {
                // Keep cached servers of a temporarily unreachable subscription.
                let cached: Vec<ServerConfig> = old_servers
                    .iter()
                    .filter(|e| e.config.group.as_deref() == Some(source.as_str()))
                    .map(|e| e.config.clone())
                    .collect();
                fetched = cached;
            }
            for s in &mut fetched {
                s.group = Some(source.clone());
            }
            servers.extend(fetched);
            infos.push(info);
        }

        let mut merged: Vec<ServerEntry> = servers
            .into_iter()
            .map(|config| ServerEntry {
                config,
                latency_ms: None,
                error: None,
            })
            .collect();
        {
            let mut configs: Vec<ServerConfig> = merged.iter().map(|e| e.config.clone()).collect();
            make_unique_names(&mut configs);
            for (entry, cfg) in merged.iter_mut().zip(configs) {
                entry.config = cfg;
            }
        }
        // Preserve latencies/errors for unchanged servers (matched by raw link and name).
        let old_latency: HashMap<String, (Option<u64>, Option<String>)> = old_servers
            .iter()
            .map(|e| {
                (
                    format!(
                        "{}|{}",
                        e.config.name,
                        e.config.raw_link.clone().unwrap_or_default()
                    ),
                    (e.latency_ms, e.error.clone()),
                )
            })
            .collect();
        for entry in &mut merged {
            let key = format!(
                "{}|{}",
                entry.config.name,
                entry.config.raw_link.clone().unwrap_or_default()
            );
            if let Some((lat, err)) = old_latency.get(&key) {
                entry.latency_ms = *lat;
                entry.error = err.clone();
            }
        }

        *self.servers.write().unwrap() = merged;
        *self.subscriptions.write().unwrap() = infos;
        let _ = old_subs;

        // Fix selection if the active server disappeared.
        if !self.auto.load(Ordering::Relaxed) {
            let active = self.active_server.read().unwrap().clone();
            let exists = active
                .as_ref()
                .map(|n| {
                    self.servers
                        .read()
                        .unwrap()
                        .iter()
                        .any(|s| &s.config.name == n)
                })
                .unwrap_or(false);
            if !exists {
                *self.active_server.write().unwrap() = None;
                self.auto.store(true, Ordering::Relaxed);
            }
        }
        self.save_cache();
        if with_ping {
            self.ping_servers().await;
        }
    }

    /// Probe all supported servers through the tunnel and store latencies.
    pub async fn ping_servers(self: &Arc<Self>) {
        let entries: Vec<(usize, ServerConfig)> = self
            .servers
            .read()
            .unwrap()
            .iter()
            .enumerate()
            .filter(|(_, e)| e.config.is_supported())
            .map(|(i, e)| (i, e.config.clone()))
            .collect();
        let probe_target = self.probe_target.clone();
        let timeout = self.timeout;
        let results: Vec<(usize, Result<u64, String>)> =
            stream::iter(entries.into_iter().map(|(i, cfg)| {
                let target = probe_target.clone();
                async move {
                    let res = probe_with_retry(&cfg, &target, timeout).await;
                    (i, res)
                }
            }))
            .buffer_unordered(16)
            .collect()
            .await;
        {
            let mut servers = self.servers.write().unwrap();
            for (idx, res) in results {
                if let Some(entry) = servers.get_mut(idx) {
                    match res {
                        Ok(ms) => {
                            entry.latency_ms = Some(ms);
                            entry.error = None;
                        }
                        Err(e) => {
                            entry.latency_ms = None;
                            entry.error = Some(e);
                        }
                    }
                }
            }
        }
        self.save_cache();
    }

    /// Probe a single server by name and store its latency/error.
    pub async fn ping_one(&self, name: &str) {
        let (idx, cfg) = {
            let servers = self.servers.read().unwrap();
            match servers
                .iter()
                .enumerate()
                .find(|(_, e)| e.config.name == name)
                .map(|(i, e)| (i, e.config.clone()))
            {
                Some(v) => v,
                None => return,
            }
        };
        if !cfg.is_supported() {
            return;
        }
        let res = probe_with_retry(&cfg, &self.probe_target, self.timeout).await;
        {
            let mut servers = self.servers.write().unwrap();
            if let Some(entry) = servers.get_mut(idx) {
                if entry.config.name == name {
                    match res {
                        Ok(ms) => {
                            entry.latency_ms = Some(ms);
                            entry.error = None;
                        }
                        Err(e) => {
                            entry.latency_ms = None;
                            entry.error = Some(e);
                        }
                    }
                }
            }
        }
        self.save_cache();
    }

    /// Recompute external IP through the currently selected server.
    pub async fn update_external_ip(self: &Arc<Self>) -> Result<String> {
        let server = match self.current_server() {
            Ok(s) => s,
            Err(ConnectError::NotConnected(m)) => bail!(m),
            Err(e) => bail!(e.to_string()),
        };
        let url = self
            .config
            .check_url
            .clone()
            .unwrap_or_else(|| "http://api.ipify.org".to_string());
        match fetch::check_external_ip(&server, &url, self.timeout).await {
            Ok(ip) => {
                *self.external_ip.write().unwrap() = Some(ip.clone());
                Ok(ip)
            }
            Err(e) => {
                let msg = format!("{e:#}");
                bail!(msg)
            }
        }
    }

    /// Add a subscription source at runtime. Returns false if it was already present.
    pub fn add_subscription(&self, source: &str) -> bool {
        let source = source.trim().to_string();
        if source.is_empty() {
            return false;
        }
        {
            let mut sources = self.sources.write().unwrap();
            if sources.iter().any(|s| s == &source) {
                return false;
            }
            sources.push(source);
        }
        self.save_cache();
        true
    }

    /// Add a manual share link at runtime. Returns false if it was already present.
    pub fn add_link(&self, link: &str) -> bool {
        let link = link.trim().to_string();
        if link.is_empty() {
            return false;
        }
        {
            let mut links = self.links.write().unwrap();
            if links.iter().any(|l| l == &link) {
                return false;
            }
            links.push(link);
        }
        self.save_cache();
        true
    }

    pub fn remove_link(&self, link: &str) -> bool {
        let removed = {
            let mut links = self.links.write().unwrap();
            let before = links.len();
            links.retain(|l| l != link);
            links.len() != before
        };
        if removed {
            self.save_cache();
        }
        removed
    }

    /// Forget the cached external IP (e.g. after switching the server).
    pub fn clear_external_ip(&self) {
        *self.external_ip.write().unwrap() = None;
    }

    pub fn remove_subscription(&self, source: &str) -> bool {
        let removed = {
            let mut sources = self.sources.write().unwrap();
            let before = sources.len();
            sources.retain(|s| s != source);
            sources.len() != before
        };
        if removed {
            self.save_cache();
        }
        removed
    }
}

fn pick_best(servers: &[ServerEntry]) -> Option<&ServerEntry> {
    servers
        .iter()
        .filter(|e| e.config.is_supported())
        .min_by_key(|e| e.latency_ms.unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::parse_link;

    fn entry(link: &str, latency: Option<u64>) -> ServerEntry {
        ServerEntry {
            config: parse_link(link, None).unwrap(),
            latency_ms: latency,
            error: None,
        }
    }

    #[test]
    fn links_are_added_removed_and_persisted() {
        let dir = std::env::temp_dir().join(format!("rustic-link-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("cache.json");
        let cfg = ClientConfig {
            api: "off".into(),
            cache_file: Some(cache.to_string_lossy().to_string()),
            ..Default::default()
        };
        let state = AppState::new(cfg.clone(), Some(&dir.join("config.toml"))).unwrap();
        let link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&security=tls#A";
        assert!(state.add_link(link));
        assert!(!state.add_link(link));
        assert_eq!(state.links.read().unwrap().as_slice(), &[link.to_string()]);

        // A fresh state restores runtime-added links from the cache.
        let state2 = AppState::new(cfg, Some(&dir.join("config.toml"))).unwrap();
        assert_eq!(state2.links.read().unwrap().as_slice(), &[link.to_string()]);
        assert!(state2.remove_link(link));
        assert!(!state2.remove_link(link));
        let state3 = AppState::new(
            ClientConfig {
                api: "off".into(),
                cache_file: Some(cache.to_string_lossy().to_string()),
                ..Default::default()
            },
            Some(&dir.join("config.toml")),
        )
        .unwrap();
        assert!(state3.links.read().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pick_best_skips_unsupported_and_prefers_low_latency() {
        let servers = vec![
            entry("vless://u@a.example:443?security=tls#A", Some(300)),
            entry("vmess://eyJ2IjogIjIiLCAicHMiOiAiQiIsICJhZGQiOiAiYi5leGFtcGxlIiwgInBvcnQiOiAiNDQzIiwgImlkIjogInUifQ==#B", Some(1)),
            entry("vless://u@c.example:443?security=tls#C", Some(50)),
            entry("vless://u@d.example:443?security=tls#D", None),
        ];
        let best = pick_best(&servers).unwrap();
        assert_eq!(best.config.name, "C");
    }
}
