//! Rust backend for the HTML/WebView GUI: owns state, async tasks and IPC commands.
//!
//! User-visible text is never formatted here: logs, errors and snapshot details
//! are emitted as translation keys with parameters, and the UI renders them in
//! the selected language (English by default).

use crate::flags;
use rustonos_tunnel::autostart;
use rustonos_tunnel::config::ClientConfig;
use rustonos_tunnel::fsutil;
use rustonos_tunnel::inbound;
use rustonos_tunnel::link::{parse_link, LinkError};
use rustonos_tunnel::model::{Protocol, Security, ServerConfig};
use rustonos_tunnel::route::{self, RouteMode, Rule};
use rustonos_tunnel::state::{AppState, ServerEntry};
use rustonos_tunnel::system_proxy as sysproxy;
use rustonos_tunnel::tls;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tao::event_loop::EventLoopProxy;

pub enum UserEvent {
    Tick,
    Push,
    Js(String),
}

#[derive(Clone, Copy)]
enum LogLevel {
    Info,
    Ok,
    Warn,
    Error,
}

impl LogLevel {
    fn as_str(self) -> &'static str {
        match self {
            LogLevel::Info => "info",
            LogLevel::Ok => "ok",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
        }
    }
}

struct LogEntry {
    level: LogLevel,
    key: &'static str,
    params: Value,
}

type Logs = Arc<Mutex<VecDeque<LogEntry>>>;

fn push_log(logs: &Logs, level: LogLevel, key: &'static str, params: Value) {
    let mut guard = logs.lock().unwrap();
    if guard.len() >= 120 {
        guard.pop_front();
    }
    guard.push_back(LogEntry { level, key, params });
}

/// A translatable message: the UI formats it with the dictionary entry `key`.
#[derive(Clone, Serialize)]
struct UiMessage {
    key: &'static str,
    params: Value,
}

impl UiMessage {
    fn new(key: &'static str, params: Value) -> Self {
        Self { key, params }
    }
}

#[derive(Clone, Default)]
struct Busy {
    connecting: Arc<AtomicBool>,
    disconnecting: Arc<AtomicBool>,
    refreshing: Arc<AtomicBool>,
    pinging: Arc<AtomicBool>,
    adding: Arc<AtomicBool>,
    checking_ip: Arc<AtomicBool>,
    pinging_one: Arc<Mutex<HashSet<String>>>,
}

fn default_true() -> bool {
    true
}

fn default_language() -> String {
    "en".to_string()
}

const LANGUAGES: &[&str] = &[
    "en", "ru", "uk", "de", "fr", "es", "pt", "it", "pl", "tr", "ar", "fa", "hi", "zh", "ja", "ko",
    "vi", "id",
];

fn supported_language(code: &str) -> bool {
    LANGUAGES.contains(&code)
}

fn default_route_mode() -> String {
    "rule".to_string()
}

fn default_local_port() -> u16 {
    1080
}

fn default_sidebar_side() -> String {
    "auto".to_string()
}

fn normalize_sidebar_side(side: &str) -> &'static str {
    match side.trim().to_ascii_lowercase().as_str() {
        "left" => "left",
        "right" => "right",
        _ => "auto",
    }
}

fn default_ping_interval() -> u16 {
    60
}

fn normalize_ping_interval(secs: u16) -> u16 {
    match secs {
        30 | 60 | 120 | 300 => secs,
        _ => default_ping_interval(),
    }
}

fn normalize_refresh_min(min: u16) -> u16 {
    match min {
        60 | 180 | 360 | 720 | 1440 => min,
        _ => 0,
    }
}

fn default_fragment_delay() -> u16 {
    rustonos_tunnel::inbound::fragment::DEFAULT_DELAY_MS as u16
}

fn normalize_fragment_delay(ms: u16) -> u16 {
    if (1..=250).contains(&ms) {
        ms
    } else {
        default_fragment_delay()
    }
}

fn normalize_route_mode(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "global" => "global",
        "direct" => "direct",
        _ => "rule",
    }
}

fn parse_route_mode(mode: &str) -> RouteMode {
    match normalize_route_mode(mode) {
        "global" => RouteMode::Global,
        "direct" => RouteMode::Direct,
        _ => RouteMode::Rule,
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Prefs {
    #[serde(default = "default_true")]
    system_proxy: bool,
    #[serde(default = "default_language")]
    language: String,
    #[serde(default)]
    auto_connect: bool,
    #[serde(default = "default_true")]
    auto_ping: bool,
    #[serde(default = "default_route_mode")]
    route_mode: String,
    #[serde(default)]
    custom_rules: Vec<String>,
    #[serde(default = "default_local_port")]
    local_port: u16,
    #[serde(default)]
    bypass_extra: String,
    #[serde(default)]
    fragment_tls: bool,
    #[serde(default)]
    fragment_delay_ms: u16,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default = "default_ping_interval")]
    ping_interval_secs: u16,
    #[serde(default)]
    sub_refresh_min: u16,
    #[serde(default = "default_true")]
    bypass_lan: bool,
    #[serde(default)]
    autostart: bool,
    #[serde(default = "default_sidebar_side")]
    sidebar_side: String,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            system_proxy: true,
            language: default_language(),
            auto_connect: false,
            auto_ping: true,
            route_mode: default_route_mode(),
            custom_rules: Vec::new(),
            local_port: default_local_port(),
            bypass_extra: String::new(),
            fragment_tls: false,
            fragment_delay_ms: default_fragment_delay(),
            allow_lan: false,
            ping_interval_secs: default_ping_interval(),
            sub_refresh_min: 0,
            bypass_lan: true,
            autostart: false,
            sidebar_side: default_sidebar_side(),
        }
    }
}

fn app_data_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return PathBuf::from(appdata).join("RustonTun");
            }
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("RustonTun");
        }
    } else {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(xdg).join("RustonTun");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home).join(".config").join("RustonTun");
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("RustonTunData");
        }
    }
    PathBuf::from("RustonTunData")
}

pub fn data_dir() -> PathBuf {
    app_data_dir()
}

/// Directory for the embedded WebView profile (WebView2 on Windows,
/// WKWebView data on macOS, WebKitGTK on Linux).
pub fn webview_data_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("RustonTun").join("WebView2");
            }
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home)
                .join("Library")
                .join("Caches")
                .join("RustonTun")
                .join("WebView");
        }
    } else {
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(xdg).join("RustonTun").join("WebView");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            return PathBuf::from(home)
                .join(".cache")
                .join("RustonTun")
                .join("WebView");
        }
    }
    app_data_dir().join("WebView")
}

fn pick_port(preferred: u16, bind_all: bool) -> u16 {
    let start = if preferred >= 1024 { preferred } else { 1080 };
    let host = if bind_all { "0.0.0.0" } else { "127.0.0.1" };
    for offset in 0..=15u32 {
        let port = start as u32 + offset;
        if port > u16::MAX as u32 {
            break;
        }
        let port = port as u16;
        if std::net::TcpListener::bind((host, port)).is_ok() {
            return port;
        }
    }
    start
}

/// Stable per-install HWID (sent to HWID-aware subscription panels).
fn load_or_create_device_id(dir: &std::path::Path) -> String {
    let path = dir.join("device_id");
    fsutil::restrict_permissions(&path);
    if let Ok(text) = std::fs::read_to_string(&path) {
        let id = text.trim();
        let valid = (10..=64).contains(&id.len())
            && id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '=' || c == '-');
        if valid {
            return id.to_string();
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let _ = fsutil::write_private(&path, id.as_bytes());
    id
}

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

fn is_share_link(s: &str) -> bool {
    match s.split_once("://") {
        Some((scheme, _)) => !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "file"
        ),
        None => false,
    }
}

fn protocol_label(c: &ServerConfig) -> String {
    match &c.protocol {
        Protocol::Vless { flow, .. } if !flow.is_empty() => "VLESS Vision".to_string(),
        p => p.display_name().to_string(),
    }
}

fn security_kind(s: &Security) -> &'static str {
    match s {
        Security::None => "none",
        Security::Tls { .. } => "tls",
        Security::Reality { .. } => "reality",
    }
}

/// Security value for log lines: either a literal ("TLS", "REALITY") or a
/// nested translation reference resolved by the UI (`{"t": "sec.none"}`).
fn security_log_param(s: &Security) -> Value {
    match s {
        Security::None => json!({ "t": "sec.none" }),
        Security::Tls { .. } => json!("TLS"),
        Security::Reality { .. } => json!("REALITY"),
    }
}

fn protocol_short(kind: &str) -> &'static str {
    match kind {
        "vless" => "VL",
        "trojan" => "TR",
        "shadowsocks" => "SS",
        "hysteria2" => "H2",
        "vmess" => "VM",
        _ => "??",
    }
}

fn latency_class_of(entry: &ServerEntry) -> &'static str {
    if !entry.config.is_supported() {
        return "none";
    }
    match (entry.latency_ms, entry.error.as_deref()) {
        (Some(ms), _) => {
            if ms < 120 {
                "good"
            } else if ms < 400 {
                "mid"
            } else {
                "bad"
            }
        }
        (None, Some(_)) => "bad",
        (None, None) => "none",
    }
}

fn sub_title(info: &SubscriptionInfoView<'_>) -> String {
    if let Some(t) = info.title.map(str::trim).filter(|t| !t.is_empty()) {
        return t.to_string();
    }
    source_fallback_title(info.source)
}

/// Minimal view over `rustonos_tunnel::fetch::SubscriptionInfo` used by helpers.
struct SubscriptionInfoView<'a> {
    source: &'a str,
    title: Option<&'a str>,
}

fn source_fallback_title(source: &str) -> String {
    if source.starts_with("http://") || source.starts_with("https://") {
        if let Ok(u) = url::Url::parse(source) {
            if let Some(host) = u.host_str() {
                if let Some(last) = u
                    .path_segments()
                    .and_then(|mut it| it.next_back())
                    .filter(|s| !s.is_empty() && s.len() <= 20)
                {
                    return format!("{host}/{last}");
                }
                return host.to_string();
            }
        }
    }
    std::path::Path::new(source)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| truncate_chars(source, 38))
}

struct LinkDescription {
    name: Option<String>,
    valid: bool,
    error: Option<String>,
    protocol: Option<String>,
    security: Option<&'static str>,
    endpoint: Option<String>,
    reason: Option<String>,
}

fn link_error_detail(e: LinkError) -> String {
    match e {
        LinkError::Invalid(detail) => detail,
        other => other.to_string(),
    }
}

fn describe_link(link: &str) -> LinkDescription {
    match parse_link(link, None) {
        Ok(srv) => LinkDescription {
            name: Some(flags::clean_name(&srv.name)),
            valid: true,
            error: None,
            protocol: Some(protocol_label(&srv)),
            security: Some(security_kind(&srv.security)),
            endpoint: Some(srv.endpoint()),
            reason: srv.unsupported_reason(),
        },
        Err(e) => LinkDescription {
            name: None,
            valid: false,
            error: Some(link_error_detail(e)),
            protocol: None,
            security: None,
            endpoint: None,
            reason: None,
        },
    }
}

async fn log_subs_summary(state: &AppState, logs: &Logs) {
    let servers = state.servers_snapshot();
    let subs = state.subscriptions.read().unwrap().clone();
    let supported = servers.iter().filter(|e| e.config.is_supported()).count();
    push_log(
        logs,
        LogLevel::Ok,
        "log.subs_summary",
        json!({ "n": servers.len(), "supported": supported }),
    );
    for sub in subs.iter().take(6) {
        let title = sub_title(&SubscriptionInfoView {
            source: &sub.source,
            title: sub.title.as_deref(),
        });
        if let Some(err) = &sub.error {
            push_log(
                logs,
                LogLevel::Error,
                "log.sub_error",
                json!({ "title": title, "error": truncate_chars(err, 110) }),
            );
        }
        for err in sub.errors.iter().take(1) {
            push_log(
                logs,
                LogLevel::Warn,
                "log.sub_warn",
                json!({ "title": title, "error": truncate_chars(err, 110) }),
            );
        }
    }
}

async fn log_ping_summary(state: &AppState, logs: &Logs) {
    let servers = state.servers_snapshot();
    let supported: Vec<&ServerEntry> = servers.iter().filter(|e| e.config.is_supported()).collect();
    if supported.is_empty() {
        return;
    }
    let ok: Vec<&&ServerEntry> = supported
        .iter()
        .filter(|e| e.latency_ms.is_some())
        .collect();
    if let Some(best) = ok.iter().min_by_key(|e| e.latency_ms.unwrap_or(u64::MAX)) {
        push_log(
            logs,
            LogLevel::Ok,
            "log.ping_summary",
            json!({
                "ok": ok.len(),
                "total": supported.len(),
                "name": flags::clean_name(&best.config.name),
                "ms": best.latency_ms.unwrap_or(0),
            }),
        );
    } else {
        push_log(
            logs,
            LogLevel::Warn,
            "log.ping_none",
            json!({ "total": supported.len() }),
        );
    }
}

async fn refresh_and_ping(
    state: Arc<AppState>,
    logs: Logs,
    busy: Busy,
    ping_after: bool,
    label_key: &'static str,
    from_add: bool,
) {
    push_log(&logs, LogLevel::Info, label_key, json!({}));
    state.refresh_servers(false).await;
    log_subs_summary(&state, &logs).await;
    busy.refreshing.store(false, Ordering::SeqCst);
    if ping_after {
        busy.pinging.store(true, Ordering::SeqCst);
        push_log(&logs, LogLevel::Info, "log.ping_start", json!({}));
        state.ping_servers().await;
        log_ping_summary(&state, &logs).await;
        busy.pinging.store(false, Ordering::SeqCst);
    }
    if from_add {
        busy.adding.store(false, Ordering::SeqCst);
    }
}

pub struct Backend {
    rt: tokio::runtime::Runtime,
    state: Arc<AppState>,
    busy: Busy,
    logs: Logs,
    ui_error: Arc<Mutex<Option<UiMessage>>>,
    prefs: Mutex<Prefs>,
    prefs_path: PathBuf,
    backup_path: PathBuf,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    proxy: EventLoopProxy<UserEvent>,
    connected_at: Mutex<Option<Instant>>,
    was_connected: AtomicBool,
}

impl Backend {
    pub fn new(proxy: EventLoopProxy<UserEvent>) -> Arc<Self> {
        tls::install_crypto_provider();

        let dir = app_data_dir();
        let _ = std::fs::create_dir_all(&dir);
        fsutil::restrict_dir_permissions(&dir);
        let backup_path = dir.join("system_proxy_backup.json");
        let logs: Logs = Arc::new(Mutex::new(VecDeque::new()));
        let ui_error: Arc<Mutex<Option<UiMessage>>> = Arc::new(Mutex::new(None));

        if backup_path.exists() {
            match sysproxy::disable(&backup_path) {
                Ok(()) => push_log(&logs, LogLevel::Info, "log.proxy_restored", json!({})),
                Err(e) => push_log(
                    &logs,
                    LogLevel::Error,
                    "log.proxy_restore_failed",
                    json!({ "error": format!("{e}") }),
                ),
            }
        }

        let prefs_path = dir.join("prefs.json");
        fsutil::restrict_permissions(&prefs_path);
        let mut prefs: Prefs = std::fs::read(&prefs_path)
            .ok()
            .and_then(|b| {
                let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&b);
                serde_json::from_slice(b).ok()
            })
            .unwrap_or_default();
        if !supported_language(&prefs.language) {
            prefs.language = default_language();
        }
        prefs.route_mode = normalize_route_mode(&prefs.route_mode).to_string();
        if !(1024..=65535).contains(&prefs.local_port) {
            prefs.local_port = default_local_port();
        }
        prefs.custom_rules = prefs
            .custom_rules
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty() && Rule::parse(r).is_ok())
            .take(200)
            .collect();
        prefs.bypass_extra = prefs.bypass_extra.trim().chars().take(1024).collect();
        prefs.sidebar_side = normalize_sidebar_side(&prefs.sidebar_side).to_string();
        prefs.fragment_delay_ms = normalize_fragment_delay(prefs.fragment_delay_ms);
        prefs.ping_interval_secs = normalize_ping_interval(prefs.ping_interval_secs);
        prefs.sub_refresh_min = normalize_refresh_min(prefs.sub_refresh_min);

        let device_id = load_or_create_device_id(&dir);
        let port = pick_port(prefs.local_port, prefs.allow_lan);
        let listen_host = if prefs.allow_lan {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let listen = format!("{listen_host}:{port}");
        let route_mode = parse_route_mode(&prefs.route_mode);
        let cfg = ClientConfig {
            listen: listen.clone(),
            api: "off".to_string(),
            auto: true,
            mode: route_mode,
            rules: prefs.custom_rules.clone(),
            timeout_secs: 10,
            hwid: device_id,
            cache_file: Some(dir.join("cache.json").to_string_lossy().to_string()),
            ..Default::default()
        };
        let seed_config = dir.join("config.toml");
        let state =
            AppState::new(cfg, Some(&seed_config)).expect("failed to initialize application state");
        state
            .fragment_tls
            .store(prefs.fragment_tls, Ordering::SeqCst);
        state
            .fragment_delay_ms
            .store(u64::from(prefs.fragment_delay_ms), Ordering::SeqCst);
        state.bypass_lan.store(prefs.bypass_lan, Ordering::SeqCst);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("failed to create the Tokio runtime");

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        push_log(
            &logs,
            LogLevel::Info,
            "log.local_proxy",
            json!({ "listen": listen }),
        );

        {
            let st = state.clone();
            let lg = logs.clone();
            let err = ui_error.clone();
            rt.spawn(async move {
                if let Err(e) = inbound::run_mixed(st, shutdown_rx).await {
                    let params = json!({ "error": format!("{e}") });
                    push_log(&lg, LogLevel::Error, "err.local_proxy", params.clone());
                    *err.lock().unwrap() = Some(UiMessage::new("err.local_proxy", params));
                }
            });
        }

        let app = Arc::new(Self {
            rt,
            state,
            busy: Busy::default(),
            logs,
            ui_error,
            prefs: Mutex::new(prefs),
            prefs_path,
            backup_path,
            shutdown_tx,
            proxy,
            connected_at: Mutex::new(None),
            was_connected: AtomicBool::new(false),
        });
        app.bootstrap();
        app
    }

    fn bootstrap(self: &Arc<Self>) {
        let has_subs = !self.state.sources.read().unwrap().is_empty();
        let has_links = !self.state.links.read().unwrap().is_empty();
        let has_servers = !self.state.servers_snapshot().is_empty();
        if has_subs || has_links || has_servers {
            self.spawn_refresh(true, "log.refresh_subs", true, false);
        } else {
            push_log(&self.logs, LogLevel::Info, "log.get_started", json!({}));
        }
        if self.pref_auto_connect() {
            self.spawn_auto_connect();
        }
        self.spawn_auto_ping();
        self.spawn_auto_refresh();
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if self.state.system_proxy_active.swap(false, Ordering::SeqCst) || self.backup_path.exists()
        {
            let _ = sysproxy::disable(&self.backup_path);
        }
        self.state.save_cache();
    }

    fn notify(&self) {
        let _ = self.proxy.send_event(UserEvent::Push);
    }

    fn eval_js(&self, script: String) {
        let _ = self.proxy.send_event(UserEvent::Js(script));
    }

    fn save_prefs(&self) {
        let prefs = self.prefs.lock().unwrap().clone();
        if let Ok(json) = serde_json::to_vec_pretty(&prefs) {
            let _ = fsutil::write_private_atomic(&self.prefs_path, &json);
        }
    }

    fn system_proxy_pref(&self) -> bool {
        self.prefs.lock().unwrap().system_proxy
    }

    fn pref_auto_connect(&self) -> bool {
        self.prefs.lock().unwrap().auto_connect
    }

    fn pref_auto_ping(&self) -> bool {
        self.prefs.lock().unwrap().auto_ping
    }

    fn pref_ping_interval(&self) -> u16 {
        self.prefs.lock().unwrap().ping_interval_secs
    }

    fn pref_sub_refresh_min(&self) -> u16 {
        self.prefs.lock().unwrap().sub_refresh_min
    }

    /// Extra WinINET bypass entries from prefs, normalized to `;` separators.
    fn bypass_extra_value(&self) -> Option<String> {
        let raw = self.prefs.lock().unwrap().bypass_extra.trim().to_string();
        if raw.is_empty() {
            return None;
        }
        let joined = raw
            .split([',', ';', '\n', '\r', ' ', '\t'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(";");
        if joined.is_empty() {
            None
        } else {
            Some(joined)
        }
    }

    fn reply_pref(&self, cmd: &str, ok: bool, error: Option<(&'static str, Value)>) {
        let (error_key, error_params) = match error {
            Some((k, p)) => (json!(k), p),
            None => (Value::Null, Value::Null),
        };
        let payload = json!({
            "cmd": cmd,
            "ok": ok,
            "error_key": error_key,
            "error_params": error_params,
        })
        .to_string();
        self.eval_js(format!(
            "window.__prefResult && window.__prefResult({payload})"
        ));
    }

    fn apply_custom_rules(&self) {
        let parsed = {
            let p = self.prefs.lock().unwrap();
            route::parse_rules(&p.custom_rules).unwrap_or_default()
        };
        self.state.set_rules(parsed);
    }

    fn add_rule(&self, rule: &str) {
        if rule.is_empty() {
            self.reply_pref(
                "add_rule",
                false,
                Some(("err.invalid_rule", json!({ "detail": "empty rule" }))),
            );
            return;
        }
        if let Err(detail) = Rule::parse(rule) {
            self.reply_pref(
                "add_rule",
                false,
                Some(("err.invalid_rule", json!({ "detail": detail }))),
            );
            return;
        }
        {
            let mut p = self.prefs.lock().unwrap();
            if !p.custom_rules.iter().any(|r| r.trim() == rule) {
                // New rules go first: the list is evaluated top-down and a
                // catch-all like `MATCH,PROXY` would otherwise hide them.
                p.custom_rules.insert(0, rule.to_string());
                p.custom_rules.truncate(200);
            }
        }
        self.apply_custom_rules();
        self.save_prefs();
        self.reply_pref("add_rule", true, None);
        self.notify();
    }

    fn remove_rule(&self, index: usize) {
        {
            let mut p = self.prefs.lock().unwrap();
            if index < p.custom_rules.len() {
                p.custom_rules.remove(index);
            } else {
                return;
            }
        }
        self.apply_custom_rules();
        self.save_prefs();
        self.notify();
    }

    fn reset_settings(self: &Arc<Self>) {
        let had_autostart = self.prefs.lock().unwrap().autostart;
        {
            let mut p = self.prefs.lock().unwrap();
            let lang = p.language.clone();
            *p = Prefs {
                language: lang,
                ..Prefs::default()
            };
        }
        self.save_prefs();
        self.state.set_mode(RouteMode::Rule);
        self.state.set_rules(Vec::new());
        self.state.fragment_tls.store(false, Ordering::SeqCst);
        self.state
            .fragment_delay_ms
            .store(u64::from(default_fragment_delay()), Ordering::SeqCst);
        self.state.bypass_lan.store(true, Ordering::SeqCst);
        if had_autostart {
            if let Ok(exe) = std::env::current_exe() {
                let _ = autostart::set_enabled(false, &exe);
            }
        }
        if self.state.enabled.load(Ordering::Relaxed) {
            self.apply_system_proxy_now(self.system_proxy_pref());
        }
        self.reply_pref("reset_settings", true, None);
        self.notify();
    }

    /// If "auto-connect on launch" is enabled, connects once cached or freshly
    /// loaded servers become available.
    fn spawn_auto_connect(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.rt.spawn(async move {
            for _ in 0..24 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let Some(app) = weak.upgrade() else {
                    return;
                };
                if !app.pref_auto_connect()
                    || app.state.enabled.load(Ordering::Relaxed)
                    || app.busy.connecting.load(Ordering::SeqCst)
                    || app.busy.disconnecting.load(Ordering::SeqCst)
                {
                    return;
                }
                if app
                    .state
                    .servers_snapshot()
                    .iter()
                    .any(|e| e.config.is_supported())
                {
                    app.start_connect();
                    return;
                }
            }
        });
    }

    /// Periodically re-pings server latency in the background (every ~60 s).
    fn spawn_auto_ping(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.rt.spawn(async move {
            let mut last = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let Some(app) = weak.upgrade() else {
                    break;
                };
                if !app.pref_auto_ping() {
                    last = Instant::now();
                    continue;
                }
                let interval = Duration::from_secs(u64::from(app.pref_ping_interval()));
                if last.elapsed() < interval.saturating_sub(Duration::from_secs(5)) {
                    continue;
                }
                let busy_now = app.busy.pinging.load(Ordering::SeqCst)
                    || app.busy.refreshing.load(Ordering::SeqCst)
                    || app.busy.adding.load(Ordering::SeqCst)
                    || app.busy.connecting.load(Ordering::SeqCst)
                    || app.busy.disconnecting.load(Ordering::SeqCst);
                if busy_now {
                    continue;
                }
                if !app
                    .state
                    .servers_snapshot()
                    .iter()
                    .any(|e| e.config.is_supported())
                {
                    last = Instant::now();
                    continue;
                }
                last = Instant::now();
                if app.busy.pinging.swap(true, Ordering::SeqCst) {
                    continue;
                }
                let state = app.state.clone();
                let logs = app.logs.clone();
                let busy = app.busy.clone();
                let app2 = app.clone();
                app.rt.spawn(async move {
                    push_log(&logs, LogLevel::Info, "log.ping_start", json!({}));
                    state.ping_servers().await;
                    log_ping_summary(&state, &logs).await;
                    busy.pinging.store(false, Ordering::SeqCst);
                    app2.notify();
                });
                app.notify();
            }
        });
    }

    /// Periodically refreshes HTTP subscriptions in the background when
    /// "Auto-refresh subscriptions" is enabled.
    fn spawn_auto_refresh(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        self.rt.spawn(async move {
            let mut last = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                let Some(app) = weak.upgrade() else {
                    break;
                };
                let minutes = app.pref_sub_refresh_min();
                if minutes == 0 {
                    last = Instant::now();
                    continue;
                }
                let interval = Duration::from_secs(u64::from(minutes) * 60);
                if last.elapsed() < interval.saturating_sub(Duration::from_secs(5)) {
                    continue;
                }
                let has_http = app
                    .state
                    .sources
                    .read()
                    .unwrap()
                    .iter()
                    .any(|s| s.starts_with("http://") || s.starts_with("https://"));
                if !has_http {
                    last = Instant::now();
                    continue;
                }
                let busy_now = app.busy.refreshing.load(Ordering::SeqCst)
                    || app.busy.adding.load(Ordering::SeqCst)
                    || app.busy.connecting.load(Ordering::SeqCst)
                    || app.busy.disconnecting.load(Ordering::SeqCst);
                if busy_now {
                    continue;
                }
                last = Instant::now();
                app.spawn_refresh(false, "log.refresh_subs", false, false);
            }
        });
    }

    fn set_language(&self, code: &str) {
        let code = code.trim().to_ascii_lowercase();
        if !supported_language(&code) {
            return;
        }
        {
            let mut p = self.prefs.lock().unwrap();
            if p.language == code {
                return;
            }
            p.language = code;
        }
        self.save_prefs();
        self.notify();
    }

    pub fn handle_ipc(self: &Arc<Self>, body: &str) {
        let Ok(req) = serde_json::from_str::<Value>(body) else {
            return;
        };
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        match cmd {
            "ready" => self.notify(),
            "connect" => self.start_connect(),
            "disconnect" => self.start_disconnect(),
            "select" => {
                let name = req
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .filter(|s| !s.is_empty());
                self.select_server(name);
            }
            "ping_all" => self.start_ping_all(),
            "ping_one" => {
                if let Some(name) = req.get("name").and_then(Value::as_str) {
                    self.start_ping_one(name.to_string());
                }
            }
            "refresh" => self.spawn_refresh(true, "log.refresh_subs", false, false),
            "add" => {
                let id = req
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let input = req
                    .get("input")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                self.cmd_add(id, input);
            }
            "remove_source" => {
                if let Some(source) = req.get("source").and_then(Value::as_str) {
                    self.delete_source(source);
                }
            }
            "remove_link" => {
                if let Some(link) = req.get("link").and_then(Value::as_str) {
                    self.delete_link(link);
                }
            }
            "check_ip" => self.start_check_ip(),
            "set_system_proxy" => {
                if let Some(enabled) = req.get("enabled").and_then(Value::as_bool) {
                    self.set_system_proxy(enabled);
                }
            }
            "set_language" => {
                if let Some(code) = req.get("language").and_then(Value::as_str) {
                    self.set_language(code);
                }
            }
            "set_auto_connect" => {
                if let Some(enabled) = req.get("enabled").and_then(Value::as_bool) {
                    self.prefs.lock().unwrap().auto_connect = enabled;
                    self.save_prefs();
                    self.notify();
                }
            }
            "set_auto_ping" => {
                if let Some(enabled) = req.get("enabled").and_then(Value::as_bool) {
                    self.prefs.lock().unwrap().auto_ping = enabled;
                    self.save_prefs();
                    self.notify();
                }
            }
            "set_fragment_tls" => {
                if let Some(enabled) = req.get("enabled").and_then(Value::as_bool) {
                    self.prefs.lock().unwrap().fragment_tls = enabled;
                    self.state.fragment_tls.store(enabled, Ordering::SeqCst);
                    self.save_prefs();
                    self.notify();
                }
            }
            "set_fragment_delay" => {
                if let Some(ms) = req.get("ms").and_then(Value::as_u64) {
                    if (1..=250).contains(&ms) {
                        self.prefs.lock().unwrap().fragment_delay_ms = ms as u16;
                        self.state.fragment_delay_ms.store(ms, Ordering::SeqCst);
                        self.save_prefs();
                        self.reply_pref("set_fragment_delay", true, None);
                        self.notify();
                    } else {
                        self.reply_pref(
                            "set_fragment_delay",
                            false,
                            Some(("err.invalid_delay", json!({}))),
                        );
                    }
                }
            }
            "set_allow_lan" => {
                if let Some(enabled) = req.get("enabled").and_then(Value::as_bool) {
                    self.prefs.lock().unwrap().allow_lan = enabled;
                    self.save_prefs();
                    self.notify();
                }
            }
            "set_ping_interval" => {
                if let Some(secs) = req.get("secs").and_then(Value::as_u64) {
                    let secs = normalize_ping_interval(u16::try_from(secs).unwrap_or(60));
                    self.prefs.lock().unwrap().ping_interval_secs = secs;
                    self.save_prefs();
                    self.notify();
                }
            }
            "set_sub_refresh" => {
                if let Some(min) = req.get("minutes").and_then(Value::as_u64) {
                    let min = normalize_refresh_min(u16::try_from(min).unwrap_or(0));
                    self.prefs.lock().unwrap().sub_refresh_min = min;
                    self.save_prefs();
                    self.notify();
                }
            }
            "set_bypass_lan" => {
                if let Some(enabled) = req.get("enabled").and_then(Value::as_bool) {
                    self.prefs.lock().unwrap().bypass_lan = enabled;
                    self.state.bypass_lan.store(enabled, Ordering::SeqCst);
                    self.save_prefs();
                    self.notify();
                }
            }
            "set_autostart" => {
                if let Some(enabled) = req.get("enabled").and_then(Value::as_bool) {
                    let res = std::env::current_exe()
                        .map_err(|e| e.to_string())
                        .and_then(|exe| {
                            autostart::set_enabled(enabled, &exe).map_err(|e| e.to_string())
                        });
                    match res {
                        Ok(()) => {
                            self.prefs.lock().unwrap().autostart = enabled;
                            self.save_prefs();
                            self.reply_pref("set_autostart", true, None);
                            self.notify();
                        }
                        Err(e) => {
                            push_log(
                                &self.logs,
                                LogLevel::Warn,
                                "log.autostart_error",
                                json!({ "error": truncate_chars(&e, 100) }),
                            );
                            self.reply_pref(
                                "set_autostart",
                                false,
                                Some(("err.autostart", json!({}))),
                            );
                            self.notify();
                        }
                    }
                }
            }
            "set_sidebar_side" => {
                if let Some(side) = req.get("side").and_then(Value::as_str) {
                    let side = normalize_sidebar_side(side);
                    let changed = {
                        let mut p = self.prefs.lock().unwrap();
                        let changed = p.sidebar_side != side;
                        p.sidebar_side = side.to_string();
                        changed
                    };
                    if changed {
                        self.save_prefs();
                        self.notify();
                    }
                }
            }
            "set_route_mode" => {
                if let Some(mode) = req.get("mode").and_then(Value::as_str) {
                    let mode = normalize_route_mode(mode);
                    self.prefs.lock().unwrap().route_mode = mode.to_string();
                    self.state.set_mode(parse_route_mode(mode));
                    self.save_prefs();
                    self.reply_pref("set_route_mode", true, None);
                    self.notify();
                }
            }
            "set_local_port" => {
                if let Some(port) = req.get("port").and_then(Value::as_u64) {
                    if (1024..=65535).contains(&port) {
                        self.prefs.lock().unwrap().local_port = port as u16;
                        self.save_prefs();
                        self.reply_pref("set_local_port", true, None);
                        self.notify();
                    } else {
                        self.reply_pref(
                            "set_local_port",
                            false,
                            Some(("err.invalid_port", json!({}))),
                        );
                    }
                }
            }
            "set_bypass_extra" => {
                if let Some(text) = req.get("text").and_then(Value::as_str) {
                    let text: String = text.trim().chars().take(1024).collect();
                    let changed = {
                        let mut p = self.prefs.lock().unwrap();
                        let changed = p.bypass_extra != text;
                        p.bypass_extra = text;
                        changed
                    };
                    if changed {
                        self.save_prefs();
                        if self.state.enabled.load(Ordering::Relaxed)
                            && self.system_proxy_pref()
                            && self.state.system_proxy_active.load(Ordering::SeqCst)
                        {
                            self.apply_system_proxy_now(true);
                        }
                        self.notify();
                    }
                }
            }
            "add_rule" => {
                if let Some(rule) = req.get("rule").and_then(Value::as_str) {
                    self.add_rule(rule.trim());
                }
            }
            "remove_rule" => {
                if let Some(index) = req.get("index").and_then(Value::as_u64) {
                    self.remove_rule(index as usize);
                }
            }
            "reset_settings" => self.reset_settings(),
            "copy" => {
                if let Some(text) = req.get("text").and_then(Value::as_str) {
                    match arboard::Clipboard::new() {
                        Ok(mut cb) => {
                            let _ = cb.set_text(text.to_string());
                        }
                        Err(e) => push_log(
                            &self.logs,
                            LogLevel::Warn,
                            "log.clipboard_unavailable",
                            json!({ "error": e.to_string() }),
                        ),
                    }
                }
            }
            "paste" => {
                let text = arboard::Clipboard::new()
                    .ok()
                    .and_then(|mut cb| cb.get_text().ok())
                    .map(|t| truncate_chars(&t, 4096))
                    .unwrap_or_default();
                let payload = json!(text).to_string();
                self.eval_js(format!(
                    "window.__pasteText && window.__pasteText({payload})"
                ));
            }
            _ => {}
        }
    }

    fn cmd_add(self: &Arc<Self>, id: String, input: String) {
        let reply = |ok: bool, error: Option<UiMessage>| {
            let (error_key, error_params) = match error {
                Some(e) => (json!(e.key), e.params),
                None => (Value::Null, Value::Null),
            };
            let payload = json!({
                "id": id,
                "ok": ok,
                "error_key": error_key,
                "error_params": error_params,
            })
            .to_string();
            self.eval_js(format!(
                "window.__addResult && window.__addResult({payload})"
            ));
        };
        if input.is_empty() {
            reply(false, Some(UiMessage::new("err.empty_input", json!({}))));
            return;
        }
        if self.busy.adding.load(Ordering::SeqCst) {
            reply(false, Some(UiMessage::new("err.adding_busy", json!({}))));
            return;
        }
        if is_share_link(&input) {
            match parse_link(&input, None) {
                Ok(_) => {}
                Err(e) => {
                    reply(
                        false,
                        Some(UiMessage::new(
                            "err.invalid_link",
                            json!({ "detail": link_error_detail(e) }),
                        )),
                    );
                    return;
                }
            }
            if !self.state.add_link(&input) {
                reply(false, Some(UiMessage::new("err.duplicate_link", json!({}))));
                return;
            }
            let title = describe_link(&input)
                .name
                .unwrap_or_else(|| truncate_chars(&input, 40));
            push_log(
                &self.logs,
                LogLevel::Info,
                "log.added_link",
                json!({ "title": title }),
            );
        } else {
            if !self.state.add_subscription(&input) {
                reply(false, Some(UiMessage::new("err.duplicate_sub", json!({}))));
                return;
            }
            push_log(
                &self.logs,
                LogLevel::Info,
                "log.added_sub",
                json!({ "source": truncate_chars(&input, 64) }),
            );
        }
        *self.ui_error.lock().unwrap() = None;
        reply(true, None);
        self.spawn_refresh(true, "log.refresh_loading", true, true);
    }

    fn spawn_refresh(
        self: &Arc<Self>,
        ping_after: bool,
        label_key: &'static str,
        queue_if_busy: bool,
        from_add: bool,
    ) {
        if from_add {
            self.busy.adding.store(true, Ordering::SeqCst);
        }
        let acquired = !self.busy.refreshing.swap(true, Ordering::SeqCst);
        if !acquired && !queue_if_busy {
            if from_add {
                self.busy.adding.store(false, Ordering::SeqCst);
            }
            return;
        }
        if ping_after {
            self.busy.pinging.store(true, Ordering::SeqCst);
        }
        let state = self.state.clone();
        let logs = self.logs.clone();
        let busy = self.busy.clone();
        let app = self.clone();
        self.rt.spawn(async move {
            if !acquired {
                loop {
                    if !busy.refreshing.swap(true, Ordering::SeqCst) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            }
            app.notify();
            refresh_and_ping(state, logs, busy, ping_after, label_key, from_add).await;
            app.notify();
        });
        self.notify();
    }

    fn start_ping_all(self: &Arc<Self>) {
        if self.busy.pinging.swap(true, Ordering::SeqCst) {
            return;
        }
        let state = self.state.clone();
        let logs = self.logs.clone();
        let busy = self.busy.clone();
        let app = self.clone();
        self.rt.spawn(async move {
            push_log(&logs, LogLevel::Info, "log.ping_start", json!({}));
            state.ping_servers().await;
            log_ping_summary(&state, &logs).await;
            busy.pinging.store(false, Ordering::SeqCst);
            app.notify();
        });
        self.notify();
    }

    fn start_ping_one(self: &Arc<Self>, name: String) {
        if !self.busy.pinging_one.lock().unwrap().insert(name.clone()) {
            return;
        }
        let state = self.state.clone();
        let logs = self.logs.clone();
        let busy = self.busy.clone();
        let app = self.clone();
        self.rt.spawn(async move {
            state.ping_one(&name).await;
            let entry = state
                .servers_snapshot()
                .into_iter()
                .find(|e| e.config.name == name);
            if let Some(e) = entry {
                let clean = flags::clean_name(&name);
                if let Some(ms) = e.latency_ms {
                    push_log(
                        &logs,
                        LogLevel::Info,
                        "log.ping_one_ok",
                        json!({ "name": clean, "ms": ms }),
                    );
                } else if let Some(err) = &e.error {
                    push_log(
                        &logs,
                        LogLevel::Warn,
                        "log.ping_one_error",
                        json!({ "name": clean, "error": truncate_chars(err, 100) }),
                    );
                } else {
                    push_log(
                        &logs,
                        LogLevel::Warn,
                        "log.ping_one_none",
                        json!({ "name": clean }),
                    );
                }
            }
            busy.pinging_one.lock().unwrap().remove(&name);
            app.notify();
        });
        self.notify();
    }

    fn start_check_ip(self: &Arc<Self>) {
        if !self.state.enabled.load(Ordering::Relaxed) {
            return;
        }
        if self.busy.checking_ip.swap(true, Ordering::SeqCst) {
            return;
        }
        let state = self.state.clone();
        let logs = self.logs.clone();
        let busy = self.busy.clone();
        let app = self.clone();
        self.rt.spawn(async move {
            match state.update_external_ip().await {
                Ok(ip) => push_log(&logs, LogLevel::Ok, "log.ip_ok", json!({ "ip": ip })),
                Err(e) => push_log(
                    &logs,
                    LogLevel::Warn,
                    "log.ip_failed",
                    json!({ "error": format!("{e}") }),
                ),
            }
            busy.checking_ip.store(false, Ordering::SeqCst);
            app.notify();
        });
        self.notify();
    }

    fn start_connect(self: &Arc<Self>) {
        if self.state.enabled.load(Ordering::Relaxed)
            || self.busy.connecting.swap(true, Ordering::SeqCst)
            || self.busy.disconnecting.load(Ordering::SeqCst)
        {
            return;
        }
        *self.ui_error.lock().unwrap() = None;
        let state = self.state.clone();
        let logs = self.logs.clone();
        let busy = self.busy.clone();
        let err_slot = self.ui_error.clone();
        let backup = self.backup_path.clone();
        let use_system_proxy = self.system_proxy_pref();
        let proxy_server = sysproxy::proxy_server_value(&state.local_listen);
        let bypass = self.bypass_extra_value();
        let app = self.clone();
        self.notify();

        self.rt.spawn(async move {
            state.connect(None);
            let server = match state.current_server() {
                Ok(s) => s,
                Err(_) => {
                    state.disconnect();
                    let servers = state.servers_snapshot();
                    let key = if servers.is_empty() {
                        "err.no_servers"
                    } else if !servers.iter().any(|e| e.config.is_supported()) {
                        "err.no_supported"
                    } else {
                        "err.no_server"
                    };
                    let params = json!({});
                    push_log(&logs, LogLevel::Error, key, params.clone());
                    *err_slot.lock().unwrap() = Some(UiMessage::new(key, params));
                    busy.connecting.store(false, Ordering::SeqCst);
                    app.notify();
                    return;
                }
            };
            let name = flags::clean_name(&server.name);
            let protocol = protocol_label(&server);
            let security = security_log_param(&server.security);
            let endpoint = server.endpoint();

            if use_system_proxy && sysproxy::is_supported() {
                let bp = backup.clone();
                let ps = proxy_server.clone();
                let bypass_now = bypass.clone();
                let res = tokio::task::spawn_blocking(move || {
                    sysproxy::enable(&bp, &ps, bypass_now.as_deref())
                })
                .await;
                match res {
                    Ok(Ok(())) => {
                        state.system_proxy_active.store(true, Ordering::SeqCst);
                        push_log(&logs, LogLevel::Info, "log.proxy_enabled", json!({}));
                    }
                    Ok(Err(e)) => {
                        let m = format!("{e}");
                        push_log(
                            &logs,
                            LogLevel::Error,
                            "log.proxy_not_enabled",
                            json!({ "error": m }),
                        );
                        *err_slot.lock().unwrap() =
                            Some(UiMessage::new("err.proxy_partial", json!({ "error": m })));
                    }
                    Err(e) => push_log(
                        &logs,
                        LogLevel::Error,
                        "log.proxy_error",
                        json!({ "error": e.to_string() }),
                    ),
                }
            }

            push_log(
                &logs,
                LogLevel::Ok,
                "log.connected",
                json!({
                    "name": name,
                    "protocol": protocol,
                    "security": security,
                    "endpoint": endpoint,
                }),
            );
            busy.connecting.store(false, Ordering::SeqCst);
            busy.checking_ip.store(true, Ordering::SeqCst);
            app.notify();

            match state.update_external_ip().await {
                Ok(ip) => push_log(&logs, LogLevel::Ok, "log.ip_ok", json!({ "ip": ip })),
                Err(e) => push_log(
                    &logs,
                    LogLevel::Warn,
                    "log.ip_not_determined",
                    json!({ "error": format!("{e}") }),
                ),
            }
            busy.checking_ip.store(false, Ordering::SeqCst);
            app.notify();
        });
    }

    fn start_disconnect(self: &Arc<Self>) {
        if !self.state.enabled.load(Ordering::Relaxed)
            && !self.state.system_proxy_active.load(Ordering::Relaxed)
        {
            return;
        }
        if self.busy.disconnecting.swap(true, Ordering::SeqCst) {
            return;
        }
        let state = self.state.clone();
        let logs = self.logs.clone();
        let busy = self.busy.clone();
        let backup = self.backup_path.clone();
        let app = self.clone();
        self.notify();

        self.rt.spawn(async move {
            state.disconnect();
            state.clear_external_ip();
            if state.system_proxy_active.swap(false, Ordering::SeqCst) {
                let bp = backup.clone();
                let res = tokio::task::spawn_blocking(move || sysproxy::disable(&bp)).await;
                match res {
                    Ok(Ok(())) => push_log(&logs, LogLevel::Info, "log.proxy_disabled", json!({})),
                    Ok(Err(e)) => push_log(
                        &logs,
                        LogLevel::Error,
                        "log.proxy_error",
                        json!({ "error": format!("{e}") }),
                    ),
                    Err(e) => push_log(
                        &logs,
                        LogLevel::Error,
                        "log.proxy_error",
                        json!({ "error": e.to_string() }),
                    ),
                }
            }
            push_log(&logs, LogLevel::Info, "log.disconnected", json!({}));
            busy.disconnecting.store(false, Ordering::SeqCst);
            app.notify();
        });
    }

    fn apply_system_proxy_now(self: &Arc<Self>, enabled: bool) {
        if !sysproxy::is_supported() {
            return;
        }
        let state = self.state.clone();
        let logs = self.logs.clone();
        let backup = self.backup_path.clone();
        let proxy_server = sysproxy::proxy_server_value(&state.local_listen);
        let bypass = self.bypass_extra_value();
        let app = self.clone();
        self.rt.spawn(async move {
            let res = tokio::task::spawn_blocking(move || {
                if enabled {
                    sysproxy::enable(&backup, &proxy_server, bypass.as_deref())
                } else {
                    sysproxy::disable(&backup)
                }
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    state.system_proxy_active.store(enabled, Ordering::SeqCst);
                    let key = if enabled {
                        "log.proxy_enabled"
                    } else {
                        "log.proxy_disabled"
                    };
                    push_log(&logs, LogLevel::Info, key, json!({}));
                }
                Ok(Err(e)) => push_log(
                    &logs,
                    LogLevel::Error,
                    "log.proxy_error",
                    json!({ "error": format!("{e}") }),
                ),
                Err(e) => push_log(
                    &logs,
                    LogLevel::Error,
                    "log.proxy_error",
                    json!({ "error": e.to_string() }),
                ),
            }
            app.notify();
        });
        self.notify();
    }

    fn set_system_proxy(self: &Arc<Self>, enabled: bool) {
        {
            let mut p = self.prefs.lock().unwrap();
            if p.system_proxy == enabled {
                return;
            }
            p.system_proxy = enabled;
        }
        self.save_prefs();
        if self.state.enabled.load(Ordering::Relaxed) {
            self.apply_system_proxy_now(enabled);
        } else {
            self.notify();
        }
    }

    fn select_server(self: &Arc<Self>, name: Option<String>) {
        self.state.select(name.clone());
        self.state.clear_external_ip();
        match name {
            Some(n) => push_log(
                &self.logs,
                LogLevel::Info,
                "log.selected",
                json!({ "name": flags::clean_name(&n) }),
            ),
            None => {
                let eff = self
                    .state
                    .effective_server_name()
                    .map(|n| flags::clean_name(&n))
                    .unwrap_or_else(|| "—".into());
                push_log(
                    &self.logs,
                    LogLevel::Info,
                    "log.auto",
                    json!({ "name": eff }),
                );
            }
        }
        if self.state.enabled.load(Ordering::Relaxed) {
            self.start_check_ip();
        }
        self.notify();
    }

    fn delete_source(self: &Arc<Self>, source: &str) {
        if self.state.remove_subscription(source) {
            push_log(
                &self.logs,
                LogLevel::Info,
                "log.source_removed",
                json!({ "source": truncate_chars(source, 60) }),
            );
            self.spawn_refresh(false, "log.refresh_list", true, false);
        }
    }

    fn delete_link(self: &Arc<Self>, link: &str) {
        if self.state.remove_link(link) {
            push_log(&self.logs, LogLevel::Info, "log.link_removed", json!({}));
            self.spawn_refresh(false, "log.refresh_list", true, false);
        }
    }

    /// Full UI state as a JSON string.
    pub fn snapshot_json(&self) -> String {
        let connected = self.state.enabled.load(Ordering::Relaxed);
        let was_connected = self.was_connected.swap(connected, Ordering::SeqCst);
        let mut connected_at = self.connected_at.lock().unwrap();
        if connected && !was_connected {
            *connected_at = Some(Instant::now());
        } else if !connected && was_connected {
            *connected_at = None;
        }
        let uptime_secs = connected_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
        drop(connected_at);

        let auto = self.state.auto.load(Ordering::Relaxed);
        let selected = self.state.active_server.read().unwrap().clone();
        let effective = self.state.effective_server_name();
        let servers = self.state.servers_snapshot();
        let pinging_one = self.busy.pinging_one.lock().unwrap().clone();
        let sources = self.state.sources.read().unwrap().clone();
        let subs = self.state.subscriptions.read().unwrap().clone();
        let links = self.state.links.read().unwrap().clone();
        let traffic = self.state.traffic.snapshot();

        let source_items: Vec<Value> = sources
            .iter()
            .map(|src| {
                let info = subs.iter().find(|s| &s.source == src);
                match info {
                    Some(info) => json!({
                        "source": src,
                        "title": sub_title(&SubscriptionInfoView {
                            source: &info.source,
                            title: info.title.as_deref(),
                        }),
                        "loading": false,
                        "error": info.error,
                        "errors": info.errors,
                        "server_count": info.server_count,
                        "upload": info.upload,
                        "download": info.download,
                        "total": info.total,
                        "expire": info.expire,
                    }),
                    None => json!({
                        "source": src,
                        "title": source_fallback_title(src),
                        "loading": true,
                        "error": null,
                        "errors": [],
                        "server_count": 0,
                        "upload": null,
                        "download": null,
                        "total": null,
                        "expire": null,
                    }),
                }
            })
            .collect();

        let link_items: Vec<Value> = links
            .iter()
            .map(|link| {
                let d = describe_link(link);
                json!({
                    "link": link,
                    "name": d.name,
                    "valid": d.valid,
                    "error": d.error,
                    "protocol": d.protocol,
                    "security_kind": d.security,
                    "endpoint": d.endpoint,
                    "reason": d.reason,
                })
            })
            .collect();

        let server_items: Vec<Value> = servers
            .iter()
            .map(|e| {
                let c = &e.config;
                let clean = flags::clean_name(&c.name);
                let flag = flags::iso_for(&clean);
                let supported = c.is_supported();
                let reason = c.unsupported_reason();
                let lat_class = latency_class_of(e);
                let lat_err = e.latency_ms.is_none() && e.error.is_some();
                let is_selected = if auto {
                    effective.as_deref() == Some(c.name.as_str())
                } else {
                    selected.as_deref() == Some(c.name.as_str())
                };
                json!({
                    "name": c.name,
                    "display": clean,
                    "flag": flag,
                    "proto_short": protocol_short(c.protocol.kind()),
                    "protocol": protocol_label(c),
                    "security_kind": security_kind(&c.security),
                    "endpoint": c.endpoint(),
                    "supported": supported,
                    "reason": reason,
                    "latency_ms": e.latency_ms,
                    "latency_error": lat_err,
                    "latency_class": lat_class,
                    "error": e.error,
                    "selected": is_selected && supported,
                    "pinging": pinging_one.contains(&c.name),
                })
            })
            .collect();

        let current = effective.as_ref().and_then(|name| {
            servers.iter().find(|e| &e.config.name == name).map(|e| {
                let c = &e.config;
                let clean = flags::clean_name(&c.name);
                let lat_class = latency_class_of(e);
                let lat_err = e.latency_ms.is_none() && e.error.is_some();
                json!({
                    "name": c.name,
                    "display": clean,
                    "flag": flags::iso_for(&clean),
                    "protocol": protocol_label(c),
                    "security_kind": security_kind(&c.security),
                    "endpoint": c.endpoint(),
                    "supported": c.is_supported(),
                    "latency_ms": e.latency_ms,
                    "latency_error": lat_err,
                    "latency_class": lat_class,
                })
            })
        });

        let log_items: Vec<Value> = {
            let guard = self.logs.lock().unwrap();
            guard
                .iter()
                .rev()
                .take(8)
                .rev()
                .map(|e| json!({ "level": e.level.as_str(), "key": e.key, "params": e.params }))
                .collect()
        };

        let prefs = self.prefs.lock().unwrap().clone();
        let state = json!({
            "connected": connected,
            "connecting": self.busy.connecting.load(Ordering::SeqCst),
            "disconnecting": self.busy.disconnecting.load(Ordering::SeqCst),
            "refreshing": self.busy.refreshing.load(Ordering::SeqCst),
            "pinging": self.busy.pinging.load(Ordering::SeqCst),
            "adding": self.busy.adding.load(Ordering::SeqCst),
            "checking_ip": self.busy.checking_ip.load(Ordering::SeqCst),
            "auto": auto,
            "selected": selected,
            "effective": effective,
            "current": current,
            "servers": server_items,
            "sources": source_items,
            "links": link_items,
            "traffic": {
                "up": traffic.up,
                "down": traffic.down,
                "active": traffic.active,
                "total": traffic.total,
            },
            "uptime_secs": uptime_secs,
            "external_ip": self.state.external_ip.read().unwrap().clone(),
            "listening": self.state.local_listen,
            "prefs": {
                "system_proxy": prefs.system_proxy,
                "language": prefs.language,
                "auto_connect": prefs.auto_connect,
                "auto_ping": prefs.auto_ping,
                "route_mode": prefs.route_mode,
                "custom_rules": prefs.custom_rules,
                "local_port": prefs.local_port,
                "bypass_extra": prefs.bypass_extra,
                "fragment_tls": prefs.fragment_tls,
                "fragment_delay_ms": prefs.fragment_delay_ms,
                "allow_lan": prefs.allow_lan,
                "ping_interval_secs": prefs.ping_interval_secs,
                "sub_refresh_min": prefs.sub_refresh_min,
                "bypass_lan": prefs.bypass_lan,
                "autostart": prefs.autostart,
                "sidebar_side": prefs.sidebar_side,
            },
            "language": prefs.language,
            "system_proxy_active": self.state.system_proxy_active.load(Ordering::SeqCst),
            "system_proxy_supported": sysproxy::is_supported(),
            "autostart_supported": autostart::is_supported(),
            "logs": log_items,
            "error": self.ui_error.lock().unwrap().clone(),
            "version": env!("CARGO_PKG_VERSION"),
        });
        state.to_string()
    }
}
