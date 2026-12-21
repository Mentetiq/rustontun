//! rtun — command line client for RustonTun (RustonOS).

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use rustonos_tunnel::api;
use rustonos_tunnel::config::ClientConfig;
use rustonos_tunnel::fetch;
use rustonos_tunnel::inbound;
use rustonos_tunnel::link::parse_link;
use rustonos_tunnel::model::ServerConfig;
use rustonos_tunnel::state::{AppState, ConnectError};
use rustonos_tunnel::system_proxy;
use rustonos_tunnel::tls;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "rtun",
    version,
    about = "RustonTun — клиент туннелей на Rust для RustonOS"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Запустить туннель: локальный SOCKS5/HTTP прокси, веб-панель и автоподключение
    Run(RunArgs),
    /// Разобрать ссылку или подписку и показать список серверов
    Parse(ParseArgs),
    /// Проверить задержку серверов через туннель
    Ping(PingArgs),
    /// Подключиться и показать внешний IP через туннель
    Check(CheckArgs),
}

#[derive(Args, Clone, Default)]
struct Common {
    /// Путь к файлу конфигурации (по умолчанию rustonos-tunnel.toml или config.toml)
    #[arg(short, long)]
    config: Option<PathBuf>,
}

#[derive(Args, Clone, Default)]
struct RunArgs {
    #[command(flatten)]
    common: Common,
    /// Подключиться к конкретному серверу (по имени)
    #[arg(long)]
    server: Option<String>,
    /// Автоматически выбирать самый быстрый сервер
    #[arg(long)]
    auto: bool,
    /// Адрес локального SOCKS5+HTTP прокси (например 127.0.0.1:1080)
    #[arg(long)]
    listen: Option<String>,
    /// Адрес веб-панели и API (или "off", чтобы отключить)
    #[arg(long)]
    api: Option<String>,
    /// Включить системный прокси Windows при запуске
    #[arg(long)]
    system_proxy: bool,
    /// Не обновлять подписки при запуске (использовать кэш)
    #[arg(long)]
    no_refresh: bool,
    /// Дополнительная подписка (URL или файл). Можно повторять
    #[arg(long = "sub", value_name = "SOURCE")]
    subs: Vec<String>,
    /// Дополнительная ссылка vless://, trojan://, ss://, hy2://… Можно повторять
    #[arg(long = "link", value_name = "LINK")]
    links: Vec<String>,
}

#[derive(Args)]
struct ParseArgs {
    #[command(flatten)]
    common: Common,
    /// Ссылка вида vless://… или URL/путь к подписке
    source: String,
    /// Вывести JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct PingArgs {
    #[command(flatten)]
    common: Common,
    /// Показать результат в JSON
    #[arg(long)]
    json: bool,
    /// Использовать кэш без обновления подписок
    #[arg(long)]
    no_refresh: bool,
}

#[derive(Args)]
struct CheckArgs {
    #[command(flatten)]
    common: Common,
    /// Проверить конкретный сервер (по имени)
    #[arg(long)]
    server: Option<String>,
    /// Не обновлять подписки перед проверкой
    #[arg(long)]
    no_refresh: bool,
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,rustonos_tunnel=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
}

fn apply_run_overrides(cfg: &mut ClientConfig, args: &RunArgs) {
    if let Some(listen) = &args.listen {
        cfg.listen = listen.clone();
    }
    if let Some(api) = &args.api {
        cfg.api = api.clone();
    }
    if args.system_proxy {
        cfg.system_proxy = true;
    }
    if let Some(server) = &args.server {
        cfg.server = server.clone();
        cfg.auto = false;
    } else if args.auto {
        cfg.server.clear();
        cfg.auto = true;
    }
    for sub in &args.subs {
        if !cfg.subscriptions.contains(sub) {
            cfg.subscriptions.push(sub.clone());
        }
    }
    for link in &args.links {
        if !cfg.links.contains(link) {
            cfg.links.push(link.clone());
        }
    }
}

async fn run_command(args: RunArgs) -> Result<()> {
    init_tracing();
    tls::install_crypto_provider();
    let (mut cfg, config_path) = ClientConfig::load(args.common.config.as_deref())?;
    apply_run_overrides(&mut cfg, &args);
    let state = AppState::new(cfg, config_path.as_deref())?;

    println!("RustonTun {} — ядро на Rust", env!("CARGO_PKG_VERSION"));
    println!("Локальный прокси (SOCKS5 + HTTP): {}", state.local_listen);
    if state.config.api_enabled() {
        println!("Панель управления: http://{}", state.config.api);
    }

    // Auto-connect unless nothing is available yet.
    state.connect(args.server.clone());

    // System proxy at startup, if requested or configured.
    if state.config.system_proxy && system_proxy::is_supported() {
        let proxy_server = system_proxy::proxy_server_value(&state.local_listen);
        match system_proxy::enable(&state.backup_path, &proxy_server, None) {
            Ok(()) => {
                state
                    .system_proxy_active
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                println!("Системный прокси Windows включён → {proxy_server}");
            }
            Err(e) => eprintln!("Не удалось включить системный прокси: {e:#}"),
        }
    } else if state.config.system_proxy {
        eprintln!("Системный прокси поддерживается только в Windows — пропущено");
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut handles = Vec::new();

    {
        let st = state.clone();
        let rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = inbound::run_mixed(st, rx).await {
                eprintln!("Локальный прокси остановлен: {e:#}");
            }
        }));
    }
    if state.config.api_enabled() {
        let st = state.clone();
        let rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = api::run_api(st, rx).await {
                eprintln!("API остановлен: {e:#}");
            }
        }));
    }

    // Refresh subscriptions and probe servers in the background.
    if !args.no_refresh {
        let st = state.clone();
        tokio::spawn(async move {
            st.refresh_servers(true).await;
            st.save_cache();
            if st.enabled.load(std::sync::atomic::Ordering::Relaxed) {
                match st.effective_server_name() {
                    Some(name) => tracing::info!("выбран сервер: {name}"),
                    None => tracing::warn!("не найдено ни одного поддерживаемого сервера"),
                }
            }
        });
    } else if !state.servers_snapshot().is_empty() {
        tracing::info!("используется кэш серверов; пинг не выполнялся (--no-refresh)");
    }

    println!("Нажмите Ctrl+C для остановки.");
    let _ = tokio::signal::ctrl_c().await;
    println!("\nОстановка…");
    let _ = shutdown_tx.send(true);
    for h in handles {
        let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
    }
    if state
        .system_proxy_active
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        if let Err(e) = system_proxy::disable(&state.backup_path) {
            eprintln!("Не удалось восстановить системный прокси: {e:#}");
        } else {
            println!("Системный прокси восстановлен.");
        }
        state
            .system_proxy_active
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
    state.save_cache();
    Ok(())
}

#[allow(clippy::print_literal)]
fn print_servers_table(servers: &[ServerConfig]) {
    println!(
        "{:<4} {:<34} {:<12} {:<11} {:<10} {:<30} {}",
        "#", "Имя", "Протокол", "Транспорт", "Безопасн.", "Адрес", "Статус"
    );
    for (i, s) in servers.iter().enumerate() {
        let status = match s.unsupported_reason() {
            None => "поддерживается".to_string(),
            Some(r) => format!("не поддерживается: {r}"),
        };
        println!(
            "{:<4} {:<34} {:<12} {:<11} {:<10} {:<30} {}",
            i + 1,
            truncate(&s.name, 33),
            s.protocol.kind(),
            s.transport.kind(),
            s.security.kind(),
            truncate(&s.endpoint(), 29),
            status
        );
    }
}

fn truncate(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

fn is_share_link(source: &str) -> bool {
    let s = source.trim();
    if !s.contains("://") {
        return false;
    }
    let scheme = s
        .split_once("://")
        .map(|(a, _)| a.to_ascii_lowercase())
        .unwrap_or_default();
    !matches!(scheme.as_str(), "http" | "https" | "file")
}

async fn parse_command(args: ParseArgs) -> Result<()> {
    let source = args.source.trim();
    let (servers, errors): (Vec<ServerConfig>, Vec<String>) = if is_share_link(source) {
        match parse_link(source, None) {
            Ok(s) => (vec![s], Vec::new()),
            Err(e) => (Vec::new(), vec![e.to_string()]),
        }
    } else {
        let (cfg, _) = ClientConfig::load(args.common.config.as_deref())?;
        let (servers, info) =
            fetch::fetch_subscription(source, &cfg, Duration::from_secs(20)).await;
        let mut errors = info.errors.clone();
        if let Some(e) = info.error {
            errors.push(e);
        }
        (servers, errors)
    };
    for e in &errors {
        eprintln!("! {e}");
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&servers)?);
        return Ok(());
    }
    if servers.is_empty() {
        println!("Серверов не найдено.");
        return Ok(());
    }
    print_servers_table(&servers);
    println!(
        "\nВсего: {} (поддерживается: {})",
        servers.len(),
        servers.iter().filter(|s| s.is_supported()).count()
    );
    Ok(())
}

async fn ping_command(args: PingArgs) -> Result<()> {
    init_tracing();
    tls::install_crypto_provider();
    let (cfg, path) = ClientConfig::load(args.common.config.as_deref())?;
    let state = AppState::new(cfg, path.as_deref())?;
    if !args.no_refresh {
        state.refresh_servers(false).await;
    }
    state.ping_servers().await;
    let servers = state.servers_snapshot();
    if args.json {
        let out: Vec<_> = servers
            .iter()
            .map(|e| {
                serde_json::json!({
                    "name": e.config.name,
                    "endpoint": e.config.endpoint(),
                    "latency_ms": e.latency_ms,
                    "error": e.error,
                    "supported": e.config.is_supported(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    if servers.is_empty() {
        println!("Серверов нет. Добавьте подписки или ссылки в конфиг.");
        return Ok(());
    }
    for e in &servers {
        let status = if !e.config.is_supported() {
            format!("— ({})", e.config.unsupported_reason().unwrap_or_default())
        } else if let Some(ms) = e.latency_ms {
            format!("{ms} мс")
        } else if let Some(err) = &e.error {
            format!("ошибка: {}", truncate(err, 70))
        } else {
            "—".to_string()
        };
        println!(
            "{:<34} {:<32} {}",
            truncate(&e.config.name, 33),
            truncate(&e.config.endpoint(), 31),
            status
        );
    }
    Ok(())
}

async fn check_command(args: CheckArgs) -> Result<()> {
    init_tracing();
    tls::install_crypto_provider();
    let (mut cfg, path) = ClientConfig::load(args.common.config.as_deref())?;
    if let Some(server) = &args.server {
        cfg.server = server.clone();
        cfg.auto = false;
    }
    let state = AppState::new(cfg, path.as_deref())?;
    if !args.no_refresh {
        state.refresh_servers(false).await;
    }
    if args.server.is_none()
        && state
            .servers_snapshot()
            .iter()
            .any(|e| e.latency_ms.is_some())
    {
        // use cached latencies
    }
    state.connect(args.server.clone());
    match state.current_server() {
        Err(ConnectError::NotConnected(m)) => {
            eprintln!("Нет сервера для проверки: {m}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
        Ok(_) => {}
    }
    let name = state.effective_server_name().unwrap_or_default();
    if state
        .servers_snapshot()
        .iter()
        .all(|e| e.latency_ms.is_none())
        && state.servers_snapshot().len() > 1
    {
        state.ping_servers().await;
        if args.server.is_none() {
            state.connect(None);
        }
    }
    match state.update_external_ip().await {
        Ok(ip) => {
            println!("Сервер: {name}");
            println!("Внешний IP: {ip}");
            Ok(())
        }
        Err(e) => {
            eprintln!("Проверка через сервер «{name}» не удалась: {e:#}");
            std::process::exit(1);
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tls::install_crypto_provider();
    let cli = Cli::parse();
    match cli.command {
        None => run_command(RunArgs::default()).await,
        Some(Command::Run(args)) => run_command(args).await,
        Some(Command::Parse(args)) => parse_command(args).await,
        Some(Command::Ping(args)) => ping_command(args).await,
        Some(Command::Check(args)) => check_command(args).await,
    }
}
