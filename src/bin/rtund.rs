//! rtund — RustonTun server daemon (VLESS / Trojan / Shadowsocks inbounds).

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use rustonos_tunnel::config::DaemonConfig;
use rustonos_tunnel::{server, tls};
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "rtund",
    version,
    about = "RustonTun daemon — сервер VLESS/Trojan/Shadowsocks на Rust"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Запустить сервер с указанным конфигом
    Run(DaemonArgs),
    /// Проверить конфиг без запуска
    Check(DaemonArgs),
}

#[derive(Args, Clone)]
struct DaemonArgs {
    /// Путь к TOML-конфигу сервера
    #[arg(short, long, default_value = "rtund.toml")]
    config: PathBuf,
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

async fn run_command(args: DaemonArgs) -> Result<()> {
    init_tracing();
    tls::install_crypto_provider();
    let cfg = DaemonConfig::load(&args.config)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut task = tokio::spawn(server::run(cfg, shutdown_rx));
    tokio::select! {
        res = &mut task => {
            res??;
        }
        _ = tokio::signal::ctrl_c() => {
            println!("\nОстановка сервера…");
            let _ = shutdown_tx.send(true);
            match tokio::time::timeout(Duration::from_secs(3), task).await {
                Ok(Ok(Ok(()))) | Ok(Ok(Err(_))) | Err(_) => {}
                Ok(Err(e)) => eprintln!("Задача сервера: {e}"),
            }
        }
    }
    Ok(())
}

fn check_command(args: DaemonArgs) -> Result<()> {
    let cfg = DaemonConfig::load(&args.config)?;
    server::validate(&cfg)?;
    println!("Конфиг корректен: входящих — {}", cfg.inbounds.len());
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tls::install_crypto_provider();
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run_command(args).await,
        Command::Check(args) => check_command(args),
    }
}
