//! `yasp-probe`: the remote checker. Outbound HTTPS only.

use std::path::PathBuf;

use clap::Parser;
use tokio_util::sync::CancellationToken;
use yasp_probe::agent::{self, AgentConfig, Exit};

#[derive(Debug, Parser)]
#[command(name = "yasp-probe", version, about = "yasp remote probe")]
struct Cli {
    /// Command center URL, e.g. https://status.example.com
    #[arg(long, env = "YASP_PROBE_CENTER")]
    center: String,
    /// One-time enrollment token (only needed on first start).
    #[arg(long, env = "YASP_PROBE_TOKEN", hide_env_values = true)]
    token: Option<String>,
    /// Where the credential and state are kept.
    #[arg(
        long,
        env = "YASP_PROBE_DATA_DIR",
        default_value = "/var/lib/yasp-probe"
    )]
    data_dir: PathBuf,
    /// Extra CA certificate (PEM) to trust for the center.
    #[arg(long, env = "YASP_PROBE_CA_FILE")]
    ca_file: Option<PathBuf>,
    /// Log format.
    #[arg(long, env = "YASP_LOG_FORMAT", default_value = "json", value_parser = ["json", "pretty"])]
    log_format: String,
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if cli.log_format == "json" {
        builder.json().init();
    } else {
        builder.init();
    }
    // Two workers are plenty for a probe and keep its footprint small.
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cannot start the runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    rt.block_on(async move {
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        tokio::spawn(async move {
            wait_for_signal().await;
            tracing::info!("shutting down");
            stop.cancel();
        });
        let cfg = AgentConfig {
            center: cli.center,
            data_dir: cli.data_dir,
            token: cli.token,
            ca_file: cli.ca_file,
            no_jitter: false,
        };
        match agent::run(cfg, shutdown).await {
            Ok(Exit::Shutdown) => std::process::ExitCode::SUCCESS,
            Ok(Exit::Revoked) => std::process::ExitCode::from(3),
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "fatal");
                std::process::ExitCode::FAILURE
            }
        }
    })
}

async fn wait_for_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
}
