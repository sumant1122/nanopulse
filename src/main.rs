mod agent;
mod client;
mod collector;
mod crypto;
mod prom;
mod protocol;

use agent::{run_agent, AgentConfig};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use client::{run_top, TopConfig};
use rand::RngCore;
use std::fs;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "nanopulse",
    version,
    about = "Unified Node & Container Telemetry Agent"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the telemetry agent on a target node
    Agent {
        /// TCP listen address for 1-RTT encrypted telemetry stream
        #[arg(long, default_value = "0.0.0.0:9200")]
        bind: String,

        /// Shared secret token for 1-RTT X25519 + HMAC-SHA256 authentication
        #[arg(long, env = "NANOPULSE_SECRET")]
        secret: Option<String>,

        /// Path to file containing shared secret token
        #[arg(long)]
        secret_file: Option<PathBuf>,

        /// Collection & broadcast interval in milliseconds
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,

        /// Linux /proc root path
        #[arg(long, default_value = "/proc")]
        proc_root: PathBuf,

        /// Linux cgroup v2 root path
        #[arg(long, default_value = "/sys/fs/cgroup")]
        cgroup_root: PathBuf,

        /// Nucleus container state directory
        #[arg(long, default_value = "/tmp/nucleus/state")]
        nucleus_state_dir: PathBuf,

        /// Extra log files to tail (in addition to /var/log/conveyor/*)
        #[arg(long = "log")]
        log_files: Vec<PathBuf>,

        /// Ring buffer capacity per log file
        #[arg(long, default_value_t = 256)]
        log_ring_capacity: usize,

        /// Optional local Unix socket for newline-delimited JSON streaming (e.g. for perfdeck)
        #[arg(long)]
        unix_sock: Option<PathBuf>,

        /// Optional Prometheus /metrics bind address (e.g. 127.0.0.1:9100)
        #[arg(long)]
        prom_bind: Option<String>,
    },

    /// Connect to a remote nanopulse agent and display live telemetry
    Top {
        /// Remote agent host:port
        #[arg(long, default_value = "127.0.0.1:9200")]
        connect: String,

        /// Shared secret token
        #[arg(long, env = "NANOPULSE_SECRET")]
        secret: Option<String>,

        /// Path to file containing shared secret token
        #[arg(long)]
        secret_file: Option<PathBuf>,

        /// Emit newline-delimited JSON instead of interactive TUI
        #[arg(long)]
        json: bool,

        /// Disable log streaming
        #[arg(long)]
        no_logs: bool,
    },

    /// Generate a cryptographically secure random secret token
    Keygen,
}

fn resolve_secret(
    secret_arg: Option<String>,
    secret_file: Option<PathBuf>,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(path) = secret_file {
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read secret file at {:?}", path))?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            bail!("Secret file is empty");
        }
        return Ok(Zeroizing::new(trimmed.as_bytes().to_vec()));
    }

    if let Some(secret) = secret_arg {
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            bail!("Secret cannot be empty");
        }
        return Ok(Zeroizing::new(trimmed.as_bytes().to_vec()));
    }

    if let Some(home) = std::env::var_os("HOME") {
        let default_file = PathBuf::from(home).join(".nanopulse").join("secret");
        if default_file.exists() {
            let content = fs::read_to_string(&default_file)?;
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Ok(Zeroizing::new(trimmed.as_bytes().to_vec()));
            }
        }
    }

    bail!("No secret provided. Generate one with `nanopulse keygen` and pass --secret, --secret-file, or NANOPULSE_SECRET");
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Agent {
            bind,
            secret,
            secret_file,
            interval_ms,
            proc_root,
            cgroup_root,
            nucleus_state_dir,
            log_files,
            log_ring_capacity,
            unix_sock,
            prom_bind,
        } => {
            let secret_bytes = resolve_secret(secret, secret_file)?;
            run_agent(AgentConfig {
                bind,
                secret: secret_bytes,
                interval_ms,
                proc_root,
                cgroup_root,
                nucleus_state_dir,
                log_files,
                log_ring_capacity,
                unix_sock,
                prom_bind,
            })
            .await
        }
        Commands::Top {
            connect,
            secret,
            secret_file,
            json,
            no_logs,
        } => {
            let secret_bytes = resolve_secret(secret, secret_file)?;
            run_top(TopConfig {
                connect,
                secret: secret_bytes,
                json,
                include_logs: !no_logs,
            })
            .await
        }
        Commands::Keygen => {
            let mut key = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut key);
            let hex_key: String = key.iter().map(|b| format!("{:02x}", b)).collect();
            println!("{hex_key}");
            Ok(())
        }
    }
}
