use crate::collector::cgroup::CgroupCollector;
use crate::collector::host::HostCollector;
use crate::collector::logs::{discover_log_paths, RingLogTailer};
use crate::crypto::handshake;
use crate::prom::serve_prometheus;
use crate::protocol::{read_raw_frame, write_raw_frame, Message, TelemetrySnapshot};
use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{broadcast, RwLock};
use tracing::{error, info, warn};
use zeroize::Zeroizing;

pub struct AgentConfig {
    pub bind: String,
    pub secret: String,
    pub interval_ms: u64,
    pub proc_root: PathBuf,
    pub cgroup_root: PathBuf,
    pub nucleus_state_dir: PathBuf,
    pub log_files: Vec<PathBuf>,
    pub log_ring_capacity: usize,
    pub unix_sock: Option<PathBuf>,
    pub prom_bind: Option<String>,
}

pub async fn run_agent(cfg: AgentConfig) -> Result<()> {
    let latest: Arc<RwLock<Option<TelemetrySnapshot>>> = Arc::new(RwLock::new(None));
    let (tx, _) = broadcast::channel::<Message>(64);

    if let Some(prom_addr) = cfg.prom_bind.clone() {
        let latest_prom = latest.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_prometheus(prom_addr, latest_prom).await {
                error!("Prometheus server error: {}", e);
            }
        });
    }

    if let Some(sock_path) = cfg.unix_sock.clone() {
        let tx_unix = tx.clone();
        let latest_unix = latest.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_unix_json(sock_path, tx_unix, latest_unix).await {
                error!("Unix JSON socket error: {}", e);
            }
        });
    }

    // Collector loop
    {
        let tx_col = tx.clone();
        let latest_col = latest.clone();
        let interval = Duration::from_millis(cfg.interval_ms.max(100));
        let proc_root = cfg.proc_root.clone();
        let cgroup_root = cfg.cgroup_root.clone();
        let nucleus_dir = cfg.nucleus_state_dir.clone();
        let log_paths = discover_log_paths(&cfg.log_files);
        let ring_cap = cfg.log_ring_capacity;

        tokio::spawn(async move {
            let mut host = HostCollector::new(&proc_root, 8);
            let cgroup = CgroupCollector::new(&cgroup_root, &proc_root, &nucleus_dir);
            let mut tailers: Vec<RingLogTailer> = log_paths
                .into_iter()
                .map(|p| RingLogTailer::new(p, ring_cap, true))
                .collect();

            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let h = host.collect();
                let containers = cgroup.collect();
                let snap = TelemetrySnapshot {
                    timestamp_ms: h.timestamp_ms,
                    hostname: h.hostname,
                    uptime_secs: h.uptime_secs,
                    cpu_total_pct: h.cpu_total_pct,
                    cpu_cores_pct: h.cpu_cores_pct,
                    load_1m: h.load_1m,
                    load_5m: h.load_5m,
                    load_15m: h.load_15m,
                    mem_total_kb: h.mem_total_kb,
                    mem_used_kb: h.mem_used_kb,
                    mem_available_kb: h.mem_available_kb,
                    swap_total_kb: h.swap_total_kb,
                    swap_used_kb: h.swap_used_kb,
                    open_fds: h.open_fds,
                    max_fds: h.max_fds,
                    disk_read_bps: h.disk_read_bps,
                    disk_write_bps: h.disk_write_bps,
                    net_rx_bps: h.net_rx_bps,
                    net_tx_bps: h.net_tx_bps,
                    top_procs: h.top_procs,
                    containers,
                };

                {
                    let mut guard = latest_col.write().await;
                    *guard = Some(snap.clone());
                }
                let _ = tx_col.send(Message::Snapshot(snap));

                for tailer in &mut tailers {
                    tailer.poll();
                    if let Some(batch) = tailer.drain_batch(100) {
                        let _ = tx_col.send(Message::Logs(batch));
                    }
                }
            }
        });
    }

    let listener = TcpListener::bind(&cfg.bind).await?;
    info!(
        "nanopulse agent listening on {} (1-RTT X25519 + ChaCha20-Poly1305)",
        cfg.bind
    );

    let secret = Arc::new(Zeroizing::new(cfg.secret.into_bytes()));
    loop {
        let (stream, addr) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let sec = secret.clone();
        let rx = tx.subscribe();
        let latest_snap = latest.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_encrypted_client(stream, &sec, rx, latest_snap).await {
                warn!("Client {} disconnected: {}", addr, e);
            }
        });
    }
}

async fn handle_encrypted_client<S>(
    mut stream: S,
    secret: &[u8],
    mut rx: broadcast::Receiver<Message>,
    latest: Arc<RwLock<Option<TelemetrySnapshot>>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut enc, mut dec) = handshake(&mut stream, secret, false).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);

    // Send immediate snapshot if available
    if let Some(snap) = latest.read().await.clone() {
        let ct = enc.encrypt(&Message::Snapshot(snap).encode())?;
        write_raw_frame(&mut writer, &ct).await?;
    }

    let mut include_logs = true;

    loop {
        tokio::select! {
            msg_res = rx.recv() => {
                match msg_res {
                    Ok(msg) => {
                        if matches!(msg, Message::Logs(_)) && !include_logs {
                            continue;
                        }
                        let ct = enc.encrypt(&msg.encode())?;
                        write_raw_frame(&mut writer, &ct).await?;
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("Slow client lagged by {} frames", n);
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            frame_res = read_raw_frame(&mut reader) => {
                let ct = frame_res?;
                let pt = dec.decrypt(&ct)?;
                match Message::decode(&pt)? {
                    Message::Ping(ts) => {
                        let ct = enc.encrypt(&Message::Pong(ts).encode())?;
                        write_raw_frame(&mut writer, &ct).await?;
                    }
                    Message::Subscribe { include_logs: logs, .. } => {
                        include_logs = logs;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

async fn serve_unix_json(
    sock_path: PathBuf,
    tx: broadcast::Sender<Message>,
    latest: Arc<RwLock<Option<TelemetrySnapshot>>>,
) -> Result<()> {
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)?;
    info!("Unix JSON stream listening on {}", sock_path.display());

    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut rx = tx.subscribe();
        let latest_snap = latest.clone();
        tokio::spawn(async move {
            if let Some(snap) = latest_snap.read().await.clone() {
                if let Ok(line) = serde_json::to_string(&snap) {
                    if stream
                        .write_all(format!("{line}\n").as_bytes())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
            while let Ok(msg) = rx.recv().await {
                let json_line = match msg {
                    Message::Snapshot(s) => serde_json::to_string(&s).ok(),
                    Message::Logs(l) => serde_json::to_string(&l).ok(),
                    _ => None,
                };
                if let Some(line) = json_line {
                    if stream
                        .write_all(format!("{line}\n").as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        });
    }
}
