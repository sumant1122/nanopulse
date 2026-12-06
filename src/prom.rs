use crate::protocol::TelemetrySnapshot;
use anyhow::Result;
use std::fmt::Write as _;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tracing::{info, warn};

pub async fn serve_prometheus(
    bind_addr: String,
    latest: Arc<RwLock<Option<TelemetrySnapshot>>>,
) -> Result<()> {
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(
        "Prometheus /metrics endpoint listening on http://{}/metrics",
        bind_addr
    );

    loop {
        let (mut socket, _) = listener.accept().await?;
        let state = latest.clone();
        tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];
            let _ = socket.read(&mut req_buf).await;
            let req_str = String::from_utf8_lossy(&req_buf);
            let is_metrics = req_str.starts_with("GET /metrics") || req_str.starts_with("GET / ");

            let (status, body) = if is_metrics {
                let guard = state.read().await;
                match guard.as_ref() {
                    Some(snap) => ("200 OK", format_prometheus(snap)),
                    None => (
                        "503 Service Unavailable",
                        "# no telemetry snapshot yet\n".to_string(),
                    ),
                }
            } else {
                ("404 Not Found", "not found\n".to_string())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if let Err(e) = socket.write_all(resp.as_bytes()).await {
                warn!("Prometheus write error: {}", e);
            }
        });
    }
}

pub fn format_prometheus(s: &TelemetrySnapshot) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "# TYPE nanopulse_cpu_total_percent gauge");
    let _ = writeln!(
        out,
        "nanopulse_cpu_total_percent{{host=\"{}\"}} {:.2}",
        s.hostname, s.cpu_total_pct
    );
    let _ = writeln!(out, "# TYPE nanopulse_load1 gauge");
    let _ = writeln!(
        out,
        "nanopulse_load1{{host=\"{}\"}} {:.2}",
        s.hostname, s.load_1m
    );
    let _ = writeln!(out, "# TYPE nanopulse_memory_used_bytes gauge");
    let _ = writeln!(
        out,
        "nanopulse_memory_used_bytes{{host=\"{}\"}} {}",
        s.hostname,
        s.mem_used_kb * 1024
    );
    let _ = writeln!(out, "# TYPE nanopulse_memory_total_bytes gauge");
    let _ = writeln!(
        out,
        "nanopulse_memory_total_bytes{{host=\"{}\"}} {}",
        s.hostname,
        s.mem_total_kb * 1024
    );
    let _ = writeln!(out, "# TYPE nanopulse_open_fds gauge");
    let _ = writeln!(
        out,
        "nanopulse_open_fds{{host=\"{}\"}} {}",
        s.hostname, s.open_fds
    );
    let _ = writeln!(out, "# TYPE nanopulse_disk_read_bytes_per_sec gauge");
    let _ = writeln!(
        out,
        "nanopulse_disk_read_bytes_per_sec{{host=\"{}\"}} {}",
        s.hostname, s.disk_read_bps
    );
    let _ = writeln!(out, "# TYPE nanopulse_disk_write_bytes_per_sec gauge");
    let _ = writeln!(
        out,
        "nanopulse_disk_write_bytes_per_sec{{host=\"{}\"}} {}",
        s.hostname, s.disk_write_bps
    );
    let _ = writeln!(out, "# TYPE nanopulse_net_rx_bytes_per_sec gauge");
    let _ = writeln!(
        out,
        "nanopulse_net_rx_bytes_per_sec{{host=\"{}\"}} {}",
        s.hostname, s.net_rx_bps
    );
    let _ = writeln!(out, "# TYPE nanopulse_net_tx_bytes_per_sec gauge");
    let _ = writeln!(
        out,
        "nanopulse_net_tx_bytes_per_sec{{host=\"{}\"}} {}",
        s.hostname, s.net_tx_bps
    );

    for c in &s.containers {
        let rt = format!("{:?}", c.runtime).to_lowercase();
        let _ = writeln!(
            out,
            "nanopulse_container_memory_bytes{{host=\"{}\",container=\"{}\",runtime=\"{}\"}} {}",
            s.hostname, c.name, rt, c.mem_current_bytes
        );
        let _ = writeln!(
            out,
            "nanopulse_container_cpu_usage_usec{{host=\"{}\",container=\"{}\",runtime=\"{}\"}} {}",
            s.hostname, c.name, rt, c.cpu_usage_usec
        );
        let _ = writeln!(
            out,
            "nanopulse_container_pids{{host=\"{}\",container=\"{}\",runtime=\"{}\"}} {}",
            s.hostname, c.name, rt, c.pids_current
        );
    }
    out
}
