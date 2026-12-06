use crate::crypto::handshake;
use crate::protocol::{read_raw_frame, write_raw_frame, LogBatch, Message, TelemetrySnapshot};
use anyhow::{Context, Result};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{self, ClearType},
};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::time::Duration;
use tokio::net::TcpStream;

pub struct TopConfig {
    pub connect: String,
    pub secret: String,
    pub json: bool,
    pub include_logs: bool,
}

pub async fn run_top(cfg: TopConfig) -> Result<()> {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&cfg.connect))
        .await
        .with_context(|| format!("Timed out connecting to nanopulse agent at {}", cfg.connect))?
        .with_context(|| format!("Failed to connect to nanopulse agent at {}", cfg.connect))?;
    let _ = stream.set_nodelay(true);
    let (mut enc, mut dec) = handshake(&mut stream, cfg.secret.as_bytes(), true).await?;

    let sub = Message::Subscribe {
        include_logs: cfg.include_logs,
        interval_ms: 1000,
    };
    let ct = enc.encrypt(&sub.encode())?;
    write_raw_frame(&mut stream, &ct).await?;

    if cfg.json {
        loop {
            let raw = read_raw_frame(&mut stream).await?;
            let pt = dec.decrypt(&raw)?;
            match Message::decode(&pt)? {
                Message::Snapshot(s) => {
                    println!("{}", serde_json::to_string(&s)?);
                }
                Message::Logs(l) => {
                    println!("{}", serde_json::to_string(&l)?);
                }
                _ => {}
            }
        }
    } else {
        run_tui(stream, dec).await
    }
}

async fn run_tui(mut stream: TcpStream, mut dec: crate::crypto::Decryptor) -> Result<()> {
    terminal::enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, terminal::EnterAlternateScreen, cursor::Hide)?;

    let mut latest_snap: Option<TelemetrySnapshot> = None;
    let mut recent_logs: VecDeque<String> = VecDeque::with_capacity(12);

    let res = loop {
        while event::poll(Duration::from_millis(10))? {
            if let Event::Key(k) = event::read()? {
                if k.code == KeyCode::Char('q')
                    || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL))
                {
                    break;
                }
            }
        }

        // Non-blocking check with short timeout so keyboard stays responsive
        match tokio::time::timeout(Duration::from_millis(200), read_raw_frame(&mut stream)).await {
            Ok(Ok(raw)) => {
                let pt = match dec.decrypt(&raw) {
                    Ok(p) => p,
                    Err(e) => break Err(e),
                };
                match Message::decode(&pt)? {
                    Message::Snapshot(s) => latest_snap = Some(s),
                    Message::Logs(batch) => push_logs(&mut recent_logs, batch),
                    _ => {}
                }
                render_frame(&mut stdout, latest_snap.as_ref(), &recent_logs)?;
            }
            Ok(Err(e)) => break Err(e),
            Err(_) => {
                // Timeout: poll keys again
                if event::poll(Duration::from_millis(1))? {
                    if let Event::Key(k) = event::read()? {
                        if k.code == KeyCode::Char('q')
                            || (k.code == KeyCode::Char('c')
                                && k.modifiers.contains(KeyModifiers::CONTROL))
                        {
                            break Ok(());
                        }
                    }
                }
            }
        }
    };

    let _ = execute!(stdout, cursor::Show, terminal::LeaveAlternateScreen);
    let _ = terminal::disable_raw_mode();
    res
}

fn push_logs(buf: &mut VecDeque<String>, batch: LogBatch) {
    if batch.dropped > 0 {
        if buf.len() >= 10 {
            buf.pop_front();
        }
        buf.push_back(format!(
            "[{}] ... dropped {} lines ...",
            batch.source, batch.dropped
        ));
    }
    for line in batch.lines {
        if buf.len() >= 10 {
            buf.pop_front();
        }
        buf.push_back(format!("[{}] {}", batch.source, line));
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn render_frame(
    out: &mut io::Stdout,
    snap: Option<&TelemetrySnapshot>,
    logs: &VecDeque<String>,
) -> Result<()> {
    execute!(out, cursor::MoveTo(0, 0), terminal::Clear(ClearType::All))?;
    let Some(s) = snap else {
        write!(
            out,
            "Waiting for telemetry from agent... (press 'q' to quit)\r\n"
        )?;
        out.flush()?;
        return Ok(());
    };

    write!(
        out,
        "nanopulse | host: {} | up: {}s | load: {:.2} {:.2} {:.2} | press 'q' to quit\r\n",
        s.hostname, s.uptime_secs, s.load_1m, s.load_5m, s.load_15m
    )?;
    write!(
        out,
        "CPU: {:5.1}% ({} cores) | RAM: {} / {} | Swap: {} / {} | FDs: {}/{}\r\n",
        s.cpu_total_pct,
        s.cpu_cores_pct.len(),
        format_bytes(s.mem_used_kb * 1024),
        format_bytes(s.mem_total_kb * 1024),
        format_bytes(s.swap_used_kb * 1024),
        format_bytes(s.swap_total_kb * 1024),
        s.open_fds,
        s.max_fds
    )?;
    write!(
        out,
        "Disk: R {}/s  W {}/s | Net: RX {}/s  TX {}/s\r\n\r\n",
        format_bytes(s.disk_read_bps),
        format_bytes(s.disk_write_bps),
        format_bytes(s.net_rx_bps),
        format_bytes(s.net_tx_bps)
    )?;

    write!(out, "CONTAINERS ({}):\r\n", s.containers.len())?;
    write!(
        out,
        "  {:<16} {:<10} {:>10} {:>10} {:>6} {:>10} IP\r\n",
        "NAME", "RUNTIME", "CPU(ms)", "RSS", "PIDS", "THROTTLED"
    )?;
    for c in s.containers.iter().take(8) {
        write!(
            out,
            "  {:<16} {:<10} {:>10} {:>10} {:>6} {:>10} {}\r\n",
            c.name,
            format!("{:?}", c.runtime).to_lowercase(),
            c.cpu_usage_usec / 1000,
            format_bytes(c.mem_rss_bytes),
            c.pids_current,
            c.nr_throttled,
            c.ip
        )?;
    }

    write!(out, "\r\nTOP PROCESSES:\r\n")?;
    write!(
        out,
        "  {:>7} {:<20} {:>7} {:>10}\r\n",
        "PID", "NAME", "CPU%", "RSS"
    )?;
    for p in s.top_procs.iter().take(6) {
        write!(
            out,
            "  {:>7} {:<20} {:>6.1}% {:>10}\r\n",
            p.pid,
            p.name.chars().take(20).collect::<String>(),
            p.cpu_pct,
            format_bytes(p.rss_kb * 1024)
        )?;
    }

    if !logs.is_empty() {
        write!(out, "\r\nRECENT LOGS:\r\n")?;
        for line in logs {
            write!(out, "  {}\r\n", line)?;
        }
    }

    out.flush()?;
    Ok(())
}
