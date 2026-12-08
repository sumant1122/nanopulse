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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::time::timeout;
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);

pub struct TopConfig {
    pub connect: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub json: bool,
    pub include_logs: bool,
}

fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn connect_and_subscribe(
    cfg: &TopConfig,
) -> Result<(
    TcpStream,
    crate::crypto::Encryptor,
    crate::crypto::Decryptor,
)> {
    let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(&cfg.connect))
        .await
        .with_context(|| format!("Timed out connecting to nanopulse agent at {}", cfg.connect))?
        .with_context(|| format!("Failed to connect to nanopulse agent at {}", cfg.connect))?;
    let _ = stream.set_nodelay(true);
    let (mut enc, dec) = handshake(&mut stream, &cfg.secret, true).await?;

    let sub = Message::Subscribe {
        include_logs: cfg.include_logs,
        interval_ms: 1000,
    };
    let ct = enc.encrypt(&sub.encode())?;
    write_raw_frame(&mut stream, &ct).await?;
    Ok((stream, enc, dec))
}

pub async fn run_top(cfg: TopConfig) -> Result<()> {
    if cfg.json {
        let (stream, mut enc, mut dec) = connect_and_subscribe(&cfg).await?;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.tick().await;

        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    let ct = enc.encrypt(&Message::Ping(current_timestamp_ms()).encode())?;
                    write_raw_frame(&mut writer, &ct).await?;
                }
                frame_res = timeout(IDLE_READ_TIMEOUT, read_raw_frame(&mut reader)) => {
                    let raw = frame_res
                        .context("Timed out waiting for telemetry from agent")??;
                    let pt = dec.decrypt(&raw)?;
                    match Message::decode(&pt)? {
                        Message::Snapshot(s) => {
                            println!("{}", serde_json::to_string(&s)?);
                        }
                        Message::Logs(l) => {
                            println!("{}", serde_json::to_string(&l)?);
                        }
                        Message::Ping(ts) => {
                            let ct = enc.encrypt(&Message::Pong(ts).encode())?;
                            write_raw_frame(&mut writer, &ct).await?;
                        }
                        _ => {}
                    }
                }
            }
        }
    } else {
        run_tui(&cfg).await
    }
}

fn poll_quit_key(wait_ms: u64) -> Result<bool> {
    while event::poll(Duration::from_millis(wait_ms))? {
        if let Event::Key(k) = event::read()? {
            if k.code == KeyCode::Char('q')
                || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

async fn run_tui(cfg: &TopConfig) -> Result<()> {
    terminal::enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, terminal::EnterAlternateScreen, cursor::Hide)?;

    let mut latest_snap: Option<TelemetrySnapshot> = None;
    let mut recent_logs: VecDeque<String> = VecDeque::with_capacity(12);
    let mut backoff_secs = 1u64;

    let res: Result<()> = 'outer: loop {
        let (stream, mut enc, mut dec) = match connect_and_subscribe(cfg).await {
            Ok(conn) => {
                backoff_secs = 1;
                conn
            }
            Err(e) => {
                let msg = format!("Disconnected ({e:#}) — retrying in {backoff_secs}s...");
                render_frame(&mut stdout, latest_snap.as_ref(), &recent_logs, Some(&msg))?;
                let deadline = Instant::now() + Duration::from_secs(backoff_secs);
                while Instant::now() < deadline {
                    if poll_quit_key(50)? {
                        break 'outer Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                backoff_secs = (backoff_secs * 2).min(10);
                continue;
            }
        };

        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.tick().await;
        let mut last_rx = Instant::now();

        loop {
            if poll_quit_key(10)? {
                break 'outer Ok(());
            }

            if last_rx.elapsed() >= IDLE_READ_TIMEOUT {
                let _ = render_frame(
                    &mut stdout,
                    latest_snap.as_ref(),
                    &recent_logs,
                    Some("Connection idle timeout — reconnecting..."),
                );
                break;
            }

            tokio::select! {
                _ = keepalive.tick() => {
                    let ct = match enc.encrypt(&Message::Ping(current_timestamp_ms()).encode()) {
                        Ok(c) => c,
                        Err(_) => break,
                    };
                    if write_raw_frame(&mut writer, &ct).await.is_err() {
                        break;
                    }
                }
                frame_res = timeout(Duration::from_millis(200), read_raw_frame(&mut reader)) => {
                    match frame_res {
                        Ok(Ok(raw)) => {
                            last_rx = Instant::now();
                            let pt = match dec.decrypt(&raw) {
                                Ok(p) => p,
                                Err(_) => break,
                            };
                            match Message::decode(&pt) {
                                Ok(Message::Snapshot(s)) => latest_snap = Some(s),
                                Ok(Message::Logs(batch)) => push_logs(&mut recent_logs, batch),
                                Ok(Message::Ping(ts)) => {
                                    if let Ok(ct) = enc.encrypt(&Message::Pong(ts).encode()) {
                                        let _ = write_raw_frame(&mut writer, &ct).await;
                                    }
                                }
                                Ok(_) => {}
                                Err(_) => break,
                            }
                            render_frame(
                                &mut stdout,
                                latest_snap.as_ref(),
                                &recent_logs,
                                None,
                            )?;
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {
                            // Short read poll timeout; loop back to check keys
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
    status_msg: Option<&str>,
) -> Result<()> {
    execute!(out, cursor::MoveTo(0, 0), terminal::Clear(ClearType::All))?;
    if let Some(status) = status_msg {
        write!(out, "[STATUS] {status}\r\n")?;
    }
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

    write!(out, "\r\nTOP PROCESSES:\r\n",)?;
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
        for l in logs {
            write!(out, "  {l}\r\n")?;
        }
    }

    out.flush()?;
    Ok(())
}
