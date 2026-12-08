use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::convert::TryInto;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MSG_SNAPSHOT: u8 = 0x01;
pub const MSG_LOGS: u8 = 0x02;
pub const MSG_PING: u8 = 0x03;
pub const MSG_PONG: u8 = 0x04;
pub const MSG_SUBSCRIBE: u8 = 0x05;

pub const MAX_FRAME_SIZE: usize = 262_144; // 256 KB max encrypted frame

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerRuntime {
    Nucleus = 1,
    Docker = 2,
    Containerd = 3,
    Other = 4,
    Podman = 5,
}

impl ContainerRuntime {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Nucleus,
            2 => Self::Docker,
            3 => Self::Containerd,
            5 => Self::Podman,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcStat {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f32,
    pub rss_kb: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainerMetrics {
    pub id: String,
    pub name: String,
    pub runtime: ContainerRuntime,
    pub cpu_usage_usec: u64,
    pub cpu_throttled_usec: u64,
    pub nr_throttled: u64,
    pub mem_current_bytes: u64,
    pub mem_rss_bytes: u64,
    pub pids_current: u64,
    pub ip: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub timestamp_ms: u64,
    pub hostname: String,
    pub uptime_secs: u64,
    pub cpu_total_pct: f32,
    pub cpu_cores_pct: Vec<f32>,
    pub load_1m: f32,
    pub load_5m: f32,
    pub load_15m: f32,
    pub mem_total_kb: u64,
    pub mem_used_kb: u64,
    pub mem_available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_used_kb: u64,
    pub open_fds: u64,
    pub max_fds: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub top_procs: Vec<ProcStat>,
    pub containers: Vec<ContainerMetrics>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogBatch {
    pub source: String,
    pub dropped: u64,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Snapshot(TelemetrySnapshot),
    Logs(LogBatch),
    Ping(u64),
    Pong(u64),
    Subscribe {
        include_logs: bool,
        interval_ms: u16,
    },
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize) as u16;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&bytes[..len as usize]);
}

fn read_str(cur: &mut &[u8]) -> Result<String> {
    if cur.len() < 2 {
        bail!("Truncated string length");
    }
    let len = u16::from_be_bytes(cur[0..2].try_into()?) as usize;
    *cur = &cur[2..];
    if cur.len() < len {
        bail!("Truncated string bytes");
    }
    let s = String::from_utf8_lossy(&cur[..len]).to_string();
    *cur = &cur[len..];
    Ok(s)
}

fn read_u8(cur: &mut &[u8]) -> Result<u8> {
    if cur.is_empty() {
        bail!("Unexpected EOF reading u8");
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

fn read_u16(cur: &mut &[u8]) -> Result<u16> {
    if cur.len() < 2 {
        bail!("Unexpected EOF reading u16");
    }
    let v = u16::from_be_bytes(cur[0..2].try_into()?);
    *cur = &cur[2..];
    Ok(v)
}

fn read_u32(cur: &mut &[u8]) -> Result<u32> {
    if cur.len() < 4 {
        bail!("Unexpected EOF reading u32");
    }
    let v = u32::from_be_bytes(cur[0..4].try_into()?);
    *cur = &cur[4..];
    Ok(v)
}

fn read_u64(cur: &mut &[u8]) -> Result<u64> {
    if cur.len() < 8 {
        bail!("Unexpected EOF reading u64");
    }
    let v = u64::from_be_bytes(cur[0..8].try_into()?);
    *cur = &cur[8..];
    Ok(v)
}

fn pct_to_bp(pct: f32) -> u16 {
    (pct.clamp(0.0, 100.0) * 100.0).round() as u16
}

fn bp_to_pct(bp: u16) -> f32 {
    bp as f32 / 100.0
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        match self {
            Message::Snapshot(s) => {
                buf.push(MSG_SNAPSHOT);
                buf.extend_from_slice(&s.timestamp_ms.to_be_bytes());
                push_str(&mut buf, &s.hostname);
                buf.extend_from_slice(&s.uptime_secs.to_be_bytes());
                buf.extend_from_slice(&pct_to_bp(s.cpu_total_pct).to_be_bytes());

                let core_cnt = s.cpu_cores_pct.len().min(u16::MAX as usize) as u16;
                buf.extend_from_slice(&core_cnt.to_be_bytes());
                for &c in s.cpu_cores_pct.iter().take(core_cnt as usize) {
                    buf.extend_from_slice(&pct_to_bp(c).to_be_bytes());
                }

                buf.extend_from_slice(&((s.load_1m.max(0.0) * 100.0).round() as u16).to_be_bytes());
                buf.extend_from_slice(&((s.load_5m.max(0.0) * 100.0).round() as u16).to_be_bytes());
                buf.extend_from_slice(
                    &((s.load_15m.max(0.0) * 100.0).round() as u16).to_be_bytes(),
                );

                buf.extend_from_slice(&s.mem_total_kb.to_be_bytes());
                buf.extend_from_slice(&s.mem_used_kb.to_be_bytes());
                buf.extend_from_slice(&s.mem_available_kb.to_be_bytes());
                buf.extend_from_slice(&s.swap_total_kb.to_be_bytes());
                buf.extend_from_slice(&s.swap_used_kb.to_be_bytes());
                buf.extend_from_slice(&s.open_fds.to_be_bytes());
                buf.extend_from_slice(&s.max_fds.to_be_bytes());
                buf.extend_from_slice(&s.disk_read_bps.to_be_bytes());
                buf.extend_from_slice(&s.disk_write_bps.to_be_bytes());
                buf.extend_from_slice(&s.net_rx_bps.to_be_bytes());
                buf.extend_from_slice(&s.net_tx_bps.to_be_bytes());

                let proc_cnt = s.top_procs.len().min(u16::MAX as usize) as u16;
                buf.extend_from_slice(&proc_cnt.to_be_bytes());
                for p in s.top_procs.iter().take(proc_cnt as usize) {
                    buf.extend_from_slice(&p.pid.to_be_bytes());
                    push_str(&mut buf, &p.name);
                    buf.extend_from_slice(&pct_to_bp(p.cpu_pct).to_be_bytes());
                    buf.extend_from_slice(&p.rss_kb.to_be_bytes());
                }

                let ctr_cnt = s.containers.len().min(u16::MAX as usize) as u16;
                buf.extend_from_slice(&ctr_cnt.to_be_bytes());
                for c in s.containers.iter().take(ctr_cnt as usize) {
                    push_str(&mut buf, &c.id);
                    push_str(&mut buf, &c.name);
                    buf.push(c.runtime as u8);
                    buf.extend_from_slice(&c.cpu_usage_usec.to_be_bytes());
                    buf.extend_from_slice(&c.cpu_throttled_usec.to_be_bytes());
                    buf.extend_from_slice(&c.nr_throttled.to_be_bytes());
                    buf.extend_from_slice(&c.mem_current_bytes.to_be_bytes());
                    buf.extend_from_slice(&c.mem_rss_bytes.to_be_bytes());
                    buf.extend_from_slice(&c.pids_current.to_be_bytes());
                    push_str(&mut buf, &c.ip);
                    push_str(&mut buf, &c.status);
                }
            }
            Message::Logs(batch) => {
                buf.push(MSG_LOGS);
                push_str(&mut buf, &batch.source);
                buf.extend_from_slice(&batch.dropped.to_be_bytes());
                let cnt = batch.lines.len().min(u16::MAX as usize) as u16;
                buf.extend_from_slice(&cnt.to_be_bytes());
                for line in batch.lines.iter().take(cnt as usize) {
                    push_str(&mut buf, line);
                }
            }
            Message::Ping(ts) => {
                buf.push(MSG_PING);
                buf.extend_from_slice(&ts.to_be_bytes());
            }
            Message::Pong(ts) => {
                buf.push(MSG_PONG);
                buf.extend_from_slice(&ts.to_be_bytes());
            }
            Message::Subscribe {
                include_logs,
                interval_ms,
            } => {
                buf.push(MSG_SUBSCRIBE);
                buf.push(u8::from(*include_logs));
                buf.extend_from_slice(&interval_ms.to_be_bytes());
            }
        }
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            bail!("Empty frame payload");
        }
        let msg_type = bytes[0];
        let mut cur = &bytes[1..];

        match msg_type {
            MSG_SNAPSHOT => {
                let timestamp_ms = read_u64(&mut cur)?;
                let hostname = read_str(&mut cur)?;
                let uptime_secs = read_u64(&mut cur)?;
                let cpu_total_pct = bp_to_pct(read_u16(&mut cur)?);

                let core_cnt = read_u16(&mut cur)? as usize;
                let mut cpu_cores_pct = Vec::with_capacity(core_cnt);
                for _ in 0..core_cnt {
                    cpu_cores_pct.push(bp_to_pct(read_u16(&mut cur)?));
                }

                let load_1m = read_u16(&mut cur)? as f32 / 100.0;
                let load_5m = read_u16(&mut cur)? as f32 / 100.0;
                let load_15m = read_u16(&mut cur)? as f32 / 100.0;

                let mem_total_kb = read_u64(&mut cur)?;
                let mem_used_kb = read_u64(&mut cur)?;
                let mem_available_kb = read_u64(&mut cur)?;
                let swap_total_kb = read_u64(&mut cur)?;
                let swap_used_kb = read_u64(&mut cur)?;
                let open_fds = read_u64(&mut cur)?;
                let max_fds = read_u64(&mut cur)?;
                let disk_read_bps = read_u64(&mut cur)?;
                let disk_write_bps = read_u64(&mut cur)?;
                let net_rx_bps = read_u64(&mut cur)?;
                let net_tx_bps = read_u64(&mut cur)?;

                let proc_cnt = read_u16(&mut cur)? as usize;
                let mut top_procs = Vec::with_capacity(proc_cnt);
                for _ in 0..proc_cnt {
                    top_procs.push(ProcStat {
                        pid: read_u32(&mut cur)?,
                        name: read_str(&mut cur)?,
                        cpu_pct: bp_to_pct(read_u16(&mut cur)?),
                        rss_kb: read_u64(&mut cur)?,
                    });
                }

                let ctr_cnt = read_u16(&mut cur)? as usize;
                let mut containers = Vec::with_capacity(ctr_cnt);
                for _ in 0..ctr_cnt {
                    containers.push(ContainerMetrics {
                        id: read_str(&mut cur)?,
                        name: read_str(&mut cur)?,
                        runtime: ContainerRuntime::from_u8(read_u8(&mut cur)?),
                        cpu_usage_usec: read_u64(&mut cur)?,
                        cpu_throttled_usec: read_u64(&mut cur)?,
                        nr_throttled: read_u64(&mut cur)?,
                        mem_current_bytes: read_u64(&mut cur)?,
                        mem_rss_bytes: read_u64(&mut cur)?,
                        pids_current: read_u64(&mut cur)?,
                        ip: read_str(&mut cur)?,
                        status: read_str(&mut cur)?,
                    });
                }

                Ok(Message::Snapshot(TelemetrySnapshot {
                    timestamp_ms,
                    hostname,
                    uptime_secs,
                    cpu_total_pct,
                    cpu_cores_pct,
                    load_1m,
                    load_5m,
                    load_15m,
                    mem_total_kb,
                    mem_used_kb,
                    mem_available_kb,
                    swap_total_kb,
                    swap_used_kb,
                    open_fds,
                    max_fds,
                    disk_read_bps,
                    disk_write_bps,
                    net_rx_bps,
                    net_tx_bps,
                    top_procs,
                    containers,
                }))
            }
            MSG_LOGS => {
                let source = read_str(&mut cur)?;
                let dropped = read_u64(&mut cur)?;
                let cnt = read_u16(&mut cur)? as usize;
                let mut lines = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    lines.push(read_str(&mut cur)?);
                }
                Ok(Message::Logs(LogBatch {
                    source,
                    dropped,
                    lines,
                }))
            }
            MSG_PING => Ok(Message::Ping(read_u64(&mut cur)?)),
            MSG_PONG => Ok(Message::Pong(read_u64(&mut cur)?)),
            MSG_SUBSCRIBE => {
                let include_logs = read_u8(&mut cur)? != 0;
                let interval_ms = read_u16(&mut cur)?;
                Ok(Message::Subscribe {
                    include_logs,
                    interval_ms,
                })
            }
            other => bail!("Unknown message type: 0x{:02x}", other),
        }
    }
}

/// Reads a length-prefixed raw frame from an async stream.
pub async fn read_raw_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    if len > MAX_FRAME_SIZE + 64 {
        bail!("Frame size exceeds maximum allowed limit: {} bytes", len);
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Writes a length-prefixed raw frame to an async stream.
pub async fn write_raw_frame<W: AsyncWrite + Unpin>(writer: &mut W, data: &[u8]) -> Result<()> {
    let len = data.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_roundtrip_compact_size() {
        let snap = TelemetrySnapshot {
            timestamp_ms: 1_700_000_000_000,
            hostname: "edge-node-01".to_string(),
            uptime_secs: 86400,
            cpu_total_pct: 42.35,
            cpu_cores_pct: vec![10.5, 74.2, 55.0, 29.7],
            load_1m: 1.25,
            load_5m: 0.95,
            load_15m: 0.80,
            mem_total_kb: 16_384_000,
            mem_used_kb: 6_144_000,
            mem_available_kb: 10_240_000,
            swap_total_kb: 2_048_000,
            swap_used_kb: 128_000,
            open_fds: 2048,
            max_fds: 1_048_576,
            disk_read_bps: 1_048_576,
            disk_write_bps: 524_288,
            net_rx_bps: 2_500_000,
            net_tx_bps: 1_200_000,
            top_procs: vec![ProcStat {
                pid: 1234,
                name: "nucleus".to_string(),
                cpu_pct: 12.34,
                rss_kb: 45_000,
            }],
            containers: vec![ContainerMetrics {
                id: "web-01".to_string(),
                name: "web-01".to_string(),
                runtime: ContainerRuntime::Nucleus,
                cpu_usage_usec: 9_876_543,
                cpu_throttled_usec: 12_000,
                nr_throttled: 3,
                mem_current_bytes: 67_108_864,
                mem_rss_bytes: 50_331_648,
                pids_current: 14,
                ip: "10.0.0.5".to_string(),
                status: "running".to_string(),
            }],
        };

        let encoded = Message::Snapshot(snap.clone()).encode();
        assert!(
            encoded.len() < 300,
            "Expected compact binary frame, got {} bytes",
            encoded.len()
        );

        let decoded = Message::decode(&encoded).unwrap();
        assert_eq!(decoded, Message::Snapshot(snap));
    }

    #[test]
    fn test_log_batch_roundtrip() {
        let msg = Message::Logs(LogBatch {
            source: "/var/log/conveyor.log".to_string(),
            dropped: 5,
            lines: vec!["line 1".to_string(), "line 2".to_string()],
        });
        let encoded = msg.encode();
        assert_eq!(Message::decode(&encoded).unwrap(), msg);
    }
}
