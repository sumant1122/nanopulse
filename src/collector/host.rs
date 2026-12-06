use crate::protocol::ProcStat;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, Default)]
struct CpuTimes {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
}

impl CpuTimes {
    fn total(&self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }

    fn busy(&self) -> u64 {
        self.total().saturating_sub(self.idle + self.iowait)
    }

    fn usage_pct_since(&self, prev: &CpuTimes) -> f32 {
        let total_delta = self.total().saturating_sub(prev.total());
        if total_delta == 0 {
            return 0.0;
        }
        let busy_delta = self.busy().saturating_sub(prev.busy());
        ((busy_delta as f64 / total_delta as f64) * 100.0).clamp(0.0, 100.0) as f32
    }
}

#[derive(Debug, Clone, Default)]
pub struct HostMetrics {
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
}

pub struct HostCollector {
    proc_root: PathBuf,
    prev_total_cpu: Option<CpuTimes>,
    prev_core_cpus: Vec<CpuTimes>,
    prev_disk_sectors: Option<(u64, u64)>,
    prev_net_bytes: Option<(u64, u64)>,
    prev_proc_ticks: HashMap<u32, u64>,
    prev_tick_at: Option<Instant>,
    top_n: usize,
}

impl HostCollector {
    pub fn new(proc_root: impl Into<PathBuf>, top_n: usize) -> Self {
        Self {
            proc_root: proc_root.into(),
            prev_total_cpu: None,
            prev_core_cpus: Vec::new(),
            prev_disk_sectors: None,
            prev_net_bytes: None,
            prev_proc_ticks: HashMap::new(),
            prev_tick_at: None,
            top_n,
        }
    }

    pub fn collect(&mut self) -> HostMetrics {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let now = Instant::now();
        let elapsed_secs = self
            .prev_tick_at
            .map(|t| now.duration_since(t).as_secs_f64().max(0.001))
            .unwrap_or(1.0);

        let hostname = read_hostname(&self.proc_root);

        if !self.proc_root.exists() {
            self.prev_tick_at = Some(now);
            return HostMetrics {
                timestamp_ms: now_ms,
                hostname,
                ..Default::default()
            };
        }

        let (total_cpu, core_cpus) = parse_proc_stat(&self.proc_root.join("stat"));
        let cpu_total_pct = self
            .prev_total_cpu
            .as_ref()
            .map(|p| total_cpu.usage_pct_since(p))
            .unwrap_or(0.0);

        let cpu_cores_pct: Vec<f32> = core_cpus
            .iter()
            .enumerate()
            .map(|(i, cur)| {
                self.prev_core_cpus
                    .get(i)
                    .map(|p| cur.usage_pct_since(p))
                    .unwrap_or(0.0)
            })
            .collect();

        let total_cpu_delta = self
            .prev_total_cpu
            .as_ref()
            .map(|p| total_cpu.total().saturating_sub(p.total()))
            .unwrap_or(0);

        self.prev_total_cpu = Some(total_cpu);
        self.prev_core_cpus = core_cpus;

        let mem = parse_proc_meminfo(&self.proc_root.join("meminfo"));
        let (load_1m, load_5m, load_15m) = parse_proc_loadavg(&self.proc_root.join("loadavg"));
        let uptime_secs = parse_proc_uptime(&self.proc_root.join("uptime"));
        let (open_fds, max_fds) = parse_file_nr(&self.proc_root.join("sys/fs/file-nr"));

        let (read_sectors, write_sectors) = parse_diskstats(&self.proc_root.join("diskstats"));
        let (disk_read_bps, disk_write_bps) = match self.prev_disk_sectors {
            Some((pr, pw)) => (
                ((read_sectors.saturating_sub(pr) * 512) as f64 / elapsed_secs) as u64,
                ((write_sectors.saturating_sub(pw) * 512) as f64 / elapsed_secs) as u64,
            ),
            None => (0, 0),
        };
        self.prev_disk_sectors = Some((read_sectors, write_sectors));

        let (rx_bytes, tx_bytes) = parse_net_dev(&self.proc_root.join("net/dev"));
        let (net_rx_bps, net_tx_bps) = match self.prev_net_bytes {
            Some((prx, ptx)) => (
                (rx_bytes.saturating_sub(prx) as f64 / elapsed_secs) as u64,
                (tx_bytes.saturating_sub(ptx) as f64 / elapsed_secs) as u64,
            ),
            None => (0, 0),
        };
        self.prev_net_bytes = Some((rx_bytes, tx_bytes));

        let top_procs = self.collect_top_procs(total_cpu_delta);
        self.prev_tick_at = Some(now);

        HostMetrics {
            timestamp_ms: now_ms,
            hostname,
            uptime_secs,
            cpu_total_pct,
            cpu_cores_pct,
            load_1m,
            load_5m,
            load_15m,
            mem_total_kb: mem.total_kb,
            mem_used_kb: mem.used_kb,
            mem_available_kb: mem.available_kb,
            swap_total_kb: mem.swap_total_kb,
            swap_used_kb: mem.swap_used_kb,
            open_fds,
            max_fds,
            disk_read_bps,
            disk_write_bps,
            net_rx_bps,
            net_tx_bps,
            top_procs,
        }
    }

    fn collect_top_procs(&mut self, total_cpu_delta: u64) -> Vec<ProcStat> {
        let mut next_ticks = HashMap::new();
        let mut procs = Vec::new();
        let num_cores = self.prev_core_cpus.len().max(1) as f64;

        let Ok(entries) = fs::read_dir(&self.proc_root) else {
            return procs;
        };

        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };

            let pdir = entry.path();
            let Some((name, ticks)) = parse_pid_stat(&pdir.join("stat")) else {
                continue;
            };
            next_ticks.insert(pid, ticks);

            let cpu_pct = if total_cpu_delta > 0 {
                if let Some(&prev) = self.prev_proc_ticks.get(&pid) {
                    let dt = ticks.saturating_sub(prev);
                    ((dt as f64 / total_cpu_delta as f64) * 100.0 * num_cores).clamp(0.0, 100.0)
                        as f32
                } else {
                    0.0
                }
            } else {
                0.0
            };

            let rss_kb = parse_pid_statm_rss_kb(&pdir.join("statm")).unwrap_or(0);
            procs.push(ProcStat {
                pid,
                name,
                cpu_pct,
                rss_kb,
            });
        }

        self.prev_proc_ticks = next_ticks;
        procs.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.rss_kb.cmp(&a.rss_kb))
        });
        procs.truncate(self.top_n);
        procs
    }
}

fn read_hostname(proc_root: &Path) -> String {
    if let Ok(h) = fs::read_to_string(proc_root.join("sys/kernel/hostname")) {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(h) = fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".to_string())
}

fn parse_cpu_line(fields: &[&str]) -> CpuTimes {
    let get = |idx: usize| -> u64 {
        fields
            .get(idx)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
    };
    CpuTimes {
        user: get(1),
        nice: get(2),
        system: get(3),
        idle: get(4),
        iowait: get(5),
        irq: get(6),
        softirq: get(7),
        steal: get(8),
    }
}

fn parse_proc_stat(path: &Path) -> (CpuTimes, Vec<CpuTimes>) {
    let Ok(content) = fs::read_to_string(path) else {
        return (CpuTimes::default(), Vec::new());
    };
    let mut total = CpuTimes::default();
    let mut cores = Vec::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        if parts[0] == "cpu" {
            total = parse_cpu_line(&parts);
        } else if parts[0].starts_with("cpu") && parts[0][3..].chars().all(|c| c.is_ascii_digit()) {
            cores.push(parse_cpu_line(&parts));
        }
    }
    (total, cores)
}

#[derive(Default)]
struct MemParsed {
    total_kb: u64,
    used_kb: u64,
    available_kb: u64,
    swap_total_kb: u64,
    swap_used_kb: u64,
}

fn parse_proc_meminfo(path: &Path) -> MemParsed {
    let Ok(content) = fs::read_to_string(path) else {
        return MemParsed::default();
    };
    let mut total = 0u64;
    let mut free = 0u64;
    let mut available = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total = val,
            "MemFree:" => free = val,
            "MemAvailable:" => available = val,
            "SwapTotal:" => swap_total = val,
            "SwapFree:" => swap_free = val,
            _ => {}
        }
    }

    let eff_avail = if available > 0 { available } else { free };
    MemParsed {
        total_kb: total,
        used_kb: total.saturating_sub(eff_avail),
        available_kb: eff_avail,
        swap_total_kb: swap_total,
        swap_used_kb: swap_total.saturating_sub(swap_free),
    }
}

fn parse_proc_loadavg(path: &Path) -> (f32, f32, f32) {
    let Ok(content) = fs::read_to_string(path) else {
        return (0.0, 0.0, 0.0);
    };
    let mut parts = content.split_whitespace();
    let l1 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l5 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l15 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    (l1, l5, l15)
}

fn parse_proc_uptime(path: &Path) -> u64 {
    let Ok(content) = fs::read_to_string(path) else {
        return 0;
    };
    content
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0)
}

fn parse_file_nr(path: &Path) -> (u64, u64) {
    let Ok(content) = fs::read_to_string(path) else {
        return (0, 0);
    };
    let parts: Vec<&str> = content.split_whitespace().collect();
    let open = parts.first().and_then(|s| s.parse().ok()).unwrap_or(0);
    let max = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    (open, max)
}

fn parse_diskstats(path: &Path) -> (u64, u64) {
    let Ok(content) = fs::read_to_string(path) else {
        return (0, 0);
    };
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 10 {
            continue;
        }
        let dev = parts[2];
        // Skip loop/ram and partition sub-devices when whole-disk is present (heuristic: skip sdX1, nvme0n1p1)
        if dev.starts_with("loop") || dev.starts_with("ram") {
            continue;
        }
        let is_partition =
            (dev.starts_with("sd") || dev.starts_with("vd") || dev.starts_with("xvd"))
                && dev.chars().last().is_some_and(|c| c.is_ascii_digit())
                || (dev.starts_with("nvme")
                    && dev.contains('p')
                    && dev.chars().last().is_some_and(|c| c.is_ascii_digit()));
        if is_partition {
            continue;
        }

        read_sectors += parts[5].parse::<u64>().unwrap_or(0);
        write_sectors += parts[9].parse::<u64>().unwrap_or(0);
    }
    (read_sectors, write_sectors)
}

fn parse_net_dev(path: &Path) -> (u64, u64) {
    let Ok(content) = fs::read_to_string(path) else {
        return (0, 0);
    };
    let mut rx = 0u64;
    let mut tx = 0u64;

    for line in content.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() >= 9 {
            rx += parts[0].parse::<u64>().unwrap_or(0);
            tx += parts[8].parse::<u64>().unwrap_or(0);
        }
    }
    (rx, tx)
}

fn parse_pid_stat(path: &Path) -> Option<(String, u64)> {
    let content = fs::read_to_string(path).ok()?;
    let open_paren = content.find('(')?;
    let close_paren = content.rfind(')')?;
    if close_paren <= open_paren {
        return None;
    }
    let name = content[open_paren + 1..close_paren].to_string();
    let after = content[close_paren + 1..]
        .split_whitespace()
        .collect::<Vec<_>>();
    // after[0] is state (field 3), utime is field 14 (index 11), stime is field 15 (index 12)
    let utime = after.get(11)?.parse::<u64>().ok()?;
    let stime = after.get(12)?.parse::<u64>().ok()?;
    Some((name, utime + stime))
}

fn parse_pid_statm_rss_kb(path: &Path) -> Option<u64> {
    let content = fs::read_to_string(path).ok()?;
    let rss_pages = content.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(rss_pages * 4) // 4KB standard page size
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_host_collector_with_proc_fixture() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("nanopulse_proc_test_{unique}"));
        fs::create_dir_all(root.join("sys/fs")).unwrap();
        fs::create_dir_all(root.join("sys/kernel")).unwrap();
        fs::create_dir_all(root.join("net")).unwrap();
        fs::create_dir_all(root.join("1234")).unwrap();

        fs::write(root.join("sys/kernel/hostname"), "test-node\n").unwrap();
        fs::write(
            root.join("stat"),
            "cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0 0 0\ncpu1 50 0 25 425 0 0 0 0 0 0\n",
        )
        .unwrap();
        fs::write(
            root.join("meminfo"),
            "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:   10000000 kB\nSwapTotal:       2000000 kB\nSwapFree:        1500000 kB\n",
        )
        .unwrap();
        fs::write(root.join("loadavg"), "1.50 0.75 0.50 2/300 1234\n").unwrap();
        fs::write(root.join("uptime"), "3600.55 7000.00\n").unwrap();
        fs::write(root.join("sys/fs/file-nr"), "1024\t0\t1048576\n").unwrap();
        fs::write(
            root.join("diskstats"),
            "   8       0 sda 100 0 1000 0 50 0 500 0 0 0 0\n   8       1 sda1 50 0 500 0 25 0 250 0 0 0 0\n",
        )
        .unwrap();
        fs::write(
            root.join("net/dev"),
            "Inter-|\n face |\n  lo: 100 0 0 0 0 0 0 0 100 0 0 0 0 0 0 0\n  eth0: 5000 0 0 0 0 0 0 0 2500 0 0 0 0 0 0 0\n",
        )
        .unwrap();
        fs::write(
            root.join("1234/stat"),
            "1234 (nucleus) S 1 1234 1234 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 0 0 0",
        )
        .unwrap();
        fs::write(root.join("1234/statm"), "1000 250 100 10 0 50 0\n").unwrap();

        let mut collector = HostCollector::new(&root, 5);
        let m1 = collector.collect();
        assert_eq!(m1.hostname, "test-node");
        assert_eq!(m1.mem_total_kb, 16_000_000);
        assert_eq!(m1.mem_used_kb, 6_000_000);
        assert_eq!(m1.swap_used_kb, 500_000);
        assert_eq!(m1.open_fds, 1024);
        assert_eq!(m1.max_fds, 1_048_576);
        assert_eq!(m1.top_procs.len(), 1);
        assert_eq!(m1.top_procs[0].name, "nucleus");
        assert_eq!(m1.top_procs[0].rss_kb, 1000);

        // Second tick with CPU progress (total +100, busy +50 => 50%)
        fs::write(
            root.join("stat"),
            "cpu  140 0 60 900 0 0 0 0 0 0\ncpu0 70 0 30 450 0 0 0 0 0 0\ncpu1 70 0 30 450 0 0 0 0 0 0\n",
        )
        .unwrap();
        let m2 = collector.collect();
        assert!((m2.cpu_total_pct - 50.0).abs() < 0.5);
        assert_eq!(m2.cpu_cores_pct.len(), 2);

        let _ = fs::remove_dir_all(&root);
    }
}
