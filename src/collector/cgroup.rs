use crate::protocol::{ContainerMetrics, ContainerRuntime};
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Debug)]
struct NucleusState {
    name: String,
    pid: u32,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    status: String,
}

pub struct CgroupCollector {
    cgroup_root: PathBuf,
    proc_root: PathBuf,
    nucleus_state_dir: PathBuf,
}

impl CgroupCollector {
    pub fn new(
        cgroup_root: impl Into<PathBuf>,
        proc_root: impl Into<PathBuf>,
        nucleus_state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            cgroup_root: cgroup_root.into(),
            proc_root: proc_root.into(),
            nucleus_state_dir: nucleus_state_dir.into(),
        }
    }

    pub fn collect(&self) -> Vec<ContainerMetrics> {
        let mut results = Vec::new();
        let mut seen_cgroups = HashSet::new();

        // 1. First-class Nucleus container discovery
        if let Ok(entries) = fs::read_dir(&self.nucleus_state_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(content) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(state) = serde_json::from_str::<NucleusState>(&content) else {
                    continue;
                };
                if !self.proc_root.join(state.pid.to_string()).exists() {
                    continue;
                }

                let cg_rel =
                    read_pid_cgroup_v2(&self.proc_root.join(format!("{}/cgroup", state.pid)))
                        .unwrap_or_else(|| format!("nucleus/{}", state.name));
                let cg_dir = self.cgroup_root.join(cg_rel.trim_start_matches('/'));
                seen_cgroups.insert(cg_dir.clone());

                let stats = read_cgroup_v2_stats(&cg_dir);
                results.push(ContainerMetrics {
                    id: state.name.clone(),
                    name: state.name,
                    runtime: ContainerRuntime::Nucleus,
                    cpu_usage_usec: stats.cpu_usage_usec,
                    cpu_throttled_usec: stats.cpu_throttled_usec,
                    nr_throttled: stats.nr_throttled,
                    mem_current_bytes: stats.mem_current_bytes,
                    mem_rss_bytes: stats.mem_rss_bytes,
                    pids_current: stats.pids_current,
                    ip: state.ip,
                    status: if state.status.is_empty() {
                        "running".to_string()
                    } else {
                        state.status
                    },
                });
            }
        }

        // 2. Standard Docker / containerd cgroup v2 discovery
        if self.cgroup_root.exists() {
            self.scan_runtime_cgroups(&self.cgroup_root, &seen_cgroups, &mut results, 0);
        }

        results
    }

    fn scan_runtime_cgroups(
        &self,
        dir: &Path,
        seen: &HashSet<PathBuf>,
        out: &mut Vec<ContainerMetrics>,
        depth: usize,
    ) {
        if depth > 6 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some((runtime, id)) = classify_cgroup_dir(&name) {
                if !seen.contains(&path) {
                    let stats = read_cgroup_v2_stats(&path);
                    out.push(ContainerMetrics {
                        id: id.chars().take(12).collect(),
                        name: id.chars().take(24).collect(),
                        runtime,
                        cpu_usage_usec: stats.cpu_usage_usec,
                        cpu_throttled_usec: stats.cpu_throttled_usec,
                        nr_throttled: stats.nr_throttled,
                        mem_current_bytes: stats.mem_current_bytes,
                        mem_rss_bytes: stats.mem_rss_bytes,
                        pids_current: stats.pids_current,
                        ip: String::new(),
                        status: "running".to_string(),
                    });
                }
            } else if should_recurse_cgroup_dir(&name) {
                self.scan_runtime_cgroups(&path, seen, out, depth + 1);
            }
        }
    }
}

fn should_recurse_cgroup_dir(name: &str) -> bool {
    matches!(
        name,
        "system.slice" | "machine.slice" | "user.slice" | "docker" | "containerd" | "nucleus"
    ) || (name.starts_with("user-") && name.ends_with(".slice"))
        || (name.starts_with("user@") && name.ends_with(".service"))
}

fn classify_cgroup_dir(name: &str) -> Option<(ContainerRuntime, String)> {
    if let Some(rest) = name.strip_prefix("docker-") {
        let id = rest.strip_suffix(".scope").unwrap_or(rest).to_string();
        return Some((ContainerRuntime::Docker, id));
    }
    if let Some(rest) = name.strip_prefix("cri-containerd-") {
        let id = rest.strip_suffix(".scope").unwrap_or(rest).to_string();
        return Some((ContainerRuntime::Containerd, id));
    }
    if let Some(rest) = name.strip_prefix("libpod-") {
        if rest.starts_with("conmon-") {
            return None;
        }
        let id = rest.strip_suffix(".scope").unwrap_or(rest).to_string();
        return Some((ContainerRuntime::Podman, id));
    }
    if name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some((ContainerRuntime::Docker, name.to_string()));
    }
    None
}

fn read_pid_cgroup_v2(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        // Unified cgroup v2 line starts with "0::"
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[derive(Default)]
struct CgStats {
    cpu_usage_usec: u64,
    cpu_throttled_usec: u64,
    nr_throttled: u64,
    mem_current_bytes: u64,
    mem_rss_bytes: u64,
    pids_current: u64,
}

fn read_cgroup_v2_stats(dir: &Path) -> CgStats {
    let mut stats = CgStats::default();

    if let Ok(cpu_stat) = fs::read_to_string(dir.join("cpu.stat")) {
        for line in cpu_stat.lines() {
            let mut parts = line.split_whitespace();
            let Some(k) = parts.next() else { continue };
            let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
                continue;
            };
            match k {
                "usage_usec" => stats.cpu_usage_usec = v,
                "throttled_usec" => stats.cpu_throttled_usec = v,
                "nr_throttled" => stats.nr_throttled = v,
                _ => {}
            }
        }
    }

    if let Ok(mem_cur) = fs::read_to_string(dir.join("memory.current")) {
        stats.mem_current_bytes = mem_cur.trim().parse().unwrap_or(0);
    }

    if let Ok(mem_stat) = fs::read_to_string(dir.join("memory.stat")) {
        for line in mem_stat.lines() {
            let mut parts = line.split_whitespace();
            if parts.next() == Some("anon") {
                stats.mem_rss_bytes = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                break;
            }
        }
    }

    if let Ok(pids_cur) = fs::read_to_string(dir.join("pids.current")) {
        stats.pids_current = pids_cur.trim().parse().unwrap_or(0);
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_nucleus_and_docker_cgroup_v2_collection() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("nanopulse_cg_test_{unique}"));
        let proc_root = root.join("proc");
        let cg_root = root.join("cgroup");
        let nuc_dir = root.join("nucleus_state");

        fs::create_dir_all(proc_root.join("4242")).unwrap();
        fs::create_dir_all(cg_root.join("nucleus/api-01")).unwrap();
        fs::create_dir_all(cg_root.join("system.slice/docker-abcdef1234567890.scope")).unwrap();
        fs::create_dir_all(&nuc_dir).unwrap();

        fs::write(
            nuc_dir.join("api-01.json"),
            r#"{"name":"api-01","pid":4242,"ip":"10.0.0.12","status":"running"}"#,
        )
        .unwrap();
        fs::write(proc_root.join("4242/cgroup"), "0::/nucleus/api-01\n").unwrap();
        fs::write(
            cg_root.join("nucleus/api-01/cpu.stat"),
            "usage_usec 150000\nnr_throttled 2\nthrottled_usec 4000\n",
        )
        .unwrap();
        fs::write(cg_root.join("nucleus/api-01/memory.current"), "33554432\n").unwrap();
        fs::write(
            cg_root.join("nucleus/api-01/memory.stat"),
            "anon 20971520\nfile 12582912\n",
        )
        .unwrap();
        fs::write(cg_root.join("nucleus/api-01/pids.current"), "8\n").unwrap();

        let docker_cg = cg_root.join("system.slice/docker-abcdef1234567890.scope");
        fs::write(docker_cg.join("cpu.stat"), "usage_usec 99000\n").unwrap();
        fs::write(docker_cg.join("memory.current"), "10485760\n").unwrap();
        fs::write(docker_cg.join("pids.current"), "3\n").unwrap();

        let collector = CgroupCollector::new(&cg_root, &proc_root, &nuc_dir);
        let containers = collector.collect();
        assert_eq!(containers.len(), 2);

        let nuc = containers
            .iter()
            .find(|c| c.runtime == ContainerRuntime::Nucleus)
            .unwrap();
        assert_eq!(nuc.name, "api-01");
        assert_eq!(nuc.cpu_usage_usec, 150_000);
        assert_eq!(nuc.nr_throttled, 2);
        assert_eq!(nuc.mem_rss_bytes, 20_971_520);
        assert_eq!(nuc.pids_current, 8);
        assert_eq!(nuc.ip, "10.0.0.12");

        let dock = containers
            .iter()
            .find(|c| c.runtime == ContainerRuntime::Docker)
            .unwrap();
        assert_eq!(dock.cpu_usage_usec, 99_000);
        assert_eq!(dock.pids_current, 3);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_podman_rootful_and_rootless_cgroup_v2_collection() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("nanopulse_podman_test_{unique}"));
        let proc_root = root.join("proc");
        let cg_root = root.join("cgroup");
        let nuc_dir = root.join("nucleus_state");

        // Rootful Podman under machine.slice, plus a conmon scope that should be ignored
        let rootful_cg = cg_root.join("machine.slice/libpod-1111222233334444.scope");
        let conmon_cg = cg_root.join("machine.slice/libpod-conmon-1111222233334444.scope");
        // Rootless Podman under user.slice/user-1000.slice/user@1000.service/user.slice
        let rootless_cg = cg_root.join(
            "user.slice/user-1000.slice/user@1000.service/user.slice/libpod-aaaabbbbccccdddd.scope",
        );

        fs::create_dir_all(&proc_root).unwrap();
        fs::create_dir_all(&nuc_dir).unwrap();
        fs::create_dir_all(&rootful_cg).unwrap();
        fs::create_dir_all(&conmon_cg).unwrap();
        fs::create_dir_all(&rootless_cg).unwrap();

        fs::write(rootful_cg.join("cpu.stat"), "usage_usec 250000\n").unwrap();
        fs::write(rootful_cg.join("memory.current"), "4194304\n").unwrap();
        fs::write(rootful_cg.join("pids.current"), "2\n").unwrap();

        fs::write(conmon_cg.join("cpu.stat"), "usage_usec 999\n").unwrap();

        fs::write(
            rootless_cg.join("cpu.stat"),
            "usage_usec 500000\nnr_throttled 4\nthrottled_usec 12000\n",
        )
        .unwrap();
        fs::write(rootless_cg.join("memory.current"), "8388608\n").unwrap();
        fs::write(rootless_cg.join("pids.current"), "5\n").unwrap();

        let collector = CgroupCollector::new(&cg_root, &proc_root, &nuc_dir);
        let containers = collector.collect();
        assert_eq!(containers.len(), 2);
        assert!(containers
            .iter()
            .all(|c| c.runtime == ContainerRuntime::Podman));
        assert!(containers
            .iter()
            .any(|c| c.id == "111122223333" && c.cpu_usage_usec == 250_000));
        assert!(containers
            .iter()
            .any(|c| c.id == "aaaabbbbcccc" && c.nr_throttled == 4 && c.pids_current == 5));

        let _ = fs::remove_dir_all(&root);
    }
}
