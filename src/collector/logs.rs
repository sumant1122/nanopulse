use crate::protocol::LogBatch;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// Bounded ring-buffer tailer for a single log file (e.g. Conveyor pipeline log).
/// Slow or disconnected consumers never cause unbounded memory growth.
pub struct RingLogTailer {
    path: PathBuf,
    offset: u64,
    capacity: usize,
    buf: VecDeque<String>,
    dropped: u64,
}

impl RingLogTailer {
    pub fn new(path: impl Into<PathBuf>, capacity: usize, start_at_end: bool) -> Self {
        let path = path.into();
        let offset = if start_at_end {
            std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        Self {
            path,
            offset,
            capacity: capacity.max(1),
            buf: VecDeque::with_capacity(capacity.min(1024)),
            dropped: 0,
        }
    }

    pub fn source(&self) -> String {
        self.path.to_string_lossy().to_string()
    }

    /// Reads any newly appended lines into the bounded ring buffer.
    pub fn poll(&mut self) {
        let Ok(file) = File::open(&self.path) else {
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        let file_len = meta.len();
        if file_len < self.offset {
            // File was truncated or rotated.
            self.offset = 0;
        }
        if file_len == self.offset {
            return;
        }

        let mut reader = BufReader::new(file);
        if reader.seek(SeekFrom::Start(self.offset)).is_err() {
            return;
        }

        let mut line = String::new();
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            self.offset += n as u64;
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
            if self.buf.len() >= self.capacity {
                self.buf.pop_front();
                self.dropped += 1;
            }
            self.buf.push_back(trimmed);
            line.clear();
        }
    }

    /// Drains up to `max_lines` from the ring buffer into a `LogBatch`.
    pub fn drain_batch(&mut self, max_lines: usize) -> Option<LogBatch> {
        if self.buf.is_empty() && self.dropped == 0 {
            return None;
        }
        let take = self.buf.len().min(max_lines);
        let lines: Vec<String> = self.buf.drain(..take).collect();
        let dropped = self.dropped;
        self.dropped = 0;
        Some(LogBatch {
            source: self.source(),
            dropped,
            lines,
        })
    }
}

pub fn discover_log_paths(extra_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = extra_paths.to_vec();
    let conveyor_dir = Path::new("/var/log/conveyor");
    if conveyor_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(conveyor_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() && !paths.contains(&p) {
                    paths.push(p);
                }
            }
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_ring_buffer_backpressure_and_drain() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let log_path = std::env::temp_dir().join(format!("nanopulse_log_test_{unique}.log"));
        {
            let mut f = File::create(&log_path).unwrap();
            for i in 1..=5 {
                writeln!(f, "event-{i}").unwrap();
            }
        }

        let mut tailer = RingLogTailer::new(&log_path, 3, false);
        tailer.poll();
        let batch = tailer.drain_batch(10).unwrap();
        assert_eq!(batch.dropped, 2);
        assert_eq!(batch.lines, vec!["event-3", "event-4", "event-5"]);

        // Append another line and check incremental read
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_path)
                .unwrap();
            writeln!(f, "event-6").unwrap();
        }
        tailer.poll();
        let batch2 = tailer.drain_batch(10).unwrap();
        assert_eq!(batch2.dropped, 0);
        assert_eq!(batch2.lines, vec!["event-6"]);

        let _ = std::fs::remove_file(&log_path);
    }
}
