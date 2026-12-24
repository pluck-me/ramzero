//! Zero-dependency JSONL cleanup history store (`%APPDATA%\ramzero\history.jsonl`).

use crate::config::AppConfig;
use crate::engine::CleanReport;
use crate::error::Result;
use crate::json;
use std::fmt::Write as FmtWrite;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Write};
use std::path::PathBuf;

/// One recorded cleanup event stored in JSONL history.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryEntry {
    pub timestamp: String,
    pub source: String,
    pub preset: String,
    pub reclaimed_bytes: u64,
    pub before_used_bytes: u64,
    pub after_used_bytes: u64,
    pub before_percent: f64,
    pub after_percent: f64,
    pub duration_ms: u64,
    pub regions_succeeded: usize,
    pub regions_failed: usize,
}

impl HistoryEntry {
    pub fn from_report(report: &CleanReport) -> Self {
        let mut regions_succeeded = 0usize;
        let mut regions_failed = 0usize;
        for step in &report.steps {
            if step.succeeded {
                regions_succeeded += 1;
            } else if !step.skipped {
                regions_failed += 1;
            }
        }
        Self {
            timestamp: report.timestamp.clone(),
            source: report.source.clone(),
            preset: report.preset.clone(),
            reclaimed_bytes: report.physical_reclaimed_bytes,
            before_used_bytes: report.before.physical.used_bytes,
            after_used_bytes: report.after.physical.used_bytes,
            before_percent: report.before.physical.percent,
            after_percent: report.after.physical.percent,
            duration_ms: report.total_duration_ms,
            regions_succeeded,
            regions_failed,
        }
    }

    fn write_json_line(&self, out: &mut String) {
        let before_pct = if self.before_percent.is_finite() {
            self.before_percent
        } else {
            0.0
        };
        let after_pct = if self.after_percent.is_finite() {
            self.after_percent
        } else {
            0.0
        };
        out.push_str("{\"timestamp\":");
        json::write_escaped(out, &self.timestamp);
        out.push_str(",\"source\":");
        json::write_escaped(out, &self.source);
        out.push_str(",\"preset\":");
        json::write_escaped(out, &self.preset);
        let _ = write!(
            out,
            ",\"reclaimed_bytes\":{},\"before_used_bytes\":{},\"after_used_bytes\":{},\"before_percent\":{:.2},\"after_percent\":{:.2},\"duration_ms\":{},\"regions_succeeded\":{},\"regions_failed\":{}}}",
            self.reclaimed_bytes,
            self.before_used_bytes,
            self.after_used_bytes,
            before_pct,
            after_pct,
            self.duration_ms,
            self.regions_succeeded,
            self.regions_failed,
        );
    }

    /// Serialize into a compact single-line JSON object compatible with `crate::json` readers.
    pub fn to_json_line(&self) -> String {
        let cap = 216 + self.timestamp.len() + self.source.len() + self.preset.len();
        let mut out = String::with_capacity(cap);
        self.write_json_line(&mut out);
        out
    }

    /// Parse a single JSONL line produced by `to_json_line`.
    pub fn from_json_line(line: &str) -> Option<Self> {
        Some(Self {
            timestamp: json::extract_str(line, "timestamp")?,
            source: json::extract_str(line, "source")?,
            preset: json::extract_str(line, "preset")?,
            reclaimed_bytes: json::extract_u64(line, "reclaimed_bytes")?,
            before_used_bytes: json::extract_u64(line, "before_used_bytes")?,
            after_used_bytes: json::extract_u64(line, "after_used_bytes")?,
            before_percent: json::extract_f64(line, "before_percent")?,
            after_percent: json::extract_f64(line, "after_percent")?,
            duration_ms: json::extract_u64(line, "duration_ms")?,
            regions_succeeded: json::extract_u64(line, "regions_succeeded")? as usize,
            regions_failed: json::extract_u64(line, "regions_failed")? as usize,
        })
    }
}

/// Zero-allocation validity check matching `HistoryEntry::from_json_line`.
fn is_valid_json_line(line: &str) -> bool {
    json::has_str_key(line, "timestamp")
        && json::has_str_key(line, "source")
        && json::has_str_key(line, "preset")
        && json::extract_u64(line, "reclaimed_bytes").is_some()
        && json::extract_u64(line, "before_used_bytes").is_some()
        && json::extract_u64(line, "after_used_bytes").is_some()
        && json::extract_f64(line, "before_percent").is_some()
        && json::extract_f64(line, "after_percent").is_some()
        && json::extract_u64(line, "duration_ms").is_some()
        && json::extract_u64(line, "regions_succeeded").is_some()
        && json::extract_u64(line, "regions_failed").is_some()
}

/// Aggregated statistics across all recorded cleanups.
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryStats {
    pub total_runs: usize,
    pub total_reclaimed_bytes: u64,
    pub avg_reclaimed_bytes: u64,
    pub max_reclaimed_bytes: u64,
    pub avg_duration_ms: u64,
    pub last_run: Option<String>,
}

pub struct HistoryStore {
    path: PathBuf,
    max_entries: usize,
}

impl HistoryStore {
    pub fn open(max_entries: usize) -> Self {
        let path = AppConfig::default_data_dir().join("history.jsonl");
        Self { path, max_entries }
    }

    pub fn open_at(path: PathBuf, max_entries: usize) -> Self {
        Self { path, max_entries }
    }

    #[inline]
    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn append(&self, report: &CleanReport) -> Result<()> {
        let entry = HistoryEntry::from_report(report);
        self.append_entry(&entry)
    }

    pub fn append_entry(&self, entry: &HistoryEntry) -> Result<()> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }

        let cap = 217 + entry.timestamp.len() + entry.source.len() + entry.preset.len();
        let mut buf = String::with_capacity(cap);
        entry.write_json_line(&mut buf);
        buf.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(buf.as_bytes())?;
        drop(file);

        self.trim_if_needed()?;
        Ok(())
    }

    pub fn read_all(&self) -> Result<Vec<HistoryEntry>> {
        let file = match fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let est_entries = file
            .metadata()
            .map(|m| (m.len() / 220) as usize)
            .unwrap_or(0);
        let mut reader = BufReader::new(file);
        let mut entries = Vec::with_capacity(est_entries);
        let mut line = String::with_capacity(256);
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(entry) = HistoryEntry::from_json_line(trimmed) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    pub fn stats(&self) -> Result<HistoryStats> {
        let file = match fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(HistoryStats {
                    total_runs: 0,
                    total_reclaimed_bytes: 0,
                    avg_reclaimed_bytes: 0,
                    max_reclaimed_bytes: 0,
                    avg_duration_ms: 0,
                    last_run: None,
                });
            }
            Err(e) => return Err(e.into()),
        };

        let mut reader = BufReader::new(file);
        let mut line = String::with_capacity(256);
        let mut last_run = String::new();
        let mut total_runs = 0usize;
        let mut total_reclaimed_bytes = 0u64;
        let mut max_reclaimed_bytes = 0u64;
        let mut total_duration_ms = 0u64;

        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (Some(reclaimed), Some(duration)) = (
                json::extract_u64(trimmed, "reclaimed_bytes"),
                json::extract_u64(trimmed, "duration_ms"),
            ) else {
                continue;
            };
            if !(json::has_str_key(trimmed, "timestamp")
                && json::has_str_key(trimmed, "source")
                && json::has_str_key(trimmed, "preset")
                && json::extract_u64(trimmed, "before_used_bytes").is_some()
                && json::extract_u64(trimmed, "after_used_bytes").is_some()
                && json::extract_f64(trimmed, "before_percent").is_some()
                && json::extract_f64(trimmed, "after_percent").is_some()
                && json::extract_u64(trimmed, "regions_succeeded").is_some()
                && json::extract_u64(trimmed, "regions_failed").is_some())
            {
                continue;
            }
            total_runs += 1;
            total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(reclaimed);
            if reclaimed > max_reclaimed_bytes {
                max_reclaimed_bytes = reclaimed;
            }
            total_duration_ms = total_duration_ms.saturating_add(duration);
            last_run.clear();
            let _ = json::extract_str_into(trimmed, "timestamp", &mut last_run);
        }

        if total_runs == 0 {
            return Ok(HistoryStats {
                total_runs: 0,
                total_reclaimed_bytes: 0,
                avg_reclaimed_bytes: 0,
                max_reclaimed_bytes: 0,
                avg_duration_ms: 0,
                last_run: None,
            });
        }

        Ok(HistoryStats {
            total_runs,
            total_reclaimed_bytes,
            avg_reclaimed_bytes: total_reclaimed_bytes / total_runs as u64,
            max_reclaimed_bytes,
            avg_duration_ms: total_duration_ms / total_runs as u64,
            last_run: Some(last_run),
        })
    }

    pub fn clear(&self) -> Result<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn trim_if_needed(&self) -> Result<()> {
        if self.max_entries == 0 {
            return Ok(());
        }
        let raw = match fs::read_to_string(&self.path) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };

        // Fast path: if total non-empty lines are already within limit, no parsing or rewrite needed.
        let non_empty_count = raw.lines().filter(|l| !l.trim().is_empty()).count();
        if non_empty_count <= self.max_entries {
            return Ok(());
        }

        let mut valid_lines = Vec::with_capacity(non_empty_count);
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && is_valid_json_line(trimmed) {
                valid_lines.push(trimmed);
            }
        }
        if valid_lines.len() <= self.max_entries {
            return Ok(());
        }

        let keep = &valid_lines[valid_lines.len() - self.max_entries..];
        let file = fs::File::create(&self.path)?;
        let mut writer = BufWriter::new(file);
        for line in keep {
            writer.write_all(line.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_history_entry_json_roundtrip() {
        let entry = HistoryEntry {
            timestamp: "2026-12-22 21:45:00".to_string(),
            source: "daemon (RAM >= 85% \"burst\")".to_string(),
            preset: "max".to_string(),
            reclaimed_bytes: 2_147_483_648,
            before_used_bytes: 12_884_901_888,
            after_used_bytes: 10_737_418_240,
            before_percent: 75.25,
            after_percent: 62.50,
            duration_ms: 412,
            regions_succeeded: 9,
            regions_failed: 1,
        };

        let line = entry.to_json_line();
        let decoded = HistoryEntry::from_json_line(&line).expect("entry should decode");
        assert_eq!(decoded, entry);
    }

    #[test]
    fn test_history_store_roundtrip_and_trim() {
        let mut path = std::env::temp_dir();
        path.push(format!("ramzero_hist_test_{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&path);

        let store = HistoryStore::open_at(path.clone(), 2);

        for i in 1..=3u64 {
            let e = HistoryEntry {
                timestamp: format!("2026-12-22 21:45:0{}", i),
                source: "cli".to_string(),
                preset: "default".to_string(),
                reclaimed_bytes: i * 1024 * 1024,
                before_used_bytes: 8_000_000_000,
                after_used_bytes: 8_000_000_000 - i * 1024 * 1024,
                before_percent: 50.0,
                after_percent: 49.0,
                duration_ms: i * 100,
                regions_succeeded: 6,
                regions_failed: 0,
            };
            store.append_entry(&e).expect("append should succeed");
        }

        let all = store.read_all().expect("read_all should succeed");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].reclaimed_bytes, 2 * 1024 * 1024);
        assert_eq!(all[1].reclaimed_bytes, 3 * 1024 * 1024);

        let stats = store.stats().expect("stats should succeed");
        assert_eq!(stats.total_runs, 2);
        assert_eq!(stats.total_reclaimed_bytes, 5 * 1024 * 1024);
        assert_eq!(stats.max_reclaimed_bytes, 3 * 1024 * 1024);
        assert_eq!(stats.avg_duration_ms, 250);
        assert_eq!(stats.last_run.as_deref(), Some("2026-12-22 21:45:03"));

        store.clear().expect("clear should succeed");
        assert!(!path.exists());
    }
}
