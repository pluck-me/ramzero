//! Zero-dependency JSONL cleanup history store (`%APPDATA%\ramzero\history.jsonl`).

use crate::config::{with_user_rights, write_atomic_if, AppConfig};
use crate::engine::CleanReport;
use crate::error::Result;
use crate::json;
use crate::winapi::named_mutex::NamedMutexGuard;
use std::fmt::Write as FmtWrite;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long to wait for another RamZero process that is writing the same log.
const LOCK_TIMEOUT: Duration = Duration::from_secs(2);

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

/// Whether a previous append was cut short, leaving the file without a final newline.
fn has_torn_tail(file: &mut fs::File) -> std::io::Result<bool> {
    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    let mut last = [0u8; 1];
    file.seek(SeekFrom::End(-1))?;
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

/// Name of the mutex guarding the log at `path`, the same in every process however the path is
/// spelled. Its directory must exist for relative and linked spellings to agree.
fn lock_name(path: &Path) -> String {
    let resolved = fs::canonicalize(path)
        .or_else(|e| match (path.parent(), path.file_name()) {
            // Not created yet: resolve the directory it will be created in.
            (Some(dir), Some(file)) => {
                let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
                fs::canonicalize(dir).map(|dir| dir.join(file))
            }
            _ => Err(e),
        })
        .unwrap_or_else(|_| path.to_path_buf());
    // FNV-1a: unlike the standard hasher, it cannot differ between builds of the CLI and GUI.
    let hash = resolved
        .to_string_lossy()
        .to_lowercase()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    format!("Global\\RamZeroHistory-{hash:016x}")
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
            with_user_rights(&self.path, || fs::create_dir_all(parent))?;
        }
        let lock = self.lock();
        with_user_rights(&self.path, || self.append_locked(entry, lock.is_some()))
    }

    fn lock(&self) -> Option<NamedMutexGuard> {
        NamedMutexGuard::acquire(&lock_name(&self.path), LOCK_TIMEOUT)
    }

    /// Without the lock the entry is still recorded, but trimming is left to a later run: it
    /// replaces the whole file and could drop what another process appends meanwhile.
    fn append_locked(&self, entry: &HistoryEntry, may_trim: bool) -> Result<()> {
        let cap = 217 + entry.timestamp.len() + entry.source.len() + entry.preset.len();
        let mut buf = String::with_capacity(cap);

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        // Start on a fresh line so a torn record cannot swallow this one.
        if has_torn_tail(&mut file)? {
            buf.push('\n');
        }
        entry.write_json_line(&mut buf);
        buf.push('\n');
        file.write_all(buf.as_bytes())?;
        drop(file);

        // The entry is already on disk; a failed trim leaves the log intact and is retried next time.
        if may_trim {
            let _ = self.trim_if_needed();
        }
        Ok(())
    }

    /// Call `f` with each non-empty trimmed line. Invalid UTF-8 is replaced rather than
    /// failing the read, so one damaged line cannot hide the rest of the log.
    fn for_each_line(&self, mut f: impl FnMut(&str)) -> Result<()> {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut reader = BufReader::new(file);
        let mut raw = Vec::with_capacity(256);
        while reader.read_until(b'\n', &mut raw)? != 0 {
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim();
            if !line.is_empty() {
                f(line);
            }
            raw.clear();
        }
        Ok(())
    }

    pub fn read_all(&self) -> Result<Vec<HistoryEntry>> {
        let mut entries = Vec::new();
        self.for_each_line(|line| entries.extend(HistoryEntry::from_json_line(line)))?;
        Ok(entries)
    }

    pub fn stats(&self) -> Result<HistoryStats> {
        let mut last_run = String::new();
        let mut total_runs = 0usize;
        let mut total_reclaimed_bytes = 0u64;
        let mut max_reclaimed_bytes = 0u64;
        let mut total_duration_ms = 0u64;

        self.for_each_line(|line| {
            if !is_valid_json_line(line) {
                return;
            }
            let reclaimed = json::extract_u64(line, "reclaimed_bytes").unwrap_or(0);
            let duration = json::extract_u64(line, "duration_ms").unwrap_or(0);
            total_runs += 1;
            total_reclaimed_bytes = total_reclaimed_bytes.saturating_add(reclaimed);
            max_reclaimed_bytes = max_reclaimed_bytes.max(reclaimed);
            total_duration_ms = total_duration_ms.saturating_add(duration);
            last_run.clear();
            let _ = json::extract_str_into(line, "timestamp", &mut last_run);
        })?;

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
        let _lock = self.lock();
        match with_user_rights(&self.path, || fs::remove_file(&self.path)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn trim_if_needed(&self) -> Result<()> {
        if self.max_entries == 0 {
            return Ok(());
        }
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        self.trim(&bytes)
    }

    /// Drop the oldest entries from the log, which was just read as `bytes`.
    fn trim(&self, bytes: &[u8]) -> Result<()> {
        let raw = String::from_utf8_lossy(bytes);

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

        // Leave some room, or every cleanup at the limit would rewrite the whole log.
        let keep_count = self.max_entries - self.max_entries / 10;
        let keep = &valid_lines[valid_lines.len() - keep_count..];
        let mut out = String::with_capacity(keep.iter().map(|l| l.len() + 1).sum());
        for line in keep {
            out.push_str(line);
            out.push('\n');
        }
        // A process that could not get the lock in time appends without it. Such an entry is not in
        // `bytes`, so leave the log alone and trim it next time.
        let unchanged = || fs::metadata(&self.path).is_ok_and(|m| m.len() == bytes.len() as u64);
        write_atomic_if(&self.path, out.as_bytes(), unchanged)?;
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

    fn sample(n: u64) -> HistoryEntry {
        HistoryEntry {
            timestamp: format!("t{n}"),
            source: "cli".to_string(),
            preset: "default".to_string(),
            reclaimed_bytes: n,
            before_used_bytes: 10,
            after_used_bytes: 5,
            before_percent: 50.0,
            after_percent: 25.0,
            duration_ms: 1,
            regions_succeeded: 1,
            regions_failed: 0,
        }
    }

    fn temp_store(tag: &str, max: usize) -> HistoryStore {
        let name = format!("ramzero_hist_{tag}_{}.jsonl", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_file(&path);
        HistoryStore::open_at(path, max)
    }

    #[test]
    fn a_link_does_not_lead_the_log_into_program_files() {
        let name = format!("ramzero-link-{}", std::process::id());
        let target = PathBuf::from(std::env::var("ProgramFiles").unwrap()).join(&name);
        // Only an administrator can prepare this, like the runners of GitHub.
        if fs::create_dir(&target).is_err() {
            return;
        }
        let link = std::env::temp_dir().join(name);
        let mklink = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&target).output();
        assert!(mklink.unwrap().status.success());
        let store = HistoryStore::open_at(link.join("history.jsonl"), 9);
        let result = store.append_entry(&sample(1));
        let written = fs::read_dir(&target).unwrap().count();
        fs::remove_dir(link).unwrap();
        fs::remove_dir_all(target).unwrap();
        assert!(result.is_err() && written == 0, "{result:?}, {written} files");
    }

    #[test]
    fn torn_last_line_does_not_swallow_the_next_entry() {
        let store = temp_store("torn", 10);
        store.append_entry(&sample(1)).unwrap();
        let torn = sample(2).to_json_line();
        let mut raw = fs::read(store.path()).unwrap();
        raw.extend_from_slice(&torn.as_bytes()[..60]);
        fs::write(store.path(), raw).unwrap();

        store.append_entry(&sample(3)).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(1), sample(3)]);
        store.clear().unwrap();
    }

    #[test]
    fn invalid_utf8_line_does_not_hide_or_block_the_log() {
        let store = temp_store("utf8", 2);
        store.append_entry(&sample(1)).unwrap();
        let mut raw = fs::read(store.path()).unwrap();
        raw.extend_from_slice(b"\xff\xfe garbage\n");
        fs::write(store.path(), raw).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(1)]);
        assert_eq!(store.stats().unwrap().total_runs, 1);

        // Appending keeps working and trimming still enforces the limit.
        store.append_entry(&sample(2)).unwrap();
        store.append_entry(&sample(3)).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(2), sample(3)]);
        assert_eq!(fs::read_to_string(store.path()).unwrap().lines().count(), 2);
        store.clear().unwrap();
    }

    #[test]
    fn lock_name_identifies_the_file_not_its_spelling() {
        let store = temp_store("lockname", 1);
        let path = store.path();
        let missing = lock_name(path);
        store.append_entry(&sample(1)).unwrap();
        assert_eq!(lock_name(path), missing, "same before and after creation");

        let dir = path.parent().unwrap();
        let detour = dir.join("..").join(dir.file_name().unwrap());
        assert_eq!(lock_name(&detour.join(path.file_name().unwrap())), missing);
        let shouted = PathBuf::from(path.to_string_lossy().to_uppercase());
        assert_eq!(lock_name(&shouted), missing);

        assert_ne!(lock_name(&dir.join("other.jsonl")), missing);
        assert_ne!(lock_name(HistoryStore::open(1).path()), missing);
        store.clear().unwrap();
    }

    #[test]
    fn concurrent_writers_never_lose_an_entry_to_trimming() {
        const WRITERS: u64 = 4;
        const EACH: u64 = 12;
        const KEEP: usize = 20;
        let store = temp_store("race", KEEP);
        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let store = &store;
                scope.spawn(move || {
                    for n in 0..EACH {
                        store.append_entry(&sample(writer * 1000 + n)).unwrap();
                    }
                });
            }
        });

        let all = store.read_all().unwrap();
        assert!(all.len() >= KEEP - KEEP / 10, "only {} entries left", all.len());
        for writer in 0..WRITERS {
            let kept: Vec<u64> = all
                .iter()
                .map(|e| e.reclaimed_bytes)
                .filter(|n| n / 1000 == writer)
                .collect();
            // Trimming drops the oldest entries, so each writer keeps an unbroken tail.
            let end = writer * 1000 + EACH;
            let expected: Vec<u64> = (end - kept.len() as u64..end).collect();
            assert_eq!(kept, expected, "writer {writer}");
        }
        store.clear().unwrap();
    }

    #[test]
    fn entry_is_recorded_but_not_trimmed_without_the_lock() {
        let store = temp_store("unlocked", 1);
        store.append_locked(&sample(1), false).unwrap();
        store.append_locked(&sample(2), false).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(1), sample(2)]);
        store.append_entry(&sample(3)).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(3)]);
        store.clear().unwrap();
    }

    #[test]
    fn an_entry_that_arrives_during_a_trim_is_kept() {
        let store = temp_store("midtrim", 1);
        store.append_locked(&sample(1), false).unwrap();
        store.append_locked(&sample(2), false).unwrap();
        let read = fs::read(store.path()).unwrap();
        store.append_locked(&sample(3), false).unwrap();
        assert!(store.trim(&read).is_err());
        assert_eq!(store.read_all().unwrap(), [sample(1), sample(2), sample(3)]);

        store.append_entry(&sample(4)).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(4)]);
        store.clear().unwrap();
    }

    #[test]
    fn a_full_log_is_not_rewritten_for_every_entry() {
        let store = temp_store("batch", 20);
        let counts: Vec<usize> = (0..24)
            .map(|n| {
                store.append_entry(&sample(n)).unwrap();
                store.read_all().unwrap().len()
            })
            .collect();
        assert_eq!(counts[17..], [18, 19, 20, 18, 19, 20, 18]);
        assert_eq!(store.read_all().unwrap().last(), Some(&sample(23)));
        store.clear().unwrap();
    }

    #[test]
    fn failed_trim_keeps_the_log_and_the_new_entry() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ_WRITE: u32 = 0x3;

        let store = temp_store("trimfail", 1);
        store.append_entry(&sample(1)).unwrap();
        // Denying FILE_SHARE_DELETE makes the final rename fail.
        let blocker = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ_WRITE)
            .open(store.path())
            .unwrap();
        store.append_entry(&sample(2)).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(1), sample(2)]);

        drop(blocker);
        store.append_entry(&sample(3)).unwrap();
        assert_eq!(store.read_all().unwrap(), [sample(3)]);
        store.clear().unwrap();
    }
}
