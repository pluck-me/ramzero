//! Formatting, ANSI styling, sparklines, and time formatting with zero external dependencies.

use std::fmt::Write;

pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[90m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const CYAN: &str = "\x1b[36m";
pub const MAGENTA: &str = "\x1b[35m";

#[inline]
pub fn paint(s: &str, code: &str, use_color: bool) -> String {
    if use_color {
        let mut out = String::with_capacity(s.len() + code.len() + RESET.len());
        out.push_str(code);
        out.push_str(s);
        out.push_str(RESET);
        out
    } else {
        s.to_owned()
    }
}

#[inline]
pub fn level_ansi(percent: f64, warn_pct: f64, danger_pct: f64) -> &'static str {
    if percent >= danger_pct {
        RED
    } else if percent >= warn_pct {
        YELLOW
    } else {
        GREEN
    }
}

#[inline]
fn write_bytes(out: &mut String, bytes: u64) {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    const TIB: u64 = GIB * 1024;

    if bytes >= TIB {
        let _ = write!(out, "{:.2} TiB", bytes as f64 / TIB as f64);
    } else if bytes >= GIB {
        let _ = write!(out, "{:.2} GiB", bytes as f64 / GIB as f64);
    } else if bytes >= MIB {
        let _ = write!(out, "{:.1} MiB", bytes as f64 / MIB as f64);
    } else if bytes >= KIB {
        let _ = write!(out, "{:.1} KiB", bytes as f64 / KIB as f64);
    } else {
        let _ = write!(out, "{} B", bytes);
    }
}

#[inline]
pub fn format_bytes(bytes: u64) -> String {
    let mut out = String::with_capacity(12);
    write_bytes(&mut out, bytes);
    out
}

#[inline]
pub fn format_bytes_signed(delta: i64) -> String {
    if delta == 0 {
        return String::from("0 B");
    }
    let mut out = String::with_capacity(13);
    if delta > 0 {
        out.push('+');
        write_bytes(&mut out, delta as u64);
    } else {
        out.push('-');
        write_bytes(&mut out, delta.unsigned_abs());
    }
    out
}

#[inline]
pub fn format_duration_ms(ms: u64) -> String {
    let mut out = String::with_capacity(10);
    if ms >= 1000 {
        let _ = write!(out, "{:.2}s", ms as f64 / 1000.0);
    } else {
        let _ = write!(out, "{}ms", ms);
    }
    out
}

#[inline]
fn push_repeat_chunk(out: &mut String, chunk: &str, unit_bytes: usize, mut count: usize) {
    let chunk_units = chunk.len() / unit_bytes;
    while count >= chunk_units {
        out.push_str(chunk);
        count -= chunk_units;
    }
    if count > 0 {
        out.push_str(&chunk[..count * unit_bytes]);
    }
}

pub fn progress_bar(
    percent: f64,
    width: usize,
    warn_pct: f64,
    danger_pct: f64,
    use_color: bool,
) -> String {
    const FILLED_CHUNK: &str = "████████████████";
    const EMPTY_CHUNK: &str = "░░░░░░░░░░░░░░░░";

    let clamped = if percent.is_nan() {
        0.0
    } else {
        percent.clamp(0.0, 100.0)
    };
    let filled = (((clamped / 100.0) * width as f64).round() as usize).min(width);
    let empty = width - filled;

    let color = if use_color {
        level_ansi(clamped, warn_pct, danger_pct)
    } else {
        ""
    };
    let ansi_extra = if use_color {
        color.len() + DIM.len() + RESET.len()
    } else {
        0
    };

    let mut out = String::with_capacity(width * 3 + 2 + ansi_extra);
    out.push('[');
    if use_color {
        out.push_str(color);
    }
    push_repeat_chunk(&mut out, FILLED_CHUNK, 3, filled);
    if use_color {
        out.push_str(DIM);
    }
    push_repeat_chunk(&mut out, EMPTY_CHUNK, 3, empty);
    if use_color {
        out.push_str(RESET);
    }
    out.push(']');
    out
}

#[inline]
pub fn sparkline(samples: &[f64]) -> String {
    const BLOCKS: [&str; 8] = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
    let mut out = String::with_capacity(samples.len() * 3);
    for &v in samples {
        let clamped = if v.is_nan() { 0.0 } else { v.clamp(0.0, 100.0) };
        let norm = ((clamped * 0.07).round() as usize).min(7);
        out.push_str(BLOCKS[norm]);
    }
    out
}

pub fn parse_duration_secs(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("Duration cannot be empty".into());
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && bytes[bytes.len() - 2].eq_ignore_ascii_case(&b'm')
        && bytes[bytes.len() - 1].eq_ignore_ascii_case(&b's')
    {
        let v: u64 = s[..bytes.len() - 2]
            .trim()
            .parse()
            .map_err(|_| format!("Invalid duration: {}", input))?;
        return Ok((v / 1000).max(1));
    }
    match bytes[bytes.len() - 1].to_ascii_lowercase() {
        b's' => s[..bytes.len() - 1]
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("Invalid duration: {}", input)),
        b'm' => {
            let v: u64 = s[..bytes.len() - 1]
                .trim()
                .parse()
                .map_err(|_| format!("Invalid duration: {}", input))?;
            Ok(v.saturating_mul(60))
        }
        b'h' => {
            let v: u64 = s[..bytes.len() - 1]
                .trim()
                .parse()
                .map_err(|_| format!("Invalid duration: {}", input))?;
            Ok(v.saturating_mul(3600))
        }
        _ => s
            .parse::<u64>()
            .map_err(|_| format!("Invalid duration '{}'. Use e.g. 30s, 5m, 1h", input)),
    }
}

#[inline]
pub fn truncate(s: &str, max_len: usize) -> String {
    if max_len == 0 {
        return String::new();
    }
    // Byte length is always >= char count, so short/ASCII strings return in O(1).
    if s.len() <= max_len {
        return s.to_owned();
    }
    let keep = max_len.saturating_sub(1);
    let mut cut_byte = 0usize;
    let mut count = 0usize;
    for (idx, _) in s.char_indices() {
        if count == keep {
            cut_byte = idx;
        }
        count += 1;
        if count > max_len {
            let mut out = String::with_capacity(cut_byte + '…'.len_utf8());
            out.push_str(&s[..cut_byte]);
            out.push('…');
            return out;
        }
    }
    s.to_owned()
}

#[inline]
pub fn repeat_char(ch: char, count: usize) -> String {
    let mut buf = [0u8; 4];
    ch.encode_utf8(&mut buf).repeat(count)
}

#[inline]
pub fn fmt_local_timestamp() -> String {
    let (y, mo, d, h, mi, s) = crate::winapi::local_time_now();
    let mut out = String::with_capacity(19);
    let _ = write!(
        out,
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y, mo, d, h, mi, s
    );
    out
}

#[inline]
pub fn fmt_local_hms() -> String {
    let (_, _, _, h, mi, s) = crate::winapi::local_time_now();
    let mut out = String::with_capacity(8);
    let _ = write!(out, "{:02}:{:02}:{:02}", h, mi, s);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1024 * 1024 * 512), "512.0 MiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024 * 16), "16.00 GiB");
        assert_eq!(format_bytes_signed(0), "0 B");
        assert_eq!(format_bytes_signed(1024), "+1.0 KiB");
        assert_eq!(format_bytes_signed(-2048), "-2.0 KiB");
    }

    #[test]
    fn test_parse_duration() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("30S").unwrap(), 30);
        assert_eq!(parse_duration_secs("15m").unwrap(), 900);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("45").unwrap(), 45);
        assert_eq!(parse_duration_secs("2500ms").unwrap(), 2);
        assert_eq!(parse_duration_secs("500ms").unwrap(), 1);
    }

    #[test]
    fn test_sparkline() {
        assert_eq!(sparkline(&[0.0, 50.0, 100.0]), "▁▅█");
    }

    #[test]
    fn test_truncate_and_progress_bar() {
        assert_eq!(truncate("hello", 5), "hello");
        assert_eq!(truncate("hello world", 5), "hell…");
        assert_eq!(truncate("日本語", 3), "日本語");
        assert_eq!(truncate("日本語a", 3), "日本…");
        assert_eq!(progress_bar(50.0, 4, 70.0, 90.0, false), "[██░░]");
        assert_eq!(repeat_char('─', 4), "────");
    }

    #[test]
    fn truncate_never_exceeds_the_requested_width() {
        assert_eq!(truncate("abc", 0), "");
        assert_eq!(truncate("", 0), "");
        assert_eq!(truncate("abc", 1), "…");
        for max in 0..8 {
            assert!(truncate("a🦀日é본x", max).chars().count() <= max);
        }
    }

    #[test]
    fn numeric_extremes_do_not_panic() {
        assert_eq!(format_bytes(u64::MAX), "16777216.00 TiB");
        assert_eq!(format_bytes_signed(i64::MIN), "-8388608.00 TiB");
        assert_eq!(format_bytes_signed(i64::MAX), "+8388608.00 TiB");
        assert_eq!(progress_bar(f64::NAN, 2, 70.0, 90.0, false), "[░░]");
        assert_eq!(progress_bar(f64::INFINITY, 2, 70.0, 90.0, false), "[██]");
        assert_eq!(sparkline(&[f64::NAN, f64::NEG_INFINITY, f64::INFINITY]), "▁▁█");
        assert_eq!(parse_duration_secs(&format!("{}h", u64::MAX)), Ok(u64::MAX));
        for bad in ["", "ms", "s", "é", "5é", "-1s", "1.5m"] {
            assert!(parse_duration_secs(bad).is_err(), "{bad}");
        }
    }
}
