//! Tiny zero-dependency JSON formatter/helpers for `--json` output and JSONL history.

use std::fmt::Write;

/// Bytes that are written as an escape. JSON allows raw text outside ASCII, but PowerShell decodes
/// the output of a program with the OEM code page, which garbles it.
#[inline]
const fn is_json_special(b: u8) -> bool {
    b < 0x20 || b == b'"' || b == b'\\' || !b.is_ascii()
}

fn write_escaped_tail(out: &mut String, s: &str, mut last: usize) {
    let bytes = s.as_bytes();
    let mut i = last;
    while i < bytes.len() {
        let b = bytes[i];
        if is_json_special(b) {
            if i > last {
                out.push_str(&s[last..i]);
            }
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                0x08 => out.push_str("\\b"),
                0x0c => out.push_str("\\f"),
                _ => {
                    let ch = s[i..].chars().next().unwrap_or_default();
                    for unit in ch.encode_utf16(&mut [0; 2]) {
                        let _ = write!(out, "\\u{unit:04x}");
                    }
                    i += ch.len_utf8() - 1;
                }
            }
            last = i + 1;
        }
        i += 1;
    }
    if last < bytes.len() {
        out.push_str(&s[last..]);
    }
}

/// Write a JSON-escaped, double-quoted string directly into `out` without intermediate allocations.
#[inline]
pub(crate) fn write_escaped(out: &mut String, s: &str) {
    out.push('"');
    match s.as_bytes().iter().position(|&b| is_json_special(b)) {
        None => out.push_str(s),
        Some(first) => {
            out.push_str(&s[..first]);
            write_escaped_tail(out, s, first);
        }
    }
    out.push('"');
}

#[inline]
pub fn escape(s: &str) -> String {
    match s.as_bytes().iter().position(|&b| is_json_special(b)) {
        None => {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('"');
            out.push_str(s);
            out.push('"');
            out
        }
        Some(first) => {
            let mut out = String::with_capacity(s.len() + 8);
            out.push('"');
            out.push_str(&s[..first]);
            write_escaped_tail(&mut out, s, first);
            out.push('"');
            out
        }
    }
}

#[inline]
pub fn opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => escape(s),
        None => String::from("null"),
    }
}

#[inline]
pub fn opt_u64(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => String::from("null"),
    }
}

#[inline]
pub fn opt_i64(v: Option<i64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => String::from("null"),
    }
}

#[inline]
pub fn opt_u32(v: Option<u32>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => String::from("null"),
    }
}

/// Locate `"<key>":` (whitespace before `:` allowed) in `line` without heap-allocating
/// a search needle, returning the slice immediately following `:`.
fn find_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let klen = key.len();
    if bytes.len() < klen + 3 {
        return None;
    }
    let mut offset = 0usize;
    while offset + klen + 2 <= bytes.len() {
        let rel = line[offset..].find(key)?;
        let pos = offset + rel;
        let after = pos + klen;
        let value = line[after..]
            .strip_prefix('"')
            .and_then(|s| s.trim_start().strip_prefix(':'));
        if let (true, Some(value)) = (pos > 0 && bytes[pos - 1] == b'"', value) {
            // Ensure the opening quote is not escaped (e.g. `\"key\":` inside a string value).
            let mut bs = 0usize;
            let mut p = pos - 1;
            while p > 0 && bytes[p - 1] == b'\\' {
                bs += 1;
                p -= 1;
            }
            if (bs & 1) == 0 {
                return Some(value);
            }
        }
        offset = pos + 1;
        while offset < bytes.len() && !line.is_char_boundary(offset) {
            offset += 1;
        }
    }
    None
}

/// Four hex digits of a `\uXXXX` escape starting at `at`.
fn hex4(s: &str, at: usize) -> Option<u32> {
    let digits = s.as_bytes().get(at..at + 4)?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u32::from_str_radix(&s[at..at + 4], 16).ok()
}

/// Decode the `\uXXXX` escape (or surrogate pair) at `at`, returning the char and bytes consumed.
/// Unpaired surrogates become U+FFFD.
fn decode_unicode_escape(s: &str, at: usize) -> Option<(char, usize)> {
    let hi = hex4(s, at + 2)?;
    if (0xD800..0xDC00).contains(&hi) && s.as_bytes().get(at + 6..at + 8) == Some(b"\\u") {
        if let Some(lo) = hex4(s, at + 8).filter(|lo| (0xDC00..0xE000).contains(lo)) {
            let code = 0x1_0000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
            return char::from_u32(code).map(|ch| (ch, 12));
        }
    }
    Some((char::from_u32(hi).unwrap_or(char::REPLACEMENT_CHARACTER), 6))
}

fn decode_str_body(rest: &str, out: &mut String) -> bool {
    let bytes = rest.as_bytes();
    let mut last = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            if i > last {
                out.push_str(&rest[last..i]);
            }
            return true;
        }
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return false;
            }
            if i > last {
                out.push_str(&rest[last..i]);
            }
            match bytes[i + 1] {
                b'"' => {
                    out.push('"');
                    i += 2;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                }
                b'b' => {
                    out.push('\u{8}');
                    i += 2;
                }
                b'f' => {
                    out.push('\u{c}');
                    i += 2;
                }
                b'u' => {
                    if let Some((ch, used)) = decode_unicode_escape(rest, i) {
                        out.push(ch);
                        i += used;
                    } else {
                        out.push('u');
                        i += 2;
                    }
                }
                _ => {
                    if let Some(ch) = rest[i + 1..].chars().next() {
                        out.push(ch);
                        i += 1 + ch.len_utf8();
                    } else {
                        return false;
                    }
                }
            }
            last = i;
        } else {
            i += 1;
        }
    }
    false
}

/// Zero-allocation check that `"key":"..."` exists with a closing quote.
pub(crate) fn has_str_key(line: &str, key: &str) -> bool {
    let Some(rest) = find_value(line, key)
        .map(str::trim_start)
        .and_then(|s| s.strip_prefix('"'))
    else {
        return false;
    };
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return true,
            b'\\' => {
                if i + 1 >= bytes.len() {
                    return false;
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    false
}

/// Decode a JSON string value for `key` directly into a reusable `out` buffer.
pub(crate) fn extract_str_into(line: &str, key: &str, out: &mut String) -> bool {
    let Some(rest) = find_value(line, key)
        .map(str::trim_start)
        .and_then(|s| s.strip_prefix('"'))
    else {
        return false;
    };
    let bytes = rest.as_bytes();
    let Some(first) = bytes.iter().position(|&b| b == b'"' || b == b'\\') else {
        return false;
    };
    if bytes[first] == b'"' {
        out.push_str(&rest[..first]);
        return true;
    }
    out.push_str(&rest[..first]);
    decode_str_body(&rest[first..], out)
}

/// Minimal flat JSON object reader for our own JSONL history lines.
pub fn extract_str(line: &str, key: &str) -> Option<String> {
    let rest = find_value(line, key)?.trim_start().strip_prefix('"')?;
    let bytes = rest.as_bytes();
    let first = bytes.iter().position(|&b| b == b'"' || b == b'\\')?;
    if bytes[first] == b'"' {
        return Some(rest[..first].to_owned());
    }
    let mut out = String::with_capacity(first + 16);
    out.push_str(&rest[..first]);
    if decode_str_body(&rest[first..], &mut out) {
        Some(out)
    } else {
        None
    }
}

/// Bare JSON token (number, `true`, `null`, ...) up to the next delimiter.
#[inline]
fn bare_token(rest: &str) -> &str {
    let rest = rest.trim_start();
    let end = rest
        .find(|c: char| matches!(c, ',' | '}' | ']') || c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    &rest[..end]
}

/// Parse an unsigned integer value; anything else in the token (`-5`, `1.5`, `12abc`) is `None`.
#[inline]
pub fn extract_u64(line: &str, key: &str) -> Option<u64> {
    let token = bare_token(find_value(line, key)?);
    if !token.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

/// Parse a finite number; `NaN`, `inf` and overflowing literals are not JSON numbers and yield `None`.
#[inline]
pub fn extract_f64(line: &str, key: &str) -> Option<f64> {
    bare_token(find_value(line, key)?)
        .parse()
        .ok()
        .filter(|v: &f64| v.is_finite())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_fast_and_slow_paths() {
        assert_eq!(escape("plain ascii 123"), "\"plain ascii 123\"");
        assert_eq!(escape("caf\u{e9}"), r#""caf\u00e9""#);
        assert_eq!(escape("a\"b\\c\n\r\t\x07"), "\"a\\\"b\\\\c\\n\\r\\t\\u0007\"");
    }

    #[test]
    fn test_extract_primitives_and_escapes() {
        let line = r#"{"msg":"ignored \"k\":\"wrong\"","k":"real \"val\"","n":42,"f":75.25,"neg":-1.5}"#;
        assert_eq!(extract_str(line, "k").as_deref(), Some("real \"val\""));
        assert_eq!(extract_u64(line, "n"), Some(42));
        assert_eq!(extract_f64(line, "f"), Some(75.25));
        assert_eq!(extract_f64(line, "neg"), Some(-1.5));
        assert_eq!(extract_str(line, "missing"), None);
        assert_eq!(extract_u64(line, "missing"), None);
    }

    #[test]
    fn test_opt_helpers() {
        assert_eq!(opt_str(None), "null");
        assert_eq!(opt_str(Some("ok")), "\"ok\"");
        assert_eq!(opt_u64(Some(9)), "9");
        assert_eq!(opt_u64(None), "null");
        assert_eq!(opt_i64(Some(-3)), "-3");
        assert_eq!(opt_u32(None), "null");
    }

    #[test]
    fn every_control_char_is_escaped_and_roundtrips() {
        for b in 0u8..0x20 {
            let raw = format!("a{}z", b as char);
            let line = format!("{{\"k\":{}}}", escape(&raw));
            assert!(line.bytes().all(|c| c >= 0x20), "raw control byte {b:#x}");
            assert_eq!(extract_str(&line, "k").as_deref(), Some(raw.as_str()));
        }
        assert_eq!(escape("\u{8}\u{c}\u{1f}"), r#""\b\f\u001f""#);
    }

    #[test]
    fn output_is_ascii_and_roundtrips() {
        let raw = "\u{5fae}\u{4fe1} M\u{fc}ller\\\u{1f980}\u{7f}\u{80}\u{ffff}.exe";
        let json = escape(raw);
        assert!(json.is_ascii(), "{json}");
        assert!(json.starts_with(r#""\u5fae\u4fe1 M\u00fcller\\\ud83e\udd80"#), "{json}");
        assert_eq!(extract_str(&format!("{{\"k\":{json}}}"), "k").as_deref(), Some(raw));
    }

    #[test]
    fn decodes_surrogate_pairs_and_replaces_lone_surrogates() {
        let decode = |s: &str| extract_str(&format!("{{\"k\":\"{s}\"}}"), "k").unwrap();
        assert_eq!(decode(r"x\ud83e\udd80y"), "x🦀y");
        assert_eq!(decode(r"\ud83ez"), "\u{FFFD}z");
        assert_eq!(decode(r"\ud83e\u0041"), "\u{FFFD}A");
        assert_eq!(decode(r"\udd80"), "\u{FFFD}");
        assert_eq!(decode(r"\/\u00e9"), "/é");
    }

    #[test]
    fn whitespace_around_colon_is_accepted() {
        let line = "{ \"s\" : \"v\" , \"n\" :\t7 , \"f\"\t: 1.5 }";
        assert_eq!(extract_str(line, "s").as_deref(), Some("v"));
        assert_eq!(extract_u64(line, "n"), Some(7));
        assert_eq!(extract_f64(line, "f"), Some(1.5));
    }

    #[test]
    fn malformed_numbers_are_rejected() {
        let line = r#"{"a":-5,"b":1.5,"c":12abc,"d":99999999999999999999999,"e":"7","f":1e999,"g":inf,"h":NaN,"i":}"#;
        for key in ["a", "b", "c", "d", "e", "f", "g", "h", "i"] {
            assert_eq!(extract_u64(line, key), None, "{key}");
        }
        for key in ["c", "e", "f", "g", "h", "i"] {
            assert_eq!(extract_f64(line, key), None, "{key}");
        }
    }

    #[test]
    fn truncated_input_never_panics() {
        let full = r#"{"ké":"a\"\\\ud83e\udd80é","k":"日\u00e9","n":12}"#;
        for (end, _) in full.char_indices() {
            let part = &full[..end];
            for key in ["ké", "k", "n", ""] {
                let _ = (extract_str(part, key), extract_u64(part, key));
                let _ = (extract_f64(part, key), has_str_key(part, key));
            }
        }
    }
}
