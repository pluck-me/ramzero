//! Tiny zero-dependency JSON formatter/helpers for `--json` output and JSONL history.

#[inline]
const fn is_json_special(b: u8) -> bool {
    b < 0x20 || b == b'"' || b == b'\\'
}

fn write_escaped_tail(out: &mut String, s: &str, mut last: usize) {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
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
                _ => {
                    out.push_str("\\u00");
                    out.push(HEX[(b >> 4) as usize]);
                    out.push(HEX[(b & 0x0f) as usize]);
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

/// Locate `"<key>":` in `line` without heap-allocating a search needle,
/// returning the slice immediately following `:`.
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
        if pos > 0
            && bytes[pos - 1] == b'"'
            && after + 1 < bytes.len()
            && bytes[after] == b'"'
            && bytes[after + 1] == b':'
        {
            // Ensure the opening quote is not escaped (e.g. `\"key\":` inside a string value).
            let mut bs = 0usize;
            let mut p = pos - 1;
            while p > 0 && bytes[p - 1] == b'\\' {
                bs += 1;
                p -= 1;
            }
            if (bs & 1) == 0 {
                return Some(&line[after + 2..]);
            }
        }
        offset = pos + 1;
        while offset < bytes.len() && !line.is_char_boundary(offset) {
            offset += 1;
        }
    }
    None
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
                b'u' if i + 5 < bytes.len()
                    && bytes[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit) =>
                {
                    if let Some(ch) = u32::from_str_radix(&rest[i + 2..i + 6], 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(ch);
                        i += 6;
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

#[inline]
pub fn extract_u64(line: &str, key: &str) -> Option<u64> {
    let rest = find_value(line, key)?.trim_start();
    let end = rest
        .as_bytes()
        .iter()
        .position(|&b| !b.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

#[inline]
pub fn extract_f64(line: &str, key: &str) -> Option<f64> {
    let rest = find_value(line, key)?.trim_start();
    let end = rest
        .as_bytes()
        .iter()
        .position(|&b| {
            !(b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'+' || b == b'e' || b == b'E')
        })
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_escape_fast_and_slow_paths() {
        assert_eq!(escape("plain ascii 123"), "\"plain ascii 123\"");
        assert_eq!(escape("café"), "\"café\"");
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
}
