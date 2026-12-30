//! Durations, sizes and times: parsed from what a person types, and written
//! the way a person reads them.

const KIB: u64 = 1024;
pub const MIB: u64 = 1024 * 1024;

/// The word for a session with no end: a running sandbox's `expires_at` and its `timeout_ms`,
/// and what `--timeout` takes for one.
pub const NO_END: &str = "none";

/// A session's `--timeout`: a duration, or `none` for a session with no end (which the broker
/// allows only to a client whose `timeout_max_ms = "none"`). In a body, a number or `"none"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionTimeout {
    Ms(u64),
    NoEnd,
}

impl From<SessionTimeout> for serde_json::Value {
    fn from(t: SessionTimeout) -> serde_json::Value {
        match t {
            SessionTimeout::Ms(ms) => ms.into(),
            SessionTimeout::NoEnd => NO_END.into(),
        }
    }
}

/// A session's `--timeout`: `none`, or a duration as [`parse_duration_ms`] reads it.
pub fn parse_session_timeout(s: &str) -> Result<SessionTimeout, String> {
    if s.trim() == NO_END {
        return Ok(SessionTimeout::NoEnd);
    }
    parse_duration_ms(s).map(SessionTimeout::Ms).map_err(|e| format!("{e}, or none for no end"))
}

/// A duration in milliseconds: `90` (seconds), `500ms`, `30s`, `5m`, `1h30m`,
/// `2d`, `1.5h`. Units are ms, s, m, h, d; a bare number is seconds. Zero is
/// refused: every duration the API takes is positive.
pub fn parse_duration_ms(s: &str) -> Result<u64, String> {
    let bad = || format!("{} is not a duration (examples: 90, 30s, 5m, 1h30m, 500ms)", crate::display::quoted(s));
    let t = s.trim();
    if t.is_empty() {
        return Err(bad());
    }
    let mut total = 0f64;
    let mut rest = t;
    while !rest.is_empty() {
        let num_len = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
        if num_len == 0 {
            return Err(bad());
        }
        let n: f64 = rest[..num_len].parse().map_err(|_| bad())?;
        rest = &rest[num_len..];
        let unit_len = rest.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(rest.len());
        let unit = &rest[..unit_len];
        rest = &rest[unit_len..];
        let ms = match unit {
            "" if rest.is_empty() && num_len == t.len() => 1000.0,
            "ms" => 1.0,
            "s" => 1000.0,
            "m" => 60_000.0,
            "h" => 3_600_000.0,
            "d" => 86_400_000.0,
            _ => return Err(bad()),
        };
        total += n * ms;
    }
    let ms = total.round();
    if !(1.0..1e15).contains(&ms) {
        return Err(format!("{}: a duration must be more than zero", crate::display::quoted(s)));
    }
    Ok(ms as u64)
}

/// A size in bytes: a number with an optional unit, B, K, M, G or T (each
/// also as KB/KiB and the like, any case; all of them 1024-based). A bare
/// number is in `bare_unit` bytes.
pub fn parse_size(s: &str, bare_unit: u64) -> Result<u64, String> {
    let bad = || format!("{} is not a size (examples: 512M, 2G, 1.5GiB, 4096)", crate::display::quoted(s));
    let t = s.trim();
    let num_len = t.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(t.len());
    if num_len == 0 {
        return Err(bad());
    }
    let n: f64 = t[..num_len].parse().map_err(|_| bad())?;
    let unit = t[num_len..].trim().to_ascii_lowercase();
    let mult = match unit.as_str() {
        "" => bare_unit,
        "b" => 1,
        "k" | "kb" | "kib" => KIB,
        "m" | "mb" | "mib" => MIB,
        "g" | "gb" | "gib" => MIB * KIB,
        "t" | "tb" | "tib" => MIB * MIB,
        _ => return Err(bad()),
    };
    let v = (n * mult as f64).round();
    if !(0.0..1.8e19).contains(&v) {
        return Err(bad());
    }
    Ok(v as u64)
}

/// A size the API takes in whole MiB (`mem_mb`, `disk_mb`): a bare number is MiB.
pub fn parse_mib(s: &str) -> Result<u64, String> {
    let b = parse_size(s, MIB)?;
    if b == 0 || b % MIB != 0 {
        return Err(format!("{}: a whole number of MiB, more than zero (examples: 512, 512M, 2G)", crate::display::quoted(s)));
    }
    Ok(b / MIB)
}

/// `0 B`, `512 B`, `1.5 KiB`, `175 MiB`, `1.8 GiB`: one decimal under ten.
pub fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if n < KIB {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v < 10.0 && (v * 10.0).round() != (v.round() * 10.0) {
        format!("{v:.1} {}", UNITS[i])
    } else {
        format!("{} {}", v.round() as u64, UNITS[i])
    }
}

/// `850ms`, `4.2s`, `42s`, `4m30s`, `2h5m`, `3d4h`.
pub fn fmt_ms(ms: u64) -> String {
    if ms < 1000 {
        return format!("{ms}ms");
    }
    if ms < 10_000 {
        let tenths = (ms + 50) / 100;
        return if tenths.is_multiple_of(10) { format!("{}s", tenths / 10) } else { format!("{}.{}s", tenths / 10, tenths % 10) };
    }
    let s = (ms + 500) / 1000;
    let pair = |big: u64, bu: &str, small: u64, su: &str| {
        if small == 0 { format!("{big}{bu}") } else { format!("{big}{bu}{small}{su}") }
    };
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => pair(s / 60, "m", s % 60, "s"),
        3600..=86_399 => pair(s / 3600, "h", (s % 3600) / 60, "m"),
        _ => pair(s / 86_400, "d", (s % 86_400) / 3600, "h"),
    }
}

/// An RFC 3339 time (`2026-11-08T12:00:00Z`, with or without fractions, `Z`
/// or an offset), as milliseconds since the epoch.
pub fn parse_time_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse().ok() };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    let mut frac_ms = 0i64;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let digits = &s[start..i];
        if digits.is_empty() {
            return None;
        }
        let first3: String = digits.chars().chain("000".chars()).take(3).collect();
        frac_ms = first3.parse().ok()?;
    }
    let offset_s = match s.get(i..)? {
        "Z" | "z" => 0,
        o if o.len() == 6 && matches!(&o[..1], "+" | "-") && &o[3..4] == ":" => {
            let v = o[1..3].parse::<i64>().ok()? * 3600 + o[4..6].parse::<i64>().ok()? * 60;
            if o.starts_with('-') { -v } else { v }
        }
        _ => return None,
    };
    let days = days_from_civil(y, mo, d);
    Some(((days * 86_400 + h * 3600 + mi * 60 + sec - offset_s) * 1000) + frac_ms)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian date `(y, m, d)` from days since 1970-01-01 (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// Format Unix epoch seconds as UTC RFC 3339 (`2026-12-22T21:00:00Z`).
pub fn rfc3339_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    let h = rem / 3600;
    let mi = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Current UTC time as RFC 3339 (`2026-12-22T21:00:00Z`).
pub fn rfc3339_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    rfc3339_secs(secs)
}

/// Format an unsigned count with thousands separators (`42,552`).
pub fn fmt_count(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `in 4m30s`, `3m ago`, `now`: a time against `now`.
pub fn fmt_rel(t_ms: i64, now: i64) -> String {
    let d = t_ms - now;
    if d.abs() < 1000 {
        return "now".into();
    }
    if d > 0 {
        format!("in {}", fmt_ms(d as u64))
    } else {
        format!("{} ago", fmt_ms((-d) as u64))
    }
}

/// An API time as `<relative>`, or the text itself when it does not parse.
pub fn when(s: &str) -> String {
    match parse_time_ms(s) {
        Some(t) => fmt_rel(t, now_ms()),
        None => s.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ms("90"), Ok(90_000));
        assert_eq!(parse_duration_ms("500ms"), Ok(500));
        assert_eq!(parse_duration_ms("30s"), Ok(30_000));
        assert_eq!(parse_duration_ms("5m"), Ok(300_000));
        assert_eq!(parse_duration_ms("1h30m"), Ok(5_400_000));
        assert_eq!(parse_duration_ms("1.5h"), Ok(5_400_000));
        assert_eq!(parse_duration_ms("2d"), Ok(172_800_000));
        assert_eq!(parse_duration_ms("1m30s"), Ok(90_000));
        for bad in ["", "m", "5x", "0", "0s", "-5m", "5 m", "1h30", "1.2.3s", "0h90", "1m30", "2d5"] {
            assert!(parse_duration_ms(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("4096", 1), Ok(4096));
        assert_eq!(parse_size("4K", 1), Ok(4096));
        assert_eq!(parse_size("1.5KiB", 1), Ok(1536));
        assert_eq!(parse_size("2g", 1), Ok(2 << 30));
        assert_eq!(parse_size("3 MB", 1), Ok(3 << 20));
        assert_eq!(parse_mib("512"), Ok(512));
        assert_eq!(parse_mib("512M"), Ok(512));
        assert_eq!(parse_mib("2G"), Ok(2048));
        assert_eq!(parse_mib("1.5G"), Ok(1536));
        for bad in ["", "M", "12x", "-1", "1..2G"] {
            assert!(parse_size(bad, 1).is_err(), "{bad:?} parsed");
        }
        assert!(parse_mib("1000K").is_err(), "not a whole MiB");
        assert!(parse_mib("0").is_err());
    }

    #[test]
    fn byte_and_duration_text() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_bytes(183_500_800), "175 MiB");
        assert_eq!(fmt_bytes(1_963_982_848), "1.8 GiB");
        assert_eq!(fmt_bytes(2 << 30), "2 GiB");
        assert_eq!(fmt_ms(850), "850ms");
        assert_eq!(fmt_ms(4_200), "4.2s");
        assert_eq!(fmt_ms(5_000), "5s");
        assert_eq!(fmt_ms(42_000), "42s");
        assert_eq!(fmt_ms(270_000), "4m30s");
        assert_eq!(fmt_ms(300_000), "5m");
        assert_eq!(fmt_ms(7_500_000), "2h5m");
        assert_eq!(fmt_ms(273_600_000), "3d4h");
    }

    #[test]
    fn times() {
        assert_eq!(parse_time_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time_ms("2026-11-08T12:00:00Z"), Some(1_794_139_200_000));
        assert_eq!(parse_time_ms("2026-11-08T12:00:00.25Z"), Some(1_794_139_200_250));
        assert_eq!(parse_time_ms("2026-11-08T13:00:00+01:00"), Some(1_794_139_200_000));
        assert_eq!(parse_time_ms("2000-02-29T00:00:00Z"), Some(951_782_400_000));
        assert_eq!(parse_time_ms("2026-11-08"), None);
        assert_eq!(parse_time_ms("2026-13-08T12:00:00Z"), None);
        assert_eq!(fmt_rel(10_000, 0), "in 10s");
        assert_eq!(fmt_rel(0, 270_000), "4m30s ago");
        assert_eq!(fmt_rel(500, 0), "now");
        assert_eq!(rfc3339_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_secs(1_794_139_200), "2026-11-08T12:00:00Z");
        assert_eq!(rfc3339_secs(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(fmt_count(0), "0");
        assert_eq!(fmt_count(999), "999");
        assert_eq!(fmt_count(1_000), "1,000");
        assert_eq!(fmt_count(42_552), "42,552");
        assert_eq!(fmt_count(1_234_567), "1,234,567");
    }
}
