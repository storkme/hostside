//! The `manifest.json` at the head of a bundle, read from the file on the host's side.
//! A module of its own, of nothing else in this program, so that the fuzz targets
//! (`fuzz/`) can build it by its path.

use flate2::read::GzDecoder;
use hostside_client::display::escape_display;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io::Read;

/// Maximum allowed `manifest.json` size in a bundle (proposal 0018, §4).
pub const MAX_MANIFEST: usize = 1024 * 1024;

/// Parsed manifest from a bundle's leading `manifest.json` entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    pub raw: Value,
    pub format: u64,
    pub exported_at: String,
    pub sandbox: String,
    pub hostside: Option<String>,
    pub arch: String,
    pub base: String,
    /// The guest's system and release (`ubuntu 24.04`), where it said.
    pub os: Option<String>,
    pub disk_mib: u64,
    pub contents: Option<String>,
    pub bundle_disk: bool,
    pub used_profiles: Vec<String>,
    pub used_allow: Vec<String>,
    pub used_grants: Vec<String>,
    pub labels: BTreeMap<String, String>,
}

/// Parse an octal field from a 512-byte tar header.
fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|&b| (b & 0x80) != 0) {
        return Err("tar header uses base-256 size (exceeds manifest limit)".into());
    }
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| "tar header field is not valid ASCII".to_string())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("invalid octal field in tar header: {}", escape_display(s)))
}

/// Decode the start of a bundle's gzip member and its first 512-byte tar header directly
/// (without linking `hostside-agent`), reading at most 1 MiB for `manifest.json`.
pub fn read_manifest<R: Read>(reader: R) -> Result<Manifest, String> {
    let mut gz = GzDecoder::new(reader);
    let mut hdr = [0u8; 512];
    gz.read_exact(&mut hdr).map_err(|e| format!("cannot read bundle header: {e}"))?;
    if hdr.iter().all(|&b| b == 0) {
        return Err("bundle archive is empty".into());
    }
    // Verify ustar / GNU tar magic.
    if &hdr[257..263] != b"ustar\0" && &hdr[257..263] != b"ustar " {
        return Err("bundle is not a tar archive (missing ustar magic)".into());
    }
    // Verify header checksum (unsigned sum with checksum field [148..156] as spaces).
    let expected_sum = parse_tar_octal(&hdr[148..156])?;
    let actual_sum: u64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| if (148..156).contains(&i) { u64::from(b' ') } else { u64::from(b) })
        .sum();
    if actual_sum != expected_sum {
        return Err("bundle tar header checksum mismatch".into());
    }
    // First entry must be a regular file named `manifest.json`.
    let kind = hdr[156];
    if kind != b'0' && kind != 0 {
        return Err("bundle's first entry is not a regular file (expected manifest.json)".into());
    }
    let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
    let name = &hdr[..name_end];
    let prefix = if &hdr[257..263] == b"ustar\0" {
        let p_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        &hdr[345..345 + p_end]
    } else {
        &[][..]
    };
    let full_name_ok = prefix.is_empty() && name == b"manifest.json";
    if !full_name_ok {
        return Err("bundle's first entry is not manifest.json".into());
    }
    let size = parse_tar_octal(&hdr[124..136])?;
    if size > MAX_MANIFEST as u64 {
        return Err(format!("bundle manifest.json is {} bytes (limit is {} bytes)", size, MAX_MANIFEST));
    }
    let mut buf = vec![0u8; size as usize];
    gz.read_exact(&mut buf).map_err(|e| format!("cannot read bundle manifest.json: {e}"))?;
    let v: Value = serde_json::from_slice(&buf).map_err(|e| format!("bundle manifest.json is not valid JSON: {e}"))?;
    parse_manifest_value(v)
}

/// Validate a parsed `manifest.json` JSON value (accepting unknown keys under `recorded` and `labels`).
pub fn parse_manifest_value(v: Value) -> Result<Manifest, String> {
    let obj = v.as_object().ok_or_else(|| "bundle manifest must be a JSON object".to_string())?;
    let format = match obj.get("format") {
        Some(f) => match f.as_u64() {
            Some(1) => 1,
            Some(other) => return Err(format!("unsupported bundle format {other} (this hostside supports format 1)")),
            None => return Err("bundle manifest format must be 1".into()),
        },
        None => return Err("bundle manifest has no format field".into()),
    };
    let rec = obj
        .get("recorded")
        .and_then(Value::as_object)
        .ok_or_else(|| "bundle manifest is missing recorded object".to_string())?;
    let req_str = |k: &str| -> Result<String, String> {
        rec.get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .ok_or_else(|| format!("bundle manifest is missing recorded.{k}"))
    };
    let exported_at = req_str("exported_at")?;
    let sandbox = req_str("sandbox")?;
    let arch = req_str("arch")?;
    let base = req_str("base")?;
    let disk_mib = rec
        .get("disk_mib")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .ok_or_else(|| "bundle manifest is missing positive recorded.disk_mib".to_string())?;
    let hostside = rec.get("hostside").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
    let os = rec.get("os").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
    let contents = rec.get("contents").and_then(Value::as_str).map(String::from);
    let bundle_disk = rec.get("bundle_disk").and_then(Value::as_bool).unwrap_or(false);
    let used = rec.get("used").and_then(Value::as_object);
    let str_vec = |o: Option<&Map<String, Value>>, k: &str| -> Vec<String> {
        o.and_then(|u| u.get(k))
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
            .unwrap_or_default()
    };
    let used_profiles = str_vec(used, "profiles");
    let used_allow = str_vec(used, "allow");
    let used_grants = str_vec(used, "grants");
    let mut labels = BTreeMap::new();
    if let Some(lbls) = obj.get("labels").and_then(Value::as_object) {
        for (k, val) in lbls {
            let s = val.as_str().map(String::from).unwrap_or_else(|| val.to_string());
            labels.insert(k.clone(), s);
        }
    }
    Ok(Manifest {
        raw: v,
        format,
        exported_at,
        sandbox,
        hostside,
        arch,
        base,
        os,
        disk_mib,
        contents,
        bundle_disk,
        used_profiles,
        used_allow,
        used_grants,
        labels,
    })
}
