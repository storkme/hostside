use std::{os::unix::ffi::OsStrExt, path::Path};

/// Print only ASCII 0x20 through 0x7e literally except backslash, escaping backslash, newline, carriage return and tab by name, other ASCII as \xNN and all non-ASCII as \u{HEX}.
pub fn escape_display(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if !c.is_ascii() => {
                let escaped = hostside_frame::escape_terminal(&c.to_string());
                if escaped.starts_with("\\u{") {
                    out.push_str(&escaped);
                } else {
                    out.push_str(&format!("\\u{{{:x}}}", c as u32));
                }
            }
            c if c.is_ascii_control() => out.push_str(&hostside_frame::escape_terminal(&c.to_string())),
            c => out.push(c),
        }
    }
    out
}
/// A word as someone wrote it, in double quotes, for a line a person reads: escaped as
/// [`escape_display`] does, and a double quote in it as `\"`. Not `{:?}`, which leaves the letters
/// of other scripts as they are, right-to-left ones too.
pub fn quoted(value: &str) -> String {
    format!("\"{}\"", escape_display(value).replace('"', "\\\""))
}

pub fn escaped_path(path: &Path) -> String {
    let mut bytes = path.as_os_str().as_bytes();
    let mut out = String::new();
    while !bytes.is_empty() {
        match std::str::from_utf8(bytes) {
            Ok(valid) => { out.push_str(&escape_display(valid)); break; }
            Err(error) => {
                let valid = error.valid_up_to();
                out.push_str(&escape_display(std::str::from_utf8(&bytes[..valid]).unwrap()));
                let invalid = error.error_len().unwrap_or(bytes.len() - valid);
                for byte in &bytes[valid..valid + invalid] {
                    out.push_str(&format!("\\x{byte:02X}"));
                }
                bytes = &bytes[valid + invalid..];
            }
        }
    }
    out
}

/// An outside string for a line a person reads: escaped, and bounded after the escaping (the
/// printed length never grows past the bound, whatever the escaping expanded to).
pub fn said(value: &str) -> String {
    let mut out = escape_display(value);
    if out.chars().count() > 200 {
        out = out.chars().take(200).collect();
    }
    out
}
