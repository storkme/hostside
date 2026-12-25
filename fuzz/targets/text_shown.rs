//! A guest's words on their way to a person's terminal or a log (crates/frame, crates/cli
//! display.rs, crates/broker agent.rs): nothing a terminal acts on is left in them, and two
//! different words are never shown as one.
#![no_main]

use std::path::Path;

use hostside_client::display::{escape_display, escaped_path, quoted, said};
use hostsided::agent::{shown, shown_lines};
use libfuzzer_sys::fuzz_target;

fn acts(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

fuzz_target!(|data: &[u8]| {
    use std::os::unix::ffi::OsStrExt;
    let path = escaped_path(Path::new(std::ffi::OsStr::from_bytes(data)));
    assert!(path.bytes().all(|b| (0x20..0x7f).contains(&b)));

    let text = String::from_utf8_lossy(data);
    let line = escape_display(&text);
    assert!(line.bytes().all(|b| (0x20..0x7f).contains(&b)), "{line}");
    assert!(said(&text).len() <= 200 && line.starts_with(&said(&text)));
    let q = quoted(&text);
    let inner = &q[1..q.len() - 1];
    assert!(!inner.replace("\\\\", "").replace("\\\"", "").contains('"'), "a quote ends it early: {q}");
    let half = text.len() / 2;
    if text.is_char_boundary(half) {
        let (a, b) = text.split_at(half);
        assert_eq!(a == b, escape_display(a) == escape_display(b), "two words shown as one");
    }

    let term = hostside_frame::escape_terminal(&text);
    // It leaves the line and paragraph separators, which no terminal acts on, and every other
    // character as it is.
    let mut rest = term.as_str();
    for c in text.chars() {
        let hidden = c == '\u{61c}' || (acts(c) && !matches!(c, '\u{2028}' | '\u{2029}'));
        let written = match u32::from(c) {
            n if hidden && n < 0x100 => format!("\\x{n:02X}"),
            n if hidden => format!("\\u{{{n:x}}}"),
            _ => c.to_string(),
        };
        rest = rest.strip_prefix(&written).unwrap_or_else(|| panic!("{c:?} is not shown as {written:?}"));
    }
    assert!(rest.is_empty());
    assert!(!term.chars().any(|c| acts(c) && !matches!(c, '\u{2028}' | '\u{2029}')), "{term:?}");
    let cut = shown(&text, 300);
    assert!(!cut.chars().any(acts) && cut.len() <= 300 * 3);
    let lines = shown_lines(&text);
    assert!(!lines.chars().any(|c| acts(c) && c != '\n' && c != '\t'));
    assert_eq!(lines.chars().count(), text.chars().count());
});
