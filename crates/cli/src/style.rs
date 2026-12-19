//! Terminal-only presentation. Callers escape external text before styling it.
use std::io::IsTerminal;

static JSON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_json(json: bool) { JSON.store(json, std::sync::atomic::Ordering::Relaxed); }

pub enum Stream { Stdout, Stderr }

pub fn enabled(stream: Stream) -> bool {
    let terminal = match stream {
        Stream::Stdout => std::io::stdout().is_terminal(),
        Stream::Stderr => std::io::stderr().is_terminal(),
    };
    allowed(terminal, std::env::var_os("NO_COLOR").is_some(), JSON.load(std::sync::atomic::Ordering::Relaxed))
}

fn allowed(terminal: bool, no_color_set: bool, json: bool) -> bool {
    terminal && !no_color_set && !json
}

fn wrap(text: &str, code: u8, styled: bool) -> String {
    if styled && !text.is_empty() { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() }
}
pub fn bold(text: &str, styled: bool) -> String { wrap(text, 1, styled) }
pub fn dim(text: &str, styled: bool) -> String { wrap(text, 2, styled) }
pub fn refusal(text: &str, styled: bool) -> String { wrap(text, 31, styled) }
pub fn held(text: &str, styled: bool) -> String { wrap(text, 33, styled) }
pub fn ok(text: &str, styled: bool) -> String { wrap(text, 32, styled) }

/// Count the characters displayed by our SGR sequences, excluding the sequences themselves.
pub fn visible_len(text: &str) -> usize {
    let mut chars = text.chars();
    let mut count = 0;
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.next() == Some('[') {
                for c in chars.by_ref() { if c == 'm' { break; } }
            }
        } else { count += 1; }
    }
    count
}

pub fn table(header: &[&str], rows: &[Vec<String>], styled: bool) -> String {
    let mut all = vec![header.iter().map(|h| bold(&h.to_uppercase(), styled)).collect()];
    all.extend_from_slice(rows);
    crate::show::styled_table(&all)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn styling_requires_a_terminal_and_no_color_unset_and_no_json() {
        assert!(allowed(true, false, false));
        assert!(!allowed(false, false, false));
        assert!(!allowed(true, true, false)); // NO_COLOR set, even to an empty value
        assert!(!allowed(true, false, true));
    }
    #[test]
    fn styling_does_not_change_column_widths() {
        let rows = vec![vec![held("held", true), "x".into()], vec!["needed".into(), "y".into()]];
        let text = table(&["state", "what"], &rows, true);
        assert!(text.contains("\x1b[33mheld\x1b[0m    x\n"), "{text:?}");
        assert!(text.starts_with("\x1b[1mSTATE\x1b[0m   \x1b[1mWHAT\x1b[0m"));
    }
}
