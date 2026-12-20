//! The build's in-place status (HS-221): while the setup script runs, one status line
//! (`building rust-web · 3m12s of 30m · setup.sh`) and the script's most recent output line
//! under it, on stderr, drawn only when stderr is a terminal to draw on (docs/cli.md,
//! *environment build*, *What a terminal shows*).
//!
//! Two parts. [`frame`] is a pure function from the facts to the two lines, tested here
//! without a terminal. [`Live`] is the small writer that erases and redraws them (`\r` and
//! the clear-line sequences), with the task that redraws about once a second; it is made only
//! when [`wanted`] says this stderr can take it. [`Tails`] keeps the script's output as it
//! comes, for the line under the status and for the tail a failure says.

use hostside_client::display::escape_display;
use std::collections::VecDeque;
use std::io::IsTerminal;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How many lines of the script's output a failure says (HS-221).
pub const TAIL_LINES: usize = 20;

/// The most of a line still coming that is kept (bytes): its end.
const CUR_MAX: usize = 64 * 1024;

/// An elapsed time: `45s` under a minute; under an hour minutes and seconds, the seconds
/// always two digits (`3m12s`, `3m00s`); at an hour or more hours and minutes, the minutes
/// always two digits and no seconds (`1h00m`, `1h02m`). The measure is the caller's, and
/// comes from the monotonic clock (tokio's `Instant`), never the wall clock.
pub fn elapsed_text(ms: u64) -> String {
    let s = ms / 1000;
    let (h, m, s) = (s / 3600, (s % 3600) / 60, s % 60);
    if h > 0 {
        format!("{h}h{m:02}m")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Whether the status may be drawn here: stderr is a terminal, `TERM` is not `dumb`, and not
/// `--json`. Colour obeys `NO_COLOR` through `style.rs`; the in-place lines need none.
pub fn wanted(json: bool) -> bool {
    !json && std::io::stderr().is_terminal() && std::env::var_os("TERM").is_none_or(|t| t != "dumb")
}

/// The width to draw within: the terminal's on stderr, else `COLUMNS`, else 80.
pub fn width() -> usize {
    if let Some((_, cols)) = crate::term::size(2) {
        return cols as usize;
    }
    match std::env::var("COLUMNS").ok().and_then(|s| s.trim().parse::<usize>().ok()) {
        Some(n) if n > 0 => n,
        _ => 80,
    }
}

/// The two lines a terminal shows while the script runs: the status, and the script's most
/// recent output line. Pure: the same facts, the same two strings. Everything from outside
/// (the name, the step, the script's line) is escaped as `display.rs` escapes it, so a
/// carriage return, an escape sequence or a very long line in the script's output cannot
/// break the drawing or move the cursor; each line is then cut to `width` characters. No
/// colour: the writer dims the line under the status.
pub fn frame(name: &str, elapsed_ms: u64, limit_ms: Option<u64>, step: &str, last: &str, width: usize) -> (String, String) {
    let mut status = format!("building {} · {}", escape_display(name), elapsed_text(elapsed_ms));
    if let Some(ms) = limit_ms {
        // The recipe's `timeout`, the build's limit, as every duration is written: `30m`, `1h`.
        status.push_str(&format!(" of {}", hostside_client::units::fmt_ms(ms)));
    }
    status.push_str(&format!(" · {}", escape_display(step)));
    (cut(&status, width), cut(&escape_display(last), width))
}

/// Cut to `width` characters. Everything here is escaped first, so characters are what shows.
fn cut(s: &str, width: usize) -> String {
    s.chars().take(width.max(1)).collect()
}

/// The script's output, as it comes: the line still being printed, and the last
/// [`TAIL_LINES`] completed lines, for the tail a failure says.
#[derive(Default)]
pub struct Tails {
    /// After the last newline: the line still coming.
    cur: String,
    /// The completed lines, at most [`TAIL_LINES`] of them.
    lines: VecDeque<String>,
}

impl Tails {
    /// Another piece of the script's output (its stdout and stderr together, as the log gives
    /// them). The lines are kept whole, each to its own last [`CUR_MAX`] bytes, and the line
    /// still coming to its last: the broker caps the log stream, so this is bounded. One pass
    /// over the data: the completed lines are split off first, and only what is left of them
    /// is the line still coming.
    pub fn feed(&mut self, data: &str) {
        let mut rest = data;
        while let Some(i) = rest.find('\n') {
            let mut line = std::mem::take(&mut self.cur);
            line.push_str(&rest[..i]);
            bound(&mut line);
            self.lines.push_back(line);
            rest = &rest[i + 1..];
        }
        self.cur.push_str(rest);
        bound(&mut self.cur);
        while self.lines.len() > TAIL_LINES {
            self.lines.pop_front();
        }
    }

    /// The build's most recent output line: the one still coming, else the last completed one.
    /// A tool that redraws one line with carriage returns (curl's meter) has printed many
    /// states of it, and the newest non-empty one is shown: for the line still coming, the
    /// newest segment between carriage returns that is not empty (`10%\r` and `10%\r\r` show
    /// `10%`); for a completed line, one trailing carriage return dropped first (a line's
    /// own CRLF is not a state of it), then the same.
    pub fn last(&self) -> &str {
        let line = if self.cur.is_empty() { self.lines.back().map(String::as_str).unwrap_or("") } else { &self.cur };
        let line = if self.cur.is_empty() { line.strip_suffix('\r').unwrap_or(line) } else { line };
        line.rsplit('\r').find(|state| !state.is_empty()).unwrap_or("")
    }

    /// A failure's tail: the last [`TAIL_LINES`] lines, in order, the line still coming last.
    pub fn tail(&self) -> Vec<String> {
        let mut v: Vec<String> = self.lines.iter().cloned().collect();
        if !self.cur.is_empty() {
            v.push(self.cur.clone());
        }
        if v.len() > TAIL_LINES {
            v.drain(..v.len() - TAIL_LINES);
        }
        v
    }
}

/// The facts the drawing shows, as the build changes them.
struct Facts {
    name: String,
    /// When the build began: the elapsed time is from here, monotonic.
    start: tokio::time::Instant,
    limit_ms: Option<u64>,
    step: String,
    last: String,
}

/// The two lines in place on stderr, and the task that redraws them about once a second
/// (HS-221). Made only when [`wanted`] held; [`Live::clear`] ends it, whatever the build's end
/// was. Every write — the drawing's, and a line printed around it — goes through the one lock,
/// so none can interleave with another.
pub struct Live {
    inner: Arc<Mutex<Drawn>>,
    tick: tokio::task::AbortHandle,
}

struct Drawn {
    facts: Facts,
    /// The two lines on the screen now, as each one's character count, for the erase when the
    /// width has changed (they may take more rows than they do now): none before the first
    /// draw, none again once the build has ended.
    drawn: Option<(usize, usize)>,
    /// The build has ended: the lines stay down, and the tick draws no more.
    ended: bool,
    /// The line under the status is dimmed when colour is on here (`style.rs`, `NO_COLOR`).
    dim: bool,
}

/// A line kept by its end alone, at most [`CUR_MAX`] bytes of it, from a character boundary
/// (a multibyte character cut in half is dropped with the rest of its start).
fn bound(line: &mut String) {
    if line.len() > CUR_MAX {
        let mut at = line.len() - CUR_MAX;
        while !line.is_char_boundary(at) {
            at += 1;
        }
        line.drain(..at);
    }
}

/// What erases the two lines from the screen: from the cursor (at the end of the second
/// line), clear the row the cursor is on, then up one and clear, for each of their rows above
/// — so a draw made at a narrower width than the terminal has now leaves no stale row behind.
/// `drawn` is what is up, as each line's character count; nothing drawn, nothing to erase.
/// Pure.
fn erase(drawn: Option<(usize, usize)>, width: usize) -> String {
    let Some((a, b)) = drawn else {
        return String::new();
    };
    let w = width.max(1);
    let rows = a.div_ceil(w).max(1) + b.div_ceil(w).max(1);
    let mut s = String::from("\r\x1b[2K");
    for _ in 1..rows {
        s.push_str("\x1b[1A\r\x1b[2K");
    }
    s
}

impl Live {
    /// Starts the drawing: the two lines on stderr now, and a task that redraws them about
    /// once a second (and again whenever the facts change). `start` is when the build began;
    /// the elapsed time is from it. `step` is what the status names now: the recipe's `setup`.
    /// Made under tokio's runtime, which the tick task runs on.
    pub fn start(name: &str, start: tokio::time::Instant, limit_ms: Option<u64>, step: &str) -> Live {
        let dim = crate::style::enabled(crate::style::Stream::Stderr);
        let inner = Arc::new(Mutex::new(Drawn {
            facts: Facts { name: name.to_string(), start, limit_ms, step: step.to_string(), last: String::new() },
            drawn: None,
            ended: false,
            dim,
        }));
        let tick = {
            let inner = inner.clone();
            tokio::spawn(async move {
                let mut timer = tokio::time::interval(Duration::from_secs(1));
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    timer.tick().await;
                    let Ok(mut g) = inner.lock() else { return };
                    if g.ended {
                        return;
                    }
                    g.draw();
                }
            })
            .abort_handle()
        };
        let live = Live { inner, tick };
        live.draw();
        live
    }

    /// The script printed more, and `last` is now its most recent line: the line under the
    /// status is replaced as new lines come.
    pub fn output(&self, last: &str) {
        let mut g = lock(&self.inner);
        if g.ended {
            return;
        }
        g.facts.last = last.to_string();
        g.draw();
    }

    /// The build's step changed: the status names it while the script is not the step.
    pub fn step(&self, word: &str) {
        let mut g = lock(&self.inner);
        if g.ended {
            return;
        }
        g.facts.step = word.to_string();
        g.draw();
    }

    /// A line of hostside's own while the drawing is up: the two lines come down, the line is
    /// printed (newline included), and the drawing is drawn again. Once [`Live::clear`] has
    /// ended the drawing, the line is printed alone, as it would be without one.
    pub fn around(&self, line: &str) {
        let mut g = lock(&self.inner);
        let down = if g.ended { String::new() } else { erase(g.drawn.take(), width()) };
        write(&format!("{down}{line}"));
        if !g.ended {
            g.draw();
        }
    }

    /// The two lines come down for good: the build has ended, and what is said next goes where
    /// they were. The drawing's task ends with them.
    pub fn clear(&self) {
        let mut g = lock(&self.inner);
        g.ended = true;
        self.tick.abort();
        let down = erase(g.drawn.take(), width());
        if !down.is_empty() {
            write(&down);
        }
    }

    /// Writes the two lines, erasing what of them is on the screen.
    fn draw(&self) {
        let mut g = lock(&self.inner);
        g.draw();
    }
}

impl Drawn {
    fn draw(&mut self) {
        if self.ended {
            return;
        }
        let f = &self.facts;
        let (a, b) = frame(&f.name, f.start.elapsed().as_millis() as u64, f.limit_ms, &f.step, &f.last, width());
        let up = erase(self.drawn, width());
        self.drawn = Some((a.chars().count(), b.chars().count()));
        write(&format!("{up}{}{}{}", a, '\n', crate::style::dim(&b, self.dim)));
    }
}

/// One write to stderr, flushed. A failed write (a closed stderr) ends nothing: the build's
/// facts go on being said, as every line of this program's does.
fn write(s: &str) {
    let mut e = std::io::stderr().lock();
    let _ = e.write_all(s.as_bytes());
    let _ = e.flush();
}

/// The lock, poisoned or not: a panic in one drawer leaves the screen's truth to the next.
fn lock(inner: &Mutex<Drawn>) -> std::sync::MutexGuard<'_, Drawn> {
    inner.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_times() {
        assert_eq!(elapsed_text(0), "0s");
        assert_eq!(elapsed_text(45_000), "45s");
        assert_eq!(elapsed_text(192_000), "3m12s");
        // The seconds are always two digits under an hour.
        assert_eq!(elapsed_text(180_000), "3m00s");
        assert_eq!(elapsed_text(842_000), "14m02s");
        // An hour or more: the minutes always two digits, and no seconds.
        assert_eq!(elapsed_text(3_600_000), "1h00m");
        assert_eq!(elapsed_text(3_720_000), "1h02m");
        assert_eq!(elapsed_text(86_400_000), "24h00m");
        // Floored to the second, not rounded up.
        assert_eq!(elapsed_text(192_999), "3m12s");
    }

    #[test]
    fn the_limit_as_every_duration_is_written() {
        assert_eq!(hostside_client::units::fmt_ms(1_800_000), "30m");
        assert_eq!(hostside_client::units::fmt_ms(3_600_000), "1h");
        assert_eq!(hostside_client::units::fmt_ms(90_000), "1m30s");
    }

    #[test]
    fn the_frame_at_width_80() {
        let (a, b) = frame("rust-web", 192_000, Some(1_800_000), "setup.sh", "cc -O2 main.c", 80);
        assert_eq!(a, "building rust-web · 3m12s of 30m · setup.sh");
        assert_eq!(b, "cc -O2 main.c");
        // No `timeout` in the recipe: no limit on the status.
        let (a, b) = frame("rust-web", 45_000, None, "setup.sh", "", 80);
        assert_eq!(a, "building rust-web · 45s · setup.sh");
        assert_eq!(b, "");
    }

    #[test]
    fn the_frame_at_widths_20_and_200() {
        let long = "building rust-web · 3m12s of 30m · setup.sh";
        assert_eq!(long.chars().count(), 43);
        let (a, b) = frame("rust-web", 192_000, Some(1_800_000), "setup.sh", "a very long output line that a two hundred column terminal shows whole", 200);
        assert_eq!(a, long);
        assert_eq!(b, "a very long output line that a two hundred column terminal shows whole");
        let (a, _) = frame("rust-web", 192_000, Some(1_800_000), "setup.sh", "x", 20);
        assert_eq!(a.chars().count(), 20);
        assert!(a.starts_with("building rust-web"), "{a:?}");
        let (a, b) = frame("rust-web", 192_000, Some(1_800_000), "setup.sh", "y", 200);
        assert_eq!(a.chars().count(), 43);
        assert_eq!(b, "y");
    }

    #[test]
    fn the_scripts_line_is_escaped_so_it_cannot_break_the_drawing() {
        // A carriage return, an escape sequence, a tab, wide text: escaped, each, and a line of
        // them cut to the width, so none of it moves the cursor or draws a line of its own.
        let (a, b) = frame("rust-web", 45_000, None, "setup.sh", "a\rb\x1b[31mred\ttab\u{4e16}\u{754c}wide", 80);
        assert_eq!(a, "building rust-web · 45s · setup.sh");
        assert_eq!(b, "a\\rb\\x1B[31mred\\ttab\\u{4e16}\\u{754c}wide");
        // A very long line is cut to the width, escaped text and all.
        let (_, b) = frame("rust-web", 45_000, None, "setup.sh", &"x".repeat(500), 80);
        assert_eq!(b.chars().count(), 80);
        // A line with a newline in it (a partial line never has one; the tails keep none) is
        // escaped too.
        let (_, b) = frame("rust-web", 45_000, None, "setup.sh", "one\ntwo", 80);
        assert_eq!(b, "one\\ntwo");
    }

    #[test]
    fn elapsed_over_the_limit_is_shown_as_it_is() {
        let (a, _) = frame("rust-web", 2_700_000, Some(1_800_000), "setup.sh", "", 80);
        assert_eq!(a, "building rust-web · 45m00s of 30m · setup.sh");
        let (a, _) = frame("rust-web", 7_200_000, Some(1_800_000), "setup.sh", "", 80);
        assert_eq!(a, "building rust-web · 2h00m of 30m · setup.sh");
    }

    #[test]
    fn the_erase_matches_the_rows_the_lines_take_at_the_width_now() {
        // Two lines that each fit one row: the row the cursor is on, then up and clear.
        assert_eq!(erase(Some((43, 13)), 80), "\r\x1b[2K\x1b[1A\r\x1b[2K");
        // A draw made at width 10, erased with the width read at 5 now: each line takes two
        // rows, four to erase, so no stale row is left behind.
        assert_eq!(erase(Some((10, 10)), 5), "\r\x1b[2K\x1b[1A\r\x1b[2K\x1b[1A\r\x1b[2K\x1b[1A\r\x1b[2K");
        // Width 1: three characters are three rows, and an empty line still its own row.
        assert_eq!(
            erase(Some((3, 0)), 1),
            "\r\x1b[2K\x1b[1A\r\x1b[2K\x1b[1A\r\x1b[2K\x1b[1A\r\x1b[2K"
        );
        // Nothing drawn, nothing to erase; two empty lines are still two rows.
        assert_eq!(erase(None, 80), "");
        assert_eq!(erase(Some((0, 0)), 80), "\r\x1b[2K\x1b[1A\r\x1b[2K");
    }

    #[test]
    fn the_tails_keep_the_last_twenty_lines() {
        let mut t = Tails::default();
        assert_eq!(t.last(), "");
        assert!(t.tail().is_empty());
        for i in 0..25 {
            t.feed(&format!("line {i}\n"));
        }
        t.feed("still coming");
        assert_eq!(t.last(), "still coming");
        let tail = t.tail();
        assert_eq!(tail.len(), TAIL_LINES);
        assert_eq!(tail[0], "line 6");
        assert_eq!(tail[TAIL_LINES - 1], "still coming");
        // The line still coming ends: it joins the kept ones, twenty of them again.
        t.feed("\n");
        assert_eq!(t.last(), "still coming");
        assert_eq!(t.tail()[0], "line 6");
        assert_eq!(t.tail()[TAIL_LINES - 2], "line 24");
        assert_eq!(t.tail()[TAIL_LINES - 1], "still coming");
        // One line in pieces is one line.
        let mut t = Tails::default();
        t.feed("hel");
        t.feed("lo\n");
        t.feed("next\n");
        assert_eq!(t.last(), "next");
        assert_eq!(t.tail(), vec!["hello".to_string(), "next".to_string()]);
        // Carriage returns and escapes are kept as they came, for the tail's own escaping.
        let mut t = Tails::default();
        t.feed("a\rb\x1b[31m\n");
        assert_eq!(t.tail(), vec!["a\rb\x1b[31m".to_string()]);
    }

    #[test]
    fn a_chunk_bigger_than_the_cap_keeps_its_first_line_and_the_end_of_its_last() {
        let mut t = Tails::default();
        // One chunk, far over the cap: its first line is complete in it, and its last is kept
        // by its end alone (each line to its own last `CUR_MAX` bytes).
        t.feed(&format!("SHORT\n{}", "x".repeat(200 * 1024)));
        let tail = t.tail();
        assert_eq!(tail.len(), 2, "{:?}", tail.iter().map(String::len).collect::<Vec<_>>());
        assert_eq!(tail[0], "SHORT");
        assert!(tail[1].len() <= CUR_MAX, "{}", tail[1].len());
        assert!(tail[1].ends_with(&"x".repeat(64)), "the last line's end, not its start");
        assert_eq!(t.last(), tail[1]);
    }

    #[test]
    fn a_chunk_of_nothing_but_newlines_finishes_at_once() {
        let mut t = Tails::default();
        t.feed(&"\n".repeat(64 * 1024));
        let tail = t.tail();
        assert_eq!(tail.len(), TAIL_LINES);
        assert!(tail.iter().all(String::is_empty), "{tail:?}");
        assert_eq!(t.last(), "");
        assert!(t.cur.is_empty(), "nothing is still coming");
    }

    #[test]
    fn the_newest_non_empty_state_of_a_line_is_what_last_shows() {
        // The line still coming: its newest segment between carriage returns that is not empty.
        let mut t = Tails::default();
        t.feed("10%\r");
        assert_eq!(t.last(), "10%");
        t.feed("20");
        assert_eq!(t.last(), "20");
        // A completed line: one trailing carriage return dropped (its CRLF's), then the same.
        let mut t = Tails::default();
        t.feed("a\rb\r\n");
        assert_eq!(t.last(), "b");
    }

    #[test]
    fn the_newest_state_of_a_line_redrawn_with_carriage_returns_is_the_last() {
        let mut t = Tails::default();
        t.feed("  % Total\r 10% of 5M\r 55% of 5M");
        assert_eq!(t.last(), " 55% of 5M");
        t.feed("\r100% of 5M\r\n");
        assert_eq!(t.last(), "100% of 5M", "a CRLF line's last state, without its carriage return");
        t.feed("plain\n");
        assert_eq!(t.last(), "plain");
    }

    #[test]
    fn a_line_with_no_end_is_kept_by_its_end_alone() {
        let mut t = Tails::default();
        for _ in 0..40 {
            t.feed(&"é".repeat(4096));
        }
        t.feed("END");
        assert!(t.last().len() <= CUR_MAX && t.last().ends_with("END"), "{}", t.last().len());
        assert_eq!(t.tail().len(), 1);
    }

    #[test]
    fn several_carriage_returns_at_the_end_still_show_the_newest_non_empty_state() {
        let mut t = Tails::default();
        t.feed("abc\r\r");
        assert_eq!(t.last(), "abc");
        t.feed("\n");
        assert_eq!(t.last(), "abc");
        let mut t = Tails::default();
        t.feed("\r\r");
        assert_eq!(t.last(), "");
    }
}
