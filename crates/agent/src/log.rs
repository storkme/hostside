//! What the agent says, and where: one line at a time to the console, of
//! counts, closed words and times, and never of a sandbox's content: no
//! argument, no path, no name asked for, no byte of a command's output or of
//! a file. The console is the host's (the runner may keep it), so the
//! runner's rule is kept here too (proposal 0003, H-8 and G-9).
//!
//! The time is milliseconds since the agent started, from the monotonic
//! clock.

use std::fmt;
use std::io::Write;
use std::os::unix::io::FromRawFd;
use std::sync::Mutex;
use std::time::Instant;

static START: Mutex<Option<Instant>> = Mutex::new(None);
static CONSOLE: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Starts the clock and opens the console for the log; the agent's first
/// line is counted from here. Called once, by `main`.
pub fn open() {
    if let Ok(mut start) = START.lock() {
        *start = Some(Instant::now());
    }
    let console = unsafe {
        let fd = libc::open(
            c"/dev/console".as_ptr(),
            libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC,
        );
        if fd < 0 {
            None
        } else {
            Some(std::fs::File::from_raw_fd(fd))
        }
    };
    if let Ok(mut slot) = CONSOLE.lock() {
        *slot = console;
    }
}

fn ms() -> u128 {
    START
        .lock()
        .ok()
        .and_then(|s| s.map(|s| s.elapsed().as_millis()))
        .unwrap_or(0)
}

/// One line. With no console opened (a test, or `/dev/console` missing)
/// it is dropped: the agent is PID 1, with no standard streams, and must
/// not die of a log line.
pub fn say(args: fmt::Arguments<'_>) {
    let line = format!("hostside-agent: [+{} ms] {}\n", ms(), args);
    // Serial consoles drop characters in bursts (the trials of 2026-11-28),
    // so the line is written whole, in one call, and a failure is dropped.
    if let Ok(mut slot) = CONSOLE.lock() {
        if let Some(file) = slot.as_mut() {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { $crate::log::say(format_args!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_line_without_a_console() {
        // No console opened: the line is dropped and nothing panics.
        crate::log::say(format_args!("test {}", 1 + 1));
    }
}
