//! The local terminal for `hostside shell`: raw mode, restored on every way
//! out this process can see (a return, a panic, a signal it handles), its
//! size, the `~.` escape, and the frames spoken with `hostside-pty`.

#[path = "frame.rs"]
mod frame;

pub use frame::{exit_status, frame, parse_ready, winch, Frames, DATA, EXIT};

use std::sync::Mutex;

/// The terminal's settings before raw mode, and its descriptor.
static SAVED: Mutex<Option<(i32, libc::termios)>> = Mutex::new(None);

pub fn is_tty(fd: i32) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

/// Puts `fd` in raw mode until the guard is dropped (or `restore` runs).
pub struct Raw;

impl Raw {
    pub fn enter(fd: i32) -> std::io::Result<Raw> {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        *SAVED.lock().unwrap_or_else(|e| e.into_inner()) = Some((fd, t));
        install_panic_hook();
        let mut raw = t;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &raw) } != 0 {
            let e = std::io::Error::last_os_error();
            restore();
            return Err(e);
        }
        Ok(Raw)
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        restore();
    }
}

/// The settings back, once; a no-op when nothing was saved.
pub fn restore() {
    if let Some((fd, t)) = SAVED.lock().unwrap_or_else(|e| e.into_inner()).take() {
        unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &t) };
    }
}

fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore();
            prev(info);
        }));
    });
}

/// Rows and columns of the terminal on `fd`, if it is one.
pub fn size(fd: i32) -> Option<(u16, u16)> {
    let mut w = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut w) } != 0 || w.ws_row == 0 || w.ws_col == 0 {
        return None;
    }
    Some((w.ws_row, w.ws_col))
}

// ---- the escape ---------------------------------------------------------------------------

/// ssh's escape: `~` first on a line, then `.` disconnects and `~` sends one
/// `~`. Any other byte after it sends both.
pub struct Escape {
    line_start: bool,
    tilde: bool,
}

impl Default for Escape {
    fn default() -> Self {
        Escape { line_start: true, tilde: false }
    }
}

impl Escape {
    /// The bytes to send, and whether the user asked to disconnect (the bytes
    /// are those before the escape).
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(input.len() + 1);
        for &b in input {
            if self.tilde {
                self.tilde = false;
                match b {
                    b'.' => return (out, true),
                    b'~' => {
                        out.push(b'~');
                        self.line_start = false;
                        continue;
                    }
                    _ => out.push(b'~'),
                }
            } else if self.line_start && b == b'~' {
                self.tilde = true;
                continue;
            }
            out.push(b);
            self.line_start = matches!(b, b'\r' | b'\n');
        }
        (out, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_escape() {
        let mut e = Escape::default();
        assert_eq!(e.feed(b"~."), (vec![], true), "first thing typed");
        let mut e = Escape::default();
        assert_eq!(e.feed(b"ls\r"), (b"ls\r".to_vec(), false));
        assert_eq!(e.feed(b"~"), (vec![], false), "held until the next byte");
        assert_eq!(e.feed(b"."), (vec![], true));
        let mut e = Escape::default();
        assert_eq!(e.feed(b"echo a~.\r"), (b"echo a~.\r".to_vec(), false), "not at a line's start");
        assert_eq!(e.feed(b"~~x"), (b"~x".to_vec(), false), "~~ sends one ~");
        let mut e = Escape::default();
        assert_eq!(e.feed(b"~x"), (b"~x".to_vec(), false), "any other byte sends both");
        let mut e = Escape::default();
        assert_eq!(e.feed(b"a\n~.rest"), (b"a\n".to_vec(), true));
        // Ctrl-C is a byte like any other: it goes to the sandbox.
        let mut e = Escape::default();
        assert_eq!(e.feed(b"\x03"), (b"\x03".to_vec(), false));
    }
}
