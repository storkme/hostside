//! `hostside-frame`: the frame's header codec, the type numbers and the protocol
//! version, and nothing else (std only, no parser of any body).
//!
//! The runner depends on this crate alone (docs/runner.md, H-8): it has to
//! judge a frame's four header bytes, write a frame, and name the type
//! numbers of its own `ready` probe and `halt`, and it must link no
//! deserializer of a guest's requests nor the reader of whole frames. That
//! wall is the dependency list: `hostside-proto` (the JSON bodies, the reader of
//! whole frames) depends on this crate and re-exports it, so the agent and
//! the broker import it as before.
//!
//! ```text
//! frame = u32_be length | u8 type | payload[length - 1]
//! ```
//!
//! `length` counts the type byte and the payload. A frame is at most
//! [`FRAME_MAX`] whole; a longer one, or a zero one, is a fault of the
//! connection ([`Bad`]).

pub mod names;

use std::io::{self, Write};

/// Escape control and invisible formatting characters in untrusted terminal text.
/// Printable Unicode is preserved.
pub fn escape_terminal(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' => {
                write!(out, "\\x{:02X}", c as u32).unwrap();
            }
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}' => {
                write!(out, "\\u{{{:x}}}", c as u32).unwrap();
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod terminal_tests {
    use super::escape_terminal;
    #[test]
    fn escapes_controls_and_invisible_unicode() {
        assert_eq!(escape_terminal("hello café 世界 🦀"), "hello café 世界 🦀");
        assert_eq!(escape_terminal("\x1b]0;bad\x07\x1b[31m\u{9b}31m\u{9d}x"),
                   "\\x1B]0;bad\\x07\\x1B[31m\\x9B31m\\x9Dx");
        for c in (0..=0x1f).chain(0x7f..=0x9f).chain([0x61c, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0xfeff]) {
            let input = char::from_u32(c).unwrap().to_string();
            assert!(!escape_terminal(&input).contains(&input), "{c:x}");
        }
    }
}

/// The most bytes in one frame, type byte included.
pub const FRAME_MAX: usize = 1 << 20;
/// The most payload the agent puts in one data frame.
pub const DATA_MAX: usize = 64 << 10;

/// The fault of a frame: too long, empty, or cut in two by the end of the
/// connection.
#[derive(Debug, PartialEq, Eq)]
pub struct Bad(pub &'static str);

impl std::fmt::Display for Bad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// The four bytes that say a frame of `len` (type byte and payload) follows.
pub fn head(len: usize) -> [u8; 4] {
    (len as u32).to_be_bytes()
}

/// The length a frame's four header bytes name, judged as the protocol
/// does: never empty, never over [`FRAME_MAX`].
pub fn length(head: [u8; 4]) -> Result<usize, Bad> {
    match u32::from_be_bytes(head) as usize {
        len if len > 0 && len <= FRAME_MAX => Ok(len),
        _ => Err(Bad("a frame of a length the protocol does not have")),
    }
}

pub fn write<W: Write>(w: &mut W, ty: u8, payload: &[u8]) -> io::Result<()> {
    let len = payload.len() + 1;
    if len > FRAME_MAX {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a frame over the protocol's length"));
    }
    let head = head(len);
    w.write_all(&head)?;
    w.write_all(&[ty])?;
    w.write_all(payload)?;
    Ok(())
}

pub mod ty {
    pub const READY: u8 = 0x01;
    pub const PONG: u8 = 0x02;
    pub const EXEC: u8 = 0x10;
    pub const STARTED: u8 = 0x11;
    pub const STDOUT: u8 = 0x12;
    pub const STDERR: u8 = 0x13;
    pub const STDIN: u8 = 0x14;
    pub const STDIN_EOF: u8 = 0x15;
    pub const EXIT: u8 = 0x16;
    pub const KILL: u8 = 0x17;
    pub const ATTACH: u8 = 0x18;
    pub const ATTACHED: u8 = 0x19;
    pub const CMDS: u8 = 0x1a;
    pub const CMD_LIST: u8 = 0x1b;
    pub const CMD_KILL: u8 = 0x1c;
    pub const CMD_FORGET: u8 = 0x1d;
    /// Answered by `exit` when the command ends, at once if it has; no
    /// output travels (docs/engine.md, *The protocol*).
    pub const WAIT: u8 = 0x1e;
    pub const PING: u8 = 0x20;
    pub const FILES_PUT: u8 = 0x22;
    pub const FILES_GET: u8 = 0x23;
    pub const FILE: u8 = 0x24;
    pub const HALT: u8 = 0x25;
    pub const HALTING: u8 = 0x26;
    pub const OK: u8 = 0x27;
    pub const CONNECT: u8 = 0x28;
    pub const DATA: u8 = 0x30;
    pub const END: u8 = 0x31;
    pub const ERROR: u8 = 0x40;

    /// What tunnels carry in both directions (the outbound bridge/cap pipe
    /// and inbound `/stream` after `ok`): a byte stream in frames, with its
    /// end as a frame.
    pub const TUNNEL_DATA: u8 = 0x00;
    pub const TUNNEL_FIN: u8 = 0x01;
    pub const TUNNEL_RST: u8 = 0x02;

    pub fn name(t: u8) -> &'static str {
        match t {
            READY => "ready",
            PONG => "pong",
            EXEC => "exec",
            STARTED => "started",
            STDOUT => "stdout",
            STDERR => "stderr",
            STDIN => "stdin",
            STDIN_EOF => "stdin_eof",
            EXIT => "exit",
            KILL => "kill",
            ATTACH => "attach",
            ATTACHED => "attached",
            CMDS => "cmds",
            CMD_LIST => "cmd_list",
            CMD_KILL => "cmd_kill",
            CMD_FORGET => "cmd_forget",
            WAIT => "wait",
            PING => "ping",
            FILES_PUT => "files_put",
            FILES_GET => "files_get",
            FILE => "file",
            HALT => "halt",
            HALTING => "halting",
            OK => "ok",
            CONNECT => "connect",
            DATA => "data",
            END => "end",
            ERROR => "error",
            _ => "unknown",
        }
    }
}

/// The protocol's version, in `ready` and `pong`. It is bumped whenever a
/// frame type is added or a body changes what it means, and the agent and
/// the host must be of one version: the runner's readiness probe and the
/// broker's every connection refuse an agent of another version, so an
/// image and a host of different builds fail at the guest's boot, both
/// versions named, never at the first frame one does not know.
///
/// - 1: the first protocol (`exec`, the files, `ping`, `halt`).
/// - 2: `attach`, `cmds`/`cmd_list`, `cmd_kill`, `cmd_forget`, `wait`, and
///   `ready.build` (the agent's build, which the runner logs).
/// - 3: `connect` (`0x28`) for inbound `/stream`.
pub const VERSION: u8 = 3;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_and_the_writer_agree() {
        assert_eq!(head(1), [0, 0, 0, 1]);
        assert_eq!(length([0, 0, 0, 6]), Ok(6));
        assert!(length([0, 0, 0, 0]).is_err());
        assert!(length([0, 0x10, 0, 1]).is_err());
        let mut buf = Vec::new();
        write(&mut buf, ty::HALT, b"{}").unwrap();
        assert_eq!(buf, [0, 0, 0, 3, 0x25, b'{', b'}']);
        assert_eq!(length(buf[..4].try_into().unwrap()), Ok(3));
        assert!(write(&mut Vec::new(), ty::DATA, &vec![0; FRAME_MAX]).is_err());
        assert_eq!(ty::name(ty::READY), "ready");
    }
}
