//! Wire framing shared between `hostside shell` and `hostside-pty`:
//!
//! Each frame is a 1-byte kind, a big-endian `u32` payload length (at most
//! [`FRAME_MAX`], 1 MiB), and the payload bytes:
//! - `d` ([`DATA`]): raw terminal bytes in either direction.
//! - `w` ([`WINCH`]): window size as two big-endian `u16`s, rows then columns.
//! - `x` ([`EXIT`]): the shell's exit status as a big-endian `i32`.

pub const DATA: u8 = b'd';
pub const WINCH: u8 = b'w';
pub const EXIT: u8 = b'x';
pub const FRAME_MAX: usize = 1 << 20;

/// Prefix of the line written to stdout by `hostside-pty` once its Unix
/// socket is listening: `hostside-helper ready <PATH>\n`.
pub const READY: &str = "hostside-helper ready";

/// Parses a complete stdout line `hostside-helper ready <PATH>` and returns `<PATH>`.
#[allow(dead_code)] // used by hostside
pub fn parse_ready(line: &str) -> Option<&str> {
    let line = line.trim_end_matches(['\r', '\n']);
    let path = line.strip_prefix(READY)?.strip_prefix(' ')?;
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

pub fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame payload fits in u32");
    let mut f = Vec::with_capacity(5 + payload.len());
    f.push(kind);
    f.extend_from_slice(&len.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

#[allow(dead_code)] // used by hostside
pub fn winch(rows: u16, cols: u16) -> Vec<u8> {
    let mut p = [0u8; 4];
    p[..2].copy_from_slice(&rows.to_be_bytes());
    p[2..].copy_from_slice(&cols.to_be_bytes());
    frame(WINCH, &p)
}

#[allow(dead_code)] // used by hostside-pty
pub fn parse_winch(payload: &[u8]) -> Option<(u16, u16)> {
    let b: [u8; 4] = payload.try_into().ok()?;
    Some((u16::from_be_bytes([b[0], b[1]]), u16::from_be_bytes([b[2], b[3]])))
}

#[allow(dead_code)] // used by hostside-pty
pub fn exit_frame(code: i32) -> Vec<u8> {
    frame(EXIT, &code.to_be_bytes())
}

/// An exit frame's status.
#[allow(dead_code)] // used by hostside
pub fn exit_status(payload: &[u8]) -> Option<i32> {
    let b: [u8; 4] = payload.try_into().ok()?;
    Some(i32::from_be_bytes(b))
}

/// Bytes in, whole frames out.
#[derive(Default)]
pub struct Frames {
    buf: Vec<u8>,
}

impl Frames {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while self.buf.len() >= 5 {
            let n = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
            if n > FRAME_MAX {
                return Err(format!("a frame of {n} bytes (over 1 MiB)"));
            }
            if self.buf.len() < 5 + n {
                break;
            }
            let kind = self.buf[0];
            let payload = self.buf[5..5 + n].to_vec();
            self.buf.drain(..5 + n);
            out.push((kind, payload));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_across_reads() {
        let mut f = Frames::default();
        let mut wire = frame(DATA, b"hello");
        wire.extend(exit_frame(3));
        let (a, b) = wire.split_at(7);
        assert_eq!(f.push(a).unwrap(), vec![]);
        let got = f.push(b).unwrap();
        assert_eq!(got, vec![(DATA, b"hello".to_vec()), (EXIT, vec![0, 0, 0, 3])]);
        assert_eq!(exit_status(&got[1].1), Some(3));
        assert_eq!(exit_status(b"xx"), None);
    }

    #[test]
    fn winch_round_trip() {
        let wire = winch(40, 120);
        assert_eq!(wire, vec![b'w', 0, 0, 0, 4, 0, 40, 0, 120]);
        let mut f = Frames::default();
        let got = f.push(&wire).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, WINCH);
        assert_eq!(parse_winch(&got[0].1), Some((40, 120)));
        assert_eq!(parse_winch(b"123"), None);
        assert_eq!(parse_winch(b"12345"), None);
    }

    #[test]
    fn empty_and_max_frames() {
        let mut f = Frames::default();
        let empty = frame(DATA, b"");
        assert_eq!(empty, vec![DATA, 0, 0, 0, 0]);
        assert_eq!(f.push(&empty).unwrap(), vec![(DATA, vec![])]);

        // Exactly FRAME_MAX is accepted.
        let max_payload = vec![0x42u8; FRAME_MAX];
        let max_wire = frame(DATA, &max_payload);
        let got = f.push(&max_wire).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.len(), FRAME_MAX);

        // One byte over FRAME_MAX is refused.
        let mut huge = vec![DATA];
        huge.extend_from_slice(&((FRAME_MAX as u32) + 1).to_be_bytes());
        assert!(Frames::default().push(&huge).is_err());
    }

    #[test]
    fn byte_at_a_time_and_negative_exit() {
        let mut wire = exit_frame(-1);
        wire.extend(frame(DATA, b"ok"));
        let mut f = Frames::default();
        let mut all = Vec::new();
        for b in &wire {
            all.extend(f.push(&[*b]).unwrap());
        }
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0, EXIT);
        assert_eq!(exit_status(&all[0].1), Some(-1));
        assert_eq!(all[1], (DATA, b"ok".to_vec()));
    }

    #[test]
    fn parse_ready_line() {
        assert_eq!(parse_ready("hostside-helper ready /work/.hostside-abc123/x.sock"), Some("/work/.hostside-abc123/x.sock"));
        assert_eq!(parse_ready("hostside-helper ready /tmp/a.sock\r\n"), Some("/tmp/a.sock"));
        assert_eq!(parse_ready("hostside-helper ready"), None);
        assert_eq!(parse_ready("hostside-helper ready "), None);
        assert_eq!(parse_ready("something else"), None);
    }
}
