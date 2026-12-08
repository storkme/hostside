//! The frame: the unit of everything that crosses the vsock, in both
//! directions. The header codec (`head`, `length`, `write`, [`Bad`], the
//! limits) is `hostside-frame`'s, which the runner takes alone (H-8) and which is
//! re-exported here; this module adds the synchronous reader of whole frames.
//!
//! The end of a stream is never the socket's: a connection that returns
//! nothing is **gone** (the host closed it, or the host is gone), which is
//! [`read`] answering [`Closed`], and every end of a stream that is a
//! message is a frame of its own (`stdin_eof`, `exit`, `end`, `fin`).

use std::io::{self, Read};

pub use hostside_frame::{head, length, write, Bad, DATA_MAX, FRAME_MAX};

/// What a read found.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// One frame: its type and its payload.
    Frame(u8, Vec<u8>),
    /// The connection ended at the boundary between two frames: it is gone.
    Closed,
}

/// Reads one frame. `Err` is a fault ([`Bad`]) or an I/O error, and either
/// ends the connection for the caller.
pub fn read<R: Read>(r: &mut R) -> io::Result<Result<Found, Bad>> {
    let mut head = [0u8; 4];
    match r.read(&mut head[..1]) {
        Ok(0) => return Ok(Ok(Found::Closed)),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::Interrupted => return read(r),
        Err(e) => return Err(e),
    }
    read_rest(r, &mut head[1..]).map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "frame cut"))?;
    let len = match length(head) {
        Ok(len) => len,
        Err(bad) => return Ok(Err(bad)),
    };
    let mut body = vec![0u8; len];
    read_rest(r, &mut body).map_err(|_| io::Error::new(io::ErrorKind::UnexpectedEof, "frame cut"))?;
    let ty = body[0];
    body.remove(0);
    Ok(Ok(Found::Frame(ty, body)))
}

fn read_rest<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        match r.read(&mut buf[done..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed")),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads one frame as the tests want it: the frame, or the fault.
    fn one(mut buf: &[u8]) -> Result<Found, Bad> {
        read(&mut buf).unwrap()
    }

    #[test]
    fn a_frame_round_trips() {
        let mut buf = Vec::new();
        write(&mut buf, 0x12, b"hello").unwrap();
        assert_eq!(&buf[..5], &[0, 0, 0, 6, 0x12]);
        assert_eq!(buf.len(), 4 + 1 + 5);
        assert_eq!(one(&buf), Ok(Found::Frame(0x12, b"hello".to_vec())));
        // Nothing after it: the connection is gone.
        assert_eq!(one(&buf[10..]), Ok(Found::Closed));
    }

    #[test]
    fn two_frames_one_after_the_other() {
        let mut buf = Vec::new();
        write(&mut buf, 0x14, b"abc").unwrap();
        write(&mut buf, 0x15, &[]).unwrap();
        let mut slice = buf.as_slice();
        assert_eq!(read(&mut slice).unwrap(), Ok(Found::Frame(0x14, b"abc".to_vec())));
        assert_eq!(read(&mut slice).unwrap(), Ok(Found::Frame(0x15, vec![])));
        assert_eq!(read(&mut slice).unwrap(), Ok(Found::Closed));
    }

    #[test]
    fn a_frame_with_no_payload() {
        let mut buf = Vec::new();
        write(&mut buf, 0x15, &[]).unwrap();
        assert_eq!(&buf[..], &[0, 0, 0, 1, 0x15]);
        assert_eq!(one(&buf), Ok(Found::Frame(0x15, vec![])));
    }

    #[test]
    fn empty_is_a_fault() {
        let buf = [0u8, 0, 0, 0, 0];
        assert_eq!(one(&buf), Err(Bad("a frame of a length the protocol does not have")));
    }

    #[test]
    fn too_long_is_a_fault() {
        let buf = 0x7fffffffu32.to_be_bytes();
        assert!(matches!(one(&buf), Err(Bad(_))));
        let mut buf = 0x0010_0001u32.to_be_bytes().to_vec(); // FRAME_MAX + 1
        buf.push(0);
        assert!(matches!(one(&buf), Err(Bad(_))));
        // The longest frame is taken: here its body is missing, so the
        // connection is cut, not the frame refused.
        let mut buf = (FRAME_MAX as u32).to_be_bytes().to_vec();
        buf.extend_from_slice(&vec![0u8; FRAME_MAX]);
        assert!(matches!(one(&buf), Ok(Found::Frame(..))));
    }

    #[test]
    fn cut_in_two_is_an_error() {
        let buf = [0, 0, 0, 9, 0x12, 1, 2];
        assert!(read(&mut buf.as_slice()).is_err());
        let buf = [0, 0];
        assert!(read(&mut buf.as_slice()).is_err());
        let buf = [0, 0, 0];
        assert!(read(&mut buf.as_slice()).is_err());
    }

    #[test]
    fn the_two_halves_of_the_codec() {
        assert_eq!(head(1), [0, 0, 0, 1]);
        assert_eq!(head(FRAME_MAX), [0, 0x10, 0, 0]);
        assert_eq!(length([0, 0, 0, 6]), Ok(6));
        assert_eq!(length([0, 0, 0, 0]), Err(Bad("a frame of a length the protocol does not have")));
        assert!(matches!(length([0, 0x10, 0, 1]), Err(Bad(_))));
        assert_eq!(length(head(FRAME_MAX)), Ok(FRAME_MAX));
        // A whole frame round-trips through the two halves.
        let mut buf = Vec::new();
        write(&mut buf, 0x1e, br#"{"id":"c-1"}"#).unwrap();
        let len = length(buf[..4].try_into().unwrap()).unwrap();
        assert_eq!(&buf[4], &0x1e);
        assert_eq!(&buf[5..len + 4], br#"{"id":"c-1"}"#);
        assert_eq!(buf.len(), len + 4);
    }

    #[test]
    fn the_tunnels_frames_are_frames() {
        let mut buf = Vec::new();
        write(&mut buf, 0x01, &[]).unwrap(); // fin
        write(&mut buf, 0x00, &[1, 2, 3]).unwrap(); // data
        assert_eq!(one(&buf[..5]), Ok(Found::Frame(0x01, vec![])));
        assert_eq!(one(&buf[5..]), Ok(Found::Frame(0x00, vec![1, 2, 3])));
    }
}
