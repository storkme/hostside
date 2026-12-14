//! The log of a detached command: the record, the one writer, and the
//! reader that follows it (docs/engine.md, *Detached commands*).
//!
//! ```text
//! record = u8 stream (1 stdout, 2 stderr) | u32_be length | bytes[length]
//! ```
//!
//! Two counts of a log, never confused. Its **length** is the file's, headers
//! included. Its **offsets** count output bytes alone, stdout and stderr
//! together in the order they were written: an offset is where a byte of the
//! output stands, not where it lies in the file, and the `size` and `bytes`
//! the host reads are output bytes. [`LogReader::locate`] turns one into the
//! other; an offset that falls inside a record starts with the rest of that
//! record, in its own stream.
//!
//! **One writer** per log ([`Writer`]): the two pipes' readers hand it their
//! bytes, so records never interleave, and it alone finds the cap
//! ([`LOG_MAX`]: the record that reaches it is cut to fit, and nothing more
//! is written) and a disk without room ([`Outcome::Full`]: logging stops, the
//! process whose output it is does not). A writer commits a record by the length it says the
//! file has ([`Writer::file_len`]); a reader takes a record only whole, within
//! that length, so it never sees half of one being written. A file that ends
//! inside a record was cut by a guest that ended under it: a reader stops
//! there ([`Next::Torn`]) and the next boot truncates it.

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::FileExt;

/// stdout, in a record's head.
pub const STDOUT: u8 = 1;
/// stderr, in a record's head.
pub const STDERR: u8 = 2;
/// A record's head: the stream and the length.
pub const HEADER: usize = 5;
/// The most bytes of one record: a reader of a pipe takes at most a data
/// frame's worth at a time, so a record is never more than one frame.
pub const RECORD_MAX: usize = hostside_proto::frame::DATA_MAX;
/// The most output a detached command's log holds, stdout and stderr
/// together (`LOG_MAX`; the broker's `stream_byte_cap`). At it logging stops
/// and the command runs on; its exit says `capped`.
pub const LOG_MAX: u64 = 16 << 20;
/// What a reader reads from the file at a time.
const BUF: usize = 256 << 10;

/// A record's head for `len` bytes of `stream`.
pub fn header(stream: u8, len: usize) -> [u8; HEADER] {
    let mut h = [0u8; HEADER];
    h[0] = stream;
    h[1..].copy_from_slice(&(len as u32).to_be_bytes());
    h
}

/// A record's head as a log has it: a stream of the protocol's and a length
/// a reader of a pipe could have taken. Anything else is not a record.
pub fn parse_header(h: &[u8]) -> Option<(u8, usize)> {
    let stream = match h[0] {
        STDOUT => STDOUT,
        STDERR => STDERR,
        _ => return None,
    };
    let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
    if len == 0 || len > RECORD_MAX {
        return None;
    }
    Some((stream, len))
}

/// Whether an I/O error is the disk's having no room.
pub fn is_disk_full(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC) | Some(libc::EDQUOT))
}

/// What became of a chunk handed to the writer.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Its record is in the log.
    Wrote,
    /// Its record filled the log to its cap: nothing more is written, and
    /// the process continues.
    Capped,
    /// The disk had no room: nothing more is written, and the process whose output it is goes on.
    Full,
    /// Nothing was written: the log is already at its cap, or stopped.
    Stopped,
}

/// The one writer of a command's log.
pub struct Writer {
    file: File,
    cap: u64,
    buf: Vec<u8>,
    out_bytes: u64,
    file_len: u64,
    stopped: bool,
    capped: bool,
    log_full: bool,
}

impl Writer {
    pub fn new(file: File) -> Writer {
        let buf = vec![0; HEADER + RECORD_MAX];
        Writer { file, cap: LOG_MAX, buf, out_bytes: 0, file_len: 0, stopped: false, capped: false, log_full: false }
    }

    #[cfg(test)]
    pub fn with_cap(file: File, cap: u64) -> Writer {
        let mut writer = Self::new(file);
        writer.cap = cap;
        writer
    }

    /// The output bytes in the log so far.
    pub fn out_bytes(&self) -> u64 {
        self.out_bytes
    }

    /// The file's committed length: after its last whole record.
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    pub fn capped(&self) -> bool {
        self.capped
    }

    pub fn log_full(&self) -> bool {
        self.log_full
    }

    /// Writes `bytes` of `stream` as records of at most [`RECORD_MAX`], as
    /// far as the cap allows. The record that reaches the cap is cut to fit,
    /// so a capped log holds exactly `LOG_MAX` output bytes.
    pub fn write(&mut self, stream: u8, bytes: &[u8]) -> io::Result<Outcome> {
        let mut outcome = Outcome::Wrote;
        for part in bytes.chunks(RECORD_MAX) {
            outcome = self.write_one(stream, part)?;
            if outcome != Outcome::Wrote {
                break;
            }
        }
        Ok(outcome)
    }

    fn write_one(&mut self, stream: u8, part: &[u8]) -> io::Result<Outcome> {
        if self.stopped {
            return Ok(Outcome::Stopped);
        }
        let take = (part.len() as u64).min(self.cap - self.out_bytes) as usize;
        if take == 0 {
            return Ok(Outcome::Wrote);
        }
        let end = HEADER + take;
        self.buf[..HEADER].copy_from_slice(&header(stream, take));
        self.buf[HEADER..end].copy_from_slice(&part[..take]);
        if let Err(e) = self.file.write_all(&self.buf[..end]) {
            // Whatever reached the file is cut back to the last whole record.
            let _ = self.file.set_len(self.file_len);
            self.stopped = true;
            if is_disk_full(&e) {
                self.log_full = true;
                return Ok(Outcome::Full);
            }
            return Err(e);
        }
        self.out_bytes += take as u64;
        self.file_len += end as u64;
        if self.out_bytes >= self.cap {
            self.capped = true;
            self.stopped = true;
            return Ok(Outcome::Capped);
        }
        Ok(Outcome::Wrote)
    }

    /// The log on the disk: before an exit is written over it.
    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

/// What a read of the log found at its end.
#[derive(Debug, PartialEq, Eq)]
pub enum Next<'a> {
    /// A whole record, within the length committed.
    Record(u8, &'a [u8]),
    /// Nothing more is committed: a reader waits for the length to grow.
    Wait,
    /// The log holds no record where one should be: it ends inside one, or
    /// its head is not a record's. Nothing beyond is read.
    Torn,
}

/// What [`LogReader::find`] found, before it is put into a [`Next`]: a
/// record's place in the buffer, so that the end-of-file flag can be reset
/// with no borrow out.
enum Found {
    Record(u8, usize, usize),
    Wait,
    Torn,
}

/// Where an output offset lies in the log.
#[derive(Debug, PartialEq, Eq)]
pub struct Located {
    /// The file position to read from.
    pub file_pos: u64,
    /// The output offset that is: the one asked for, or the output's end
    /// when the one asked for lies beyond it.
    pub offset: u64,
    /// Set when the offset falls inside a record: its stream, and how many
    /// of its bytes are left from there.
    pub mid: Option<(u8, usize)>,
}

/// A reader of a log, from a position on, taking whole records within a
/// committed length. One buffer, read forward: a scan from the start of a
/// log of many small records costs its bytes once, not a syscall a record.
pub struct LogReader {
    file: File,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    base: u64,
    eof: bool,
    /// The rest of a record the reader began inside.
    pending: Option<(u8, usize)>,
}

impl LogReader {
    pub fn new(file: File) -> LogReader {
        LogReader {
            file,
            buf: vec![0u8; BUF].into_boxed_slice(),
            start: 0,
            end: 0,
            base: 0,
            eof: false,
            pending: None,
        }
    }

    /// The file position of the next byte to read: a record's head, or the
    /// rest of one the reader began inside.
    pub fn pos(&self) -> u64 {
        self.base + self.start as u64
    }

    /// Reads on from `file_pos`; what was buffered is dropped.
    pub fn seek(&mut self, file_pos: u64) {
        self.base = file_pos;
        self.start = 0;
        self.end = 0;
        self.eof = false;
        self.pending = None;
    }

    /// Begins inside a record: `remaining` bytes of `stream` from `file_pos`
    /// are read as the first record.
    pub fn start_mid(&mut self, stream: u8, remaining: usize, file_pos: u64) {
        self.seek(file_pos);
        self.pending = Some((stream, remaining));
    }

    fn avail(&self) -> usize {
        self.end - self.start
    }

    /// Makes `n` bytes readable from `start` if the file has them: the
    /// window is moved to the buffer's front and filled from the file.
    fn fill(&mut self, n: usize) -> io::Result<usize> {
        if self.avail() >= n {
            return Ok(self.avail());
        }
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.base += self.start as u64;
            self.end -= self.start;
            self.start = 0;
        }
        while self.end < n && !self.eof {
            match self.file.read_at(&mut self.buf[self.end..], self.base + self.end as u64) {
                Ok(0) => self.eof = true,
                Ok(k) => self.end += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(self.avail())
    }

    /// The next whole record whose end lies within `limit`, a length the
    /// writer has committed. The bytes are borrowed until the next call.
    pub fn next_record(&mut self, limit: u64) -> io::Result<Next<'_>> {
        let found = self.find(limit)?;
        if !matches!(found, Found::Record(..)) {
            // The file may grow before the next call (a log still written).
            self.eof = false;
        }
        Ok(match found {
            Found::Record(stream, from, len) => Next::Record(stream, &self.buf[from..from + len]),
            Found::Wait => Next::Wait,
            Found::Torn => Next::Torn,
        })
    }

    fn find(&mut self, limit: u64) -> io::Result<Found> {
        let (stream, len, head) = if let Some((s, l)) = self.pending {
            (s, l, 0)
        } else {
            if self.pos() + HEADER as u64 > limit {
                return Ok(Found::Wait);
            }
            if self.fill(HEADER)? < HEADER {
                return Ok(Found::Torn);
            }
            let Some((s, l)) = parse_header(&self.buf[self.start..self.start + HEADER]) else {
                return Ok(Found::Torn);
            };
            (s, l, HEADER)
        };
        if self.pos() + (head + len) as u64 > limit {
            return Ok(Found::Wait);
        }
        if self.fill(head + len)? < head + len {
            return Ok(Found::Torn);
        }
        let from = self.start + head;
        self.start = from + len;
        self.pending = None;
        Ok(Found::Record(stream, from, len))
    }

    /// Reads to the end of what is committed: the output bytes, and the
    /// position after the last whole record.
    pub fn scan(&mut self, limit: u64) -> io::Result<(u64, u64)> {
        let mut bytes = 0u64;
        loop {
            match self.next_record(limit)? {
                Next::Record(_, b) => bytes += b.len() as u64,
                Next::Wait | Next::Torn => return Ok((bytes, self.pos())),
            }
        }
    }

    /// Where output offset `offset` lies from the start of the log, within
    /// the committed `limit`: the file position to read from, and the rest
    /// of the record it falls inside, if it does. An offset beyond the
    /// output is its end. The reader is left where it stopped.
    pub fn locate(&mut self, offset: u64, limit: u64) -> io::Result<Located> {
        self.seek(0);
        let mut acc = 0u64;
        loop {
            if offset <= acc {
                // The start of what comes next (of the first record, for 0).
                return Ok(Located { file_pos: self.pos(), offset: acc, mid: None });
            }
            let at = self.pos();
            match self.next_record(limit)? {
                Next::Record(stream, bytes) => {
                    let len = bytes.len() as u64;
                    if offset < acc + len {
                        let into = (offset - acc) as usize;
                        return Ok(Located {
                            file_pos: at + HEADER as u64 + into as u64,
                            offset,
                            mid: Some((stream, len as usize - into)),
                        });
                    }
                    acc += len;
                }
                Next::Wait | Next::Torn => return Ok(Located { file_pos: self.pos(), offset: acc, mid: None }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_of(bytes: &[u8]) -> File {
        let mut f = tempfile();
        f.write_all(bytes).unwrap();
        f
    }

    /// A scratch file under /tmp, unlinked at once: the test's for as long as it holds it.
    fn tempfile() -> File {
        use std::os::unix::io::FromRawFd;
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let name = format!("/tmp/hostside-agent-cmdlog-{}-{}\0", std::process::id(), N.fetch_add(1, Ordering::SeqCst));
        let fd = unsafe { libc::open(name.as_ptr() as *const _, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600) };
        assert!(fd >= 0);
        unsafe {
            libc::unlink(name.as_ptr() as *const _);
            File::from_raw_fd(fd)
        }
    }

    fn records(parts: &[(u8, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (s, b) in parts {
            v.extend_from_slice(&header(*s, b.len()));
            v.extend_from_slice(b);
        }
        v
    }

    /// Reads whole records up to `limit`; each is `(stream, bytes)`, and the
    /// last item says how the read ended.
    fn drain(rd: &mut LogReader, limit: u64) -> (Vec<(u8, Vec<u8>)>, Next<'static>) {
        let mut out = Vec::new();
        loop {
            match rd.next_record(limit).unwrap() {
                Next::Record(s, b) => out.push((s, b.to_vec())),
                Next::Wait => return (out, Next::Wait),
                Next::Torn => return (out, Next::Torn),
            }
        }
    }

    #[test]
    fn the_head() {
        assert_eq!(header(STDOUT, 0x0102_0304), [1, 1, 2, 3, 4]);
        assert_eq!(parse_header(&[2, 0, 0, 0, 5]), Some((STDERR, 5)));
        assert_eq!(parse_header(&[1, 0, 0, 1, 0]), Some((STDOUT, 256)));
        assert_eq!(parse_header(&[1, 0, 0, 0, 0]), None, "an empty record is not a record");
        assert_eq!(parse_header(&[1, 0, 1, 0, 1]), None, "over a frame's worth");
        assert_eq!(parse_header(&[0, 0, 0, 0, 1]), None, "no stream of the protocol's");
        assert_eq!(parse_header(&[3, 0, 0, 0, 1]), None);
    }

    #[test]
    fn the_writer_keeps_the_counts() {
        let mut w = Writer::new(tempfile());
        assert_eq!(w.write(STDOUT, b"hello\n").unwrap(), Outcome::Wrote);
        assert_eq!(w.write(STDERR, b"oops").unwrap(), Outcome::Wrote);
        assert_eq!(w.write(STDOUT, b"").unwrap(), Outcome::Wrote);
        assert_eq!((w.out_bytes(), w.file_len()), (10, 20));
        assert_eq!(w.write(STDOUT, b"again").unwrap(), Outcome::Wrote);
        assert_eq!((w.out_bytes(), w.file_len()), (15, 30));
        let mut rd = LogReader::new(w.file.try_clone().unwrap());
        assert_eq!(
            drain(&mut rd, 30),
            (vec![(STDOUT, b"hello\n".to_vec()), (STDERR, b"oops".to_vec()), (STDOUT, b"again".to_vec())], Next::Wait)
        );
    }

    #[test]
    fn the_cap_cuts_the_record_that_reaches_it() {
        let mut w = Writer::new(tempfile());
        let big = vec![b'x'; RECORD_MAX];
        let full_records = (LOG_MAX as usize) / RECORD_MAX; // 256
        for _ in 0..full_records - 1 {
            assert_eq!(w.write(STDOUT, &big).unwrap(), Outcome::Wrote);
        }
        // 255 whole records: one record's worth of room is left.
        assert_eq!(w.out_bytes(), LOG_MAX - RECORD_MAX as u64);
        assert_eq!(w.write(STDERR, &big).unwrap(), Outcome::Capped);
        assert_eq!(w.out_bytes(), LOG_MAX, "the log holds exactly the cap");
        assert!(w.capped());
        assert_eq!(w.file_len(), (full_records * (RECORD_MAX + HEADER)) as u64);
        // Nothing more is written, by either stream.
        assert_eq!(w.write(STDOUT, b"more").unwrap(), Outcome::Stopped);
        assert_eq!(w.write(STDERR, b"more").unwrap(), Outcome::Stopped);
        assert_eq!(w.out_bytes(), LOG_MAX);
        assert!(!w.log_full());

        // A chunk that straddles the cap is cut to fit.
        let mut w = Writer::new(tempfile());
        for _ in 0..full_records - 1 {
            w.write(STDOUT, &big).unwrap();
        }
        w.write(STDOUT, &[b'z'; 1000]).unwrap();
        let over = vec![b'y'; RECORD_MAX];
        assert_eq!(w.write(STDERR, &over).unwrap(), Outcome::Capped);
        assert_eq!(w.out_bytes(), LOG_MAX);
        let left = (LOG_MAX - (full_records as u64 - 1) * RECORD_MAX as u64 - 1000) as usize;
        let mut rd = LogReader::new(w.file.try_clone().unwrap());
        let (recs, _) = drain(&mut rd, u64::MAX);
        let last = recs.last().unwrap();
        assert_eq!(last, &(STDERR, vec![b'y'; left]));
        assert_eq!(recs.iter().map(|(_, b)| b.len() as u64).sum::<u64>(), LOG_MAX);
    }

    #[test]
    fn a_write_fault_stops_the_logging() {
        // A file that cannot be written: a directory (EISDIR). The disk's being full
        // (ENOSPC, EDQUOT) is told apart below, and is the guest proof's to show.
        let dir = std::fs::File::open("/").unwrap();
        let mut w = Writer::new(dir);
        assert!(w.write(STDOUT, b"x").is_err());
        assert!(!w.log_full(), "another fault is not the disk's being full");
        assert_eq!(w.write(STDOUT, b"y").unwrap(), Outcome::Stopped);
        assert!(is_disk_full(&io::Error::from_raw_os_error(libc::ENOSPC)));
        assert!(is_disk_full(&io::Error::from_raw_os_error(libc::EDQUOT)));
        assert!(!is_disk_full(&io::Error::from_raw_os_error(libc::EIO)));
    }

    #[test]
    fn a_reader_takes_whole_records_within_the_limit() {
        let bytes = records(&[(STDOUT, b"one"), (STDERR, b"two!"), (STDOUT, b"three")]);
        let mut rd = LogReader::new(file_of(&bytes));
        // Nothing committed: wait.
        assert_eq!(rd.next_record(0).unwrap(), Next::Wait);
        assert_eq!(rd.pos(), 0);
        // Inside the first record: wait.
        assert_eq!(rd.next_record(6).unwrap(), Next::Wait);
        assert_eq!(rd.pos(), 0, "a head is not consumed until its record is whole");
        assert_eq!(rd.next_record(8).unwrap(), Next::Record(STDOUT, b"one"));
        assert_eq!(rd.pos(), 8);
        // The head of the second is committed, its bytes not: wait, and the head stays.
        assert_eq!(rd.next_record(10).unwrap(), Next::Wait);
        assert_eq!(rd.pos(), 8);
        assert_eq!(rd.next_record(17).unwrap(), Next::Record(STDERR, b"two!"));
        assert_eq!(rd.next_record(27).unwrap(), Next::Record(STDOUT, b"three"));
        assert_eq!(rd.next_record(27).unwrap(), Next::Wait, "the committed end is a wait");
        assert_eq!(rd.pos(), 27);
        assert_eq!(rd.next_record(100).unwrap(), Next::Torn, "a limit beyond the file is a log cut short");
        assert_eq!(rd.pos(), 27);
        let (out, end) = drain(&mut rd, 27);
        assert!(out.is_empty());
        assert_eq!(end, Next::Wait);
    }

    #[test]
    fn a_file_that_ends_inside_a_record_is_torn() {
        let whole = records(&[(STDOUT, b"one"), (STDERR, b"two!")]);
        // cut inside the second record's bytes
        let cut = &whole[..14];
        let mut rd = LogReader::new(file_of(cut));
        assert_eq!(rd.next_record(u64::MAX).unwrap(), Next::Record(STDOUT, b"one"));
        assert_eq!(rd.next_record(u64::MAX).unwrap(), Next::Torn);
        assert_eq!(rd.pos(), 8, "the position after the last whole record");
        assert_eq!(rd.next_record(u64::MAX).unwrap(), Next::Torn);
        // cut inside the second record's head
        let mut rd = LogReader::new(file_of(&whole[..10]));
        assert_eq!(rd.next_record(u64::MAX).unwrap(), Next::Record(STDOUT, b"one"));
        assert_eq!(rd.next_record(u64::MAX).unwrap(), Next::Torn);
        assert_eq!(rd.pos(), 8);
        // a head that is not a record's
        let mut rd = LogReader::new(file_of(&[7, 0, 0, 0, 1, b'x']));
        assert_eq!(rd.next_record(u64::MAX).unwrap(), Next::Torn);
        assert_eq!(rd.pos(), 0);
    }

    #[test]
    fn a_log_grows_under_its_reader() {
        let mut w = Writer::new(tempfile());
        let mut rd = LogReader::new(w.file.try_clone().unwrap());
        assert_eq!(rd.next_record(w.file_len()).unwrap(), Next::Wait);
        w.write(STDOUT, b"first").unwrap();
        rd.next_record(0).unwrap(); // a stale wait before the length is read again
        assert_eq!(rd.next_record(w.file_len()).unwrap(), Next::Record(STDOUT, b"first"));
        assert_eq!(rd.next_record(w.file_len()).unwrap(), Next::Wait);
        w.write(STDERR, b"second").unwrap();
        assert_eq!(rd.next_record(w.file_len()).unwrap(), Next::Record(STDERR, b"second"));
        assert_eq!(rd.next_record(w.file_len()).unwrap(), Next::Wait);
    }

    #[test]
    fn a_scan_counts_the_output_and_finds_the_whole_end() {
        let mut w = Writer::new(tempfile());
        w.write(STDOUT, &vec![b'a'; 70000]).unwrap();
        w.write(STDERR, b"bb").unwrap();
        w.write(STDOUT, b"c").unwrap();
        let mut rd = LogReader::new(w.file.try_clone().unwrap());
        assert_eq!(rd.scan(u64::MAX).unwrap(), (70003, w.file_len()));
        assert_eq!(w.file_len(), 4 * HEADER as u64 + 70003, "70000 bytes are two records");
        // torn tail
        let mut bytes = records(&[(STDOUT, b"abcdef"), (STDERR, b"ghij")]);
        bytes.truncate(11 + 2);
        let mut rd = LogReader::new(file_of(&bytes));
        assert_eq!(rd.scan(u64::MAX).unwrap(), (6, 11));
    }

    #[test]
    fn offsets_are_located_even_inside_a_record() {
        // output: "one" (stdout), "two!" (stderr), "three" (stdout); offsets 0..12
        let bytes = records(&[(STDOUT, b"one"), (STDERR, b"two!"), (STDOUT, b"three")]);
        let file = file_of(&bytes);
        let cases: Vec<(u64, Located)> = vec![
            (0, Located { file_pos: 0, offset: 0, mid: None }),
            (1, Located { file_pos: 6, offset: 1, mid: Some((STDOUT, 2)) }),       // "ne"
            (3, Located { file_pos: 8, offset: 3, mid: None }),                     // the head of "two!"
            (4, Located { file_pos: 14, offset: 4, mid: Some((STDERR, 3)) }),       // "wo!"
            (7, Located { file_pos: 17, offset: 7, mid: None }),                    // the head of "three"
            (12, Located { file_pos: 27, offset: 12, mid: None }),                  // the end
            (99, Located { file_pos: 27, offset: 12, mid: None }),                  // beyond: the end
        ];
        for (offset, want) in cases {
            let mut rd = LogReader::new(file.try_clone().unwrap());
            assert_eq!(rd.locate(offset, u64::MAX).unwrap(), want, "offset {offset}");
        }
        // From a location inside a record, the rest comes in its stream, then the records after it.
        let mut rd = LogReader::new(file.try_clone().unwrap());
        let l = rd.locate(4, u64::MAX).unwrap();
        let (s, left) = l.mid.unwrap();
        rd.start_mid(s, left, l.file_pos);
        assert_eq!(
            drain(&mut rd, 27),
            (vec![(STDERR, b"wo!".to_vec()), (STDOUT, b"three".to_vec())], Next::Wait)
        );
        // A location inside the log's limit, while the log is still written; each from the start.
        let mut w = Writer::new(tempfile());
        w.write(STDOUT, b"one").unwrap();
        w.write(STDERR, b"two!").unwrap();
        let mut rd = LogReader::new(w.file.try_clone().unwrap());
        assert_eq!(rd.locate(4, w.file_len()).unwrap(), Located { file_pos: 14, offset: 4, mid: Some((STDERR, 3)) });
        assert_eq!(rd.locate(7, w.file_len()).unwrap(), Located { file_pos: 17, offset: 7, mid: None });
        assert_eq!(rd.locate(8, w.file_len()).unwrap(), Located { file_pos: 17, offset: 7, mid: None }, "beyond the output: its end");
        assert_eq!(rd.pos(), 17);
    }

    #[test]
    fn many_small_records_are_scanned_in_big_reads() {
        // A log of 100 000 one-byte records (600 000 bytes): the scan counts them all.
        let mut w = Writer::new(tempfile());
        for _ in 0..100_000 {
            w.write(STDOUT, b"x").unwrap();
        }
        let mut rd = LogReader::new(w.file.try_clone().unwrap());
        assert_eq!(rd.scan(u64::MAX).unwrap(), (100_000, 600_000));
        let mut rd = LogReader::new(w.file.try_clone().unwrap());
        assert_eq!(rd.locate(99_999, u64::MAX).unwrap(), Located { file_pos: 599_994, offset: 99_999, mid: None }, "the last record's head, a record's start");
        assert_eq!(rd.locate(99_998, u64::MAX).unwrap(), Located { file_pos: 599_988, offset: 99_998, mid: None }, "the one before: a record's start too, as every one-byte record is");
        assert_eq!(rd.locate(99_997, u64::MAX).unwrap(), Located { file_pos: 599_982, offset: 99_997, mid: None }, "every offset is a record's start, in one-byte records");
        // A reader put at a location reads on from there: one record, then the end.
        let l = rd.locate(99_999, u64::MAX).unwrap();
        rd.seek(l.file_pos);
        assert_eq!((drain(&mut rd, 600_000).0.len(), drain(&mut rd, 600_000).1), (1, Next::Wait));
        let l = rd.locate(99_999, u64::MAX).unwrap();
        rd.seek(l.file_pos);
        assert_eq!(drain(&mut rd, u64::MAX), (vec![(STDOUT, b"x".to_vec())], Next::Torn));
    }
}
