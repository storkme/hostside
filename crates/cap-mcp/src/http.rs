//! One HTTP/1.1 request over the capability socket, and its answer read back with a bound.
//!
//! The same dialogue `git-remote-cap` has with the socket (`crates/agent/src/bin/git_remote_cap.rs`,
//! *HTTP/1.1 over the capability socket*): a new connection per request, `Connection: close`, a
//! `Content-Length` when there is a body, the answer's framing (`Content-Length`, chunked, or the
//! close) read as it declares itself. Here the answer's body is kept only up to a limit: a tool's
//! answer goes into a model's context, not into a file.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The most bytes of a response head (status line and headers) read.
const HEAD_MAX: usize = 64 << 10;
/// The longest chunk-size line read.
const CHUNK_LINE_MAX: usize = 1024;

/// A request: the method, the target (path and query) and a JSON body, if any.
pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    /// Sent with `content-type: application/json` and a `Content-Length`.
    pub body: Option<&'a [u8]>,
}

/// An answer: the status, the gateway's refusal word if it refused, and the body as far as it was kept.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    /// `Capability-Refusal: <word>`: the gateway itself refused the call.
    pub refusal: Option<String>,
    /// At most the limit's bytes.
    pub body: Vec<u8>,
    /// The body was longer than the limit; `body` is its first part.
    pub cut: bool,
    /// The answer ended before its framing said it would; what is in `body` is all that came.
    pub broken: Option<String>,
}

/// Sends `req` on a new connection to the socket at `sock` and reads the answer, keeping at most
/// `limit` bytes of its body. `wait` bounds each wait for the other side and `total` the whole call,
/// from the request's send to the end of the answer (head, chunk framing and body included): an
/// upstream that sends a byte now and then cannot hold the caller past `total`.
pub fn send(sock: &Path, req: &Request, limit: usize, wait: Duration, total: Duration) -> Result<Response, String> {
    send_with_clock(sock, req, limit, wait, total, Box::new(Instant::now))
}

/// As `send`, with the clock the deadline is read from (a test's clock steps without waiting).
pub fn send_with_clock(sock: &Path, req: &Request, limit: usize, wait: Duration, total: Duration, now: Box<dyn Fn() -> Instant>) -> Result<Response, String> {
    // One deadline, from before the connect to the last byte of the answer.
    let started = now();
    let deadline = started + total;
    let wait = wait.min(total);
    let timed_out = Arc::new(AtomicBool::new(false));
    let gave_up_text = |n: u64| format!("the call was given up on after {n} s (the limit is {} s); it may still have happened upstream", total.as_secs());
    // The connect is bounded by the time left, and no thread is left behind to wait for it.
    let stream = connect_bounded(sock, deadline.saturating_duration_since(now())).map_err(|e| {
        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
            format!("cannot connect to {}: {}", sock.display(), gave_up_text(now().saturating_duration_since(started).as_secs()))
        } else {
            format!("cannot connect to {}: {e}", sock.display())
        }
    })?;
    let mut head = format!("{} {} HTTP/1.1\r\nHost: cap\r\nConnection: close\r\n", req.method, req.target);
    if let Some(b) = req.body {
        head.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    // A gateway may answer (a refusal at the head, a 413) and close before it has read the whole
    // request: a failed write is the error only if no answer follows.
    let mut write_err = None;
    let mut out = Limited { stream, wait, deadline, now, timed_out: Arc::clone(&timed_out) };
    let mut sent = out.write_all_limited(head.as_bytes());
    if let (Some(b), Ok(())) = (req.body, &sent) {
        sent = out.write_all_limited(b);
    }
    if let Err(e) = sent {
        write_err = Some(format!("cannot send the request: {e}"));
    }
    let limited = out;
    let mut reader = BufReader::with_capacity(64 << 10, limited);
    let result = read_response(&mut reader, req.method == "HEAD", limit);
    let gave_up = || gave_up_text((reader.get_ref().now)().saturating_duration_since(started).as_secs());
    match result {
        Ok(mut r) => {
            if r.broken.is_some() && timed_out.load(Ordering::SeqCst) {
                r.broken = Some(gave_up());
            }
            Ok(r)
        }
        Err(e) => Err(if timed_out.load(Ordering::SeqCst) { gave_up() } else { write_err.unwrap_or(e) }),
    }
}

/// A connection to the Unix socket at `path`, waiting at most `left`.
fn connect_bounded(path: &Path, left: Duration) -> std::io::Result<UnixStream> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    // On Linux a connect to a Unix socket whose queue is full does not wait: it fails at once, and
    // socket2 reports it with no OS error ("no error set after POLLHUP").
    socket.connect_timeout(&socket2::SockAddr::unix(path)?, left).map_err(|e| {
        if e.raw_os_error().is_none() && e.kind() == ErrorKind::Other {
            std::io::Error::other("the socket did not take the connection (nobody is accepting, or its queue is full)")
        } else {
            e
        }
    })?;
    Ok(UnixStream::from(std::os::fd::OwnedFd::from(socket)))
}

/// A connection read under both limits: each read waits at most `wait`, and none starts after `deadline`.
struct Limited {
    stream: UnixStream,
    wait: Duration,
    deadline: Instant,
    now: Box<dyn Fn() -> Instant>,
    timed_out: Arc<AtomicBool>,
}

impl Limited {
    /// All of `data`, in pieces, none started after the deadline and none waited for longer than the time left.
    fn write_all_limited(&mut self, data: &[u8]) -> std::io::Result<()> {
        let mut off = 0;
        while off < data.len() {
            let left = self.deadline.saturating_duration_since((self.now)());
            if left.is_zero() {
                self.timed_out.store(true, Ordering::SeqCst);
                return Err(ErrorKind::TimedOut.into());
            }
            let _ = self.stream.set_write_timeout(Some(self.wait.min(left)));
            match (&self.stream).write(&data[off..data.len().min(off + (64 << 10))]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => off += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                        self.timed_out.store(true, Ordering::SeqCst);
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

impl Read for Limited {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since((self.now)());
        if left.is_zero() {
            self.timed_out.store(true, Ordering::SeqCst);
            return Err(ErrorKind::TimedOut.into());
        }
        let _ = self.stream.set_read_timeout(Some(self.wait.min(left)));
        let r = self.stream.read(buf);
        if let Err(e) = &r {
            if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                self.timed_out.store(true, Ordering::SeqCst);
            }
        }
        r
    }
}

/// How a body ends.
#[derive(Clone, Copy)]
enum Framing {
    Length(u64),
    Chunked,
    UntilClose,
}

/// Reads one response from `r`: its head, then its body as far as `limit`.
pub fn read_response<R: BufRead>(r: &mut R, head_request: bool, limit: usize) -> Result<Response, String> {
    let mut budget = HEAD_MAX;
    let status_line = head_line(r, &mut budget)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status: u16 = parts
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse().ok())
        .filter(|_| version.starts_with("HTTP/1."))
        .ok_or_else(|| format!("the gateway's answer is not HTTP: {:?}", shown(&status_line)))?;
    let mut codings = None;
    let mut length: Option<u64> = None;
    let mut refusal = None;
    let mut encoding = None;
    loop {
        let line = head_line(r, &mut budget)?;
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("a malformed header in the gateway's answer: {:?}", shown(&line)));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            // Repeated headers are one list, as if joined by commas.
            codings = Some(codings.map_or_else(|| value.to_string(), |was: String| format!("{was}, {value}")));
        } else if name.eq_ignore_ascii_case("content-length") {
            let n: u64 = value
                .parse()
                .ok()
                .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("a malformed Content-Length: {:?}", shown(value)))?;
            if length.is_some_and(|was| was != n) {
                return Err("conflicting Content-Length headers".into());
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("content-encoding") {
            if !value.is_empty() && !value.eq_ignore_ascii_case("identity") {
                encoding = Some(shown(value));
            }
        } else if name.eq_ignore_ascii_case("capability-refusal") {
            refusal = Some(value.to_string());
        }
    }
    let mut resp = Response { status, refusal, body: Vec::new(), cut: false, broken: None };
    if head_request || status / 100 == 1 || status == 204 || status == 304 {
        return Ok(resp);
    }
    // Chunked, once and alone: under any other coding the body is not the bytes it stands for.
    let chunked = match codings {
        None => false,
        Some(c) if c.eq_ignore_ascii_case("chunked") => true,
        Some(c) => return Err(format!("the answer (HTTP {status}) has an unsupported Transfer-Encoding: {:?}", shown(&c))),
    };
    // The gateway sends an upstream's encoding on, and nothing here undoes one: a compressed body
    // would be read as text.
    if let Some(encoding) = encoding {
        return Err(format!("the answer (HTTP {status}) has an unsupported Content-Encoding: {encoding:?}"));
    }
    let framing = if chunked {
        Framing::Chunked
    } else if let Some(n) = length {
        Framing::Length(n)
    } else {
        Framing::UntilClose
    };
    match read_body(r, framing, limit, &mut resp.body) {
        Ok(cut) => resp.cut = cut,
        Err(e) => resp.broken = Some(e),
    }
    resp.body.truncate(limit);
    Ok(resp)
}

/// The body into `out`, at most `limit + 1` bytes of it (the one over tells it was longer). `Ok(true)`
/// when it was longer than `limit`.
fn read_body<R: BufRead>(r: &mut R, framing: Framing, limit: usize, out: &mut Vec<u8>) -> Result<bool, String> {
    match framing {
        Framing::Length(n) => read_counted(r, n, limit, out),
        Framing::UntilClose => {
            // Only the end of the stream ends such a body: a timeout or any other read error is a
            // broken answer, and says how much had come.
            match r.by_ref().take(limit as u64 + 1).read_to_end(out) {
                Ok(_) => Ok(out.len() > limit),
                Err(e) => Err(format!("the answer was interrupted after {} bytes of its body: {e}", out.len())),
            }
        }
        Framing::Chunked => loop {
            let line = String::from_utf8(read_line(r, CHUNK_LINE_MAX, "a chunk size")?).map_err(|_| "a malformed chunk size".to_string())?;
            let digits = line.split(';').next().unwrap_or("").trim();
            if digits.is_empty() || digits.len() > 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("a malformed chunk size".into());
            }
            let size = u64::from_str_radix(digits, 16).map_err(|_| "a malformed chunk size".to_string())?;
            if size == 0 {
                // The last chunk: trailers (none are used), then the empty line.
                let mut budget = CHUNK_LINE_MAX;
                loop {
                    let t = read_line(r, budget, "the end of a chunked body")?;
                    if t.is_empty() {
                        return Ok(false);
                    }
                    budget = budget.saturating_sub(t.len() + 2);
                }
            }
            if read_counted(r, size, limit, out)? {
                return Ok(true);
            }
            if !read_line(r, 0, "the end of a chunk")?.is_empty() {
                return Err("a malformed chunk: no CRLF after its data".into());
            }
        },
    }
}

/// `n` bytes of the body, kept while `out` holds at most `limit + 1`. `Ok(true)` once it holds more
/// than `limit` (the rest is not read).
fn read_counted<R: BufRead>(r: &mut R, n: u64, limit: usize, out: &mut Vec<u8>) -> Result<bool, String> {
    let mut left = n;
    while left > 0 {
        if out.len() > limit {
            return Ok(true);
        }
        let want = left.min((limit + 1 - out.len()) as u64);
        let got = r.by_ref().take(want).read_to_end(out).map_err(|e| format!("the answer could not be read: {e}"))? as u64;
        if got < want {
            return Err(format!("the answer was cut short ({left} bytes of it are missing)"));
        }
        left -= got;
    }
    Ok(out.len() > limit)
}

/// One head line, within what is left of the head's budget.
fn head_line<R: BufRead>(r: &mut R, budget: &mut usize) -> Result<String, String> {
    let room = budget.checked_sub(2).ok_or("the gateway's answer has too long a head")?;
    let line = read_line(r, room, "the answer's head")?;
    *budget = room - line.len();
    String::from_utf8(line).map_err(|_| "the gateway's answer has a head that is not UTF-8".to_string())
}

/// One line without its CRLF (or bare LF), of at most `max` bytes. The connection closing before
/// the line's end is a cut, not an end.
fn read_line<R: BufRead>(r: &mut R, max: usize, what: &str) -> Result<Vec<u8>, String> {
    let mut line = Vec::new();
    r.by_ref().take(max as u64 + 2).read_until(b'\n', &mut line).map_err(|e| format!("the answer could not be read: {e}"))?;
    if line.last() != Some(&b'\n') {
        return Err(if line.len() >= max + 2 { format!("{what} is too long") } else { format!("the answer was cut short in {what}") });
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > max {
        return Err(format!("{what} is too long"));
    }
    Ok(line)
}

fn shown(s: &str) -> String {
    s.chars().take(120).collect()
}

/// `s` as one URI component: the unreserved bytes (`A-Z a-z 0-9 - . _ ~`) as they are, every other
/// byte of its UTF-8 as `%XX`.
pub fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicU64;

    fn read(raw: &[u8], limit: usize) -> Result<Response, String> {
        read_response(&mut Cursor::new(raw.to_vec()), false, limit)
    }

    #[test]
    fn a_component_keeps_the_unreserved_bytes_and_encodes_the_rest() {
        assert_eq!(encode_component("AZaz09-._~"), "AZaz09-._~");
        assert_eq!(encode_component("1/../2"), "1%2F..%2F2");
        assert_eq!(encode_component("a b"), "a%20b");
        assert_eq!(encode_component("%2e%2e"), "%252e%252e");
        assert_eq!(encode_component("é"), "%C3%A9");
        assert_eq!(encode_component("a\r\nb"), "a%0D%0Ab");
        assert_eq!(encode_component(""), "");
    }

    #[test]
    fn a_body_with_a_content_length_and_the_gateways_refusal_word() {
        let r = read(b"HTTP/1.1 403 Forbidden\r\nCapability-Refusal: scope\r\nContent-Length: 2\r\n\r\n{}", 100).unwrap();
        assert_eq!((r.status, r.refusal.as_deref(), r.body.as_slice(), r.cut, r.broken), (403, Some("scope"), &b"{}"[..], false, None));
    }

    #[test]
    fn a_chunked_body_is_joined_and_its_trailers_read() {
        let r = read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Sum: 1\r\n\r\n", 100).unwrap();
        assert_eq!((r.body.as_slice(), r.cut, r.broken), (&b"hello world"[..], false, None));
    }

    #[test]
    fn a_body_without_framing_runs_to_the_close() {
        let r = read(b"HTTP/1.1 200 OK\r\n\r\nto the close", 100).unwrap();
        assert_eq!((r.body.as_slice(), r.cut), (&b"to the close"[..], false));
    }

    #[test]
    fn a_body_over_the_limit_is_cut_at_the_limit_and_one_exactly_the_limit_is_not() {
        let r = read(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789", 4).unwrap();
        assert_eq!((r.body.as_slice(), r.cut), (&b"0123"[..], true));
        let r = read(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n0123", 4).unwrap();
        assert_eq!((r.body.as_slice(), r.cut), (&b"0123"[..], false));
        let r = read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n012\r\n3\r\n345\r\n0\r\n\r\n", 4).unwrap();
        assert_eq!((r.body.as_slice(), r.cut), (&b"0123"[..], true));
        let r = read(b"HTTP/1.1 200 OK\r\n\r\n0123456789", 4).unwrap();
        assert_eq!((r.body.as_slice(), r.cut), (&b"0123"[..], true));
    }

    #[test]
    fn an_answer_that_stops_short_keeps_what_came_and_says_so() {
        let r = read(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello", 100).unwrap();
        assert_eq!(r.body, b"hello");
        assert!(r.broken.as_deref().unwrap().contains("cut short"), "{:?}", r.broken);
        let r = read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", 100).unwrap();
        assert!(r.broken.is_some());
        let r = read(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n", 100).unwrap();
        assert!(r.broken.as_deref().unwrap().contains("malformed chunk size"));
    }

    #[test]
    fn a_body_that_would_be_read_wrong_is_an_error() {
        for (head, why) in [
            ("Content-Length: 5\r\nContent-Length: 6", "conflicting Content-Length"),
            ("Content-Length: +5", "malformed Content-Length"),
            ("Transfer-Encoding: gzip", "unsupported Transfer-Encoding"),
            ("Transfer-Encoding: gzip, chunked", "unsupported Transfer-Encoding"),
            ("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked", "unsupported Transfer-Encoding: \"chunked, chunked\""),
            ("Content-Length: 5\r\nContent-Encoding: gzip", "(HTTP 200) has an unsupported Content-Encoding: \"gzip\""),
        ] {
            let e = read(format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\nhello").as_bytes(), 100).map(|r| r.status).unwrap_err();
            assert!(e.contains(why), "{head}: {e}");
        }
        for head in ["Content-Length: 5\r\nContent-Length: 5", "content-encoding: Identity", "Content-Encoding:"] {
            assert_eq!(read(format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\nhello").as_bytes(), 100).unwrap().body, b"hello", "{head}");
        }
        assert_eq!(read(b"HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\n\r\n", 100).unwrap().status, 204, "no body to misread");
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Encoding: gzip\r\n\r\n";
        assert_eq!(read_response(&mut Cursor::new(head.to_vec()), true, 100).unwrap().status, 200, "nor in a HEAD's answer");
    }

    #[test]
    fn what_is_not_an_http_head_is_an_error() {
        assert!(read(b"", 10).is_err());
        assert!(read(b"nonsense\r\n\r\n", 10).is_err());
        assert!(read(b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n", 10).is_err());
        assert!(read(b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", 10).is_err());
        let mut long = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        long.extend(vec![b'a'; HEAD_MAX]);
        long.extend_from_slice(b"\r\n\r\n");
        assert!(read(&long, 10).is_err());
    }

    #[test]
    fn a_head_request_and_a_204_have_no_body_to_read() {
        let r = read_response(&mut Cursor::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec()), true, 10).unwrap();
        assert!(r.body.is_empty() && r.broken.is_none());
        let r = read(b"HTTP/1.1 204 No Content\r\n\r\n", 10).unwrap();
        assert!(r.body.is_empty() && r.broken.is_none());
    }

    /// A reader that gives `data`, then an error of its own: a stall that timed out.
    struct Stalls(Cursor<Vec<u8>>, bool);
    impl Read for Stalls {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            if n == 0 && self.1 {
                return Err(ErrorKind::TimedOut.into());
            }
            Ok(n)
        }
    }

    #[test]
    fn a_close_delimited_body_that_stalls_or_fails_is_broken_and_only_the_end_of_the_stream_is_whole() {
        let raw = b"HTTP/1.1 200 OK\r\n\r\npart of a body".to_vec();
        let r = read_response(&mut BufReader::new(Stalls(Cursor::new(raw.clone()), true)), false, 100).unwrap();
        assert_eq!(r.body, b"part of a body");
        assert!(r.broken.as_deref().unwrap().contains("interrupted after 14 bytes"), "{:?}", r.broken);
        let r = read_response(&mut BufReader::new(Stalls(Cursor::new(raw), false)), false, 100).unwrap();
        assert!(r.broken.is_none());
    }

    #[test]
    fn a_length_or_chunked_body_that_stalls_is_broken_too() {
        for raw in [&b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\npart"[..], b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart"] {
            let r = read_response(&mut BufReader::new(Stalls(Cursor::new(raw.to_vec()), true)), false, 100).unwrap();
            assert!(r.broken.is_some(), "{:?}", String::from_utf8_lossy(raw));
        }
    }

    fn serve_once(reply: impl FnOnce(&mut UnixStream) + Send + 'static) -> std::path::PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!("cmh-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            reply(&mut s);
        });
        path
    }

    /// A clock that moves a second each time it is read.
    fn stepping() -> Box<dyn Fn() -> Instant> {
        let t0 = Instant::now();
        let n = std::sync::Mutex::new(0u64);
        Box::new(move || {
            let mut n = n.lock().unwrap();
            *n += 1;
            t0 + Duration::from_secs(*n)
        })
    }

    #[test]
    fn an_upstream_that_keeps_sending_is_given_up_on_at_the_overall_deadline() {
        // A body of a million bytes, a few at a time, so every read succeeds at once: only the
        // deadline (30 reads of a clock that moves a second a read) can end it.
        let path = serve_once(|s| {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n");
            for _ in 0..100_000 {
                if s.write_all(b"x").is_err() || s.flush().is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_micros(50));
            }
        });
        let req = Request { method: "GET", target: "/x", body: None };
        let r = send_with_clock(&path, &req, 1 << 20, Duration::from_secs(3700), Duration::from_secs(30), stepping()).unwrap();
        let why = r.broken.expect("a call over its deadline is broken");
        assert!(why.contains("given up on after") && why.contains("may still have happened upstream"), "{why}");
        assert!(r.body.len() < 1_000_000);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_deadline_already_spent_gives_up_before_reading_an_answer_that_is_there() {
        let path = serve_once(|s| {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        });
        let req = Request { method: "GET", target: "/x", body: None };
        let e = send(&path, &req, 100, Duration::from_secs(5), Duration::ZERO).unwrap_err();
        assert!(e.contains("given up on after 0 s"), "{e}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_request_body_written_past_the_deadline_is_given_up_on_too() {
        // The peer reads all it is sent, at once; only the clock (a second a piece written) can end a
        // 16 MiB body written in 64 KiB pieces against a 30 s deadline.
        let path = serve_once(|s| {
            let mut b = vec![0u8; 1 << 16];
            while s.read(&mut b).map(|n| n > 0).unwrap_or(false) {}
        });
        let body = vec![b'a'; 16 << 20];
        let req = Request { method: "POST", target: "/x", body: Some(&body) };
        let e = send_with_clock(&path, &req, 100, Duration::from_secs(3700), Duration::from_secs(30), stepping()).unwrap_err();
        assert!(e.contains("given up on after") && e.contains("may still have happened upstream"), "{e}");
        let _ = std::fs::remove_file(&path);
    }
}
