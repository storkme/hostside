//! The runner's own connections to the agent (docs/engine.md, *What the
//! host does with this*): the readiness probe, which reads the `ready`
//! frame, `halt`, which awaits `halting`, and on a Mac the guest's clock, set by a command. The runner links no parser of
//! a guest's bytes (H-8): what is parsed here is the agent's own small JSON,
//! bounded at [`PROBE_FRAME_MAX`] and read from connections the runner opens
//! itself; `open` relays without reading. The frame's header and the type
//! numbers are `hostside-proto`'s codec (judged as the agent judges them, then held
//! to the probe's own bound); the `ready` body is read here, leniently, for
//! the three fields the runner keeps, and nothing else of the protocol is.

use std::future::Future;
use std::io;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hostside_frame::{self as frame, ty, VERSION};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::os;
use crate::vmconfig::AGENT_PORT;

/// The most one probe's frame may hold: the agent's `ready` is a few dozen bytes.
pub const PROBE_FRAME_MAX: usize = 4096;

#[derive(Debug)]
pub enum AgentError {
    Io(io::Error),
    TimedOut(&'static str),
    /// The host's words: what was wrong, never what was read.
    Bad(&'static str),
    /// The socket at the guest's `v.sock` is not its Firecracker's: something else listens
    /// there (a guest that left its VMM and planted a socket, or a symlink to one of the
    /// host's). Closed before a byte was written; the guest is not to be trusted again.
    NotTheGuest,
    /// The agent's `ready` is of another protocol version than the runner's: the image
    /// and the runner are not of one build. Not retried, since no wait changes it: the
    /// boot ends at once, both versions in the runner's words.
    Version { guest: u32, host: u32 },
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::Io(e) => write!(f, "{e}"),
            AgentError::TimedOut(w) => write!(f, "timed out waiting for {w}"),
            AgentError::Bad(w) => f.write_str(w),
            AgentError::NotTheGuest => f.write_str("the vsock's listener is not the guest's Firecracker: closed before a byte was written"),
            AgentError::Version { guest, host } => write!(
                f,
                "the guest's agent speaks protocol v{guest}, the runner v{host}: the image is not of this build (rebuild it with image/build.sh and install it, then deploy both from one commit)"
            ),
        }
    }
}

/// Where a guest's agent answers, and who must be at the other end: the guest's Firecracker,
/// the process the runner forked for the jailer (which execs Firecracker in place: no
/// `--new-pid-ns`, no `--daemonize`), as the slot's uid and gid. The path is walked with that
/// uid's filesystem credentials, never root's (`os::connect_unix_as`).
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// `…/root/v.sock`, in the jail's root, which is the guest's.
    pub path: PathBuf,
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    /// The process's descriptor, when the runner holds one: the peer's pid is checked to be
    /// still that process's (not reaped, so not reused) after `SO_PEERCRED` named it.
    pub pidfd: Option<Arc<os::Pidfd>>,
    /// Whether the socket is one door to every vsock port, which is asked for one by `CONNECT`
    /// (Firecracker's), or the agent's own already.
    pub handshake: bool,
}

impl Endpoint {
    /// A socket served by this very process, as this process's uid: the fake guests' and the tests'.
    pub fn own(path: PathBuf) -> Endpoint {
        // SAFETY: `getuid` and `getgid` take nothing, touch no memory and cannot fail.
        Endpoint { path, pid: std::process::id(), uid: unsafe { libc::getuid() }, gid: unsafe { libc::getgid() }, pidfd: None, handshake: true }
    }
}

/// The connect itself, on a thread of its own (the filesystem credentials are a thread's): the
/// path walked as the guest, then the peer checked before anything is written.
fn connect_checked(ep: &Endpoint) -> Result<std::os::unix::net::UnixStream, AgentError> {
    let dir = ep.path.parent().ok_or(AgentError::Bad("a vsock path with no directory"))?;
    let name = ep.path.file_name().ok_or(AgentError::Bad("a vsock path with no name"))?;
    let fd = os::connect_unix_as(dir, name, ep.uid, ep.gid)?;
    let peer = os::peer_cred(fd.as_raw_fd())?;
    let reaped = ep.pidfd.as_ref().map(|p| !p.unreaped()).unwrap_or(false);
    if peer.pid < 0 || peer.pid as u32 != ep.pid || peer.uid != ep.uid || peer.gid != ep.gid || reaped {
        tracing::error!(expected_pid = ep.pid, peer_pid = peer.pid, peer_uid = peer.uid, uid = ep.uid, reaped, "the guest's vsock is served by another process: closed unwritten");
        return Err(AgentError::NotTheGuest); // `fd` closes here, nothing written
    }
    Ok(std::os::unix::net::UnixStream::from(fd))
}

impl From<io::Error> for AgentError {
    fn from(e: io::Error) -> Self {
        AgentError::Io(e)
    }
}

/// What the `ready` frame says that the runner keeps: `work` as one of its three words
/// (anything else is None), the agent's own `boot_ms`, and its `build` when it is a word
/// (at most 64 of `[A-Za-z0-9._+-]`: the stamp `image/build.sh` bakes in, nothing else
/// of a guest's is logged).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ready {
    pub v: u32,
    pub work: Option<&'static str>,
    pub boot_ms: Option<u64>,
    pub build: Option<String>,
}

#[derive(Deserialize)]
struct HaltingBody {
    #[serde(default)]
    mem_peak_bytes: Option<u64>,
}

#[derive(Deserialize)]
struct ReadyBody {
    v: u32,
    #[serde(default)]
    work: Option<String>,
    #[serde(default)]
    boot_ms: Option<u64>,
    #[serde(default)]
    build: Option<String>,
}

/// The workspace's outcome, in its closed word.
pub fn work_word(w: &str) -> Option<&'static str> {
    match w {
        "rw" => Some("rw"),
        "ro" => Some("ro"),
        "none" => Some("none"),
        _ => None,
    }
}

/// An agent's build as the runner keeps it: a short word of the stamp's letters, else None.
pub fn build_word(b: &str) -> Option<String> {
    let word = b.len() <= 64 && b.as_bytes().first().is_some_and(|c| c.is_ascii_alphanumeric());
    let word = word && b.bytes().all(|c| c.is_ascii_alphanumeric() || b"._+-".contains(&c));
    word.then(|| b.to_owned())
}

/// A connection to the agent's port through Firecracker's vsock Unix socket.
#[derive(Debug)]
pub struct Conn {
    pub stream: UnixStream,
}

/// A future under a limit: its error, or the host's word that the limit came.
async fn bounded<T>(limit: Duration, what: &'static str, f: impl Future<Output = Result<T, AgentError>>) -> Result<T, AgentError> {
    match timeout(limit, f).await {
        Ok(r) => r,
        Err(_) => Err(AgentError::TimedOut(what)),
    }
}

/// Connects to the guest's vsock and sends `CONNECT <port>\n`, reading `OK <port>\n` back one
/// byte at a time so that nothing of the agent's first frame is ever consumed here: the `ready`
/// frame that follows belongs to whoever reads next (the probe, or the broker through `open`).
///
/// The connect is made on a thread started for it, the path walked as the guest's uid (a
/// symlink the guest put there leads only where that uid could go), and before the first byte
/// the listener is checked (`SO_PEERCRED`) to be the guest's Firecracker: anything else is
/// [`AgentError::NotTheGuest`], closed unwritten.
pub async fn connect(ep: &Endpoint, limit: Duration) -> Result<Conn, AgentError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let ep2 = ep.clone();
    std::thread::Builder::new()
        .name("hostside-runner-vsock".into())
        .spawn(move || {
            let _ = tx.send(connect_checked(&ep2));
        })
        .map_err(AgentError::Io)?;
    let std_stream = bounded(limit, "the vsock's answer", async {
        rx.await.map_err(|_| AgentError::Bad("the vsock's connecting thread ended without an answer"))?
    })
    .await?;
    let stream = UnixStream::from_std(std_stream)?;
    let mut conn = Conn { stream };
    if !ep.handshake {
        return Ok(conn);
    }
    let line = format!("CONNECT {AGENT_PORT}\n");
    bounded(limit, "the CONNECT handshake", async {
        conn.stream.write_all(line.as_bytes()).await?;
        let mut reply = Vec::with_capacity(16);
        let mut byte = [0u8; 1];
        loop {
            let n = conn.stream.read(&mut byte).await?;
            if n == 0 {
                break;
            }
            reply.push(byte[0]);
            if byte[0] == b'\n' || reply.len() > 64 {
                break;
            }
        }
        if reply.starts_with(b"OK ") {
            Ok(())
        } else {
            Err(AgentError::Bad("the vsock did not answer OK to CONNECT"))
        }
    })
    .await?;
    Ok(conn)
}

/// Reads exactly one frame's header and body, bounded.
async fn read_frame(stream: &mut UnixStream, limit: Duration) -> Result<(u8, Vec<u8>), AgentError> {
    bounded(limit, "a frame", async {
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        let len = match frame::length(head) {
            Ok(len) if len <= PROBE_FRAME_MAX => len,
            _ => return Err(AgentError::Bad("a frame of a length the probe does not read")),
        };
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        Ok((body[0], body.split_off(1)))
    })
    .await
}

/// The readiness probe on a fresh connection: the `ready` frame, read once and closed.
pub async fn read_ready(stream: &mut UnixStream, limit: Duration) -> Result<Ready, AgentError> {
    let (t, payload) = read_frame(stream, limit).await?;
    if t != ty::READY {
        return Err(AgentError::Bad("a frame other than ready came first"));
    }
    let body: ReadyBody = serde_json::from_slice(&payload).map_err(|_| AgentError::Bad("the ready frame is not the agent's JSON"))?;
    if body.v != u32::from(VERSION) {
        return Err(AgentError::Version { guest: body.v, host: u32::from(VERSION) });
    }
    Ok(Ready {
        v: u32::from(VERSION),
        work: body.work.as_deref().and_then(work_word),
        boot_ms: body.boot_ms,
        build: body.build.as_deref().and_then(build_word),
    })
}

/// `halt` on a fresh connection: the `ready` frame the agent sends first is read (and dropped),
/// `halt` is sent, and `halting` is awaited for `ack`. Every other end is an error in the host's
/// words; the caller's grace and SIGKILL are behind it. What it gives is the guest's own word
/// for its peak memory in bytes; `None` where the answer has none that reads.
pub async fn halt(ep: &Endpoint, connect_limit: Duration, ack: Duration) -> Result<Option<u64>, AgentError> {
    let mut conn = connect(ep, connect_limit).await?;
    read_ready(&mut conn.stream, ack).await?;
    let mut halt = Vec::with_capacity(7);
    frame::write(&mut halt, ty::HALT, b"{}")?;
    let (t, payload) = bounded(ack, "halting", async {
        conn.stream.write_all(&halt).await?;
        read_frame(&mut conn.stream, ack).await
    })
    .await?;
    if t != ty::HALTING {
        return Err(AgentError::Bad("a frame other than halting answered halt"));
    }
    Ok(serde_json::from_slice::<HaltingBody>(&payload).ok().and_then(|h| h.mem_peak_bytes))
}

/// Its line, its exit, and room to spare.
#[cfg(target_os = "macos")]
const DATE_FRAMES: usize = 16;

/// The guest's clock set to the host's, by the image's `date` as root: a command like any other, so
/// the agent needs no message for it. Its exit is awaited, and that it was 0 is all that is read of it.
/// A guest's root may have put a program of its own in the agent's place: it gets [`DATE_FRAMES`] frames, no more.
#[cfg(target_os = "macos")]
pub async fn set_clock(ep: &Endpoint, limit: Duration) -> Result<(), AgentError> {
    let mut conn = connect(ep, limit).await?;
    read_ready(&mut conn.stream, limit).await?;
    bounded(limit, "date's exit", async {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| AgentError::Bad("the host's clock is before 1970"))?;
        let body = format!(r#"{{"argv":["date","-s","@{}.{:03}"],"cwd":"/","uid":0}}"#, now.as_secs(), now.subsec_millis());
        let mut exec = Vec::new();
        frame::write(&mut exec, ty::EXEC, body.as_bytes())?;
        conn.stream.write_all(&exec).await?;
        for _ in 0..DATE_FRAMES {
            match read_frame(&mut conn.stream, limit).await? {
                (ty::EXIT, said) if said.windows(7).any(|w| w == br#"code":0"#) => return Ok(()),
                (ty::EXIT, _) | (ty::ERROR, _) => return Err(AgentError::Bad("the guest's date did not set it")),
                _ => {}
            }
        }
        Err(AgentError::Bad("more frames than the guest's date has"))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use tokio::net::UnixListener;

    /// One frame, whole, as `hostside-proto` writes it.
    fn framed(t: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        frame::write(&mut v, t, payload).unwrap();
        v
    }

    /// A socket that answers like Firecracker and the agent: `OK`, then a `ready` frame, then
    /// whatever the test scripts, one byte at a time.
    fn fake(vsock: &Path, reply: Vec<u8>) -> tokio::task::JoinHandle<Vec<u8>> {
        let listener = UnixListener::bind(vsock).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = vec![0u8; 64];
            let mut line = Vec::new();
            loop {
                let n = s.read(&mut got).await.unwrap();
                line.extend_from_slice(&got[..n]);
                if line.ends_with(b"\n") {
                    break;
                }
            }
            for b in reply {
                if s.write_all(&[b]).await.is_err() {
                    break; // the reader closed early: the probe refused the frame's length
                }
            }
            let mut rest = Vec::new();
            loop {
                let n = s.read(&mut got).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                rest.extend_from_slice(&got[..n]);
            }
            let mut all = line;
            all.extend(rest);
            all
        })
    }

    fn ready_frame(work: &str) -> Vec<u8> {
        let payload = format!(r#"{{"v":{VERSION},"agent":"hostside-agent","work":"{work}","boot_ms":12}}"#);
        framed(ty::READY, payload.as_bytes())
    }

    /// A `ready` of a body the test writes whole.
    fn ready_of(body: &str) -> Vec<u8> {
        framed(ty::READY, body.as_bytes())
    }

    /// One probe on a socket of its own (a unix socket's file outlives its listener).
    async fn probe(dir: &Path, reply: Vec<u8>) -> (Result<Ready, AgentError>, tokio::task::JoinHandle<Vec<u8>>) {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let vsock = dir.join(format!("v{}.sock", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        let h = fake(&vsock, reply);
        let mut conn = connect(&Endpoint::own(vsock.clone()), Duration::from_secs(2)).await.unwrap();
        let r = read_ready(&mut conn.stream, Duration::from_secs(2)).await;
        drop(conn);
        (r, h)
    }

    #[tokio::test]
    async fn the_probe_reads_ready() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("v.sock");
        let mut reply = b"OK 2500\n".to_vec();
        reply.extend(ready_frame("rw"));
        let h = fake(&vsock, reply);
        let mut conn = connect(&Endpoint::own(vsock.clone()), Duration::from_secs(2)).await.unwrap();
        let ready = read_ready(&mut conn.stream, Duration::from_secs(2)).await.unwrap();
        assert_eq!(ready.work, Some("rw"));
        assert_eq!(ready.boot_ms, Some(12));
        drop(conn);
        assert_eq!(h.await.unwrap(), b"CONNECT 2500\n");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_guest_that_answers_the_clock_without_end_is_left_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let clock = async |n: usize, rest: Vec<u8>| {
            let vsock = dir.path().join(format!("v{n}.sock"));
            let h = fake(&vsock, [b"OK 2500\n".to_vec(), ready_frame("rw"), framed(ty::STDOUT, b"x").repeat(n), rest].concat());
            let since = std::time::Instant::now();
            let r = set_clock(&Endpoint::own(vsock.clone()), Duration::from_secs(20)).await;
            assert!(since.elapsed() < Duration::from_secs(10), "at once, not at the limit");
            h.abort();
            r
        };
        clock(1, framed(ty::EXIT, br#"{"code":0}"#)).await.unwrap();
        let e = clock(1000, Vec::new()).await.unwrap_err();
        assert!(matches!(e, AgentError::Bad("more frames than the guest's date has")), "{e}");
    }

    #[tokio::test]
    async fn halt_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("v.sock");
        let mut reply = b"OK 2500\n".to_vec();
        reply.extend(ready_frame("rw"));
        reply.extend(framed(ty::HALTING, br#"{"mem_peak_bytes":734003200}"#));
        let h = fake(&vsock, reply);
        let peak = halt(&Endpoint::own(vsock.clone()), Duration::from_secs(2), Duration::from_secs(2)).await.unwrap();
        assert_eq!(peak, Some(734003200));
        assert_eq!(h.await.unwrap(), [b"CONNECT 2500\n".to_vec(), framed(ty::HALT, b"{}")].concat());
    }

    #[tokio::test]
    async fn a_refused_connect_and_a_bad_frame_are_the_host_s_words() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("v.sock");
        let h = fake(&vsock, b"ERR\n".to_vec());
        let e = connect(&Endpoint::own(vsock.clone()), Duration::from_secs(2)).await.unwrap_err();
        assert!(matches!(e, AgentError::Bad(_)));
        h.await.unwrap();
        let vsock2 = dir.path().join("v2.sock");
        let h = fake(&vsock2, [b"OK 2500\n".to_vec(), framed(0x99, b"x")].concat());
        let mut conn = connect(&Endpoint::own(vsock2.clone()), Duration::from_secs(2)).await.unwrap();
        let e = read_ready(&mut conn.stream, Duration::from_secs(2)).await.unwrap_err();
        assert!(matches!(e, AgentError::Bad("a frame other than ready came first")));
        drop(conn);
        h.await.unwrap();
    }

    /// The frames the runner writes and reads, byte for byte: they are the
    /// protocol's, whoever's codec makes them.
    #[test]
    fn the_runner_s_frames_are_the_protocol_s() {
        assert_eq!(framed(ty::HALT, b"{}"), [0, 0, 0, 3, 0x25, b'{', b'}']);
        assert_eq!(framed(ty::HALTING, b"{}")[..5], [0, 0, 0, 3, 0x26]);
        assert_eq!(ready_frame("rw")[4], 0x01);
    }

    /// The probe's `ready` carries the protocol's version: a test's frame of `1` would be
    /// refused as another version's, which is the point.
    #[test]
    fn the_probe_s_ready_is_of_the_protocol_s_version() {
        assert_eq!(VERSION, 3);
        let payload = &ready_frame("rw")[5..];
        let body: ReadyBody = serde_json::from_slice(payload).unwrap();
        assert_eq!(body.v, u32::from(VERSION));
    }

    #[tokio::test]
    async fn an_empty_frame_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("v.sock");
        let h = fake(&vsock, [b"OK 2500\n".to_vec(), vec![0, 0, 0, 0, 0x01]].concat());
        let mut conn = connect(&Endpoint::own(vsock.clone()), Duration::from_secs(2)).await.unwrap();
        let e = read_ready(&mut conn.stream, Duration::from_secs(2)).await.unwrap_err();
        assert!(matches!(e, AgentError::Bad("a frame of a length the probe does not read")), "{e}");
        drop(conn);
        h.await.unwrap();
    }

    /// The runner reads no name in a `ready`: an image of the last release, whose agent
    /// still gives the old one, boots. This catches a check of the name added here.
    #[tokio::test]
    async fn a_ready_is_accepted_whatever_name_the_agent_gives() {
        for name in ["hostside-agent", "sb-agent"] {
            let dir = tempfile::tempdir().unwrap();
            let (r, h) = probe(dir.path(), [b"OK 2500\n".to_vec(), ready_of(&format!(r#"{{"v":{VERSION},"agent":"{name}","work":"rw","boot_ms":12}}"#))].concat()).await;
            assert_eq!(r.unwrap().work, Some("rw"));
            h.await.unwrap();
        }
    }

    /// An image whose agent speaks another protocol version (one older than the runner's
    /// build: a frame the host sends that the agent has never heard of) is refused by its
    /// version, at once, in words that name both: the boot ends there, not at the first
    /// frame the agent does not know.
    #[tokio::test]
    async fn a_ready_of_another_protocol_version_is_refused_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let older = VERSION - 1;
        let newer = VERSION + 1;
        let (r, h) = probe(dir.path(), [b"OK 2500\n".to_vec(), ready_of(&format!(r#"{{"v":{older},"agent":"hostside-agent","work":"rw","boot_ms":12}}"#))].concat()).await;
        assert!(matches!(&r, Err(AgentError::Version { guest, host }) if *guest == u32::from(older) && *host == u32::from(VERSION)), "{r:?}");
        let said = r.unwrap_err().to_string();
        assert!(said.contains(&format!("protocol v{older}, the runner v{VERSION}")) && said.contains("image/build.sh"), "{said}");
        h.await.unwrap();
        // A version ahead of the runner's is another version all the same.
        let (r, h) = probe(dir.path(), [b"OK 2500\n".to_vec(), ready_of(&format!(r#"{{"v":{newer},"agent":"hostside-agent","work":"rw","boot_ms":12}}"#))].concat()).await;
        assert!(matches!(r, Err(AgentError::Version { guest, host }) if guest == u32::from(newer) && host == u32::from(VERSION)), "{r:?}");
        h.await.unwrap();
    }

    /// The agent's build is kept as a word, for the journal; anything else that came in
    /// that field is dropped, as nothing of a guest's is logged but its three words.
    #[tokio::test]
    async fn the_build_is_kept_as_a_word_or_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let (r, h) = probe(dir.path(), [b"OK 2500\n".to_vec(), ready_of(&format!(r#"{{"v":{VERSION},"agent":"hostside-agent","build":"a1b2c3d+dirty","work":"rw","boot_ms":12}}"#))].concat()).await;
        assert_eq!(r.unwrap().build.as_deref(), Some("a1b2c3d+dirty"));
        h.await.unwrap();
        let (r, h) = probe(dir.path(), [b"OK 2500\n".to_vec(), ready_frame("rw")].concat()).await;
        assert_eq!(r.unwrap().build, None, "an agent built without a stamp");
        h.await.unwrap();
        let (r, h) = probe(dir.path(), [b"OK 2500\n".to_vec(), ready_of(&format!(r#"{{"v":{VERSION},"agent":"hostside-agent","build":"built on a guest's\nsecond line","work":"rw","boot_ms":12}}"#))].concat()).await;
        assert_eq!(r.unwrap().build, None, "not a word");
        h.await.unwrap();
        assert_eq!(build_word(&"a".repeat(65)), None, "too long");
        assert_eq!(build_word("A1+dirty").as_deref(), Some("A1+dirty"), "the stamp's letters");
        assert_eq!(build_word("+dirty"), None, "a word starts with a letter or a digit");
        assert_eq!(build_word(""), None);
    }

    #[tokio::test]
    async fn a_frame_too_long_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("v.sock");
        let h = fake(&vsock, [b"OK 2500\n".to_vec(), framed(ty::READY, &vec![b'x'; PROBE_FRAME_MAX])].concat());
        let mut conn = connect(&Endpoint::own(vsock.clone()), Duration::from_secs(2)).await.unwrap();
        let e = read_ready(&mut conn.stream, Duration::from_secs(2)).await.unwrap_err();
        assert!(matches!(e, AgentError::Bad(_)));
        drop(conn);
        h.await.unwrap();
    }

    /// A socket planted at the guest's `v.sock`: served by a process that is not the guest's
    /// Firecracker. The runner connects, reads the listener's credentials, and closes before a
    /// byte is written: not `CONNECT`, not a halt frame.
    #[tokio::test]
    async fn a_planted_socket_is_refused_before_a_byte_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let vsock = dir.path().join("v.sock");
        let listener = UnixListener::bind(&vsock).unwrap();
        // Two connections (the probe's and halt's), each read to its end.
        let served = tokio::spawn(async move {
            let mut got = Vec::new();
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await;
            }
            got
        });
        // The guest's process: another process than the one serving the socket.
        let mut guest = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let pidfd = Arc::new(os::Pidfd::open(guest.id()).unwrap());
        let ep = Endpoint { pid: guest.id(), pidfd: Some(pidfd.clone()), ..Endpoint::own(vsock.clone()) };
        let e = connect(&ep, Duration::from_secs(2)).await.unwrap_err();
        assert!(matches!(e, AgentError::NotTheGuest), "{e}");
        let e = halt(&ep, Duration::from_secs(2), Duration::from_secs(2)).await;
        assert!(matches!(e, Err(AgentError::NotTheGuest)), "{e:?}");
        assert_eq!(served.await.unwrap(), b"", "nothing was written to the planted socket");
        pidfd.kill().unwrap();
        guest.wait().unwrap();
        assert!(!pidfd.unreaped(), "reaped: a signal through the pidfd reaches nobody");
        assert!(pidfd.kill().is_err(), "ESRCH, never another process");
    }

    /// The same socket, reached through a symlink planted at `v.sock`: walked with the guest's
    /// filesystem credentials, then refused by its peer all the same.
    #[tokio::test]
    async fn a_symlink_at_the_vsock_reaches_nothing_of_root_s() {
        let dir = tempfile::tempdir().unwrap();
        let host_sock = dir.path().join("host.sock");
        let listener = UnixListener::bind(&host_sock).unwrap();
        let served = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await;
            got
        });
        let jail = dir.path().join("root");
        std::fs::create_dir(&jail).unwrap();
        std::os::unix::fs::symlink(&host_sock, jail.join("v.sock")).unwrap();
        let ep = Endpoint { pid: 1, ..Endpoint::own(jail.join("v.sock")) };
        let e = connect(&ep, Duration::from_secs(2)).await.unwrap_err();
        assert!(matches!(e, AgentError::NotTheGuest), "{e}");
        assert_eq!(served.await.unwrap(), b"");
        // The thread that connected gave its filesystem credentials back; this one never had others.
        assert_eq!(os::fsuid_now(), os::euid());
        // A uid this process may not take for its walk is a failure, never a walk as root.
        if !os::is_root() {
            let ep = Endpoint { uid: unsafe { libc::getuid() } + 1, ..Endpoint::own(jail.join("v.sock")) };
            let e = connect(&ep, Duration::from_secs(2)).await.unwrap_err();
            assert!(matches!(e, AgentError::Io(ref io) if io.kind() == io::ErrorKind::PermissionDenied), "{e}");
        }
    }
}
