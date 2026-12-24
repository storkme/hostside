//! The binary, end to end: spawned as the runner spawns it, with a
//! listening socket as fd 3 and the control channel on stdin and stdout.
//! The address rule has no switch, so through the binary a connection is
//! refused before it could reach anything: what is tried here is the
//! control protocol, the refusals, the counters, the exits. A granted
//! tunnel through the binary needs a real name and the network, and is
//! left to the proof (docs/runner.md, *Proving it*). The connection records
//! (HS-111) are tried here for refusals, the only attempts the binary can
//! be given here; a granted tunnel's bytes are the library's tests'
//! (`src/tests.rs`).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_hostside-proxy");
const POLICY: &str = r#"{"op":"policy","names":["example.com"],"ports":[443],"any_name":false}"#;

/// Held over every fork in this file, and by [`spawn`] from its listener's making to the drop of
/// this process's copy. A child holds all of its parent's descriptors until it execs, so one
/// forked for another test could keep a listener open after its proxy closed it, and "nothing
/// listens any more" then fails under load.
static FORK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn forking() -> std::sync::MutexGuard<'static, ()> {
    // It guards no data: a test that failed while holding it leaves nothing broken.
    FORK.lock().unwrap_or_else(|e| e.into_inner())
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hostside-proxy-bin-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The proxy as the runner has it: fd 3 the listener, stdin and stdout
/// the control channel, stderr kept.
struct Binary {
    child: Child,
    /// `None` once the runner's end of it is closed.
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

/// Spawns the binary with `fd3`: a listener at `path`, or nothing on fd 3
/// (`None`), and the arguments given.
fn spawn(path: &Path, with_fd3: bool, args: &[&str]) -> Binary {
    let forking = forking();
    let listener = with_fd3.then(|| UnixListener::bind(path).unwrap());
    let fd = listener.as_ref().map_or(-1, |l| l.as_raw_fd());
    let mut command = Command::new(BIN);
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: between fork and exec, in the child alone, `dup2` and `close`
    // are async-signal-safe; nothing else is touched.
    unsafe {
        command.pre_exec(move || {
            if fd >= 0 {
                libc::dup2(fd, 3);
                // A `dup2` onto itself (the listener may already be fd 3)
                // leaves the close-on-exec flag: clear it, as the runner must.
                libc::fcntl(3, libc::F_SETFD, 0);
            } else if libc::fcntl(3, libc::F_GETFD) >= 0 {
                libc::close(3);
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    drop(listener);
    drop(forking);
    Binary { child, stdin: Some(stdin), stdout }
}

impl Binary {
    /// A line to the proxy. One that fails to be written (the proxy is
    /// gone, as a test of its exits wants) is seen at the exit.
    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        let _ = stdin.write_all(line.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
    }

    /// The next line of stdout, within the time; `None` at its end.
    fn line(&mut self, within: Duration) -> Option<String> {
        let deadline = Instant::now() + within;
        let fd = self.stdout.get_ref().as_raw_fd();
        // A line may already sit in the reader's buffer (one `read` takes
        // many lines off the pipe): `poll` on the descriptor would not see
        // it, and under load, when the proxy writes slower than the test
        // reads, would wait for a line that is already here. Poll only when
        // the buffer is empty.
        if self.stdout.buffer().is_empty() {
            let mut poll = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as i32;
            // SAFETY: `poll` on a live descriptor with a whole `pollfd`.
            let ready = unsafe { libc::poll(&mut poll, 1, left) };
            if ready <= 0 {
                panic!("no line from the proxy within {within:?}");
            }
        }
        let mut line = String::new();
        // Whole: `read_line` waits for the newline, which `poll` saw coming.
        if self.stdout.read_line(&mut line).unwrap() == 0 {
            return None;
        }
        Some(line.trim_end().to_string())
    }

    fn json(&mut self, within: Duration) -> serde_json::Value {
        let line = self.line(within).expect("a line");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{line:?}: {e}"))
    }

    fn expect(&mut self, value: serde_json::Value) {
        let got = self.json(Duration::from_secs(10));
        assert_eq!(got, value);
    }

    /// Waits for the exit, and returns its code with stderr.
    fn finish(&mut self, within: Duration) -> (i32, String) {
        let deadline = Instant::now() + within;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                let mut err = String::new();
                self.child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
                return (status.code().unwrap_or(-1), err);
            }
            assert!(Instant::now() < deadline, "the proxy did not exit within {within:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Every stderr line is a word, or words and counts: nothing else (G-9).
fn words_only(stderr: &str) {
    for line in stderr.lines() {
        assert!(!line.trim().is_empty(), "{stderr:?}");
        for token in line.split_whitespace() {
            let token = token.replace('"', "");
            assert!(
                token.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '='),
                "{line:?} in {stderr:?}"
            );
        }
    }
}

/// A SOCKS5 `CONNECT` by name through the socket; the reply's code.
fn ask(path: &Path, name: &str, port: u16) -> u8 {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut two = [0u8; 2];
    s.read_exact(&mut two).unwrap();
    assert_eq!(two, [5, 0]);
    let mut request = vec![5, 1, 0, 3, name.len() as u8];
    request.extend_from_slice(name.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    s.write_all(&request).unwrap();
    let mut ten = [0u8; 10];
    s.read_exact(&mut ten).unwrap();
    ten[1]
}

#[test]
fn the_control_channel_and_the_refusals() {
    let dir = temp_dir("control");
    let mut proxy = spawn(&dir.join("v.sock_1080"), true, &["--own", "10.0.0.0/8"]);
    proxy.send(POLICY);
    proxy.expect(serde_json::json!({"ready": true, "connections": true}));
    proxy.send(r#"{"op":"counters"}"#);
    proxy.expect(serde_json::json!({"counters": {"tunnels_open": 0, "granted": 0, "refused": {}, "egress_bytes": 0, "ingress_bytes": 0, "names": {}}}));

    let path = dir.join("v.sock_1080");
    assert_eq!(ask(&path, "other.com", 443), 0x02, "not on the list");
    assert_eq!(ask(&path, "example.com", 80), 0x02, "the port");
    assert_eq!(ask(&path, "1.2.3.4", 443), 0x02, "a literal is not a name");
    assert_eq!(ask(&path, "example", 443), 0x02, "no dot");
    // A connection the guest closes before its reply is taken in, and counted nowhere else.
    drop(UnixStream::connect(&path).unwrap());

    // A swap: the names as the proxy takes them, acknowledged once done.
    proxy.send(r#"{"op":"policy","names":["Example.COM."],"ports":[443],"any_name":false}"#);
    proxy.expect(serde_json::json!({"ok": true}));
    assert_eq!(ask(&path, "other.com", 443), 0x02);
    // A wildcard entry, as SPEC.md's profiles write one: taken, and the
    // suffix itself and a name merely ending with its letters are not on it
    // (nothing is looked up for a refused name).
    proxy.send(r#"{"op":"policy","names":["*.example.org"],"ports":[443],"any_name":false}"#);
    proxy.expect(serde_json::json!({"ok": true}));
    assert_eq!(ask(&path, "example.org", 443), 0x02);
    assert_eq!(ask(&path, "evilexample.org", 443), 0x02);
    proxy.send(r#"{"op":"counters"}"#);
    let counters = proxy.json(Duration::from_secs(10));
    let counters = counters["counters"].clone();
    assert_eq!(counters["tunnels_open"], 8, "{counters}");
    assert_eq!(counters["granted"], 0);
    assert_eq!(counters["refused"]["not_allowed"], 4);
    assert_eq!(counters["refused"]["port"], 1);
    assert_eq!(counters["refused"]["bad_name"], 2);
    // By name, on the control channel alone: the names as normalised, each
    // with its refusals; a name that is no hostname (a literal, no dot) has none.
    let refused = |n: u64| serde_json::json!({"granted": 0, "refused": {"not_allowed": n}});
    assert_eq!(
        counters["names"],
        serde_json::json!({
            "other.com": refused(2),
            "example.com": {"granted": 0, "refused": {"port": 1}},
            "example.org": refused(1),
            "evilexample.org": refused(1),
        }),
        "{counters}"
    );

    // The shutdown: the last counters, then exit 0: the recording was never turned on, so
    // there are no `connections` pages to drain, and a runner from before HS-111, which waits
    // for the exit after the answer, gets it at once.
    proxy.send(r#"{"op":"shutdown"}"#);
    let last = proxy.json(Duration::from_secs(10));
    assert_eq!(last["counters"]["tunnels_open"], 8);
    assert_eq!(last["counters"]["names"], counters["names"], "the last counters carry the names");
    assert!(proxy.line(Duration::from_secs(5)).is_none(), "stdout's end");
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 0, "exited after its answer, stdin still open: {stderr}");
    words_only(&stderr);
    assert!(!stderr.contains("example") && !stderr.contains("other.com"), "never a name on stderr (G-9): {stderr}");
    assert!(stderr.contains("ready\n") && stderr.contains("refused word=\"not_allowed\"\n") && stderr.ends_with("shutdown\n"), "{stderr}");
    assert!(stderr.contains("own config=1 interfaces="), "{stderr}");
    // Started with no `--tls-name-check`: the mode it took is the shipped default (HS-226).
    assert!(stderr.contains("tls_name_check=\"enforce\""), "absent is enforce: {stderr}");
    assert!(stderr.contains("policy generation=1 names=1 any_name=false closed=0\n"), "{stderr}");
    assert!(path.exists(), "fd 3 was the runner's: the binary removed nothing");
    assert!(UnixStream::connect(&path).is_err(), "and nothing listens on it any more");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stdins_end_is_a_shutdown() {
    let dir = temp_dir("eof");
    let mut proxy = spawn(&dir.join("v.sock_1080"), true, &[]);
    proxy.send(POLICY);
    proxy.expect(serde_json::json!({"ready": true, "connections": true}));
    proxy.stdin = None;
    assert!(proxy.line(Duration::from_secs(5)).is_none(), "nothing more on stdout");
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 0, "{stderr}");
    words_only(&stderr);
    assert!(stderr.ends_with("shutdown\n"), "{stderr}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_line_that_does_not_parse_ends_the_proxy() {
    let dir = temp_dir("bad-line");
    // Not a policy first. (What the proxy logged before the line is words
    // and counts, as always.)
    let mut proxy = spawn(&dir.join("a.sock"), true, &[]);
    proxy.send(r#"{"op":"counters"}"#);
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.ends_with("bad_line\n"), "{stderr}");
    words_only(&stderr);

    // Not JSON.
    let mut proxy = spawn(&dir.join("b.sock"), true, &[]);
    proxy.send("ready?");
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 2, "{stderr}");

    // A policy missing a field, or with a name that is not a hostname.
    let mut proxy = spawn(&dir.join("c.sock"), true, &[]);
    proxy.send(r#"{"op":"policy","names":["example.com"],"ports":[443]}"#);
    let (code, _) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 2);
    let mut proxy = spawn(&dir.join("d.sock"), true, &[]);
    proxy.send(r#"{"op":"policy","names":["no dot"],"ports":[443],"any_name":false}"#);
    let (code, _) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 2);
    let mut proxy = spawn(&dir.join("e.sock"), true, &[]);
    proxy.send(r#"{"names":["example.com"],"ports":[443],"any_name":false}"#);
    proxy.expect(serde_json::json!({"ready": true, "connections": true}));
    proxy.send(r#"{"op":"policy","names":["example.com"],"ports":[443],"any_name":false,"extra":1}"#);
    let (code, _) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 2, "a field the proxy does not know");

    // A star that is not a `*.suffix` entry: exit 2.
    let mut proxy = spawn(&dir.join("h.sock"), true, &[]);
    proxy.send(r#"{"names":["example.com"],"ports":[443],"any_name":false}"#);
    proxy.expect(serde_json::json!({"ready": true, "connections": true}));
    proxy.send(r#"{"op":"policy","names":["*"],"ports":[443],"any_name":false}"#);
    assert_eq!(proxy.finish(Duration::from_secs(5)).0, 2);
    let mut proxy = spawn(&dir.join("i.sock"), true, &[]);
    proxy.send(r#"{"op":"policy","names":["a*b.com"],"ports":[443],"any_name":false}"#);
    assert_eq!(proxy.finish(Duration::from_secs(5)).0, 2);

    // An unknown operation, and a line over the cap, once serving.
    let mut proxy = spawn(&dir.join("f.sock"), true, &[]);
    proxy.send(r#"{"names":["example.com"],"ports":[443],"any_name":false}"#);
    proxy.expect(serde_json::json!({"ready": true, "connections": true}));
    proxy.send(r#"{"op":"explode"}"#);
    assert_eq!(proxy.finish(Duration::from_secs(5)).0, 2);
    let mut proxy = spawn(&dir.join("g.sock"), true, &[]);
    proxy.send(POLICY);
    proxy.expect(serde_json::json!({"ready": true, "connections": true}));
    let long = format!(r#"{{"op":"policy","names":["{}"],"ports":[443],"any_name":false}}"#, "a".repeat(300 * 1024));
    proxy.send(&long);
    assert_eq!(proxy.finish(Duration::from_secs(5)).0, 2);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn what_keeps_it_from_starting() {
    let dir = temp_dir("start");
    // No fd 3.
    let mut proxy = spawn(&dir.join("a.sock"), false, &[]);
    proxy.send(POLICY);
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.ends_with("fd3\n"), "{stderr}");
    words_only(&stderr);
    // An argument that is not `--own`, a prefix that does not parse.
    let mut proxy = spawn(&dir.join("b.sock"), true, &["--own"]);
    proxy.send(POLICY);
    assert_eq!(proxy.finish(Duration::from_secs(5)).0, 1);
    let mut proxy = spawn(&dir.join("c.sock"), true, &["--own", "10.0.0.1/8"]);
    proxy.send(POLICY);
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stderr, "bad_own\n");
    let mut proxy = spawn(&dir.join("d.sock"), true, &["--verbose"]);
    proxy.send(POLICY);
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stderr, "bad_arg\n");
    // The name check's mode: three words, once; a word that is not one, or a second, is refused.
    for (n, args) in [&["--tls-name-check", "Enforce"][..], &["--tls-name-check"], &["--tls-name-check", "log", "--tls-name-check", "off"]].into_iter().enumerate() {
        let mut proxy = spawn(&dir.join(format!("m{n}.sock")), true, args);
        proxy.send(POLICY);
        let (code, stderr) = proxy.finish(Duration::from_secs(5));
        assert_eq!(code, 1, "{args:?}: {stderr}");
        assert!(stderr == "bad_tls_name_check\n" || stderr == "bad_arg\n", "{args:?}: {stderr}");
    }
    for (n, mode) in ["off", "log", "enforce"].into_iter().enumerate() {
        let mut proxy = spawn(&dir.join(format!("ok{n}.sock")), true, &["--tls-name-check", mode, "--own", "10.0.0.0/8"]);
        proxy.send(POLICY);
        proxy.expect(serde_json::json!({"ready": true, "connections": true}));
        proxy.send(r#"{"op":"shutdown"}"#);
        proxy.json(Duration::from_secs(5));
        assert_eq!(proxy.finish(Duration::from_secs(5)).0, 0, "{mode}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn fd3_must_be_a_listening_unix_socket() {
    let dir = temp_dir("fd3");
    // A connected socket, not a listening one.
    let listener = UnixListener::bind(dir.join("l.sock")).unwrap();
    let client = UnixStream::connect(dir.join("l.sock")).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    let fd = accepted.as_raw_fd();
    let mut command = Command::new(BIN);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // SAFETY: `dup2` in the child between fork and exec.
    unsafe {
        command.pre_exec(move || {
            libc::dup2(fd, 3);
            Ok(())
        });
    }
    let forking = forking();
    let mut child = command.spawn().unwrap();
    drop(forking);
    let mut stdin = child.stdin.take().unwrap();
    // The proxy may be gone already: the write's failure is nothing here.
    let _ = stdin.write_all(format!("{POLICY}\n").as_bytes());
    drop(stdin);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
            assert_eq!(status.code(), Some(1), "{err}");
            assert!(err.ends_with("fd3\n"), "{err}");
            words_only(&err);
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    drop((listener, client, accepted));
    let _ = std::fs::remove_dir_all(dir);
}

/// A runner that stops reading stdout does not stop the serving: the
/// control channel's writes wait in the runtime (tokio's stdout), never on
/// the runtime's one thread, so connections are still refused while the
/// replies sit in the pipe. Then the drain, the shutdown, exit 0.
#[test]
fn a_runner_not_reading_stdout_stops_no_tunnel() {
    let dir = temp_dir("full-stdout");
    let mut proxy = spawn(&dir.join("v.sock_1080"), true, &[]);
    proxy.send(POLICY);
    proxy.expect(serde_json::json!({ "ready": true, "connections": true }));
    // More replies than the stdout pipe holds (64 KiB, at about 90 bytes a
    // reply): the proxy's loop ends up inside its write, and stops reading
    // stdin — which holds what the test wrote (some 18 KiB of `counters`).
    for _ in 0..1200 {
        proxy.send(r#"{"op":"counters"}"#);
    }
    // The serving goes on while the control channel waits.
    let path = dir.join("v.sock_1080");
    let t0 = Instant::now();
    assert_eq!(ask(&path, "other.com", 443), 0x02, "served with stdout full");
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    assert_eq!(ask(&path, "1.2.3.4", 443), 0x02, "and again");
    // The drain: every queued reply comes as it is read.
    for _ in 0..1200 {
        let line = proxy.line(Duration::from_secs(10)).expect("a reply");
        assert!(line.starts_with(r#"{"counters""#), "{line}");
    }
    // Then the usual end: exit 0 after the shutdown's answer, stdin or not.
    proxy.send(r#"{"op":"shutdown"}"#);
    let last = proxy.json(Duration::from_secs(10));
    assert_eq!(last["counters"]["tunnels_open"], 2);
    assert!(proxy.line(Duration::from_secs(5)).is_none(), "stdout's end");
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 0, "{stderr}");
    words_only(&stderr);
    let _ = std::fs::remove_dir_all(dir);
}

/// `shutdown` with the recording never turned on: the proxy exits 0 right after its last
/// counters, with its stdin still open (a runner from before HS-111 waits for that exit and
/// kills a proxy that lingers), and answers no `connections` question after it.
#[test]
fn a_proxy_never_told_to_record_exits_after_its_shutdown_answer() {
    let dir = temp_dir("shutdown-exit");
    let mut proxy = spawn(&dir.join("v.sock_1080"), true, &[]);
    proxy.send(POLICY);
    proxy.expect(serde_json::json!({ "ready": true, "connections": true }));
    let path = dir.join("v.sock_1080");
    assert_eq!(ask(&path, "other.com", 443), 0x02);
    proxy.send(r#"{"op":"shutdown"}"#);
    let last = proxy.json(Duration::from_secs(5));
    assert_eq!(last["counters"]["tunnels_open"], 1);
    // Still holding stdin: the exit is the proxy's own doing, not stdin's end.
    assert!(proxy.stdin.is_some());
    assert!(proxy.line(Duration::from_secs(5)).is_none(), "nothing more on stdout: no page is owed");
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 0, "{stderr}");
    words_only(&stderr);
    assert!(stderr.ends_with("shutdown\n") && !stderr.contains("recording\n"), "{stderr}");
    let _ = std::fs::remove_dir_all(dir);
}

/// `{"ready": true, "connections": true}`: the proxy of HS-111 says it keeps connection
/// records. The recording is on only once the runner's policy line after `ready` says so;
/// until then a `connections` question is answered with nothing, and the attempts made are
/// not kept. Then every attempt has a record with its outcome and, as far as the handshake
/// got, its name and port; `shutdown` answers the last counters and finalizes every record,
/// and the pages that follow drain them, with the total, until stdin's end.
#[test]
fn connection_records_are_kept_once_the_policy_line_says_so_and_drain_after_the_shutdown() {
    let dir = temp_dir("records");
    let mut proxy = spawn(&dir.join("v.sock_1080"), true, &[]);
    proxy.send(POLICY);
    proxy.expect(serde_json::json!({"ready": true, "connections": true}));
    let path = dir.join("v.sock_1080");
    // Before the runner's line: an attempt is served and counted, and no record is kept.
    assert_eq!(ask(&path, "other.com", 443), 0x02);
    proxy.send(r#"{"op":"connections"}"#);
    proxy.expect(serde_json::json!({"connections": [], "more": false}));
    // The runner turns the recording on: the same policy, with the field, acknowledged.
    proxy.send(r#"{"op":"policy","names":["example.com"],"ports":[443],"any_name":false,"connections":true}"#);
    proxy.expect(serde_json::json!({"ok": true}));
    // A line without the field leaves the recording on.
    proxy.send(r#"{"op":"policy","names":["example.com"],"ports":[443],"any_name":false}"#);
    proxy.expect(serde_json::json!({"ok": true}));
    assert_eq!(ask(&path, "other.com", 443), 0x02, "not on the list: its name and port");
    assert_eq!(ask(&path, "example.com", 80), 0x02, "the port: its name and port");
    assert_eq!(ask(&path, "1.2.3.4", 443), 0x02, "a literal is not a name: no name, its port");
    assert_eq!(ask(&path, "example", 443), 0x02, "no dot: no name, its port");
    assert_eq!(ask(&path, "example.com", 0), 0x02, "a port of zero is kept as asked");
    drop(UnixStream::connect(&path).unwrap());
    // Each attempt ends in its own task, and a connection dropped before that task has seen
    // it go is open yet: a page answers it with no outcome, and a later page its final
    // version, under the same `seq` (the runner's polls see the same). So the pages are taken
    // until all six records have ended, and the last version of each is the one looked at.
    let mut by_seq = std::collections::BTreeMap::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while by_seq.len() < 6 || by_seq.values().any(|r: &serde_json::Value| r["outcome"].is_null()) {
        assert!(Instant::now() < deadline, "not all six attempts ended: {by_seq:?}");
        proxy.send(r#"{"op":"connections"}"#);
        let page = proxy.json(Duration::from_secs(10));
        assert_eq!(page["more"], false, "{page}");
        assert!(page.get("total").is_none(), "not final: no total");
        assert!(page.get("dropped").is_none());
        for row in page["connections"].as_array().unwrap() {
            if let Some(earlier) = by_seq.insert(row["seq"].as_u64().unwrap(), row.clone()) {
                assert!(earlier["outcome"].is_null(), "only an open record is answered again: {earlier} then {row}");
            }
        }
    }
    let rows: Vec<_> = by_seq.into_values().collect();
    assert_eq!(rows.len(), 6, "{rows:?}");
    let row = |i: usize| rows[i].clone();
    assert_eq!(row(0)["seq"], 1);
    assert_eq!(row(0)["host"], "other.com");
    assert_eq!(row(0)["port"], 443);
    assert_eq!(row(0)["outcome"], "not_allowed");
    assert_eq!(row(0)["egress_bytes"], 0);
    assert_eq!(row(0)["ingress_bytes"], 0);
    let duration_ms = row(0)["duration_ms"].as_u64().unwrap();
    assert!(duration_ms < 10_000, "{duration_ms} ms: a refusal ends at its reply (under load, not in the same millisecond)");
    assert!(row(0)["at_ms"].as_u64().unwrap() > 1_700_000_000_000, "Unix milliseconds");
    assert_eq!(row(1)["host"], "example.com");
    assert_eq!(row(1)["port"], 80);
    assert_eq!(row(1)["outcome"], "port");
    assert_eq!(row(2)["host"], serde_json::Value::Null, "never an address or a raw name");
    assert_eq!(row(2)["port"], 443);
    assert_eq!(row(2)["outcome"], "bad_name");
    assert_eq!(row(3)["host"], serde_json::Value::Null);
    assert_eq!(row(3)["outcome"], "bad_name");
    assert_eq!(row(4)["port"], 0);
    assert_eq!(row(5)["host"], serde_json::Value::Null);
    assert_eq!(row(5)["port"], serde_json::Value::Null);
    assert_eq!(row(5)["outcome"], "closed", "the guest left before its reply");
    assert_eq!(row(5)["seq"], 6);
    // A page drains: the same question again, nothing new.
    proxy.send(r#"{"op":"connections"}"#);
    proxy.expect(serde_json::json!({"connections": [], "more": false}));
    // The shutdown: the last counters, then the records' last page, with the total (none
    // omitted, so its count is 0), as often as asked, until stdin's end: then exit 0.
    proxy.send(r#"{"op":"shutdown"}"#);
    let last = proxy.json(Duration::from_secs(10));
    assert_eq!(last["counters"]["tunnels_open"], 7);
    assert_eq!(last["counters"]["refused"]["not_allowed"], 2);
    assert_eq!(last["counters"]["refused"]["port"], 2);
    assert!(UnixStream::connect(&path).is_err(), "nothing listens any more");
    for _ in 0..3 {
        proxy.send(r#"{"op":"connections"}"#);
        let page = proxy.json(Duration::from_secs(10));
        assert_eq!(page, serde_json::json!({"connections": [], "more": false, "total": {"count": 0, "at_ms": null, "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}}), "drained already: the total alone");
    }
    // Nothing of the records is on stderr: words and counts, as ever.
    proxy.stdin = None;
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 0, "{stderr}");
    words_only(&stderr);
    assert!(stderr.contains("recording\n") && stderr.ends_with("shutdown\n"), "{stderr}");
    assert!(!stderr.contains("other.com") && !stderr.contains("example.com"), "never a name on stderr (G-9): {stderr}");
    let _ = std::fs::remove_dir_all(dir);
}

/// A `connections` field in the *first* policy line (before `ready`) is not taken: the runner
/// sends it only in the line after `ready` (docs/runner.md), so a first line that claims it is
/// not one the runner sends, and ends the proxy as any other bad line.
#[test]
fn the_first_policy_line_carries_no_connections_field() {
    let dir = temp_dir("first-line");
    let mut proxy = spawn(&dir.join("v.sock_1080"), true, &[]);
    proxy.send(r#"{"op":"policy","names":["example.com"],"ports":[443],"any_name":false,"connections":true}"#);
    let (code, stderr) = proxy.finish(Duration::from_secs(5));
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.ends_with("bad_line\n"), "{stderr}");
    let _ = std::fs::remove_dir_all(dir);
}
