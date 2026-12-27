//! `hostside shell`: an interactive terminal in a sandbox, over the API as it
//! is (no change to the broker or the guest agent):
//!
//! 1. A small static helper (`/usr/local/bin/hostside-pty`, in the sandbox
//!    image) is started as a detached command. It listens on a socket inside a
//!    fresh private `0700` directory `/work/.hostside-XXXXXX`, prints
//!    `hostside-helper ready <PATH>` (read here from the command's log), takes
//!    exactly one connection, removes the socket and private directory, and
//!    starts the shell on a new pseudo-terminal.
//! 2. That socket is opened as a `/stream`, and both ends speak frames: bytes,
//!    a window size, and at the end the shell's exit status.
//! 3. The local terminal is in raw mode meanwhile, so Ctrl-C and the like go
//!    to the sandbox. `~.` first on a line disconnects.
//!
//! The helper lives in the guest image rather than being uploaded: an upload
//! taints the sandbox (`uploads_taint`) and is refused on an allow-all profile,
//! and a shell should do neither.

use crate::api::{pct, sb, Client, Error};
use crate::args::Run;
use crate::ndjson::{Line, Splitter, EXIT_FAILED, EXIT_NOT_STARTED};
use crate::term::{self, Escape, Frames};
use http_body_util::BodyExt;
use hyper::Method;
use serde_json::{json, Map, Value};
use std::io::Read;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

pub const HELPER_BIN: &str = "/usr/local/bin/hostside-pty";
/// How long the helper waits for its one connection, and this client for its ready line.
const WAIT_SECS: u64 = 60;

fn nonce() -> String {
    let mut b = [0u8; 12];
    if std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).is_err() {
        let t = crate::units::now_ms() as u64 ^ ((std::process::id() as u64) << 32);
        b[..8].copy_from_slice(&t.to_be_bytes());
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Run before each prompt, from the environment (so a nested shell has it too,
/// and a login file's own `PROMPT_COMMAND` or `PS1` wins over it). Only the
/// image's stock prompts are recognized (a user's, root's, with or without
/// the terminal title); a changed one no longer matches, so it runs again for
/// nothing. Neither the workspace nor the guest hostname carries an identity.
fn prompt_command(name: &str) -> String {
    // The replacement is Bash source. Accept only a broker identifier.
    assert!(crate::args::is_sandbox_name(name));
    r#"__hostside_ps1=${PS1-}
case "${__hostside_ps1#'\[\e]0;\u@\h: \w\a\]'}" in
  '${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '|\
  '${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '|\
  '${debian_chroot:+($debian_chroot)}\h:\w\$ ')
    PS1=${__hostside_ps1//\\h/@NAME@} ;;
esac
unset __hostside_ps1"#.replace("@NAME@", name)
}

/// The helper's command: its socket, the terminal's size, the shell.
pub fn helper_body(o: &Run, sock: &str, rows: u16, cols: u16, term_name: &str) -> Value {
    let mut args: Vec<String> = vec![
        "--sock".into(),
        sock.into(),
        "--rows".into(),
        rows.to_string(),
        "--cols".into(),
        cols.to_string(),
        "--wait".into(),
        WAIT_SECS.to_string(),
        "--".into(),
    ];
    args.extend(o.argv.iter().cloned());
    let mut env = Map::new();
    env.insert("TERM".into(), json!(term_name));
    if o.argv.is_empty() && crate::args::is_sandbox_name(&o.name)
        && !o.env.iter().any(|(k, _)| k == "PS1" || k == "PROMPT_COMMAND")
    {
        env.insert("PROMPT_COMMAND".into(), json!(prompt_command(&o.name)));
    }
    for (k, v) in &o.env {
        env.insert(k.clone(), json!(v));
    }
    let mut body = json!({"command": HELPER_BIN, "args": args, "detach": true, "env": env});
    if o.sudo {
        body["sudo"] = json!(true);
    }
    if let Some(cwd) = &o.cwd {
        body["cwd"] = json!(cwd);
    }
    if let Some(t) = o.timeout_ms {
        body["timeout_ms"] = json!(t);
    }
    body
}

/// Whether a helper that exited before printing its ready line failed because
/// `/usr/local/bin/hostside-pty` is not present in the sandbox image.
fn is_missing_helper(code: Option<i64>, said: &str) -> bool {
    if code != Some(EXIT_NOT_STARTED as i64) {
        return false;
    }
    let t = said.trim();
    t.is_empty()
        || t.ends_with(&format!(": {}", libc::ENOENT))
        || t.contains("No such file or directory")
        || t.contains("not found")
}

enum ReadyFail {
    Missing,
    Err(Error),
}

/// Reads the helper's log until its ready line (`hostside-helper ready <PATH>`),
/// returning the socket path; or its output, if it ended first.
async fn wait_ready(c: &Client, name: &str, id: &str) -> Result<String, ReadyFail> {
    let resp = c
        .open(Method::GET, &sb(name, &format!("/commands/{}/logs", pct(id, false))), None)
        .await
        .map_err(ReadyFail::Err)?;
    let mut body = resp.into_body();
    let mut split = Splitter::default();
    let mut said = String::new();
    let mut stdout_buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(WAIT_SECS);
    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => return Err(ReadyFail::Err(Error::other(format!("the helper did not say it was ready within {WAIT_SECS} s")))),
            Ok(None) => return Err(ReadyFail::Err(Error::other(format!("the helper's log ended before it was ready: {}", hostside_frame::escape_terminal(said.trim()))))),
            Ok(Some(Err(e))) => return Err(ReadyFail::Err(Error::other(format!("the helper's log broke off: {e}")))),
            Ok(Some(Ok(f))) => f,
        };
        let Ok(data) = frame.into_data() else { continue };
        for raw in split.push(&data) {
            match crate::ndjson::parse(&raw) {
                Line::Out { stderr: false, data } => {
                    said.push_str(&data);
                    stdout_buf.push_str(&data);
                    while let Some(nl) = stdout_buf.find('\n') {
                        let line = stdout_buf[..nl].to_string();
                        stdout_buf.drain(..=nl);
                        if let Some(path) = term::parse_ready(&line) {
                            return Ok(path.to_string());
                        }
                    }
                }
                Line::Out { stderr: true, data } => said.push_str(&data),
                Line::Exit { code, .. } => {
                    if is_missing_helper(code, &said) {
                        return Err(ReadyFail::Missing);
                    }
                    let code = code.map(|c| c.to_string()).unwrap_or_else(|| "none".into());
                    return Err(ReadyFail::Err(Error::other(format!("the helper ended (exit code {code}): {}", hostside_frame::escape_terminal(said.trim())))));
                }
                Line::Error { code, message } => return Err(ReadyFail::Err(Error::other(format!("the helper's log: {}: {}", hostside_frame::escape_terminal(&code), hostside_frame::escape_terminal(&message))))),
                // A console's lines are no command's: passed over, as an unknown line is.
                Line::Console { .. } | Line::Cut { .. } | Line::Running | Line::Other => {}
            }
        }
    }
}

/// What the stdin thread tells the session.
enum Input {
    Disconnect,
    /// The terminal's input ended (a hang-up of the local terminal).
    Gone,
}

/// Reads stdin on a thread of its own (a blocking read that the end of the
/// process cuts short), applies the escape, and sends frames to the writer.
fn stdin_thread(frames: mpsc::Sender<Vec<u8>>, ctl: mpsc::Sender<Input>, tty: bool) {
    std::thread::spawn(move || {
        let mut esc = Escape::default();
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if n <= 0 {
                if tty {
                    let _ = ctl.blocking_send(Input::Gone);
                } else {
                    // A pipe's end: the shell is told as a terminal tells it, with ^D.
                    let _ = frames.blocking_send(term::frame(term::DATA, b"\x04"));
                }
                return;
            }
            let (out, disconnect) = if tty { esc.feed(&buf[..n as usize]) } else { (buf[..n as usize].to_vec(), false) };
            if !out.is_empty() && frames.blocking_send(term::frame(term::DATA, &out)).is_err() {
                return;
            }
            if disconnect {
                let _ = ctl.blocking_send(Input::Disconnect);
                return;
            }
        }
    });
}

/// The far side ended it and gave no status: a guest that went away, its deadline's end included.
const CLOSED: &str = "the stream closed";

/// How the session ended.
enum End {
    Exit(i32),
    Disconnected,
    Signalled(i32),
    /// The stream ended with no exit status: why.
    Broke(String),
}

pub async fn run(c: &Client, o: &Run) -> i32 {
    match session(c, o).await {
        Ok(code) => code,
        Err(e) => {
            term::restore();
            eprintln!("hostside: {e}");
            EXIT_FAILED
        }
    }
}

async fn session(c: &Client, o: &Run) -> Result<i32, Error> {
    let tty = term::is_tty(0);
    let (rows, cols) = term::size(0).or_else(|| term::size(1)).unwrap_or((24, 80));
    let term_name = std::env::var("TERM").ok().filter(|t| !t.is_empty() && t != "dumb").unwrap_or_else(|| "xterm-256color".into());
    let sock = format!("/work/{}.sock", nonce());

    // The stop signals are this session's from before the helper starts: one that comes while
    // it is set up stops the helper too, rather than leave it waiting for a client.
    use tokio::signal::unix::{signal, SignalKind};
    let sig = |k| signal(k).map_err(|e| Error::other(format!("signals: {e}")));
    let mut winch = sig(SignalKind::window_change())?;
    let mut term_sig = sig(SignalKind::terminate())?;
    let mut hup = sig(SignalKind::hangup())?;
    let mut int = sig(SignalKind::interrupt())?;
    let mut quit = sig(SignalKind::quit())?;

    let (started, _) = c.json(Method::POST, &sb(&o.name, "/commands"), Some(&helper_body(o, &sock, rows, cols, &term_name))).await?;
    let id = started.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    if id.is_empty() {
        return Err(Error::other("the broker did not name the helper's command"));
    }
    // Until the stream is open, every way out stops the helper (once it is open, the helper
    // sees the stream end and hangs the shell up itself).
    enum SetupFail {
        Missing,
        Err(Error),
        Signal(i32),
    }
    let setup = async {
        let ready_sock = wait_ready(c, &o.name, &id).await.map_err(|f| match f {
            ReadyFail::Missing => SetupFail::Missing,
            ReadyFail::Err(e) => SetupFail::Err(e),
        })?;
        c.stream(&o.name, &format!("unix={}", pct(&ready_sock, true))).await.map_err(SetupFail::Err)
    };
    let opened = tokio::select! {
        r = setup => r,
        _ = term_sig.recv() => Err(SetupFail::Signal(libc::SIGTERM)),
        _ = hup.recv() => Err(SetupFail::Signal(libc::SIGHUP)),
        _ = int.recv() => Err(SetupFail::Signal(libc::SIGINT)),
        _ = quit.recv() => Err(SetupFail::Signal(libc::SIGQUIT)),
    };
    let (stream, ahead) = match opened {
        Ok(s) => s,
        Err(SetupFail::Missing) => {
            eprintln!("hostside: this sandbox's image has no {HELPER_BIN}: build the image again (image/build.sh)");
            return Ok(EXIT_NOT_STARTED);
        }
        Err(why) => {
            let _ = c.call(Method::POST, &sb(&o.name, &format!("/commands/{}/kill", pct(&id, false))), Some(&json!({"signal": 15}))).await;
            return match why {
                SetupFail::Err(e) => Err(e),
                SetupFail::Signal(n) => {
                    eprintln!("hostside: ended by signal {n} before the session opened; the helper was stopped");
                    Ok(128 + n)
                }
                SetupFail::Missing => unreachable!(),
            };
        }
    };
    let (mut rd, mut wr) = tokio::io::split(stream);

    // The writer: frames in order, on a task of its own, so a guest that stops
    // reading never stops this side from reading what the guest says.
    let (ftx, mut frx) = mpsc::channel::<Vec<u8>>(64);
    let writer = tokio::spawn(async move {
        while let Some(f) = frx.recv().await {
            if wr.write_all(&f).await.is_err() || wr.flush().await.is_err() {
                return;
            }
        }
        let _ = wr.shutdown().await;
    });
    // The size now, not at the start: a resize while the session was set up counts.
    let (r, cl) = term::size(0).or_else(|| term::size(1)).unwrap_or((rows, cols));
    let _ = ftx.send(term::winch(r, cl)).await;

    let raw = if tty { Some(term::Raw::enter(0).map_err(|e| Error::other(format!("the terminal's raw mode: {e}")))?) } else { None };
    let (ctx, mut crx) = mpsc::channel::<Input>(2);
    stdin_thread(ftx.clone(), ctx, tty);

    let mut out = tokio::io::stdout();
    let mut frames = Frames::default();
    let mut status: Option<i32> = None;
    let mut pending = ahead.to_vec();
    let mut buf = vec![0u8; 64 * 1024];
    let end = 'session: loop {
        if !pending.is_empty() {
            let got = match frames.push(&pending) {
                Ok(g) => g,
                Err(e) => break 'session End::Broke(e),
            };
            pending.clear();
            for (kind, payload) in got {
                match kind {
                    term::DATA => {
                        if out.write_all(&payload).await.is_err() {
                            break 'session End::Broke("stdout is closed".into());
                        }
                    }
                    term::EXIT => status = term::exit_status(&payload),
                    _ => {}
                }
            }
            let _ = out.flush().await;
        }
        tokio::select! {
            n = rd.read(&mut buf) => match n {
                Ok(0) => break match status {
                    Some(s) => End::Exit(s),
                    None => End::Broke(CLOSED.into()),
                },
                Ok(n) => pending.extend_from_slice(&buf[..n]),
                Err(e) => break End::Broke(format!("the stream broke: {e}")),
            },
            Some(i) = crx.recv() => match i {
                Input::Disconnect => break End::Disconnected,
                Input::Gone => break End::Signalled(libc::SIGHUP),
            },
            _ = winch.recv() => {
                if let Some((r, c)) = term::size(0).or_else(|| term::size(1)) {
                    let _ = ftx.try_send(term::winch(r, c));
                }
            }
            _ = term_sig.recv() => break End::Signalled(libc::SIGTERM),
            _ = hup.recv() => break End::Signalled(libc::SIGHUP),
            _ = int.recv() => break End::Signalled(libc::SIGINT),
            _ = quit.recv() => break End::Signalled(libc::SIGQUIT),
        }
    };
    drop(raw);
    term::restore();
    writer.abort();
    let _ = out.flush().await;
    Ok(match end {
        End::Exit(s) => s.clamp(0, 255),
        End::Disconnected => {
            eprintln!("\r\nhostside: disconnected from {} (~.); the shell there was hung up", o.name);
            EXIT_FAILED
        }
        End::Signalled(n) => {
            eprintln!("\r\nhostside: ended by signal {n}; the shell in {} was hung up", o.name);
            128 + n
        }
        End::Broke(why) => {
            eprintln!(
                "\r\nhostside: the session ended without the shell's exit status ({why}); the helper's log: hostside logs {} {id}",
                o.name
            );
            // Not after a lost link: the look would only log in again.
            if why == CLOSED {
                let ran_out = tokio::select! {
                    w = c.time_ran_out(&o.name) => w,
                    _ = int.recv() => None,
                    _ = term_sig.recv() => None,
                    _ = hup.recv() => None,
                    _ = quit.recv() => None,
                };
                if let Some(w) = ran_out {
                    eprintln!("  {w}");
                }
            }
            EXIT_FAILED
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn login_prompt_uses_this_shells_target_only() {
        let mut o = Run::default();
        for name in ["my-project-1", "copy", "imported-2", "sw-dev-1"] {
            o.name = name.into();
            let b = helper_body(&o, "/work/x.sock", 40, 120, "xterm");
            let hook = b["env"]["PROMPT_COMMAND"].as_str().unwrap();
            for ps1 in [
                r"${debian_chroot:+($debian_chroot)}\u@\h:\w\$ ",
                r"\[\e]0;\u@\h: \w\a\]${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ ",
                r"${debian_chroot:+($debian_chroot)}\h:\w\$ ",
                r"custom \u@\h:\w\$ ",
            ] {
                // Run twice, the second time as a nested shell that set the stock prompt again.
                let output = std::process::Command::new("bash")
                    .args(["--noprofile", "--norc", "-c",
                        r#"PS1=$1; HOSTNAME=sandbox; eval "$PROMPT_COMMAND"; eval "$PROMPT_COMMAND"; PS1=$1; eval "$PROMPT_COMMAND"; printf '%s|%s|%s' "$PS1" "$HOSTNAME" "$PROMPT_COMMAND""#, "bash", ps1])
                    .env("PROMPT_COMMAND", hook).output().unwrap();
                let want = if ps1.starts_with("custom") { ps1.into() } else { ps1.replace(r"\h", name) };
                let out = String::from_utf8(output.stdout).unwrap();
                let mut fields = out.splitn(3, '|');
                assert_eq!(fields.next(), Some(want.as_str()));
                assert_eq!(fields.next(), Some("sandbox"), "the hostname is not touched");
                assert_eq!(fields.next(), Some(hook), "the hook stays for a nested shell");
                assert!(output.stderr.is_empty(), "{}", String::from_utf8_lossy(&output.stderr));
            }
        }
        o.env.push(("PS1".into(), "mine".into()));
        assert!(helper_body(&o, "/work/x.sock", 40, 120, "xterm")["env"].get("PROMPT_COMMAND").is_none());
    }

    use super::*;

    #[test]
    fn the_helpers_command() {
        let o = Run {
            name: "sw-a-1".into(),
            env: vec![("A".into(), "1".into())],
            sudo: true,
            argv: vec!["top".into(), "-d".into(), "1".into()],
            ..Default::default()
        };
        let b = helper_body(&o, "/work/x.sock", 40, 120, "xterm");
        assert_eq!(b["command"], HELPER_BIN);
        assert_eq!(b["detach"], true);
        assert_eq!(b["sudo"], true);
        assert_eq!(b["env"], json!({"TERM": "xterm", "A": "1"}));
        let args: Vec<&str> = b["args"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(args, ["--sock", "/work/x.sock", "--rows", "40", "--cols", "120", "--wait", "60", "--", "top", "-d", "1"]);
        assert!(b.get("cwd").is_none() && b.get("timeout_ms").is_none());
    }

    #[test]
    fn missing_helper_detection() {
        assert!(is_missing_helper(Some(127), "hostside-agent: exec /usr/local/bin/hostside-pty: 2\n"));
        assert!(is_missing_helper(Some(127), "sh: /usr/local/bin/hostside-pty: not found\n"));
        assert!(is_missing_helper(Some(127), "/usr/local/bin/hostside-pty: No such file or directory"));
        assert!(is_missing_helper(Some(127), ""));
        assert!(!is_missing_helper(Some(127), "hostside-agent: exec /usr/local/bin/hostside-pty: 13\n"));
        assert!(!is_missing_helper(Some(1), "hostside-helper: bind: permission denied"));
        assert!(!is_missing_helper(None, ""));
    }

    #[test]
    fn nonces_differ() {
        let (a, b) = (nonce(), nonce());
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
        assert!("/work/.hostside-XXXXXX/".len() + a.len() + ".sock".len() <= 107, "a socket path fits sun_path");
    }

    /// The helper's log is the guest's to write (it is a command's output), so what it says
    /// can hold anything. A helper that says hostile bytes and ends without a ready line is
    /// reported with what it said, through `escape_terminal`, at every rendering `wait_ready`
    /// makes: the log's end before a ready line, an exit line, and an `error` line. No raw
    /// C0, C1 or bidi byte reaches any of the three errors; without the escaping at any one
    /// of the three, this fails.
    #[tokio::test]
    async fn wait_ready_escapes_a_hostile_helpers_output() {
        let dir = std::env::temp_dir().join(format!(
            "sbx-wait-ready-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("api.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let hostile = "evil\x1b]0;p\u{9b}\u{202e}\u{200b}";
        let hostile_code = "nope\x7f\u{202d}\u{2067}";
        let stderr = format!("{{\"stream\":\"stderr\",\"data\":{}}}\n", serde_json::to_string(hostile).unwrap());
        let bodies = [
            // The helper's log ends without a ready line and without its end line: reported
            // with what it said, its end the server's to make.
            stderr.clone(),
            // A hostile line on stderr, then an exit. No ready line ever.
            format!("{stderr}{{\"exit_code\":7}}\n"),
            // An `error` line whose code and message are hostile bytes both.
            format!(
                "{{\"error\":{{\"code\":{},\"message\":{}}}}}\n",
                serde_json::to_string(hostile_code).unwrap(),
                serde_json::to_string(hostile).unwrap(),
            ),
        ];
        let server = tokio::spawn(async move {
            // One answer per call, each on its own connection, in the bodies' order. The
            // request's head first, so the answer is written to a connection the client is
            // still writing on.
            for (i, body) in bodies.into_iter().enumerate() {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let mut head = Vec::new();
                loop {
                    let n = s.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&buf[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head_out = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/x-ndjson\r\ncontent-length: {}\r\n\r\n",
                    body.len(),
                );
                let _ = s.write_all(head_out.as_bytes()).await;
                let _ = s.write_all(body.as_bytes()).await;
                if i == 0 {
                    // The first answer's log ends here: the connection dropped, so the
                    // client's read ends before any exit or error line.
                    drop(s);
                } else {
                    // Held until the client hangs up: a log read's end is its own to make.
                    while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                }
            }
        });
        // Each error says the hostile bytes only escaped: every escaped form present, no raw
        // C0, C1 or bidi byte anywhere in it.
        let assert_escaped = |said: String| {
            assert!(
                said.contains("evil\\x1B]0;p")
                    && said.contains("\\x9B")
                    && said.contains("\\u{202e}")
                    && said.contains("\\u{200b}"),
                "{said}"
            );
            assert!(
                !said.contains('\x1b')
                    && !said.contains('\u{9b}')
                    && !said.contains('\u{7f}')
                    && !said.contains('\u{202e}')
                    && !said.contains('\u{202d}')
                    && !said.contains('\u{200b}')
                    && !said.contains('\u{2067}'),
                "{said}"
            );
        };
        let c = Client::new(&sock);
        // The log's end before a ready line.
        let Err(why) = wait_ready(&c, "sw-x", "c-1").await else {
            panic!("the helper said no ready line");
        };
        let ReadyFail::Err(e) = why else {
            panic!("a helper whose log ends is not a missing helper");
        };
        let said = e.to_string();
        assert!(said.contains("log ended before it was ready"), "{said}");
        assert_escaped(said);
        // An exit line.
        let Err(why) = wait_ready(&c, "sw-x", "c-1").await else {
            panic!("the helper said no ready line");
        };
        let ReadyFail::Err(e) = why else {
            panic!("a helper that exits 7 is not a missing helper");
        };
        let said = e.to_string();
        assert!(said.contains("exit code 7"), "{said}");
        assert_escaped(said);
        // An `error` line.
        let Err(why) = wait_ready(&c, "sw-x", "c-1").await else {
            panic!("the helper said no ready line");
        };
        let ReadyFail::Err(e) = why else {
            panic!("a helper whose log errors is not a missing helper");
        };
        let said = e.to_string();
        assert!(said.contains("the helper's log: "), "{said}");
        assert_escaped(said.clone());
        // The code's hostile bytes too, escaped as they alone are: no raw one anywhere.
        assert!(said.contains("nope\\x7F") && said.contains("\\u{202d}") && said.contains("\\u{2067}"), "{said}");
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
