//! The hostside-proxy process: one per guest, started by the runner with the
//! listening socket as fd 3 and a JSON-lines control channel on stdin and
//! stdout (docs/runner.md, *The proxy's process*).
//!
//! stdin's first line is the start policy (`{"op":"policy",…}`; the `op`
//! may be left out of that one line); `{"ready":true,"connections":true}` goes
//! to stdout once fd 3 is served (`connections` says the proxy keeps the
//! session's connection records, HS-111); then, a line at a time: `policy`
//! → `{"ok":true}` once the swap is done (a policy line after `ready` with
//! `"connections":true` turns the recording on, once, for the proxy's life),
//! `counters` → `{"counters":{…}}` (its `names` too, the hostnames a guest
//! asked for: stdout's alone, never stderr's), `connections` →
//! `{"connections":[…],"more":<bool>}` (one page of the records, their
//! hostnames included: stdout's alone; `dropped` and `total` as docs/runner.md
//! has them), `shutdown` → the last counters, then every open attempt is
//! finalized, and the proxy exits 0 as it always did — unless the recording is
//! on, when it answers `connections` pages until stdin's end and exits 0 at
//! it (an older runner, which never turned it on, expects the exit after the
//! answer). Stdin's end is a shutdown too (nothing more is printed:
//! the runner is gone). A line that does not parse ends the proxy (exit 2):
//! the runner is its only peer. A policy line whose names are not hostnames
//! as the proxy takes them is one.
//!
//! It drops nothing itself (the runner starts it unprivileged) but refuses
//! to run as uid 0 (exit 1). The address rule's `own` is its own business:
//! `--own <prefix>` arguments (the runner's config) and
//! `interface_prefixes()`, read as it starts. `--tls-name-check
//! <off|log|enforce>` (the runner's config; absent is `enforce`) is what is done
//! with each tunnel's first TLS record.
//!
//! Stderr is words and counts, one line an event (the library's `tracing`
//! events, formatted bare), nothing of a guest's (G-9): `ready`, `granted`,
//! `refused word=…`, `ended how=… egress=… ingress=…`, `policy …`,
//! `shutdown`, and a word for the ways it can fail to start.

use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixListener;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Stdin};

#[cfg(target_os = "macos")]
#[path = "../../seatbelt.rs"]
mod seatbelt;

use hostside_proxy::{Policy, Prefix, Proxy, Rules, TlsNameCheck, interface_prefixes};

/// The most bytes of one control line.
const LINE_MAX: usize = 256 << 10;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    std::process::exit(run().await);
}

async fn run() -> i32 {
    // `--version` alone: the line on stdout and nothing else; no log, no uid check, no fd 3.
    let mut argv = std::env::args_os().skip(1);
    if let (Some(arg), None) = (argv.next(), argv.next()) {
        if arg.to_str().is_some_and(hostside_proxy::build_stamp::is_version_flag) {
            println!("{}", hostside_proxy::build_stamp::version_line("hostside-proxy"));
            return 0;
        }
    }
    // The log: words and counts on stderr, nothing else.
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        // On a Mac a log that cannot be written (to a file, past the limit of 0) loses its lines, not the
        // process: the library would say so with eprintln, which panics on the same stderr.
        .log_internal_errors(!cfg!(target_os = "macos"))
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_ansi(false)
        .compact()
        .try_init();
    if unsafe { libc::getuid() } == 0 {
        tracing::error!("uid0");
        return 1;
    }
    let (own, tls_name_check) = match arguments() {
        Ok(args) => args,
        Err(word) => {
            tracing::error!("{}", word);
            return 1;
        }
    };
    let listener = match fd3() {
        Ok(listener) => listener,
        Err(_) => {
            tracing::error!("fd3");
            return 1;
        }
    };
    // Before anything of a guest's is read: the listener is open, nothing is accepted yet.
    #[cfg(target_os = "macos")]
    if let Err(why) = seatbelt::limits(0).and_then(|()| seatbelt::shut_in(include_str!("profile.sb"), &[])) {
        tracing::error!("its walls: {why}");
        // A code of its own: the runner keeps this process's exit, not its words.
        return 8;
    }
    let mut lines = Lines::new(tokio::io::stdin());
    let control = Control;
    // The first line is the start policy.
    let policy = match lines.next().await {
        Line::Some(line) => match start_policy(&line) {
            Ok(policy) => policy,
            Err(()) => {
                tracing::error!("bad_line");
                return 2;
            }
        },
        Line::Eof => {
            tracing::error!("bad_line");
            return 2;
        }
        Line::Bad => {
            tracing::error!("bad_line");
            return 2;
        }
    };
    let policy = match checked(policy) {
        Ok(policy) => policy,
        Err(()) => {
            tracing::error!("bad_line");
            return 2;
        }
    };
    let mut proxy = match Proxy::from_listener(listener, policy, Rules { own, tls_name_check }) {
        Ok(proxy) => proxy,
        Err(_) => {
            tracing::error!("fd3");
            return 1;
        }
    };
    if control.emit(&serde_json::json!({ "ready": true, "connections": true })).await.is_err() {
        proxy.shutdown().await;
        return 0;
    }
    tracing::info!("ready");
    loop {
        let line = match lines.next().await {
            Line::Some(line) => line,
            // The runner is gone: a shutdown.
            Line::Eof => break,
            Line::Bad => {
                tracing::error!("bad_line");
                return 2;
            }
        };
        match serde_json::from_str::<Op>(&line) {
            Ok(Op::Policy(given)) => {
                // The runner turns the recording on with the policy line after `ready`
                // (HS-111); only a line that says so does.
                if given.connections && !proxy.recording() {
                    proxy.record_connections();
                }
                let policy = match checked(given.policy()) {
                    Ok(policy) => policy,
                    Err(()) => {
                        tracing::error!("bad_line");
                        return 2;
                    }
                };
                proxy.set_policy(policy);
                if control.emit(&serde_json::json!({ "ok": true })).await.is_err() {
                    break;
                }
            }
            Ok(Op::Counters) => {
                if control.emit(&serde_json::json!({ "counters": proxy.counters() })).await.is_err() {
                    break;
                }
            }
            Ok(Op::Connections) => {
                if control.emit(&proxy.connections().json()).await.is_err() {
                    break;
                }
            }
            Ok(Op::Shutdown) => {
                // Every tunnel ends here, and every open record with it: the counters are
                // final. With the recording on, the `connections` pages that follow drain the
                // records, until stdin's end; never turned on, the proxy exits after its
                // answer as it did before HS-111, which is what a runner from before expects.
                proxy.stop().await;
                let _ = control.emit(&serde_json::json!({ "counters": proxy.counters() })).await;
                if !proxy.recording() {
                    break;
                }
            }
            Err(_) => {
                tracing::error!("bad_line");
                return 2;
            }
        }
    }
    proxy.shutdown().await;
    0
}

/// A control line, as the spec's table has them.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Policy(PolicyLine),
    Counters,
    /// One page of the session's connection records (HS-111).
    Connections,
    Shutdown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyLine {
    names: Vec<String>,
    ports: Vec<u16>,
    any_name: bool,
    /// Turns the recording of connection attempts on (HS-111); absent or false, nothing.
    #[serde(default)]
    connections: bool,
}

impl PolicyLine {
    fn policy(&self) -> Policy {
        Policy { names: self.names.clone(), ports: self.ports.clone(), any_name: self.any_name }
    }
}

/// The first line: the policy line, with its `op` or without.
fn start_policy(line: &str) -> Result<Policy, ()> {
    match serde_json::from_str::<Op>(line) {
        // The recording is turned on by the line after `ready` alone (docs/runner.md): a first
        // line that claims it is not one the runner sends.
        Ok(Op::Policy(given)) if !given.connections => return Ok(given.policy()),
        Ok(_) => return Err(()),
        Err(_) => {}
    }
    match serde_json::from_str::<PolicyLine>(line) {
        Ok(given) => Ok(given.policy()),
        Err(_) => Err(()),
    }
}

/// A policy whose names are hostnames as the proxy takes them, or a bad
/// line: the runner is the binary's only peer, and sends what the proxy
/// takes.
fn checked(policy: Policy) -> Result<Policy, ()> {
    policy.check().map(|_| policy).map_err(|_| ())
}

/// stdout: one JSON value a line, flushed, written through tokio's stdout.
/// A runner that stops reading holds the control channel — the write waits
/// in the runtime, not on its one thread — so the tunnels (tasks of their
/// own) go on being served, and the loop goes on reading stdin once the
/// runner reads again.
struct Control;

impl Control {
    async fn emit(&self, value: &serde_json::Value) -> io::Result<()> {
        let mut line = serde_json::to_string(value)?;
        line.push('\n');
        let mut out = tokio::io::stdout();
        out.write_all(line.as_bytes()).await?;
        out.flush().await
    }
}

enum Line {
    Some(String),
    /// stdin's end, or a read that failed: the runner is gone.
    Eof,
    /// Longer than [`LINE_MAX`], or not UTF-8.
    Bad,
}

/// stdin, a line at a time, each bounded.
struct Lines {
    inner: BufReader<Stdin>,
}

impl Lines {
    fn new(stdin: Stdin) -> Lines {
        Lines { inner: BufReader::with_capacity(8 << 10, stdin) }
    }

    async fn next(&mut self) -> Line {
        let mut line: Vec<u8> = Vec::new();
        loop {
            let buf = match self.inner.fill_buf().await {
                Ok(buf) => buf,
                Err(_) => return Line::Eof,
            };
            if buf.is_empty() {
                return if line.is_empty() { Line::Eof } else { String::from_utf8(line).map(Line::Some).unwrap_or(Line::Bad) };
            }
            match buf.iter().position(|&b| b == b'\n') {
                Some(nl) => {
                    if line.len() + nl > LINE_MAX {
                        return Line::Bad;
                    }
                    line.extend_from_slice(&buf[..nl]);
                    self.inner.consume(nl + 1);
                    return String::from_utf8(line).map(Line::Some).unwrap_or(Line::Bad);
                }
                None => {
                    if line.len() + buf.len() > LINE_MAX {
                        return Line::Bad;
                    }
                    let n = buf.len();
                    line.extend_from_slice(buf);
                    self.inner.consume(n);
                }
            }
        }
    }
}

/// `--own <prefix>`, as many as given, and `--tls-name-check <off|log|
/// enforce>`, once (absent: `enforce`); anything else on the command line is
/// refused. The interfaces' own prefixes are added to the `own` ones.
fn arguments() -> Result<(Vec<Prefix>, TlsNameCheck), &'static str> {
    let mut own = Vec::new();
    let mut tls_name_check = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let Some(value) = args.next() else {
            return Err("bad_arg");
        };
        if arg == "--own" {
            match value.to_str().and_then(|text| Prefix::parse(text).ok()) {
                Some(prefix) => own.push(prefix),
                None => return Err("bad_own"),
            }
        } else if arg == "--tls-name-check" {
            match value.to_str().and_then(|text| text.parse::<TlsNameCheck>().ok()) {
                Some(mode) if tls_name_check.is_none() => tls_name_check = Some(mode),
                _ => return Err("bad_tls_name_check"),
            }
        } else {
            return Err("bad_arg");
        }
    }
    let interfaces = interface_prefixes().map_err(|_| "interfaces")?;
    let tls_name_check = tls_name_check.unwrap_or(TlsNameCheck::Enforce);
    tracing::info!(config = own.len(), interfaces = interfaces.len(), tls_name_check = tls_name_check.word(), "own");
    own.extend(interfaces);
    Ok((own, tls_name_check))
}

/// Whether fd 3, a socket, is a Unix one.
#[cfg(target_os = "linux")]
fn fd3_is_unix() -> io::Result<bool> {
    let (mut domain, mut len) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
    // SAFETY: an int and its length, both this frame's.
    if unsafe { libc::getsockopt(3, libc::SOL_SOCKET, libc::SO_DOMAIN, &mut domain as *mut libc::c_int as *mut libc::c_void, &mut len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(domain == libc::AF_UNIX)
}

/// The same where there is no `SO_DOMAIN` (macOS): the family of the name it is bound to.
#[cfg(not(target_os = "linux"))]
fn fd3_is_unix() -> io::Result<bool> {
    // SAFETY: an all-zero `sockaddr_storage` is a valid one; it and its length are this frame's.
    unsafe {
        let mut name: libc::sockaddr_storage = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        if libc::getsockname(3, &mut name as *mut libc::sockaddr_storage as *mut libc::sockaddr, &mut len) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(libc::c_int::from(name.ss_family) == libc::AF_UNIX)
    }
}

/// fd 3, which must be a listening Unix stream socket; the runner made it.
fn fd3() -> io::Result<UnixListener> {
    // SAFETY: `fcntl`, `fstat` and `getsockopt` on a descriptor, each
    // checked; `from_raw_fd` takes the descriptor over only once every
    // check passed, and the listener's drop closes it.
    unsafe {
        if libc::fcntl(3, libc::F_GETFD) == -1 {
            return Err(io::Error::last_os_error());
        }
        let mut stat: libc::stat = std::mem::zeroed();
        if libc::fstat(3, &mut stat) != 0 {
            return Err(io::Error::last_os_error());
        }
        if stat.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "fd 3 is not a socket"));
        }
        let mut value: libc::c_int = 0;
        let get = |option: libc::c_int, value: &mut libc::c_int| -> io::Result<()> {
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(3, libc::SOL_SOCKET, option, value as *mut libc::c_int as *mut libc::c_void, &mut len) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        };
        if !fd3_is_unix()? {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "fd 3 is not a Unix socket"));
        }
        get(libc::SO_TYPE, &mut value)?;
        if value != libc::SOCK_STREAM {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "fd 3 is not a stream socket"));
        }
        #[cfg(target_os = "linux")]
        {
            get(libc::SO_ACCEPTCONN, &mut value)?;
            if value != 1 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "fd 3 is not listening"));
            }
        }
        // macOS does not say of a Unix socket whether it listens. Asked again, a listening one goes
        // on as it was, and one with no name or with a peer refuses.
        #[cfg(not(target_os = "linux"))]
        if libc::listen(3, 128) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(UnixListener::from_raw_fd(3))
    }
}
