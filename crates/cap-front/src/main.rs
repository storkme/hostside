//! The `hostside-gateway-front` binary: one per capability-enabled guest, started by
//! `hostside-runner` with the listening socket (`v.sock_1081`) as fd 3, `--front
//! <path>`, and a JSON-lines control channel on stdin and stdout.
//!
//! - Refuses `uid == 0` (exit 1).
//! - Emits `{"ready": true}` once serving `fd 3`.
//! - `{"op": "revoke"}` → aborts active tunnels (`TUNNEL_RST`) and upstream
//!   calls → `{"ok": true}`.
//! - `{"op": "counters"}` → `{"counters": {...}}` (transport-level only, `G-9`).
//! - `{"op": "shutdown"}` → final `{"counters": {...}}`, clean shutdown, exit 0.
//! - Stdin EOF → clean shutdown, exit 0. Unparseable line → exit 2.

use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Stdin};

#[cfg(target_os = "macos")]
#[path = "../../seatbelt.rs"]
mod seatbelt;

use hostside_gateway_front::CapFront;

const LINE_MAX: usize = 256 << 10;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    std::process::exit(run().await);
}

async fn run() -> i32 {
    // `--version` alone: the line on stdout and nothing else; no log, no uid check, no fd 3.
    let mut argv = std::env::args_os().skip(1);
    if let (Some(arg), None) = (argv.next(), argv.next()) {
        if arg.to_str().is_some_and(hostside_gateway_front::build_stamp::is_version_flag) {
            println!("{}", hostside_gateway_front::build_stamp::version_line("hostside-gateway-front"));
            return 0;
        }
    }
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

    if check_non_root(unsafe { libc::getuid() }).is_err() {
        tracing::error!("uid0");
        return 1;
    }

    let front_path = match parse_args() {
        Ok(p) => p,
        Err(word) => {
            tracing::error!("{}", word);
            return 1;
        }
    };

    let listener = match fd3() {
        Ok(l) => l,
        Err(_) => {
            tracing::error!("fd3");
            return 1;
        }
    };

    // Before anything of a guest's is read: the listener is open, nothing is accepted yet.
    #[cfg(target_os = "macos")]
    if let Err(why) = shut_in(&front_path) {
        tracing::error!("its walls: {why}");
        // A code of its own: the runner keeps this process's exit, not its words.
        return 8;
    }

    let front = match CapFront::from_listener(listener, front_path) {
        Ok(f) => f,
        Err(_) => {
            tracing::error!("fd3");
            return 1;
        }
    };

    let control = Control;
    if control.emit(&serde_json::json!({ "ready": true })).await.is_err() {
        front.shutdown().await;
        return 0;
    }
    tracing::info!("ready");

    let mut lines = Lines::new(tokio::io::stdin());
    loop {
        let line = match lines.next().await {
            Line::Some(line) => line,
            Line::Eof => break,
            Line::Bad => {
                tracing::error!("bad_line");
                front.shutdown().await;
                return 2;
            }
        };
        match serde_json::from_str::<Op>(&line) {
            Ok(Op::Revoke) => {
                front.revoke().await;
                if control.emit(&serde_json::json!({ "ok": true })).await.is_err() {
                    break;
                }
            }
            Ok(Op::Counters) => {
                if control.emit(&serde_json::json!({ "counters": front.counters() })).await.is_err() {
                    break;
                }
            }
            Ok(Op::Shutdown) => {
                let _ = control.emit(&serde_json::json!({ "counters": front.counters() })).await;
                break;
            }
            Err(_) => {
                tracing::error!("bad_line");
                front.shutdown().await;
                return 2;
            }
        }
    }

    front.shutdown().await;
    0
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Revoke,
    Counters,
    Shutdown,
}

/// The profile names the gateway's socket by its real place, which may not be there yet.
#[cfg(target_os = "macos")]
fn shut_in(front: &std::path::Path) -> std::io::Result<()> {
    let (dir, name) = front.parent().zip(front.file_name()).ok_or(std::io::ErrorKind::InvalidInput)?;
    let real = std::fs::canonicalize(dir)?.join(name);
    seatbelt::limits(0)?;
    seatbelt::shut_in(include_str!("profile.sb"), &[("FRONT", &real)])
}

fn check_non_root(uid: u32) -> Result<(), ()> {
    if uid == 0 {
        Err(())
    } else {
        Ok(())
    }
}

fn parse_args() -> Result<PathBuf, &'static str> {
    let mut front: Option<PathBuf> = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg != "--front" {
            return Err("bad_arg");
        }
        let Some(val) = args.next() else {
            return Err("bad_arg");
        };
        if val.is_empty() || front.is_some() {
            return Err("bad_arg");
        }
        front = Some(PathBuf::from(val));
    }
    front.ok_or("bad_arg")
}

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
    Eof,
    Bad,
}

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
                return if line.is_empty() {
                    Line::Eof
                } else {
                    String::from_utf8(line).map(Line::Some).unwrap_or(Line::Bad)
                };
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

/// `fd 3`, which must be a listening Unix stream socket bound by the runner.
fn fd3() -> io::Result<UnixListener> {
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
            if libc::getsockopt(
                3,
                libc::SOL_SOCKET,
                option,
                value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            ) != 0
            {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_uid_0() {
        assert!(check_non_root(0).is_err());
        assert!(check_non_root(1000).is_ok());
    }
}
