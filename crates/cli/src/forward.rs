//! `hostside forward`: a local socket that reaches a service inside a
//! sandbox, as scripts/hostside_forward.py does. Each connection to the listener
//! is a stream of its own (`POST …/stream`), with half-close both ways, and
//! both sockets are closed however the stream ends.
//!
//! Anyone who can connect to the listener reaches the guest's service, so a
//! TCP listener takes loopback addresses alone and a Unix one is made 0600
//! from its first moment.

use crate::api::{pct, Client, Error};
use crate::args::{Listen, Target};
use bytes::Bytes;
use hostside_client::ssh::Conn;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

pub fn query(t: &Target) -> String {
    match t {
        Target::Port(p) => format!("port={p}"),
        Target::Unix(path) => format!("unix={}", pct(path, true)),
    }
}

/// A loopback address and port; `localhost` is 127.0.0.1. Anything else is
/// refused, with why.
pub fn loopback(s: &str) -> Result<SocketAddr, String> {
    let (host, port) = s.rsplit_once(':').ok_or_else(|| format!("{s:?}: write it as 127.0.0.1:PORT"))?;
    let host = if host.eq_ignore_ascii_case("localhost") { "127.0.0.1" } else { host.trim_start_matches('[').trim_end_matches(']') };
    let ip: IpAddr = host.parse().map_err(|_| format!("{s:?}: write it as 127.0.0.1:PORT or [::1]:PORT"))?;
    let port: u16 = port.parse().map_err(|_| format!("{s:?}: a port 0-65535"))?;
    if !ip.is_loopback() {
        return Err(format!(
            "{s:?}: a loopback address only (127.0.0.1, [::1]): anyone who can connect to the listener reaches the sandbox's service"
        ));
    }
    Ok(SocketAddr::new(ip, port))
}

/// Bytes one way until the source ends, then the destination's write side is
/// shut: a half-close travels.
async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W) -> std::io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            w.shutdown().await?;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        w.flush().await?;
    }
}

/// Both ways at once. An error on either way ends both: the halves are
/// dropped here, and with them both sockets.
pub async fn relay<LR, LW>(lr: LR, mut lw: LW, remote: Conn, ahead: Bytes) -> std::io::Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
{
    if !ahead.is_empty() {
        lw.write_all(&ahead).await?;
        lw.flush().await?;
    }
    let (rr, rw) = tokio::io::split(remote);
    tokio::try_join!(pump(lr, rw), pump(rr, lw))?;
    Ok(())
}

fn log(line: &str) {
    eprintln!("hostside forward: {line}");
}

/// Removes the listener's socket file when dropped: that file, by its device and inode, and
/// not whatever another hand has put at the path since.
struct Unlink {
    path: PathBuf,
    id: Option<(u64, u64)>,
}

impl Unlink {
    fn new(path: PathBuf) -> Unlink {
        use std::os::unix::fs::MetadataExt;
        let id = std::fs::symlink_metadata(&path).ok().map(|m| (m.dev(), m.ino()));
        Unlink { path, id }
    }
}

impl Drop for Unlink {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        let now = std::fs::symlink_metadata(&self.path).ok().map(|m| (m.dev(), m.ino()));
        if self.id.is_some() && now == self.id {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn serve<S>(c: Arc<Client>, name: Arc<str>, q: Arc<str>, n: u64, conn: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (up, ahead) = match c.stream(&name, &q).await {
        Ok(x) => x,
        Err(e) => {
            log(&format!("stream {n}: refused: {e}"));
            return; // the local connection is dropped, so closed
        }
    };
    log(&format!("stream {n}: opened"));
    let (lr, lw) = tokio::io::split(conn);
    match relay(lr, lw, up, ahead).await {
        Ok(()) => log(&format!("stream {n}: closed")),
        Err(e) => log(&format!("stream {n}: closed ({e})")),
    }
}

pub async fn run(c: Client, name: &str, target: &Target, listen: &Listen) -> Result<(), Error> {
    let c = Arc::new(c);
    let name: Arc<str> = Arc::from(name);
    let q: Arc<str> = Arc::from(query(target));
    let what = match target {
        Target::Port(p) => format!("port {p}"),
        Target::Unix(path) => path.clone(),
    };
    let count = AtomicU64::new(0);
    let mut stop = stop_signals()?;
    match listen {
        Listen::Tcp(addr) => {
            let addr = loopback(addr).map_err(Error::other)?;
            let l = TcpListener::bind(addr).await.map_err(|e| Error::other(format!("cannot listen on {addr}: {e}")))?;
            let at = l.local_addr().map_err(|e| Error::other(e.to_string()))?;
            log(&format!("{at} -> {name} {what}; Ctrl-C stops"));
            loop {
                tokio::select! {
                    a = l.accept() => {
                        let (s, _) = a.map_err(|e| Error::other(format!("accept: {e}")))?;
                        let _ = s.set_nodelay(true);
                        let n = count.fetch_add(1, Ordering::Relaxed) + 1;
                        tokio::spawn(serve(c.clone(), name.clone(), q.clone(), n, s));
                    }
                    _ = stop.recv() => return Ok(()),
                }
            }
        }
        Listen::Unix(path) => {
            if std::fs::symlink_metadata(path).is_ok() {
                return Err(Error::other(format!("{path} exists: a server of yours may be on it; remove it first")));
            }
            // 0600 from its first moment: nobody connects in the gap before a chmod.
            let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
            let bound = UnixListener::bind(path);
            rustix::process::umask(old);
            let l = bound.map_err(|e| Error::other(format!("cannot listen on {path}: {e}")))?;
            let _gone = Unlink::new(PathBuf::from(path));
            verify_socket(path, _gone.id).map_err(|e| Error::other(format!("{path}: {e}")))?;
            log(&format!("{path} -> {name} {what}; Ctrl-C stops"));
            loop {
                tokio::select! {
                    a = l.accept() => {
                        let (s, _) = a.map_err(|e| Error::other(format!("accept: {e}")))?;
                        let n = count.fetch_add(1, Ordering::Relaxed) + 1;
                        tokio::spawn(serve(c.clone(), name.clone(), q.clone(), n, s));
                    }
                    _ = stop.recv() => return Ok(()),
                }
            }
        }
    }
}

// Inspect the directory entry itself, never a symlink target.
fn verify_socket(path: &str, id: Option<(u64, u64)>) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path)?;
    if id != Some((meta.dev(), meta.ino())) || !meta.file_type().is_socket() || meta.permissions().mode() & 0o077 != 0 {
        return Err(std::io::Error::other("listener path is not a private socket"));
    }
    Ok(())
}

/// SIGINT, SIGTERM and SIGHUP, as one receiver: the listener stops and its
/// socket file goes.
fn stop_signals() -> Result<tokio::sync::mpsc::Receiver<()>, Error> {
    use tokio::signal::unix::{signal, SignalKind};
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    for kind in [SignalKind::interrupt(), SignalKind::terminate(), SignalKind::hangup()] {
        let mut s = signal(kind).map_err(|e| Error::other(format!("signals: {e}")))?;
        let tx = tx.clone();
        tokio::spawn(async move {
            if s.recv().await.is_some() {
                let _ = tx.send(()).await;
            }
        });
    }
    Ok(rx)
}

#[cfg(test)]
mod tests {
    #[test]
    fn socket_verification_never_chmods_symlink_target() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let d = hostside_client::git::push::TempDir::new("socket-test").unwrap();
        let socket = d.path().join("socket");
        // Not by umask: it is the whole process's, and tests run side by side on threads.
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::symlink_metadata(&socket).unwrap().permissions().mode() & 0o777, 0o600);
        let guard = Unlink::new(socket.clone());
        verify_socket(socket.to_str().unwrap(), guard.id).unwrap();
        let target = d.path().join("target");
        std::fs::write(&target, "x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_file(&socket).unwrap();
        symlink(&target, &socket).unwrap();
        assert!(verify_socket(socket.to_str().unwrap(), guard.id).is_err());
        assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o644);
        drop(listener);
    }

    use super::*;

    #[test]
    fn the_listener_removes_only_its_own_socket() {
        let dir = std::env::temp_dir().join(format!("hs-unlink-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("l.sock");
        let _ = std::fs::remove_file(&p);
        // Its own: removed.
        let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        drop(Unlink::new(p.clone()));
        assert!(std::fs::symlink_metadata(&p).is_err());
        drop(l);
        // Replaced by another file meanwhile: left alone.
        let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        let guard = Unlink::new(p.clone());
        std::fs::remove_file(&p).unwrap();
        std::fs::write(&p, b"someone else's").unwrap();
        drop(guard);
        assert_eq!(std::fs::read(&p).unwrap(), b"someone else's");
        drop(l);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn loopback_only() {
        assert_eq!(loopback("127.0.0.1:8080"), Ok("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(loopback("localhost:0"), Ok("127.0.0.1:0".parse().unwrap()));
        assert_eq!(loopback("[::1]:9000"), Ok("[::1]:9000".parse().unwrap()));
        assert!(loopback("0.0.0.0:8080").unwrap_err().contains("loopback"));
        assert!(loopback("192.0.2.1:80").unwrap_err().contains("loopback"));
        assert!(loopback("8080").is_err());
        assert!(loopback("127.0.0.1:99999").is_err());
    }

    #[test]
    fn targets() {
        assert_eq!(query(&Target::Port(8080)), "port=8080");
        assert_eq!(query(&Target::Unix("/work/app.sock".into())), "unix=/work/app.sock");
    }

    #[tokio::test]
    async fn a_half_close_travels_both_ways() {
        // local <-> relay <-> "remote" (a socket pair standing in for the broker's stream).
        let (local_client, local_server) = tokio::net::UnixStream::pair().unwrap();
        let (remote_relay, mut remote_far) = tokio::net::UnixStream::pair().unwrap();
        let (lr, lw) = local_server.into_split();
        let t = tokio::spawn(relay(lr, lw, Conn::Unix(remote_relay), Bytes::from_static(b"early:")));
        let (mut cr, mut cw) = local_client.into_split();
        cw.write_all(b"ping").await.unwrap();
        cw.shutdown().await.unwrap(); // the client ends its half
        let mut got = Vec::new();
        remote_far.read_to_end(&mut got).await.unwrap(); // EOF arrives at the far side
        assert_eq!(got, b"ping");
        remote_far.write_all(b"pong").await.unwrap();
        remote_far.shutdown().await.unwrap();
        let mut back = Vec::new();
        cr.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"early:pong");
        t.await.unwrap().unwrap();
    }
}
