//! hostside-gateway: the capability gateway (docs/cap.md; proposal 0005).
//!
//! A guest holds no credential and has no network of its own. What it may
//! do beyond its own disk is on a **menu**: named operations, each with a
//! ceiling, each carried out by a tool on this host. The gateway is the one
//! process every guest's capability front connects to. For each call it
//! answers three questions and no others: who is calling (the kernel's word
//! for the connection, `table`), may they ask this (the menu and the grant,
//! `serve`), and have they asked too much (`quota`, `store`). A call that
//! passes goes on to its tool with the caller's identity stamped on it
//! (`backend`); the tool decides what the call means.
//!
//! Three more kinds have no tool behind them: the gateway itself reaches
//! an upstream over the network and attaches a credential that only it
//! holds (`net`, `outbound`, `github`). `http_route` is one operation of an
//! HTTP API; `http_api` is every path under a prefix of one; `git_fetch` and `git_push` are Git's two exchanges with one
//! repository, a push judged ref by ref before a byte of it is sent on
//! (`plan`, `gitpkt`). For these the gateway enforces the grant's scope
//! itself (`scope`).
// Its tests are not behind the walls (clippy.toml).
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_types))]

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
pub mod build_stamp;
pub mod backend;
pub mod body;
pub mod config;
#[cfg(target_os = "macos")]
#[path = "../../dnssd.rs"]
mod dnssd;
pub mod github;
pub mod gitpkt;
pub mod metrics;
pub mod net;
pub mod outbound;
pub mod own;
pub mod path;
pub mod plan;
pub mod pull;
pub mod quota;
pub mod register;
pub mod route;
pub mod scope;
pub mod secret;
pub mod serve;
pub mod store;
pub mod table;
#[cfg(target_os = "macos")]
pub mod walls;

use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UnixListener;

use config::Config;
use serve::{Caller, Gateway, HostCaller};
use table::Held;

/// Binds a Unix socket at `path` with `mode`, replacing a socket left there
/// by an earlier run and nothing else. The mode is set after the bind: for
/// a listener here it is never the control (the peer's uid is), so the
/// moment between the two opens nothing.
fn bind(path: &Path, mode: u32) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{}: exists and is not a socket", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    listener.set_nonblocking(true)?;
    UnixListener::from_std(listener)
}

/// The most connections the metrics listener serves at once, and the longest
/// one may last: a scrape is one small request from this host.
pub const METRICS_CONNS: usize = 16;
pub const METRICS_CONN_TIME: Duration = Duration::from_secs(5);

/// A gateway that is serving. Its tasks end with it.
pub struct Running {
    pub gateway: Arc<Gateway>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        self.gateway.stop();
    }
}

/// Opens the store, binds every listener and serves. `front.sock` and the
/// clients' sockets are listening before `register.sock` exists, so a runner
/// that finds the one finds the others ready.
pub async fn start(cfg: &Config) -> io::Result<Running> {
    let bad = |e: String| io::Error::new(io::ErrorKind::InvalidInput, e);
    let runner_uid = cfg.listen.runner_uid.resolve().map_err(bad)?;
    let net = net::Net::build(&cfg.upstreams).map_err(|problems| bad(problems.join("; ")))?;
    for name in net::Net::private(&cfg.upstreams) {
        tracing::warn!(upstream = name, "allow_private: this upstream is reached without the address rule, and may be reached without TLS");
    }
    if cfg.own.allow_private {
        tracing::warn!("own.allow_private sets allow_private: every own upstream is reached without the address rule, and may be reached without TLS");
    }
    for name in cfg.pulls_without_head_key() {
        tracing::warn!(capability = name, "opens pull requests without github_pull_head_key: a caller may open one from any branch of the repository");
    }
    // An old key still read: said once at the start, as `--check-config` says it.
    for w in &cfg.warnings {
        tracing::warn!("{w}");
    }
    let store = store::Store::open(&cfg.db_path, cfg.audit.retention_days)?;
    // What the slots' own parts are judged and reached by (proposal 0013): the host's own
    // address list, shared with the menu's upstreams, and the operator's `allow_private`.
    let own = own::Setting { addrs: Arc::clone(&net.own), allow_private: cfg.own.allow_private, ceiling: cfg.own.ceiling, sockets: cfg.own.sockets.clone(), resolver: None, gateway_uid: config::euid() };
    let gw = Gateway::with_own(cfg.capabilities.clone(), cfg.upstreams.clone(), net, store, own);
    let mut tasks = Vec::new();

    let front = bind(&cfg.listen.front_sock, 0o666)?;
    let mut clients = Vec::new();
    for (name, a) in &cfg.host_callers {
        let uid = a.listen.uid.resolve().map_err(bad)?;
        let mut grants = BTreeMap::new();
        for (cap, raw) in &a.grants {
            let entry = cfg.capabilities.get(cap).ok_or_else(|| bad(format!("host_callers.{name}.grants.{cap}: not on the menu")))?;
            let grant = entry.judge(raw).map_err(|e| bad(format!("host_callers.{name}.grants.{cap}: {e}")))?;
            grants.insert(cap.clone(), Held::new(grant, raw.clone()));
        }
        let listener = bind(&a.listen.path, 0o660)?;
        clients.push((listener, uid, Arc::new(HostCaller { name: name.clone(), grants })));
    }
    let register = bind(&cfg.listen.register_sock, 0o600)?;

    {
        let gw = Arc::clone(&gw);
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = front.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                // The peer's uid, from the kernel, is all a connection here is. One no
                // slot is registered under is closed unread: nothing of a stranger's is
                // parsed by the process that holds the grants.
                let Ok(cred) = stream.peer_cred() else { continue };
                if !gw.table.knows(cred.uid()) {
                    gw.metrics.unknown_callers.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                // The room (the gateway's and this uid's) is taken here, before the task is spawned: counted where it is checked.
                let Some(room) = gw.front_room(cred.uid()) else { continue };
                let gw = Arc::clone(&gw);
                tokio::spawn(async move {
                    serve::serve_room(gw, stream, Caller::Front(cred.uid()), Some(room)).await;
                });
            }
        }));
    }
    for (listener, uid, client) in clients {
        let gw = Arc::clone(&gw);
        // Its own connections are bounded, and all clients' together: a socket
        // that keeps connections alive must not take the descriptors every
        // guest's calls need.
        let own = Arc::new(tokio::sync::Semaphore::new(serve::HOST_CONNS_PER_CLIENT));
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == uid => {}
                    _ => {
                        gw.metrics.unknown_callers.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                let Ok(mine) = Arc::clone(&own).try_acquire_owned() else { continue };
                let Ok(all) = Arc::clone(&gw.host_conns).try_acquire_owned() else { continue };
                let (gw, client) = (Arc::clone(&gw), Arc::clone(&client));
                tokio::spawn(async move {
                    serve::serve_conn(gw, stream, Caller::Host(client)).await;
                    drop((mine, all));
                });
            }
        }));
    }
    tasks.push(tokio::spawn(register::serve(Arc::clone(&gw), register, runner_uid)));

    {
        let gw = Arc::clone(&gw);
        tasks.push(tokio::spawn(async move {
            let mut ticks = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                gw.quotas.sweep(Instant::now());
                // An interface that came up since is one more network no upstream's name may lead to.
                gw.net.own.refresh();
                ticks += 1;
                if ticks.is_multiple_of(60) {
                    gw.store.prune();
                }
            }
        }));
    }
    if let Some(addr) = cfg.metrics_listen {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let gw = Arc::clone(&gw);
        // Anything on this host can connect to a loopback port, a client a
        // stranger steers included. So this listener is bounded like the
        // others: a few connections at once, each for a few seconds, and a
        // connection over the count is closed unread. Without that, idle
        // connections here could take the descriptors every guest's calls need.
        let room = Arc::new(tokio::sync::Semaphore::new(METRICS_CONNS));
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(place) = Arc::clone(&room).try_acquire_owned() else { continue };
                let gw = Arc::clone(&gw);
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |_req: hyper::Request<hyper::body::Incoming>| {
                        let text = gw.metrics.render(gw.table.len(), gw.quotas.inflight(), gw.net.minter.counts(), gw.net.minter.repeats());
                        async move { Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(bytes::Bytes::from(text)))) }
                    });
                    let conn = hyper::server::conn::http1::Builder::new().keep_alive(false).serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                    let _ = tokio::time::timeout(METRICS_CONN_TIME, conn).await;
                    drop(place);
                });
            }
        }));
    }
    Ok(Running { gateway: gw, tasks })
}
