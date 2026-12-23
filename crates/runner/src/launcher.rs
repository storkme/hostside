//! What boots a guest: the launcher. The runtime (turns, deadlines, the
//! API) is written against the [`Launcher`] and [`GuestHandle`] traits, so
//! that everything but the jailer can be tested with a fake. The real one
//! is docs/runner.md's *Starting a guest*, in its order, and its *Ending a
//! guest*'s last part (the proxy's last counters and shutdown, `cpu.stat`,
//! the disk taken back, the jail and the cgroups removed).

use std::ffi::CString;
use std::future::Future;
use std::io;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::os::unix::process::ExitStatusExt;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::agent;
use crate::cap::{self, CapFrontProcess, CapFrontSpec};
use crate::cgroup::Cgroups;
use crate::config::{Config, Slot};
use crate::console;
use crate::image::{Ident, Linked};
use crate::jail::Jail;
use crate::linux;
use crate::proxy::{self, Counters, Policy, ProxyProcess};
use crate::records::Collected;
use crate::spawner::Spawner;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How long a halt's connection to the agent may take, before its ack is waited for.
pub const HALT_CONNECT: Duration = Duration::from_secs(2);
/// How long a finish waits for the console's task to write what it has.
pub const CONSOLE_DRAIN_WAIT: Duration = Duration::from_secs(5);

/// Everything a boot needs, from the runtime.
pub struct BootRequest<'a> {
    pub id: &'a str,
    pub slot: Slot,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub policy: &'a Policy,
    pub ready_timeout: Duration,
    /// `vms/<id>/work.ext4`.
    pub disk: &'a Path,
    /// The admitted length, also the VMM's maximum file size.
    pub disk_size_bytes: u64,
    pub daemon_entrypoint: Option<String>,
    pub bundle: Option<&'a Path>,
    pub cap_enabled: bool,
    /// The session's setting (HS-111): the proxy's recording is turned on when its `ready`
    /// says it keeps records; the guest object says what came of it.
    pub audit_connections: bool,
    /// The guest's console lock: the console's reader takes it for each write.
    pub console_lock: console::Lock,
    /// The configured image file (`cfg.image`): the real launcher links what its own config
    /// says; the fake one reads this for the identity it reports.
    pub image: &'a Path,
    /// A create's boot: the console starts empty. A start's goes on after the last boot's.
    pub fresh_console: bool,
    pub new_workspace: bool,
}

fn jailer_command(cfg: &Config, req: &BootRequest<'_>, parent_cgroup: &str) -> Command {
    let mem_max = (u64::from(req.mem_mib) + u64::from(cfg.limits.vmm_overhead_mib)) * 1024 * 1024;
    let mut cmd = Command::new(&cfg.jailer);
    cmd.arg("--id").arg(req.id)
        .arg("--exec-file").arg(&cfg.firecracker)
        .arg("--uid").arg(req.slot.vm_uid.to_string())
        .arg("--gid").arg(req.slot.vm_uid.to_string())
        .arg("--chroot-base-dir").arg(cfg.state_dir.join("jail"))
        .arg("--cgroup-version").arg("2")
        .arg("--parent-cgroup").arg(parent_cgroup)
        .arg("--cgroup").arg(format!("memory.max={mem_max}"))
        .arg("--cgroup").arg("pids.max=64")
        .arg("--resource-limit").arg(format!("fsize={}", req.disk_size_bytes))
        .arg("--").arg("--config-file").arg("/vm.json").arg("--no-api");
    cmd
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootKind {
    Io,
    Jailer,
    Proxy,
    CapFront,
    Ready,
    Exited,
}

/// What a boot hands back: the handle, and what the launcher alone knows.
pub struct Booted {
    pub handle: Box<dyn GuestHandle>,
    /// The run's start on the runner's monotonic clock: the jailer's start (the moment the
    /// process was forked), so that a session's duration and `boot_ms` are the process's.
    pub started: Instant,
    /// From that start to the `ready` frame.
    pub boot_ms: u64,
    /// The workspace's outcome as the agent said it (`rw`, `ro` or `none`), a closed word.
    pub work: Option<&'static str>,
    /// The image the jail linked, by identity: the runtime compares it with the one it hashed
    /// and hashes the link again if they differ (docs/runner.md, *The image*). None when the
    /// launcher could not read it: the runtime then goes by the configured path.
    pub image: Option<Linked>,
    /// The setting the session runs with (HS-111): what the boot was asked for, when the
    /// proxy said it keeps records and turned its recording on; false otherwise.
    pub audit_connections: bool,
}

/// A boot that failed: everything it made is removed before this comes back, unless its
/// process survived SIGKILL (`survives`): then nothing is removed under it, and its slot is the
/// caller's to keep taken.
#[derive(Debug)]
pub struct BootError {
    pub kind: BootKind,
    /// The host's words: never a byte of the console.
    pub message: String,
    pub survives: bool,
}

impl BootError {
    fn new(kind: BootKind, message: impl Into<String>) -> BootError {
        BootError { kind, message: message.into(), survives: false }
    }

    fn after_abort(kind: BootKind, message: impl Into<String>, ended: bool) -> BootError {
        BootError { kind, message: message.into(), survives: !ended }
    }
}

impl std::fmt::Display for BootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind_name(), self.message)
    }
}

impl BootError {
    fn kind_name(&self) -> &'static str {
        match self.kind {
            BootKind::Io => "io",
            BootKind::Jailer => "jailer",
            BootKind::Proxy => "proxy",
            BootKind::CapFront => "cap_front",
            BootKind::Ready => "ready",
            BootKind::Exited => "exited",
        }
    }
}

/// What the end of a guest collects before the jail and the cgroups go.
#[derive(Clone, Debug, Default)]
pub struct Final {
    pub cpu_usec: Option<u64>,
    /// The proxy's last counters: `None` when it never gave any (killed, ended or deaf before
    /// its first counters answer; or taken already by an end that stopped half-way), so the
    /// session's names were never read.
    pub counters: Option<Counters>,
    /// The session's connection records as the proxy's shutdown gave them (HS-111): a
    /// session that ran off has none, and is not lost.
    pub connections: Collected,
    pub cap_front_survived: bool,
    pub proxy_survived: bool,
    /// `guests/<id>` still held a process after its `cgroup.kill`: something the guest's
    /// process left behind under the slot's uid, which the slot's next guest must not meet.
    pub guest_survived: bool,
}

/// What a wait for a guest's process found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waited {
    /// It still ran (at the wait's limit).
    Running,
    /// It ended: its status, or None where the wait gave none (it has ended all the same).
    Exited(Option<ExitStatus>),
}

impl Waited {
    pub fn exited(self) -> bool {
        matches!(self, Waited::Exited(_))
    }
}

/// A process's end as its waiter's watch has it, now.
fn waited_now(exit: &watch::Receiver<Option<Option<ExitStatus>>>) -> Waited {
    match *exit.borrow() {
        None => Waited::Running,
        Some(status) => Waited::Exited(status),
    }
}

/// A process's end as its waiter's watch has it, waited for `limit` at most. A watch whose
/// waiter is gone without a word is an end without a status, never a wait that returns at once
/// with nothing (which a caller would take for "still running" and ask again, without end).
async fn wait_on(exit: &watch::Receiver<Option<Option<ExitStatus>>>, limit: Duration) -> Waited {
    match tokio::time::timeout(limit, exit.clone().wait_for(|s| s.is_some())).await {
        Ok(Ok(s)) => Waited::Exited((*s).flatten()),
        Ok(Err(_)) => Waited::Exited(None),
        Err(_) => Waited::Running,
    }
}

/// A guest that runs: what the runtime may ask of it.
pub trait GuestHandle: Send + Sync {
    /// `halt` to the agent; `halting` awaited for `ack`. An error is the host's words.
    fn halt(&self, ack: Duration) -> BoxFut<'_, Result<(), String>>;
    /// Whether the process has ended within `limit`, and its status where there is one.
    fn wait_exit(&self, limit: Duration) -> BoxFut<'_, Waited>;
    /// SIGKILL.
    fn kill(&self) -> io::Result<()>;
    /// Whether the process has ended, now.
    fn exit_now(&self) -> Waited;
    /// The proxy's policy swapped; `ok` awaited.
    fn set_policy<'a>(&'a self, policy: &'a Policy) -> BoxFut<'a, Result<(), String>>;
    /// Aborts active guest tunnels on `hostside-gateway-front` (`TUNNEL_RST`).
    fn revoke_cap_front(&self) -> BoxFut<'_, Result<(), String>>;
    fn counters(&self) -> BoxFut<'_, Result<Counters, String>>;
    /// The guest's cgroup `cpu.stat`, if the cgroup is still there.
    fn cpu_usec(&self) -> Option<u64>;
    /// Where the agent answers, and who must be listening there, for `open`.
    fn agent_endpoint(&self) -> Option<agent::Endpoint>;
    /// Shuts down side processes (`hostside-proxy` and `hostside-gateway-front`) and `cgroup.kill`s their cgroups
    /// without removing the guest's jail or cgroups (used when the guest process survived SIGKILL).
    /// The proxy's last counters, and its connection records (HS-111).
    fn shutdown_sides(&self) -> BoxFut<'_, (Option<Counters>, Collected)>;
    /// The proxy's last counters and shutdown; `cgroup.kill` to the guest's own cgroup;
    /// `cpu.stat` once more; the disk taken back; the jail and the cgroups removed. Once the
    /// process is gone.
    fn finish(&self) -> BoxFut<'_, Final>;
}

pub trait Launcher: Send + Sync {
    fn boot<'a>(&'a self, req: BootRequest<'a>) -> BoxFut<'a, Result<Booted, BootError>>;
    /// Clears what a boot that stopped half-way (its task gone, so nothing undid it) left of a
    /// guest, or what a session left whose process would not die when it ended (asked again at
    /// a `delete`): whatever still runs in its three cgroups is killed through them, then its
    /// jail and its cgroups go. False when a process is still there or something would not go:
    /// nothing more is removed then, and the slot is the caller's to keep taken.
    fn clear<'a>(&'a self, id: &'a str) -> BoxFut<'a, bool>;
}

// ------------------------------------------------------------------ the real one

pub struct RealLauncher {
    pub cfg: Arc<Config>,
    pub cg: Cgroups,
    pub spawner: Spawner,
}

impl Launcher for RealLauncher {
    fn boot<'a>(&'a self, req: BootRequest<'a>) -> BoxFut<'a, Result<Booted, BootError>> {
        Box::pin(async move { self.boot_inner(req).await.map(RealGuest::into_booted) })
    }

    fn clear<'a>(&'a self, id: &'a str) -> BoxFut<'a, bool> {
        Box::pin(async move {
            let guest_empty = self.cg.kill_guest(id).await;
            let proxy_empty = self.cg.kill_proxy(id).await;
            let cap_front_empty = self.cg.kill_cap_front(id).await;
            if !(guest_empty && proxy_empty && cap_front_empty) {
                tracing::error!(id, guest_empty, proxy_empty, cap_front_empty, "a cgroup of the guest stays populated after cgroup.kill: its jail and cgroups are left as they are");
                return false;
            }
            if let Err(e) = Jail::new(&self.cfg.state_dir, id).remove() {
                tracing::error!(id, error = %e, "the jail the guest left was not removed");
                return false;
            }
            if let Err(e) = self.cg.remove(id) {
                tracing::error!(id, error = %e, "the cgroups the guest left were not removed");
                return false;
            }
            true
        })
    }
}

impl RealLauncher {
    async fn boot_inner(&self, req: BootRequest<'_>) -> Result<RealGuest, BootError> {
        let cfg = &self.cfg;
        let jail = Jail::new(&cfg.state_dir, req.id);
        // 2. The jail, made new. A process of an earlier session of this id that is still in its
        // cgroup (one that survived SIGKILL) keeps its jail and its cgroups: nothing is removed
        // or built under it. Otherwise whatever an earlier session left goes first, unfollowed.
        if self.cg.populated(req.id) {
            return Err(BootError::new(BootKind::Io, "a process of an earlier session of this guest is still in its cgroup: its jail and cgroups are left as they are"));
        }
        if jail.exists() {
            tracing::warn!(id = req.id, "a jail an earlier session left: removed before the new one is made");
        }
        if let Err(e) = jail.remove() {
            return Err(BootError::new(BootKind::Io, format!("the jail an earlier session left: {e}")));
        }
        if let Err(e) = self.cg.remove(req.id) {
            return Err(BootError::new(BootKind::Io, format!("the cgroups an earlier session left: {e}")));
        }
        let boot_opts = crate::vmconfig::BootOpts {
            daemon_entrypoint: req.daemon_entrypoint.clone(),
            bundle: req.bundle.is_some(),
            cap_enabled: req.cap_enabled,
            new_workspace: req.new_workspace,
        };
        if let Err(e) = jail.build(&cfg.kernel, &cfg.image, req.disk, req.bundle, req.slot, req.vcpus, req.mem_mib, &boot_opts) {
            let _ = jail.remove();
            return Err(BootError::new(BootKind::Io, format!("the jail: {e}")));
        }
        // The file the jail linked, by what `stat` says of the link: the inode the guest boots from.
        let linked_path = jail.root.join("rootfs.ext4");
        let linked_image = Ident::of(&linked_path).ok().map(|ident| Linked { ident, path: linked_path });
        let made = |kind, e: io::Error| {
            let _ = jail.remove();
            let _ = self.cg.remove(req.id);
            BootError::new(kind, e.to_string())
        };
        // 3. The proxy: the socket bound by the runner, served from fd 3.
        let listener = UnixListener::bind(&jail.proxy_sock).map_err(|e| made(BootKind::Io, e))?;
        // By the path, not the descriptor: a socket's inode is not its file's.
        linux::chmod(&jail.proxy_sock, 0o600).map_err(|e| made(BootKind::Io, e))?;
        linux::give_to(&jail.proxy_sock, req.slot.vm_uid, req.slot.vm_uid).map_err(|e| made(BootKind::Io, e))?;
        let cgroup_procs = CString::new(self.cg.make_proxy_cgroup(req.id, cfg.limits.proxy_mem_mib as u64 * 1024 * 1024).map_err(|e| made(BootKind::Io, e))?.as_os_str().as_bytes())
            .map_err(|e| made(BootKind::Io, io::Error::new(io::ErrorKind::InvalidInput, e)))?;
        let spec = proxy::ProxySpec {
            path: cfg.proxy.clone(),
            own: cfg.own_addresses.clone(),
            tls_name_check: cfg.tls_name_check,
            uid: req.slot.proxy_uid,
            gid: req.slot.proxy_uid,
            listener: listener.as_raw_fd(),
            cgroup_procs,
        };
        use std::os::unix::io::AsRawFd as _;
        // The listener's descriptor is the child's fd 3 (dup2 in the child); it is kept here until
        // the spawn has copied it.
        let mut proxy = match ProxyProcess::start(&self.spawner, spec, req.policy).await {
            Ok(p) => p,
            Err(e) => {
                // A proxy whose start failed was killed and its reaping awaited (proxy.rs). One
                // still in its cgroup after that, and after `cgroup.kill`, holds the slot's
                // proxy uid: nothing is removed under it and the slot stays taken.
                if !self.cg.kill_proxy(req.id).await {
                    tracing::error!(id = req.id, slot = req.slot.n, "a proxy whose start failed is still in its cgroup after cgroup.kill: jail and cgroups kept, slot quarantined");
                    return Err(BootError::after_abort(BootKind::Proxy, e.to_string(), false));
                }
                return Err(made(BootKind::Proxy, io::Error::other(e.to_string())));
            }
        };
        drop(listener);
        // HS-111: the recording of connection attempts, turned on with the policy line after
        // `ready` when the session's setting says so and the proxy said it keeps records.
        // Before the guest is spawned, so no attempt precedes it. A proxy that does not confirm
        // the line is one that does not speak the protocol: the boot fails as a proxy's start
        // does, the proxy killed and its cgroup asked.
        let audit_connections = req.audit_connections && proxy.records() == Some(true);
        if audit_connections {
            if let Err(e) = proxy.record_connections().await {
                let (_, proxy_exited) = proxy.shutdown_checked().await;
                let proxy_empty = self.cg.kill_proxy(req.id).await;
                tracing::warn!(id = req.id, error = %e, "the proxy did not turn its recording on");
                return Err(if proxy_exited && proxy_empty {
                    made(BootKind::Proxy, io::Error::other(e.to_string()))
                } else {
                    BootError::after_abort(BootKind::Proxy, e.to_string(), false)
                });
            }
        }
        let shutdown_proxy_only = |proxy: ProxyProcess| async move {
            let (_, proxy_exited) = proxy.shutdown_checked().await;
            let proxy_empty = self.cg.kill_proxy(req.id).await;
            proxy_exited && proxy_empty
        };
        // 3b. Optional capability front (`v.sock_1081`, `hostside-gateway-front`), skipped on empty-grants fast path (`G-15`).
        let cap_front = if req.cap_enabled {
            let (Some(cf_bin), Some(cf_sock), Some(cap_uid)) = (
                cfg.cap_front.as_ref(),
                cfg.cap_front_sock.as_ref(),
                req.slot.cap_uid,
            ) else {
                let ended = shutdown_proxy_only(proxy).await;
                return Err(if ended {
                    made(BootKind::CapFront, io::Error::other("capabilities are not configured"))
                } else {
                    BootError::after_abort(BootKind::CapFront, "capabilities are not configured", false)
                });
            };
            let cap_listener = match UnixListener::bind(&jail.cap_sock) {
                Ok(l) => l,
                Err(e) => {
                    let ended = shutdown_proxy_only(proxy).await;
                    return Err(if ended { made(BootKind::Io, e) } else { BootError::after_abort(BootKind::Io, e.to_string(), false) });
                }
            };
            if let Err(e) = linux::chmod(&jail.cap_sock, 0o600).and_then(|()| linux::give_to(&jail.cap_sock, req.slot.vm_uid, req.slot.vm_uid)) {
                let ended = shutdown_proxy_only(proxy).await;
                return Err(if ended { made(BootKind::Io, e) } else { BootError::after_abort(BootKind::Io, e.to_string(), false) });
            }
            let cf_cg = match self.cg.make_cap_front_cgroup(req.id, cfg.limits.cap_front_mem_mib as u64 * 1024 * 1024)
                .and_then(|p| CString::new(p.as_os_str().as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e)))
            {
                Ok(c) => c,
                Err(e) => {
                    let ended = shutdown_proxy_only(proxy).await;
                    return Err(if ended { made(BootKind::Io, e) } else { BootError::after_abort(BootKind::Io, e.to_string(), false) });
                }
            };
            let cf_spec = CapFrontSpec {
                path: cf_bin.clone(),
                front_sock: cf_sock.clone(),
                uid: cap_uid,
                gid: cap_uid,
                listener: cap_listener.as_raw_fd(),
                cgroup_procs: cf_cg,
            };
            let cf = match CapFrontProcess::start(&self.spawner, cf_spec).await {
                Ok(p) => p,
                Err(e) => {
                    let proxy_ended = shutdown_proxy_only(proxy).await;
                    let cf_empty = self.cg.kill_cap_front(req.id).await;
                    if !proxy_ended || !cf_empty {
                        tracing::error!(id = req.id, slot = req.slot.n, proxy_ended, cf_empty, "side cgroup stays populated after cgroup.kill: jail and cgroups kept, slot quarantined");
                        return Err(BootError::after_abort(BootKind::CapFront, e.to_string(), false));
                    }
                    return Err(made(BootKind::CapFront, io::Error::other(e.to_string())));
                }
            };
            drop(cap_listener);
            Some(cf)
        } else {
            None
        };
        let shutdown_sides = |proxy: ProxyProcess, cap_front: Option<CapFrontProcess>| async move {
            let proxy_ok = shutdown_proxy_only(proxy).await;
            let cf_ok = match cap_front {
                Some(cf) => {
                    let (_, exited) = cf.shutdown().await;
                    let cf_empty = self.cg.kill_cap_front(req.id).await;
                    exited && cf_empty
                }
                None => true,
            };
            proxy_ok && cf_ok
        };
        // 4. The jailer, with Firecracker's arguments after `--`. From here a failure is the
        // proxy's and cap_front's shutdown too.
        let pipes = std::io::pipe().and_then(|(r, w)| {
            let _ = w;
            std::io::pipe().map(|(r2, w2)| (r, w, r2, w2))
        });
        let (stdin_r, stdin_w, con_r, con_w) = match pipes {
            Ok(p) => p,
            Err(e) => {
                let ended = shutdown_sides(proxy, cap_front).await;
                return Err(if ended { made(BootKind::Io, e) } else { BootError::after_abort(BootKind::Io, e.to_string(), false) });
            }
        };
        let con_w2 = match con_w.try_clone() {
            Ok(w) => w,
            Err(e) => {
                let ended = shutdown_sides(proxy, cap_front).await;
                return Err(if ended { made(BootKind::Io, e) } else { BootError::after_abort(BootKind::Io, e.to_string(), false) });
            }
        };
        // The console's reader, made before the fork: what can fail is done while nothing runs.
        let con = match tokio::net::unix::pipe::Receiver::from_owned_fd(std::os::unix::io::OwnedFd::from(con_r)) {
            Ok(c) => c,
            Err(e) => {
                let ended = shutdown_sides(proxy, cap_front).await;
                return Err(if ended { made(BootKind::Io, e) } else { BootError::after_abort(BootKind::Io, e.to_string(), false) });
            }
        };
        let cmd = jailer_command(cfg, &req, &self.cg.parent_cgroup());
        let mut child = match proxy::spawn_jailer(&self.spawner, cmd, stdin_r, con_w, con_w2).await {
            Ok(c) => c,
            Err(e) => {
                let ended = shutdown_sides(proxy, cap_front).await;
                return Err(if ended { made(BootKind::Jailer, e) } else { BootError::after_abort(BootKind::Jailer, e.to_string(), false) });
            }
        };
        let pid = child.id();
        let started = Instant::now();
        // From here every failure undoes the fork: the process killed and reaped, the proxy shut
        // down, and what was made removed, unless the process survives its SIGKILL (then nothing
        // is removed under it, and the slot is the caller's to keep).
        let unfork = |kind, e: io::Error, ended: bool| {
            if ended {
                made(kind, e)
            } else {
                tracing::error!(id = req.id, slot = req.slot.n, "a failed boot's process survived SIGKILL for 5 s: its jail and cgroups stay, its slot taken");
                BootError::after_abort(kind, e.to_string(), false)
            }
        };
        // The guest's descriptor, before the waiter thread can reap it: every signal to the
        // guest goes through it, and the vsock's listener is checked against it.
        let pidfd = match linux::Pidfd::open(pid) {
            Ok(p) => Arc::new(p),
            Err(e) => {
                // Not waited for yet, so the pid is still the child's.
                let ended = crate::spawner::kill_and_reap(&mut child);
                let sides_ended = shutdown_sides(proxy, cap_front).await;
                return Err(unfork(BootKind::Jailer, e, ended && sides_ended));
            }
        };
        // Until the boot has its answer, this future is all that knows the process: a boot that
        // ends without one (a panic, a runtime that shuts down) kills it on its way out.
        let mut unanswered = KillUnlessAnswered(Some(pidfd.clone()));
        let exit_rx = match crate::spawner::wait_in_thread(format!("hostside-runner-wait-{pid}"), child) {
            Ok(rx) => rx,
            Err((e, ended)) => {
                let sides_ended = shutdown_sides(proxy, cap_front).await;
                return Err(unfork(BootKind::Jailer, e, ended && sides_ended));
            }
        };
        let console_path = Jail::console_path(&cfg.state_dir, req.id);
        let (_counts, console_task) = console::spawn(con, console_path, cfg.limits.console_keep_bytes, req.console_lock.clone(), req.fresh_console);
        // The guest does not outlive its proxy or cap_front (killed for flooding, or crashed):
        // the guest is killed with it, and ends as a crash.
        proxy::end_the_guest_with_its_proxy(proxy.exit_watch(), exit_rx.clone(), pidfd.clone());
        if let Some(ref cf) = cap_front {
            cap::end_the_guest_with_its_cap_front(cf.exit_watch(), exit_rx.clone(), pidfd.clone());
        }
        let mut guest = RealGuest {
            id: req.id.to_string(),
            pid,
            pidfd,
            slot: req.slot,
            jail: jail.clone(),
            audit_connections,
            proxy: tokio::sync::Mutex::new(Some(proxy)),
            cap_front: tokio::sync::Mutex::new(cap_front),
            cg: self.cg.clone(),
            disk: req.disk.to_path_buf(),
            stdin_w: Mutex::new(Some(stdin_w)),
            exit: exit_rx,
            console: Mutex::new(Some(console_task)),
            booted: None,
            linked_image,
        };
        // 5. Readiness: the ready frame, retried until the limit.
        let deadline = Instant::now() + req.ready_timeout;
        let mut attempts = 0u32;
        let mut last: String;
        loop {
            if let Waited::Exited(status) = guest.exit_now() {
                let ended = guest.abort().await;
                return Err(BootError::after_abort(BootKind::Exited, format!("the process ended before ready, {}", proxy::describe(status)), ended));
            }
            attempts += 1;
            match agent::connect(&guest.endpoint(), Duration::from_secs(1)).await {
                Err(agent::AgentError::NotTheGuest) => {
                    // Something other than the guest's Firecracker listens at its vsock: the
                    // guest is not booted, and not waited for either.
                    let ended = guest.abort().await;
                    return Err(BootError::after_abort(BootKind::Ready, agent::AgentError::NotTheGuest.to_string(), ended));
                }
                Err(e) => last = e.to_string(),
                Ok(mut conn) => match agent::read_ready(&mut conn.stream, Duration::from_secs(2)).await {
                    Ok(ready) => {
                        tracing::info!(
                            id = req.id,
                            slot = req.slot.n,
                            cid = req.slot.cid,
                            attempts,
                            work = ready.work.unwrap_or("?"),
                            build = ready.build.as_deref().unwrap_or("none"),
                            "the guest is ready"
                        );
                        guest.booted = Some(BootedInfo { started, boot_ms: started.elapsed().as_millis() as u64, work: ready.work });
                        unanswered.0 = None;
                        return Ok(guest);
                    }
                    // The image's agent speaks another protocol version: not a guest still
                    // booting, and no wait makes it one. The boot ends here, both versions
                    // in its words.
                    Err(e @ agent::AgentError::Version { .. }) => {
                        let ended = guest.abort().await;
                        return Err(BootError::after_abort(BootKind::Ready, e.to_string(), ended));
                    }
                    Err(e) => last = e.to_string(),
                },
            }
            if Instant::now() >= deadline {
                let ended = guest.abort().await;
                return Err(BootError::after_abort(BootKind::Ready, format!("no ready frame within {} s (last: {last})", req.ready_timeout.as_secs()), ended));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// The process a boot has spawned, while the boot has no answer yet. In that time the jailer
/// may not have joined `guests/<id>` (it is root and in the runner's own cgroup until it has),
/// so nothing but this future's descriptor ties it to the guest: a `clear` of the guest would
/// find its cgroups empty. If the boot's future goes without an answer (its task panicked, the
/// runtime shut down), the process is sent SIGKILL here, through its descriptor, before the
/// guest's turn is anyone else's: a process with SIGKILL pending makes no further step of its
/// own, so it never takes the slot's uid or the jail after a `clear` has let them go. A boot
/// that failed has killed it already (a second SIGKILL changes nothing; a reaped process is
/// `ESRCH`); one that answers takes the descriptor out.
struct KillUnlessAnswered(Option<Arc<linux::Pidfd>>);

impl Drop for KillUnlessAnswered {
    fn drop(&mut self) {
        if let Some(pidfd) = self.0.take() {
            let _ = pidfd.kill();
        }
    }
}

pub struct RealGuest {
    id: String,
    /// The jailer's pid, which is Firecracker's (the jailer execs it in place).
    pid: u32,
    /// Its descriptor: the only way the runner signals it.
    pidfd: Arc<linux::Pidfd>,
    slot: Slot,
    jail: Jail,
    /// The session's setting as it came out (HS-111).
    audit_connections: bool,
    proxy: tokio::sync::Mutex<Option<ProxyProcess>>,
    cap_front: tokio::sync::Mutex<Option<CapFrontProcess>>,
    cg: Cgroups,
    disk: PathBuf,
    /// The jailer's stdin, held open and never written (Firecracker's serial wants one); let go
    /// when the guest ends.
    stdin_w: Mutex<Option<std::io::PipeWriter>>,
    /// None while it runs; `Some(status)` once it has ended.
    exit: watch::Receiver<Option<Option<ExitStatus>>>,
    console: Mutex<Option<tokio::task::JoinHandle<io::Result<()>>>>,
    pub booted: Option<BootedInfo>,
    /// The image the jail linked (see `Booted::image`).
    linked_image: Option<Linked>,
}

impl RealGuest {
    /// The agent's socket and who must be listening there: the guest's Firecracker, as its slot's uid.
    fn endpoint(&self) -> agent::Endpoint {
        agent::Endpoint { path: self.jail.vsock.clone(), pid: self.pid, uid: self.slot.vm_uid, gid: self.slot.vm_uid, pidfd: Some(self.pidfd.clone()) }
    }

    /// A boot that failed after the process started: SIGKILL (through the pidfd: a process that
    /// was reaped already is signalled no more, and nobody else is), then everything removed.
    ///
    /// A process still there 5 s after its SIGKILL holds its slot's uid and CID: nothing is
    /// removed under it (its jail, its cgroups, the disk as the guest's), and false comes back.
    async fn abort(&self) -> bool {
        let _ = self.pidfd.kill();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.exit.clone().wait_for(|s| s.is_some())).await;
        if !self.exit_now().exited() && self.pidfd.unreaped() {
            tracing::error!(id = %self.id, slot = self.slot.n, "a failed boot's process survived SIGKILL for 5 s: its jail and cgroups stay, its slot taken");
            if let Some(mut cf) = self.cap_front.lock().await.take() {
                let _ = cf.revoke().await;
                let _ = cf.shutdown().await;
            }
            let _ = self.cg.kill_cap_front(&self.id).await;
            if let Some(p) = self.proxy.lock().await.take() {
                let _ = p.shutdown_checked().await;
            }
            let _ = self.cg.kill_proxy(&self.id).await;
            return false;
        }
        let fin = self.finish().await;
        !fin.cap_front_survived && !fin.proxy_survived && !fin.guest_survived
    }

    /// Shuts down `hostside-proxy` and `hostside-gateway-front` and `cgroup.kill`s their cgroups.
    /// Returns `(counters, proxy_survived, cap_front_survived, connections)`: the proxy's
    /// records drained before it is let go (HS-111), when the recording was on.
    async fn shutdown_sides_inner(&self) -> (Option<Counters>, bool, bool, Collected) {
        let (counters, proxy_exited, connections) = match self.proxy.lock().await.take() {
            Some(p) => {
                let s = p.shutdown_collecting().await;
                (s.counters, s.exited, s.connections)
            }
            // Taken already (an end taken up): its records went with it. A session that ran
            // with the recording on has none of them left to read: lost, unless the first
            // attempt had written its file (which `records::write` then keeps).
            None => (None, true, if self.audit_connections { Collected::on() } else { Collected::off() }),
        };
        let proxy_empty = self.cg.kill_proxy(&self.id).await;
        let proxy_survived = !proxy_exited || !proxy_empty;
        let cap_front_exited = match self.cap_front.lock().await.take() {
            Some(cf) => {
                let (_cf_counters, exited) = cf.shutdown().await;
                exited
            }
            None => true,
        };
        let cf_empty = self.cg.kill_cap_front(&self.id).await;
        let cap_front_survived = !cap_front_exited || !cf_empty;
        (counters, proxy_survived, cap_front_survived, connections)
    }

    async fn finish_inner(&self) -> Final {
        let (counters, proxy_survived, cap_front_survived, connections) = self.shutdown_sides_inner().await;
        self.stdin_w.lock().unwrap().take();
        let console = self.console.lock().unwrap().take();
        if let Some(task) = console {
            let _ = tokio::time::timeout(CONSOLE_DRAIN_WAIT, task).await;
        }
        // The guest's own cgroup: its process is gone (this runs once it is), so whatever is
        // still in `guests/<id>` is something it left behind under the slot's uid. Killed
        // through the cgroup; if the cgroup will not empty, the slot's uid is still in use.
        let guest_survived = !self.cg.kill_guest(&self.id).await;
        // cpu.stat once more, before the cgroup goes.
        let cpu_usec = self.cg.cpu_usec(&self.id);
        if let Err(e) = Jail::park_disk(&self.disk) {
            tracing::warn!(id = %self.id, error = %e, "the disk was not taken back");
        }
        if !cap_front_survived && !proxy_survived && !guest_survived {
            if let Err(e) = self.jail.remove() {
                tracing::warn!(id = %self.id, error = %e, "the jail was not removed");
            }
            if let Err(e) = self.cg.remove(&self.id) {
                tracing::warn!(id = %self.id, error = %e, "the cgroups were not removed");
            }
        } else {
            tracing::error!(
                id = %self.id,
                slot = self.slot.n,
                cap_front_survived,
                proxy_survived,
                guest_survived,
                "a process survived its cgroup's kill: its cgroup and jail stay, its slot quarantined"
            );
        }
        tracing::debug!(
            id = %self.id,
            cpu_usec,
            counters_read = counters.is_some(),
            egress = counters.as_ref().map_or(0, |c| c.egress_bytes),
            ingress = counters.as_ref().map_or(0, |c| c.ingress_bytes),
            cap_front_survived,
            proxy_survived,
            guest_survived,
            "the guest is finished"
        );
        Final { cpu_usec, counters, connections, cap_front_survived, proxy_survived, guest_survived }
    }
}

/// What the launcher measured of a boot, kept on the guest until the runtime has it.
#[derive(Clone, Copy, Debug)]
pub struct BootedInfo {
    pub started: Instant,
    pub boot_ms: u64,
    pub work: Option<&'static str>,
}

impl RealGuest {
    fn into_booted(self) -> Booted {
        let info = self.booted.unwrap_or(BootedInfo { started: Instant::now(), boot_ms: 0, work: None });
        let image = self.linked_image.clone();
        let audit_connections = self.audit_connections;
        Booted { handle: Box::new(self), started: info.started, boot_ms: info.boot_ms, work: info.work, image, audit_connections }
    }
}

impl GuestHandle for RealGuest {
    fn halt(&self, ack: Duration) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move { agent::halt(&self.endpoint(), HALT_CONNECT, ack).await.map_err(|e| e.to_string()) })
    }

    fn wait_exit(&self, limit: Duration) -> BoxFut<'_, Waited> {
        Box::pin(wait_on(&self.exit, limit))
    }

    fn kill(&self) -> io::Result<()> {
        self.pidfd.kill()
    }

    fn exit_now(&self) -> Waited {
        waited_now(&self.exit)
    }

    fn set_policy<'a>(&'a self, policy: &'a Policy) -> BoxFut<'a, Result<(), String>> {
        Box::pin(async move {
            // The client is held for the whole swap: its line's write (5 s at most) and its
            // `ok`'s wait in its turn (`SILENCE_MAX`, 30 s, at most), so a read or a shutdown
            // behind it waits up to 35 s. The swap's caller holds the guest's turn throughout, so
            // no end begins under it.
            match self.proxy.lock().await.as_mut() {
                Some(p) => p.set_policy(policy).await.map_err(|e| e.to_string()),
                None => Err("the proxy is gone".into()),
            }
        })
    }

    fn revoke_cap_front(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            match self.cap_front.lock().await.as_mut() {
                Some(cf) => cf.revoke().await.map_err(|e| e.to_string()),
                None => Err("hostside-gateway-front is gone".into()),
            }
        })
    }

    fn counters(&self) -> BoxFut<'_, Result<Counters, String>> {
        Box::pin(async move {
            // The client is held for the question alone (its place, then its line, whose write
            // takes 5 s at most); the answer is waited for with it free, so a read holds up a
            // policy swap or an end no longer than that (HS-59).
            let answer = match self.proxy.lock().await.as_mut() {
                Some(p) => p.ask_counters().await.map_err(|e| e.to_string())?,
                None => return Err("the proxy is gone".into()),
            };
            answer.counters().await.map_err(|e| e.to_string())
        })
    }

    fn cpu_usec(&self) -> Option<u64> {
        self.cg.cpu_usec(&self.id)
    }

    fn agent_endpoint(&self) -> Option<agent::Endpoint> {
        Some(self.endpoint())
    }

    fn shutdown_sides(&self) -> BoxFut<'_, (Option<Counters>, Collected)> {
        Box::pin(async move {
            let (counters, _, _, connections) = self.shutdown_sides_inner().await;
            (counters, connections)
        })
    }

    fn finish(&self) -> BoxFut<'_, Final> {
        Box::pin(async move { self.finish_inner().await })
    }
}

// ------------------------------------------------------------------ the fake

/// What a fake guest does, set by a test before it boots.
#[derive(Clone, Debug, Default)]
pub struct FakeBehaviours {
    pub boot_delay: Duration,
    pub fail_boot: bool,
    /// A failed boot's process survives its SIGKILL (with `fail_boot`).
    pub fail_boot_survives: bool,
    /// The guest ends on its own after this (a crash); the status is `exit_status` or 127.
    pub exit_after: Option<Duration>,
    pub exit_status: Option<i32>,
    /// That end comes with no status (as a real guest's whose wait failed).
    pub exit_without_status: bool,
    /// `halt` does nothing: the grace and SIGKILL are what ends the guest.
    pub ignore_halt: bool,
    /// `revoke_cap_front` fails.
    pub revoke_fails: bool,
    /// How long `set_policy` takes.
    pub policy_takes: Duration,
    /// As `ignore_halt`, for the one guest of this id.
    pub ignore_halt_of: Option<String>,
    /// SIGKILL does nothing either: an uninterruptible process; the slot must stay taken.
    pub ignore_kill: bool,
    /// `hostside-gateway-front` survives SIGKILL at finish, quarantining the slot (`H-11`).
    pub cap_front_survives: bool,
    /// `hostside-proxy` survives SIGKILL at finish, quarantining the slot (`Q-1`).
    pub proxy_survives: bool,
    /// The guest's own cgroup will not empty at finish: something its process left behind.
    pub guest_cgroup_survives: bool,
    pub halt_takes: Duration,
    /// The agent's socket is served by another process than the guest's (a planted socket):
    /// the pid the guest's process is said to have.
    pub agent_peer_pid: Option<u32>,
    /// The proxy never gave its counters (killed, or deaf to every question): the end has none.
    pub no_counters: bool,
    /// The identity a boot reports for the image its jail linked, instead of the configured
    /// file's own (an image replaced between its hash and its link).
    pub linked_ident: Option<Ident>,
    /// A file that is not the configured one is what the jail links: its identity and path are
    /// reported (an image replaced after the link; the configured path is not the linked file).
    pub linked_path: Option<PathBuf>,
    /// The fake's proxy does not keep connection records (HS-111): a proxy from before them,
    /// whose `ready` says nothing of `connections`, asked for none.
    pub proxy_lacks_records: bool,
    /// What a fake guest's end hands back of its connection records (HS-111): the default is
    /// a session that ran off.
    pub connections: Collected,
}

/// A boot recorded by [`FakeLauncher`], for tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedBoot {
    pub id: String,
    pub daemon_entrypoint: Option<String>,
    pub bundle: Option<PathBuf>,
    pub cap_enabled: bool,
    pub fresh_console: bool,
    pub new_workspace: bool,
}

/// What the fake launcher and its guests share.
pub struct FakeState {
    pub behaviours: Mutex<FakeBehaviours>,
    /// The CPU time every fake guest reports.
    pub cpu: AtomicU64,
    /// The guests' cgroups cannot be read.
    pub cpu_unread: std::sync::atomic::AtomicBool,
    pub egress: AtomicU64,
    pub ingress: AtomicU64,
    /// The names every fake guest's proxy reports.
    pub names: Mutex<std::collections::BTreeMap<String, crate::meta::NameCounts>>,
    /// Guests alive now.
    pub alive: AtomicU64,
    /// The sockets the fake guests answer `open` on, by id.
    pub socks: Mutex<std::collections::HashMap<String, PathBuf>>,
    /// Halts the guests were asked for.
    pub halts: AtomicU64,
    /// Finishes the guests went through.
    pub finishes: AtomicU64,
    /// `clear` calls, by the id each named: what a guest left, asked to go.
    pub cleared: Mutex<Vec<String>>,
    /// `revoke_cap_front` calls received.
    pub cap_revokes: AtomicU64,
    /// How many of them had come when each halt was asked for.
    pub revokes_at_halt: Mutex<Vec<u64>>,
    /// Connections the fake vsocks took, and the `CONNECT` lines that came on them.
    pub vsock_connections: AtomicU64,
    pub vsock_connect_lines: AtomicU64,
    /// Every boot request seen.
    pub boots: Mutex<Vec<RecordedBoot>>,
}

/// A launcher for tests: no jailer, no Firecracker. It can fail a boot, end a guest on its
/// own, ignore a halt, and it keeps counters a test may move.
#[derive(Clone)]
pub struct FakeLauncher {
    pub state: Arc<FakeState>,
}

impl Default for FakeLauncher {
    fn default() -> Self {
        FakeLauncher::new()
    }
}

impl FakeLauncher {
    pub fn new() -> FakeLauncher {
        FakeLauncher {
            state: Arc::new(FakeState {
                behaviours: Mutex::new(FakeBehaviours { halt_takes: Duration::from_millis(50), ..Default::default() }),
                cpu: AtomicU64::new(0),
                cpu_unread: std::sync::atomic::AtomicBool::new(false),
                egress: AtomicU64::new(0),
                ingress: AtomicU64::new(0),
                names: Mutex::new(Default::default()),
                alive: AtomicU64::new(0),
                socks: Mutex::new(Default::default()),
                halts: AtomicU64::new(0),
                finishes: AtomicU64::new(0),
                cleared: Mutex::new(Vec::new()),
                cap_revokes: AtomicU64::new(0),
                revokes_at_halt: Mutex::new(Vec::new()),
                vsock_connections: AtomicU64::new(0),
                vsock_connect_lines: AtomicU64::new(0),
                boots: Mutex::new(Vec::new()),
            }),
        }
    }

    pub fn set(&self, f: impl FnOnce(&mut FakeBehaviours)) {
        f(&mut self.state.behaviours.lock().unwrap());
    }

    /// Adds to the CPU counter the guests report.
    pub fn burn(&self, usec: u64) {
        self.state.cpu.fetch_add(usec, Ordering::SeqCst);
    }

    pub fn alive(&self) -> u64 {
        self.state.alive.load(Ordering::SeqCst)
    }
}

impl Launcher for FakeLauncher {
    fn boot<'a>(&'a self, req: BootRequest<'a>) -> BoxFut<'a, Result<Booted, BootError>> {
        Box::pin(async move {
            let call_start = Instant::now();
            self.state.boots.lock().unwrap().push(RecordedBoot {
                id: req.id.to_string(),
                daemon_entrypoint: req.daemon_entrypoint.clone(),
                bundle: req.bundle.map(Path::to_path_buf),
                cap_enabled: req.cap_enabled,
                fresh_console: req.fresh_console,
                new_workspace: req.new_workspace,
            });
            let b = self.state.behaviours.lock().unwrap().clone();
            tokio::time::sleep(b.boot_delay).await;
            if b.fail_boot {
                return Err(BootError::after_abort(BootKind::Ready, "no ready frame within 30 s (fake)", !b.fail_boot_survives));
            }
            let (exit_tx, exit_rx) = watch::channel(None);
            let exit_tx = Arc::new(exit_tx);
            self.state.alive.fetch_add(1, Ordering::SeqCst);
            if let Some(d) = b.exit_after {
                let tx = exit_tx.clone();
                let raw = b.exit_status.map(|c| c << 8).unwrap_or(0x7f00);
                let status = (!b.exit_without_status).then(|| ExitStatus::from_raw(raw));
                tokio::spawn(async move {
                    tokio::time::sleep(d).await;
                    let _ = tx.send(Some(status));
                });
            }
            Ok(Booted {
                handle: Box::new(FakeGuest { id: req.id.to_string(), state: self.state.clone(), exit_tx, exit: exit_rx }),
                started: call_start,
                boot_ms: call_start.elapsed().as_millis() as u64,
                work: Some("rw"),
                image: {
                    let path = b.linked_path.clone().unwrap_or_else(|| req.image.to_path_buf());
                    Ident::of(&path).ok().map(|i| Linked { ident: b.linked_ident.unwrap_or(i), path })
                },
                audit_connections: req.audit_connections && !b.proxy_lacks_records,
            })
        })
    }

    /// As the real one: true, unless what was left will not die (`ignore_kill`, or one of the
    /// cgroups that will not empty).
    fn clear<'a>(&'a self, id: &'a str) -> BoxFut<'a, bool> {
        Box::pin(async move {
            self.state.cleared.lock().unwrap().push(id.to_string());
            let b = self.state.behaviours.lock().unwrap();
            !(b.ignore_kill || b.guest_cgroup_survives || b.proxy_survives || b.cap_front_survives)
        })
    }
}

pub struct FakeGuest {
    id: String,
    state: Arc<FakeState>,
    /// As a real guest's waiter has it: `Some(status)` once ended, `None` inside for no status.
    exit_tx: Arc<watch::Sender<Option<Option<ExitStatus>>>>,
    exit: watch::Receiver<Option<Option<ExitStatus>>>,
}

impl GuestHandle for FakeGuest {
    fn halt(&self, _ack: Duration) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.state.revokes_at_halt.lock().unwrap().push(self.state.cap_revokes.load(Ordering::SeqCst));
            self.state.halts.fetch_add(1, Ordering::SeqCst);
            let b = self.state.behaviours.lock().unwrap().clone();
            if b.ignore_halt || b.ignore_halt_of.as_deref() == Some(self.id.as_str()) {
                return Ok(());
            }
            let tx = self.exit_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(b.halt_takes).await;
                let _ = tx.send(Some(Some(ExitStatus::from_raw(0))));
            });
            Ok(())
        })
    }

    fn wait_exit(&self, limit: Duration) -> BoxFut<'_, Waited> {
        Box::pin(wait_on(&self.exit, limit))
    }

    fn kill(&self) -> io::Result<()> {
        if self.state.behaviours.lock().unwrap().ignore_kill {
            return Ok(());
        }
        let _ = self.exit_tx.send(Some(Some(ExitStatus::from_raw(libc::SIGKILL))));
        Ok(())
    }

    fn exit_now(&self) -> Waited {
        waited_now(&self.exit)
    }

    fn set_policy(&self, _policy: &Policy) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            let takes = self.state.behaviours.lock().unwrap().policy_takes;
            tokio::time::sleep(takes).await;
            Ok(())
        })
    }

    fn revoke_cap_front(&self) -> BoxFut<'_, Result<(), String>> {
        Box::pin(async move {
            self.state.cap_revokes.fetch_add(1, Ordering::SeqCst);
            if self.state.behaviours.lock().unwrap().revoke_fails {
                return Err("the front does not revoke (fake)".into());
            }
            Ok(())
        })
    }

    fn counters(&self) -> BoxFut<'_, Result<Counters, String>> {
        Box::pin(async move { Ok(self.counters_now()) })
    }

    fn cpu_usec(&self) -> Option<u64> {
        (!self.state.cpu_unread.load(Ordering::SeqCst)).then(|| self.state.cpu.load(Ordering::SeqCst))
    }

    fn agent_endpoint(&self) -> Option<agent::Endpoint> {
        let path = self.state.socks.lock().unwrap().get(&self.id).cloned()?;
        let mut ep = agent::Endpoint::own(path);
        if let Some(pid) = self.state.behaviours.lock().unwrap().agent_peer_pid {
            ep.pid = pid;
        }
        Some(ep)
    }

    fn shutdown_sides(&self) -> BoxFut<'_, (Option<Counters>, Collected)> {
        Box::pin(async move { (self.last_counters(), self.state.behaviours.lock().unwrap().connections.clone()) })
    }

    fn finish(&self) -> BoxFut<'_, Final> {
        Box::pin(async move {
            self.state.finishes.fetch_add(1, Ordering::SeqCst);
            self.state.alive.fetch_sub(1, Ordering::SeqCst);
            let b = self.state.behaviours.lock().unwrap();
            let cap_front_survived = b.cap_front_survives;
            let proxy_survived = b.proxy_survives;
            let guest_survived = b.guest_cgroup_survives;
            let connections = b.connections.clone();
            drop(b);
            Final { cpu_usec: self.cpu_usec(), counters: self.last_counters(), connections, cap_front_survived, proxy_survived, guest_survived }
        })
    }
}

impl FakeGuest {
    /// What the end has of the proxy's counters.
    fn last_counters(&self) -> Option<Counters> {
        (!self.state.behaviours.lock().unwrap().no_counters).then(|| self.counters_now())
    }

    fn counters_now(&self) -> Counters {
        Counters {
            granted: 0,
            tunnels_open: 0,
            refused: Default::default(),
            warned: Default::default(),
            egress_bytes: self.state.egress.load(Ordering::SeqCst),
            ingress_bytes: self.state.ingress.load(Ordering::SeqCst),
            names: self.state.names.lock().unwrap().clone(),
        }
    }
}

/// A fake Firecracker on a Unix socket: every connection gets the `OK` of the `CONNECT`
/// handshake, then `on_stream`. The connections and the `CONNECT` lines are counted in `state`.
pub fn fake_vsock(path: &Path, on_stream: Arc<dyn Fn(tokio::net::UnixStream) + Send + Sync>, state: Arc<FakeState>) -> io::Result<tokio::task::JoinHandle<()>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    Ok(tokio::spawn(async move {
        loop {
            let (mut s, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => break,
            };
            let f = on_stream.clone();
            let state = state.clone();
            state.vsock_connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                let mut line = Vec::new();
                loop {
                    match s.read(&mut byte).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            line.push(byte[0]);
                            if byte[0] == b'\n' {
                                break;
                            }
                        }
                    }
                }
                if !line.starts_with(b"CONNECT ") {
                    return;
                }
                state.vsock_connect_lines.fetch_add(1, Ordering::SeqCst);
                if s.write_all(b"OK 2500\n").await.is_err() {
                    return;
                }
                f(s);
            });
        }
    }))
}

/// Binds a fake vsock for a guest and remembers it: a test calls this before `open`.
pub fn fake_agent_socket(l: &FakeLauncher, id: &str, dir: &Path, on_stream: impl Fn(tokio::net::UnixStream) + Send + Sync + 'static) -> PathBuf {
    let path = dir.join(format!("fake-{id}.sock"));
    let on: Arc<dyn Fn(tokio::net::UnixStream) + Send + Sync> = Arc::new(on_stream);
    fake_vsock(&path, on, l.state.clone()).expect("the fake vsock binds");
    l.state.socks.lock().unwrap().insert(id.to_string(), path.clone());
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jailer_limits_files_to_the_admitted_disk_size() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default());
        let policy = Policy::default();
        let req = BootRequest {
            id: "guest", slot: cfg.slot(0), vcpus: 1, mem_mib: 512, policy: &policy,
            ready_timeout: Duration::from_secs(1), disk: Path::new("work.ext4"),
            disk_size_bytes: 67_108_864, daemon_entrypoint: None, bundle: None,
            cap_enabled: false, audit_connections: false, console_lock: console::new_lock(),
            image: &cfg.image, fresh_console: true, new_workspace: true,
        };
        let cmd = jailer_command(&cfg, &req, "hostside/guests");
        let args: Vec<_> = cmd.get_args().collect();
        let limit = args.iter().position(|a| *a == "--resource-limit").unwrap();
        let separator = args.iter().position(|a| *a == "--").unwrap();
        assert_eq!(args[limit + 1], "fsize=67108864");
        assert!(limit + 1 < separator, "the limit belongs to the jailer");
    }

    #[test]
    fn a_boot_that_goes_without_an_answer_kills_what_it_spawned() {
        let sleeper = || Command::new("sleep").arg("60").spawn().expect("sleep starts");
        // Dropped with the descriptor in it (the boot's future unwound or was dropped): SIGKILL.
        let mut child = sleeper();
        let guard = KillUnlessAnswered(Some(Arc::new(linux::Pidfd::open(child.id()).unwrap())));
        assert!(child.try_wait().unwrap().is_none());
        drop(guard);
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        // The boot answered and took the descriptor out: the process is left to its session.
        let mut child = sleeper();
        let mut guard = KillUnlessAnswered(Some(Arc::new(linux::Pidfd::open(child.id()).unwrap())));
        guard.0 = None;
        drop(guard);
        std::thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none(), "not killed");
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
