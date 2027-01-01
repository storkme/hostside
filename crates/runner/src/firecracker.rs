//! The launcher of a Linux host: Firecracker through the jailer, each guest and its two side
//! processes in a cgroup of its own.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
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
use crate::launcher::{wait_on, waited_now, BootError, BootKind, BootRequest, Booted, BoxFut, Final, GuestHandle, Launcher, Stale, Waited, CONSOLE_DRAIN_WAIT, HALT_CONNECT};
use crate::linux::{JailerDrop, KilledFirst};
use crate::os::{self, Bounds};
use crate::proxy::{self, Counters, Policy, ProxyProcess};
use crate::records::Collected;
use crate::spawner::Spawner;

/// How far past its admitted memory a guest's cgroup may go before the kernel kills it, in MiB.
/// The kernel holds a writer at `memory.high` only once what it wrote is charged, so writers run
/// past it: 44 MiB at the most measured, on a slow disk (HS-342). Not counted in the budget: only
/// a guest that is being held there uses it.
const HELD_MIB: u64 = 128;

/// `memory.high` and `memory.max` of a guest's cgroup, in bytes. The host's page cache for the
/// guest's disk is charged there too. When the guest has touched all of its memory, a burst of
/// writes fills what is left with dirty pages, and a kernel with the multi-gen LRU then kills
/// Firecracker instead of waiting for the disk (HS-342). At `memory.high` the writer waits. It
/// lies an eighth of the overhead below what the guest was admitted at, but never where memory
/// that cannot be reclaimed would reach it, which would slow the guest for good: the host's page
/// tables, 16 bytes for each 4 KiB page of the guest, and 16 MiB for Firecracker and the
/// kernel's own. The maximum is [`HELD_MIB`] above what the guest was admitted at.
fn memory_limits(mem_mib: u32, overhead_mib: u32) -> (u64, u64) {
    let (mem, overhead) = (u64::from(mem_mib) << 20, u64::from(overhead_mib) << 20);
    let admitted = mem + overhead;
    let max = admitted + (HELD_MIB << 20);
    let unreclaimable = mem / 256 + (16 << 20);
    ((admitted - overhead / 8).max(mem + unreclaimable).min(max), max)
}

fn jailer_command(cfg: &Config, req: &BootRequest<'_>, parent_cgroup: &str) -> Command {
    let (mem_high, mem_max) = memory_limits(req.mem_mib, req.limits.vmm_overhead_mib);
    let mut cmd = Command::new(&cfg.jailer);
    cmd.arg("--id").arg(req.id)
        .arg("--exec-file").arg(&cfg.firecracker)
        .arg("--uid").arg(req.slot.vm_uid.to_string())
        .arg("--gid").arg(req.slot.vm_uid.to_string())
        .arg("--chroot-base-dir").arg(cfg.state_dir.join("jail"))
        .arg("--cgroup-version").arg("2")
        .arg("--parent-cgroup").arg(parent_cgroup)
        .arg("--cgroup").arg(format!("memory.high={mem_high}"))
        .arg("--cgroup").arg(format!("memory.max={mem_max}"))
        .arg("--cgroup").arg("pids.max=64")
        .arg("--resource-limit").arg(format!("fsize={}", req.disk_size_bytes))
        .arg("--").arg("--config-file").arg("/vm.json").arg("--no-api");
    cmd
}

pub struct RealLauncher {
    pub cfg: Arc<Config>,
    pub cg: Cgroups,
    pub spawner: Spawner,
}

impl Launcher for RealLauncher {
    fn shares_base_image(&self) -> bool {
        true
    }

    fn keeps_guest_cache(&self) -> bool {
        true
    }

    fn kills_first(&self) -> bool {
        true
    }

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

    fn reconcile(&self) -> Option<Stale> {
        Some(self.cg.reconcile())
    }

    fn memory_available(&self) -> Option<u64> {
        self.cg.memory_available()
    }

    fn memory_max(&self) -> Option<u64> {
        self.cg.memory_max()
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
            shared_root: req.shared_root,
            cache_keep_mib: req.cache_keep_mib,
        };
        // `req.image` is the configured image, or the client's own copy of it for a shared root.
        if let Err(e) = jail.build(&cfg.kernel, req.image, req.disk, req.bundle, req.slot, req.vcpus, req.mem_mib, &boot_opts) {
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
        os::chmod(&jail.proxy_sock, 0o600).map_err(|e| made(BootKind::Io, e))?;
        os::give_to(&jail.proxy_sock, req.slot.vm_uid, req.slot.vm_uid).map_err(|e| made(BootKind::Io, e))?;
        let cgroup_procs = CString::new(self.cg.make_proxy_cgroup(req.id, req.limits.proxy_mem_mib as u64 * 1024 * 1024).map_err(|e| made(BootKind::Io, e))?.as_os_str().as_bytes())
            .map_err(|e| made(BootKind::Io, io::Error::new(io::ErrorKind::InvalidInput, e)))?;
        let spec = proxy::ProxySpec {
            path: cfg.proxy.clone(),
            own: cfg.own_addresses.clone(),
            tls_name_check: cfg.tls_name_check,
            uid: req.slot.proxy_uid,
            gid: req.slot.proxy_uid,
            listener: listener.as_raw_fd(),
            bounds: Bounds { cgroup_procs },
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
            if let Err(e) = os::chmod(&jail.cap_sock, 0o600).and_then(|()| os::give_to(&jail.cap_sock, req.slot.vm_uid, req.slot.vm_uid)) {
                let ended = shutdown_proxy_only(proxy).await;
                return Err(if ended { made(BootKind::Io, e) } else { BootError::after_abort(BootKind::Io, e.to_string(), false) });
            }
            let cf_cg = match self.cg.make_cap_front_cgroup(req.id, req.limits.cap_front_mem_mib as u64 * 1024 * 1024)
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
                bounds: Bounds { cgroup_procs: cf_cg },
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
        let mut child = match spawn_jailer(&self.spawner, cmd, stdin_r, con_w, con_w2, req.killed_first).await {
            Ok((c, missed)) => {
                if missed {
                    // Not the boot's failure: the guest runs at 0, as every other guest.
                    tracing::warn!(id = req.id, "the guest was to be killed first (killed_first), and its oom_score_adj of 1000 was not written: it runs at 0, as every other guest");
                }
                c
            }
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
        let pidfd = match os::Pidfd::open(pid) {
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
        let (_counts, console_task) = console::spawn(con, console_path, req.limits.console_keep_bytes, req.console_lock.clone(), req.fresh_console);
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
        let deadline = Instant::now() + req.limits.ready_timeout();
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
                return Err(BootError::after_abort(BootKind::Ready, format!("no ready frame within {} s (last: {last})", req.limits.ready_timeout().as_secs()), ended));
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
struct KillUnlessAnswered(Option<Arc<os::Pidfd>>);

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
    pidfd: Arc<os::Pidfd>,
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
        agent::Endpoint { path: self.jail.vsock.clone(), pid: self.pid, uid: self.slot.vm_uid, gid: self.slot.vm_uid, pidfd: Some(self.pidfd.clone()), handshake: true }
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
        // cpu.stat and cpu.pressure once more, before the cgroup goes. And memory.events: whether an OOM killer
        // of the host killed the guest. `cgroup.kill` above does not count there.
        let cpu_usec = self.cg.cpu_usec(&self.id);
        let cpu_wait_usec = self.cg.cpu_wait_usec(&self.id);
        let oom_kills = self.cg.oom_kills(&self.id);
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
        if oom_kills.is_some_and(|n| n > 0) {
            tracing::warn!(id = %self.id, oom_kills, "an OOM killer of the host killed a process of the guest's cgroup");
        }
        Final { cpu_usec, cpu_wait_usec, counters, connections, cap_front_survived, proxy_survived, guest_survived, oom_kills }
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
    fn halt(&self, ack: Duration) -> BoxFut<'_, Result<Option<u64>, String>> {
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

    fn kill_cap_front(&self) -> BoxFut<'_, bool> {
        Box::pin(self.cg.kill_cap_front(&self.id))
    }

    fn kill_sides(&self) -> BoxFut<'_, ()> {
        Box::pin(async move {
            let _ = self.cg.kill_cap_front(&self.id).await;
            let _ = self.cg.kill_proxy(&self.id).await;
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

    fn cpu_wait_usec(&self) -> Option<u64> {
        self.cg.cpu_wait_usec(&self.id)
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

/// The jailer's command, forked from the spawner's thread with the parent-death signal: its
/// stdio are the pipes the runner made (`std::io::pipe`: close on exec, so nothing leaks in).
/// With `killed_first` its `oom_score_adj` is 1000, not 0; the flag beside the child is true
/// when that write failed (the child runs at 0 then), for the caller to log.
async fn spawn_jailer(
    spawner: &Spawner,
    cmd: Command,
    stdin: std::io::PipeReader,
    stdout: std::io::PipeWriter,
    stderr: std::io::PipeWriter,
    killed_first: bool,
) -> io::Result<(std::process::Child, bool)> {
    spawn_jailer_at(spawner, cmd, stdin, stdout, stderr, killed_first.then_some(crate::linux::OOM_SCORE_ADJ)).await
}

/// [`spawn_jailer`], the file a `killed_first` child writes 1000 to named (a test names one
/// that is not there, to see the failure's way).
async fn spawn_jailer_at(
    spawner: &Spawner,
    mut cmd: Command,
    stdin: std::io::PipeReader,
    stdout: std::io::PipeWriter,
    stderr: std::io::PipeWriter,
    killed_first: Option<&'static std::ffi::CStr>,
) -> io::Result<(std::process::Child, bool)> {
    use std::os::fd::AsRawFd as _;
    // The child's word that its 1000 was not written: a socket pair, close-on-exec (std makes
    // it so), made here before the fork. The child writes its byte before its exec, and the
    // spawn returns only after the exec, so a read once it has returned finds the byte if one
    // was written; it never waits (non-blocking).
    let said = match killed_first {
        Some(file) => {
            let (reader, writer) = std::os::unix::net::UnixStream::pair()?;
            reader.set_nonblocking(true)?;
            Some((file, reader, writer))
        }
        None => None,
    };
    let jailer_drop = JailerDrop { parent_pid: spawner.parent_pid(), killed_first: said.as_ref().map(|(file, _, w)| KilledFirst { file, missed: w.as_raw_fd() }) };
    // Safety: prctl, getppid, the write of `oom_score_adj` and one byte's write alone
    // (`JailerDrop::apply`); the writer's descriptor stays open here until the spawn returns.
    unsafe {
        cmd.pre_exec(move || jailer_drop.apply());
    }
    cmd.stdin(Stdio::from(stdin)).stdout(Stdio::from(stdout)).stderr(Stdio::from(stderr));
    let child = spawner.spawn(cmd).await?;
    let missed = match said {
        Some((_, mut reader, writer)) => {
            drop(writer);
            let mut byte = [0u8; 1];
            matches!(std::io::Read::read(&mut reader, &mut byte), Ok(1))
        }
        None => false,
    };
    Ok((child, missed))
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;

    #[test]
    fn jailer_limits_files_to_the_admitted_disk_size() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::for_tests(dir.path().to_path_buf(), dir.path().join("api.sock"), Default::default());
        let policy = Policy::default();
        let req = BootRequest {
            id: "guest", slot: cfg.slot(0), vcpus: 1, mem_mib: 512, policy: &policy,
            limits: cfg.limits, disk: Path::new("work.ext4"),
            disk_size_bytes: 67_108_864, daemon_entrypoint: None, bundle: None,
            cap_enabled: false, audit_connections: false, console_lock: console::new_lock(),
            image: &cfg.image, fresh_console: true, new_workspace: true, shared_root: false, cache_keep_mib: None, killed_first: false,
        };
        let cmd = jailer_command(&cfg, &req, "hostside/guests");
        let args: Vec<_> = cmd.get_args().collect();
        let limit = args.iter().position(|a| *a == "--resource-limit").unwrap();
        let separator = args.iter().position(|a| *a == "--").unwrap();
        assert_eq!(args[limit + 1], "fsize=67108864");
        assert!(limit + 1 < separator, "the limit belongs to the jailer");
        // 512 MiB and the overhead of 128: the writer waits at 624, and the kill is at 768.
        for want in ["memory.high=654311424", "memory.max=805306368"] {
            let at = args.iter().position(|a| *a == want).unwrap_or_else(|| panic!("no {want} in {args:?}"));
            assert_eq!(args[at - 1], "--cgroup");
            assert!(at < separator, "the limit belongs to the jailer");
        }
    }

    #[test]
    fn a_writer_waits_well_before_the_kill() {
        const MIB: u64 = 1 << 20;
        assert_eq!(memory_limits(3072, 128), (3184 * MIB, 3328 * MIB));
        assert_eq!(memory_limits(3072, 512), (3520 * MIB, 3712 * MIB));
        // 24 GiB: 96 MiB of page tables and 16 more end where the eighth begins.
        assert_eq!(memory_limits(24 << 10, 128), ((24 << 30) + 112 * MIB, (24 << 30) + 256 * MIB));
        // Above, the page tables push it up, and from 60 GiB it is the maximum: no throttle.
        assert_eq!(memory_limits(32 << 10, 128), ((32 << 30) + 144 * MIB, (32 << 30) + 256 * MIB));
        assert_eq!(memory_limits(64 << 10, 128), ((64 << 30) + 256 * MIB, (64 << 30) + 256 * MIB));
        // The smallest overhead a config may name.
        assert_eq!(memory_limits(256, 1), (273 * MIB, 385 * MIB));
    }

    #[tokio::test]
    async fn the_jailer_starts_at_oom_score_adj_zero() {
        // This process raised (no privilege needed), so that 0 is the child's own doing. Where
        // the value cannot be moved between 0 and 100, a child could not reach 0 either: skipped.
        let own = "/proc/self/oom_score_adj";
        if std::fs::write(own, "0\n").is_err() || std::fs::write(own, "100\n").is_err() {
            eprintln!("skipping: this process's oom_score_adj cannot be moved between 0 and 100 here");
            return;
        }
        let (spawner, _thread) = Spawner::new();
        let (stdin_r, _stdin_w) = std::io::pipe().unwrap();
        let (mut out_r, out_w) = std::io::pipe().unwrap();
        let err_w = out_w.try_clone().unwrap();
        let mut cmd = Command::new("cat");
        cmd.arg("/proc/self/oom_score_adj");
        let (mut child, missed) = spawn_jailer(&spawner, cmd, stdin_r, out_w, err_w, false).await.expect("the child starts");
        let mut text = String::new();
        std::io::Read::read_to_string(&mut out_r, &mut text).unwrap();
        assert!(child.wait().unwrap().success(), "{text}");
        assert_eq!(text.trim(), "0", "the jailer's child is at 0, not at the 100 it inherited");
        assert!(!missed);
        // Back to 0, for the other tests of this process.
        let _ = std::fs::write(own, "0\n");
    }

    /// The jailer's process and what it execs, read from `/proc/<pid>/oom_score_adj`, as the
    /// host's OOM killer reads it: 1000 with `killed_first`, 0 without. A raise needs no
    /// privilege; the 0 is read only where this process can be at 0 itself.
    #[tokio::test]
    async fn a_killed_first_jailer_starts_at_oom_score_adj_1000() {
        let at_zero = std::fs::write("/proc/self/oom_score_adj", "0\n").is_ok();
        let (spawner, _thread) = Spawner::new();
        let adj_of = |first: bool| {
            let spawner = &spawner;
            async move {
                let (stdin_r, _stdin_w) = std::io::pipe().unwrap();
                let (_out_r, out_w) = std::io::pipe().unwrap();
                let err_w = out_w.try_clone().unwrap();
                let mut cmd = Command::new("sleep");
                cmd.arg("60");
                let (mut child, missed) = spawn_jailer(spawner, cmd, stdin_r, out_w, err_w, first).await.expect("the child starts");
                let adj = std::fs::read_to_string(format!("/proc/{}/oom_score_adj", child.id())).unwrap();
                child.kill().unwrap();
                child.wait().unwrap();
                (adj.trim().to_string(), missed)
            }
        };
        assert_eq!(adj_of(true).await, ("1000".to_string(), false), "the first to go");
        if at_zero {
            assert_eq!(adj_of(false).await, ("0".to_string(), false), "as every other guest");
        }
    }

    /// The write of 1000 fails (its file is not there): the child runs at 0, as every other
    /// guest, its boot goes on, and the flag says so for the log.
    #[tokio::test]
    async fn a_killed_first_write_that_fails_runs_the_guest_at_zero_and_says_so() {
        // At 100 (a raise), so that the child's 0 is its own doing, as in the test above.
        let own = "/proc/self/oom_score_adj";
        if std::fs::write(own, "0\n").is_err() || std::fs::write(own, "100\n").is_err() {
            eprintln!("skipping: this process's oom_score_adj cannot be moved between 0 and 100 here");
            return;
        }
        let (spawner, _thread) = Spawner::new();
        let (stdin_r, _stdin_w) = std::io::pipe().unwrap();
        let (_out_r, out_w) = std::io::pipe().unwrap();
        let err_w = out_w.try_clone().unwrap();
        let mut cmd = Command::new("sleep");
        cmd.arg("60");
        let (mut child, missed) = spawn_jailer_at(&spawner, cmd, stdin_r, out_w, err_w, Some(c"/nonexistent-hostside/oom_score_adj")).await.expect("the child starts all the same");
        let adj = std::fs::read_to_string(format!("/proc/{}/oom_score_adj", child.id())).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let _ = std::fs::write(own, "0\n");
        assert_eq!((adj.trim(), missed), ("0", true), "at 0, not at the 100 it inherited");
    }

    #[test]
    fn a_boot_that_goes_without_an_answer_kills_what_it_spawned() {
        let sleeper = || Command::new("sleep").arg("60").spawn().expect("sleep starts");
        // Dropped with the descriptor in it (the boot's future unwound or was dropped): SIGKILL.
        let mut child = sleeper();
        let guard = KillUnlessAnswered(Some(Arc::new(os::Pidfd::open(child.id()).unwrap())));
        assert!(child.try_wait().unwrap().is_none());
        drop(guard);
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        // The boot answered and took the descriptor out: the process is left to its session.
        let mut child = sleeper();
        let mut guard = KillUnlessAnswered(Some(Arc::new(os::Pidfd::open(child.id()).unwrap())));
        guard.0 = None;
        drop(guard);
        std::thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none(), "not killed");
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
