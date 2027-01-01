//! The launcher of a Mac: each guest in a VM helper process of its own (`hostside-vm`), which is
//! the whole VMM. There is no jailer and there are no cgroups. In their place: a uid per guest and
//! per side process, the helper's own Seatbelt profile, limits set before it starts, and a watch
//! of what it uses. What a cgroup's kill does is done by uid: whatever runs under a slot's uids is
//! the guest's, its proxy's or its front's.
//!
//! What a Mac has no counterpart of: `cpu.max` and `pids.max` (the watch bounds how long, not how
//! much at once), and a parent-death signal for the helper (its stdin's end is its signal).

use std::collections::HashMap;
use std::ffi::c_int;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::agent;
use crate::cap::{self, CapFrontProcess, CapFrontSpec};
use crate::config::{Config, Slot};
use crate::console;
use crate::image::{Ident, Linked};
use crate::jail::Jail;
use crate::launcher::{wait_on, waited_now, BootError, BootKind, BootRequest, Booted, BoxFut, Final, GuestHandle, Launcher, Stale, Waited, CONSOLE_DRAIN_WAIT, HALT_CONNECT};
use crate::macos::bsdinfo;
use crate::os::{self, ret, Bounds};
use crate::proxy::{self, Counters, Policy, ProxyProcess, ProxySpec};
use crate::records::Collected;
use crate::spawner::{Spawner, KILL_WAIT};

/// How many lines of a helper's own words are logged for one session.
const HELPER_LINES_MAX: u64 = 100;

type Slots = Arc<Mutex<HashMap<String, Slot>>>;

pub struct HelperLauncher {
    cfg: Arc<Config>,
    spawner: Spawner,
    /// The slot each guest's processes may still run under: a `clear` names the guest alone. Out
    /// of here as soon as they are known to be gone, since the slot is another guest's then.
    slots: Slots,
}

/// Where the guests' directories are: beside the state directory, on its filesystem (the disks
/// are hard links), and not in it. libkrun makes its sockets' names absolute, so a helper's uid must
/// be able to walk to its own directory; the state directory stays closed to everybody.
fn run_dir(state_dir: &Path) -> PathBuf {
    let mut name = real(state_dir).into_os_string();
    name.push(".vm");
    name.into()
}

/// The path with its links followed, once and as root: what is checked is what is used, and a
/// guest's uid need not pass the directories the links are in.
pub(crate) fn real(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.into())
}

/// A guest's directory, and the sockets' names in it as the contract has them.
pub(crate) fn jail_of(state_dir: &Path, id: &str) -> Jail {
    let dir = run_dir(state_dir).join(id);
    let root = dir.join("root");
    Jail { vsock: root.join("agent.sock"), proxy_sock: root.join("proxy.sock"), cap_sock: root.join("cap.sock"), dir, root }
}

/// The kernel's command line: the guest's own, on the console a helper has.
fn cmdline(opts: &crate::vmconfig::BootOpts) -> String {
    crate::vmconfig::boot_args_with(opts).replace("console=ttyS0", "console=hvc0")
}

/// The uids a slot's processes run under.
fn uids(slot: &Slot) -> Vec<u32> {
    [Some(slot.vm_uid), Some(slot.proxy_uid), slot.cap_uid].into_iter().flatten().collect()
}

/// The processes that run under one of `uids`. An error to list is an error: a
/// caller must not take "cannot see" for "none".
fn pids_of(uids: &[u32]) -> io::Result<Vec<u32>> {
    let mut found = Vec::new();
    for pid in crate::macos::all_pids()? {
        match os::proc_uid(pid) {
            Ok(u) if uids.contains(&u) => found.push(pid),
            Ok(_) => {}
            // One that ended since the listing is none of them; one that cannot be read may be.
            Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}

/// SIGKILL to every process of `uid`, by a child that becomes `uid` and signals all it may: in
/// one call, so that nothing forks away from it as it might from a list of pids.
fn kill_uid(uid: u32) -> io::Result<()> {
    assert!(uid != 0, "root's processes are not a guest's");
    if !os::is_root() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "a slot's uid is root's to become"));
    }
    let mut cmd = Command::new("/nonexistent");
    // Safety: system calls alone, and the child never comes back from it.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) < 0 || libc::setgid(uid) < 0 || libc::setuid(uid) < 0 {
                return Err(io::Error::last_os_error());
            }
            libc::kill(-1, libc::SIGKILL);
            libc::_exit(0)
        });
    }
    cmd.spawn()?.wait().map(|_| ())
}

/// Kills whatever runs under `uids` until nothing does, [`KILL_WAIT`] at most. The pids left.
///
/// The kill comes before the look, always: a look alone would miss a process that forks and exits
/// as the list is read. That a kill of all misses no fork under way is not known of a Mac, so what
/// runs under these uids must not be able to fork: the profiles deny it.
fn sweep(uids: &[u32]) -> Vec<u32> {
    let t0 = std::time::Instant::now();
    loop {
        let mut killed = true;
        for uid in uids {
            if let Err(e) = kill_uid(*uid) {
                tracing::error!(uid, error = %e, "a slot's uid could not be swept");
                killed = false;
            }
        }
        let left = match pids_of(uids) {
            Ok(left) if left.is_empty() && killed => return left,
            Ok(left) if left.is_empty() => vec![0],
            Ok(left) => left,
            Err(e) => {
                tracing::error!(error = %e, "the processes could not be listed: a slot's are taken to be there");
                vec![0]
            }
        };
        if t0.elapsed() >= KILL_WAIT {
            return left;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

async fn swept(uids: Vec<u32>) -> bool {
    tokio::task::spawn_blocking(move || sweep(&uids).is_empty()).await.unwrap_or(false)
}

/// A socket the guest's helper connects to: in its directory, its uid's.
fn listen_for(path: &Path, uid: u32) -> io::Result<UnixListener> {
    let l = UnixListener::bind(path)?;
    os::chmod(path, 0o600)?;
    os::give_to(path, uid, uid)?;
    Ok(l)
}

/// The CPU time a running process has used, in microseconds.
pub fn cpu_of(pid: u32) -> Option<u64> {
    usage(pid).ok().map(|u| u.cpu_usec)
}

struct Usage {
    cpu_usec: u64,
    threads: u32,
}

#[allow(deprecated)] // mach_timebase_info, rather than a crate for one call
fn usage(pid: u32) -> io::Result<Usage> {
    // SAFETY: all zeroes is a `proc_taskinfo`.
    let mut t: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let len = size_of::<libc::proc_taskinfo>() as c_int;
    // SAFETY: `t` is `len` bytes.
    if unsafe { libc::proc_pidinfo(pid as c_int, libc::PROC_PIDTASKINFO, 0, (&raw mut t).cast(), len) } != len {
        return Err(io::Error::last_os_error());
    }
    let mut tb = libc::mach_timebase_info { numer: 0, denom: 0 };
    // SAFETY: `tb` is this frame's.
    unsafe {
        libc::mach_timebase_info(&mut tb)
    };
    let ticks = u128::from(t.pti_total_user) + u128::from(t.pti_total_system);
    Ok(Usage {
        cpu_usec: (ticks * u128::from(tb.numer) / u128::from(tb.denom.max(1)) / 1000) as u64,
        threads: t.pti_threadnum.max(0) as u32,
    })
}

/// How long after the agent's ready a helper's word that it has given up Mach messages is waited for.
const RELEASE_WAIT: Duration = Duration::from_secs(5);
const WATCH_EVERY: std::time::Duration = std::time::Duration::from_millis(250);
const WATCH_CPU: std::time::Duration = std::time::Duration::from_secs(10);
/// A helper's threads beyond one for each of its guest's CPUs: with 240 connections open one of 2 CPUs was seen
/// with 13 in all. Unlike CPU time it shows at the first look, however busy the Mac is.
const THREADS_MAX: u32 = 32;
/// Linux gives a proxy 32 tasks and a front 16; under load a proxy was seen with 12 and a front with
/// 2, and macOS adds threads of its own.
const SIDE_THREADS_MAX: u32 = 64;
/// What a disk may hold of the host's beyond its own size (its length may be no more at all): nothing should, and the first wall is
/// the helper's `RLIMIT_FSIZE`.
const DISK_SLACK: u64 = 1 << 20;

/// The place of `cpu.max` and `pids.max`, which macOS has no counterpart of (its own CPU monitor
/// can be switched off by the process it watches): a helper that over [`WATCH_CPU`] uses more than
/// its guest's CPUs and two for its devices, or holds more threads than its guest's CPUs and [`THREADS_MAX`], is taken
/// over or broken, and is killed. So is one that holds more than `memory` bytes (the kernel's own limit
/// on it, which counts some pages twice, is twice that), and one whose disk, open here as `disk`, is longer than
/// `disk_size` or holds more of the host's. It bounds how long, not how much at once. It ends with the helper
/// alone: one whose usage cannot be read is killed too.
async fn watch_helper(id: String, pid: u32, vcpus: u32, memory: u64, disk: std::fs::File, disk_size: u64, pidfd: Arc<os::Pidfd>) {
    watch_process(id, pid, vcpus + 2, vcpus + THREADS_MAX, Some(Vmm { memory, disk, disk_size }), pidfd).await
}

/// What is looked at of a helper alone.
struct Vmm {
    memory: u64,
    disk: std::fs::File,
    disk_size: u64,
}

impl Vmm {
    fn too_much(&self, pid: u32) -> Option<String> {
        match crate::macos::memory_of(pid, self.memory) {
            Err(e) => return Some(format!("its memory cannot be read: {e}")),
            Ok(held) if held > self.memory => return Some(format!("{} MiB of memory, where {} are the most", held >> 20, self.memory >> 20)),
            Ok(_) => {}
        }
        let size = self.disk_size;
        match self.disk.metadata().map(|m| (m.len(), std::os::unix::fs::MetadataExt::blocks(&m) * 512)) {
            Err(e) => Some(format!("its disk cannot be looked at: {e}")),
            Ok((len, held)) if len > size || held > size + DISK_SLACK => Some(format!("a disk of {size} bytes is {len} long and holds {held}")),
            Ok(_) => None,
        }
    }
}

/// The same for a guest's proxy or front, which has no disk, and whose memory the kernel counts right: two CPUs and [`SIDE_THREADS_MAX`]
/// threads. Its end ends the guest, as any other end of it does.
async fn watch_side(id: String, pid: u32, pidfd: Arc<os::Pidfd>) {
    watch_process(id, pid, 2, SIDE_THREADS_MAX, None, pidfd).await
}

async fn watch_process(id: String, pid: u32, cpus: u32, threads_max: u32, vmm: Option<Vmm>, pidfd: Arc<os::Pidfd>) {
    // What it took to start is not counted.
    let (mut since, mut used) = (std::time::Instant::now(), usage(pid).map_or(0, |u| u.cpu_usec));
    let mut why = None;
    loop {
        tokio::time::sleep(WATCH_EVERY).await;
        let read = usage(pid);
        // Still the same process after the numbers were read, so they were its own.
        match bsdinfo(pid) {
            Ok(i) if (i.pbi_start_tvsec, i.pbi_start_tvusec) != pidfd.started => return,
            Ok(_) => {}
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return,
            // Nobody is signalled who was not just seen to be the process.
            Err(e) => {
                tracing::error!(id, error = %e, "it could not be looked at: again in a moment");
                continue;
            }
        }
        let took = since.elapsed();
        // Once decided it stands, whatever the process does before the signal has worked.
        why = why.or_else(|| match &read {
            Err(e) => Some(format!("its usage cannot be read: {e}")),
            Ok(u) if u.threads > threads_max => Some(format!("{} threads", u.threads)),
            Ok(u) if took >= WATCH_CPU && u128::from(u.cpu_usec.saturating_sub(used)) > took.as_micros() * u128::from(cpus) => {
                Some(format!("{} ms of CPU in {} ms, where {cpus} CPUs are the most", u.cpu_usec.saturating_sub(used) / 1000, took.as_millis()))
            }
            Ok(_) => vmm.as_ref().and_then(|v| v.too_much(pid)),
        });
        if let Some(why) = &why {
            // SAFETY: a signal to the process looked at two calls ago; for the pid to be another's, all
            // the others would have to be used up in between. Not `Pidfd::kill`, which takes an error
            // for "gone". Again in a moment if it is still there.
            let killed = ret(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) });
            tracing::error!(id, why, ?killed, "it uses more than its bounds: killed");
            continue;
        }
        let cpu = read.map_or(used, |u| u.cpu_usec);
        if took >= WATCH_CPU {
            (since, used) = (std::time::Instant::now(), cpu);
        }
    }
}

const CLOCK_EVERY: Duration = Duration::from_secs(1);
/// What a guest's clock may be off before it is set.
const CLOCK_OFF: Duration = Duration::from_millis(500);

/// How far the wall clock has moved away from one that stops while the Mac sleeps, as a guest's
/// does: how far the guest's is off, that was right at the start.
struct Drift {
    wall: std::time::SystemTime,
    awake: std::time::Instant,
}

impl Drift {
    fn from_now() -> Drift {
        Drift { wall: std::time::SystemTime::now(), awake: std::time::Instant::now() }
    }

    fn off(&self, wall: std::time::SystemTime, awake: std::time::Instant) -> Duration {
        let should_be = self.wall + awake.duration_since(self.awake);
        wall.duration_since(should_be).unwrap_or_else(|e| e.duration())
    }
}

/// When a guest's clock is tried again: a second after the first failure, then twice as long each time, a minute at
/// most. A guest can fail it, or answer slowly, for as long as it lives, and the time that takes is the runner's own.
struct Again {
    at: std::time::Instant,
    wait: Duration,
}

impl Again {
    fn now(at: std::time::Instant) -> Again {
        Again { at, wait: CLOCK_EVERY }
    }

    fn later(&mut self, now: std::time::Instant) {
        self.at = now + self.wait;
        self.wait = (self.wait * 2).min(Duration::from_secs(60));
    }
}

/// Sets the guest's clock once the Mac has slept, or its own clock was set: the guest's stands still in
/// the one and hears nothing of the other. `right` is from when its VM was started. Until the guest ends.
async fn keep_the_clock(id: String, guest: agent::Endpoint, mut right: Drift, mut exit: watch::Receiver<Option<Option<ExitStatus>>>) {
    let (mut failed, mut late) = (false, false);
    let (mut again, mut waits_since) = (Again::now(right.awake), Drift::from_now());
    while tokio::time::timeout(CLOCK_EVERY, exit.wait_for(|s| s.is_some())).await.is_err() {
        let now = Drift::from_now();
        let (wall, awake) = (now.wall, now.awake);
        if waits_since.off(wall, awake) >= CLOCK_OFF {
            // It slept, once or in a few short sleeps: no wait from before counts.
            (again, waits_since) = (Again::now(awake), Drift { wall, awake });
        }
        let off = right.off(wall, awake);
        if (off < CLOCK_OFF && !late) || awake < again.at {
            continue;
        }
        match agent::set_clock(&guest, Duration::from_secs(5)).await {
            Ok(()) => {
                if off >= CLOCK_OFF {
                    tracing::info!(id, off_ms = off.as_millis() as u64, "the guest's clock was off, as after a sleep: set");
                }
                // The time was read before the guest's `date` ran: one that took long is late by as much, and is asked again.
                late = awake.elapsed() > CLOCK_OFF / 2;
                (right, failed) = (now, false);
                if late {
                    again.later(std::time::Instant::now());
                } else {
                    again = Again::now(awake);
                }
            }
            // Again later; said once.
            Err(e) => {
                if !failed {
                    tracing::warn!(id, off_ms = off.as_millis() as u64, error = %e, "the guest's clock is off and could not be set");
                }
                failed = true;
                again.later(std::time::Instant::now());
            }
        }
    }
}

/// Waits for the child in a thread, and leaves the CPU time its whole run took in `cpu`.
fn wait_with_usage(child: std::process::Child, cpu: Arc<OnceLock<u64>>) -> io::Result<watch::Receiver<Option<Option<ExitStatus>>>> {
    let (tx, rx) = watch::channel(None);
    let pid = child.id();
    std::thread::Builder::new().name(format!("hostside-runner-wait-{pid}")).spawn(move || {
        use std::os::unix::process::ExitStatusExt;
        // SAFETY: all zeroes is a `rusage`.
        let (mut status, mut ru) = (0, unsafe { std::mem::zeroed::<libc::rusage>() });
        let status = loop {
            // SAFETY: the child is this thread's to wait for; `status` and `ru` are its own.
            let r = unsafe { libc::wait4(pid as libc::pid_t, &mut status, 0, &mut ru) };
            if r == pid as libc::pid_t {
                let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
                let _ = cpu.set(us(ru.ru_utime) + us(ru.ru_stime));
                break Some(ExitStatus::from_raw(status));
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break None;
            }
        };
        drop(child);
        let _ = tx.send(Some(status));
    })?;
    Ok(rx)
}

impl HelperLauncher {
    pub fn new(cfg: Arc<Config>, spawner: Spawner) -> HelperLauncher {
        if let Some(v) = crate::macos::untried() {
            tracing::warn!("{v}");
        }
        HelperLauncher { cfg, spawner, slots: Default::default() }
    }

    /// The most a guest's helper may hold, in bytes: what it was admitted at.
    fn memory(&self, req: &BootRequest<'_>) -> u64 {
        (u64::from(req.mem_mib) + u64::from(req.limits.vmm_overhead_mib)) << 20
    }

    fn command(&self, req: &BootRequest<'_>, jail: &Jail, opts: &crate::vmconfig::BootOpts) -> Command {
        // The place of `memory.max`, with the watch: a Mac kills the process whose footprint passes the
        // limit. A page that both the guest and a device's thread have touched counts twice (macOS 27.3:
        // a guest full of page cache stands at twice its RAM), hence twice; the watch counts each once.
        // `taskpolicy`, Apple's own tool, becomes the helper: the pid is the same.
        let limit = (2 * self.memory(req)) >> 20;
        let mut cmd = Command::new("/usr/sbin/taskpolicy");
        cmd.arg("-m").arg(limit.to_string()).arg(real(&self.cfg.vm_helper));
        cmd.current_dir(&jail.root).env_clear().arg("--dir").arg(&jail.root);
        let bundle = req.bundle.map(|_| ("--bundle", "bundle.img"));
        for (arg, name) in [("--kernel", "vmlinux"), ("--root", "rootfs.ext4"), ("--work", "work.ext4")].into_iter().chain(bundle) {
            cmd.arg(arg).arg(jail.root.join(name));
        }
        cmd.arg("--cmdline").arg(cmdline(opts));
        cmd.arg("--cpus").arg(req.vcpus.to_string()).arg("--mem").arg(req.mem_mib.to_string());
        let (uid, fsize) = (req.slot.vm_uid, req.disk_size_bytes);
        let root = os::is_root();
        // Safety: system calls alone.
        unsafe {
            cmd.pre_exec(move || {
                // No file of the helper's, its disk above all, grows past the admitted size.
                let limit = libc::rlimit { rlim_cur: fsize as libc::rlim_t, rlim_max: fsize as libc::rlim_t };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if root && (libc::setgroups(0, std::ptr::null()) < 0 || libc::setgid(uid) < 0 || libc::setuid(uid) < 0) {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd
    }

    async fn boot_inner(&self, req: BootRequest<'_>) -> Result<Booted, BootError> {
        let slot = req.slot;
        let io_err = |what: &str, e: io::Error| BootError::new(BootKind::Io, format!("{what}: {e}"));
        // Nothing of an earlier session's is built over while a process of it lives.
        let seen = uids(&slot);
        match tokio::task::spawn_blocking(move || pids_of(&seen)).await.map_err(io::Error::other).and_then(|r| r) {
            Ok(p) if p.is_empty() => {}
            Ok(_) => return Err(BootError::after_abort(BootKind::Io, "a process of an earlier session still runs under this slot's uids", false)),
            Err(e) => return Err(BootError::after_abort(BootKind::Io, format!("the processes could not be listed: {e}"), false)),
        }
        let jail = jail_of(&self.cfg.state_dir, req.id);
        jail.remove().map_err(|e| io_err("the directory an earlier session left", e))?;
        self.slots.lock().unwrap().insert(req.id.to_string(), slot);
        // Whatever goes wrong from here is undone in one way: everything under the slot's uids
        // is killed, and the directory goes once nothing is left.
        match self.try_boot(&req, &jail).await {
            Ok(b) => Ok(b),
            Err((kind, why)) => {
                let gone = swept(uids(&slot)).await;
                if gone {
                    self.slots.lock().unwrap().remove(req.id);
                    let _ = Jail::park_disk(req.disk);
                    let _ = jail.remove();
                } else {
                    tracing::error!(id = req.id, slot = slot.n, "a failed boot's process survived SIGKILL: its directory stays, its slot taken");
                }
                let why = crate::macos::untried().map_or(why.clone(), |v| format!("{why}; {v}"));
                Err(BootError::after_abort(kind, why, gone))
            }
        }
    }

    async fn try_boot(&self, req: &BootRequest<'_>, jail: &Jail) -> Result<Booted, (BootKind, String)> {
        let (cfg, slot) = (&self.cfg, req.slot);
        let io_err = |e: io::Error| (BootKind::Io, e.to_string());
        // libkrun has no pmem device: this launcher says so in the health, and the runtime
        // refuses such a boot before it comes here. Refused here too, never booted without it.
        if req.shared_root {
            return Err((BootKind::Io, "this runner cannot boot a guest from a shared image".into()));
        }
        // The same for `guest_cache_keep_mib`: this launcher's health says it cannot.
        if req.cache_keep_mib.is_some() {
            return Err((BootKind::Io, "this runner cannot boot a guest with guest_cache_keep_mib".into()));
        }
        // And for `killed_first`: a Mac's helper has no OOM score to give a guest.
        if req.killed_first {
            return Err((BootKind::Io, "this runner cannot boot a guest with killed_first".into()));
        }
        let opts = crate::vmconfig::BootOpts {
            daemon_entrypoint: req.daemon_entrypoint.clone(),
            bundle: req.bundle.is_some(),
            cap_enabled: req.cap_enabled,
            new_workspace: req.new_workspace,
            shared_root: false,
            cache_keep_mib: None,
        };
        jail.build(&cfg.kernel, &cfg.image, req.disk, req.bundle, slot, req.vcpus, req.mem_mib, &opts).map_err(|e| (BootKind::Io, format!("the directory: {e}")))?;
        // To walk, not to list. The guest's own directory below is its uid's alone.
        for dir in [&run_dir(&cfg.state_dir), &jail.dir] {
            os::chmod(dir, 0o711).map_err(io_err)?;
        }
        // Beside the guest's own directory, not in it: which slot a stale one had.
        std::fs::write(jail.dir.join("slot"), slot.n.to_string()).map_err(io_err)?;
        let linked_path = jail.root.join("rootfs.ext4");
        let image = Ident::of(&linked_path).ok().map(|ident| Linked { ident, path: linked_path });

        // The guest's only way out, before the guest.
        let listener = listen_for(&jail.proxy_sock, slot.vm_uid).map_err(io_err)?;
        let spec = ProxySpec {
            path: cfg.proxy.clone(),
            own: cfg.own_addresses.clone(),
            tls_name_check: cfg.tls_name_check,
            uid: slot.proxy_uid,
            gid: slot.proxy_uid,
            listener: listener.as_raw_fd(),
            bounds: Bounds { mem_mib: req.limits.proxy_mem_mib },
        };
        let proxy_err = |e: proxy::ProxyError| (BootKind::Proxy, e.to_string());
        let mut proxy = ProxyProcess::start(&self.spawner, spec, req.policy).await.map_err(proxy_err)?;
        drop(listener);
        let audit_connections = req.audit_connections && proxy.records() == Some(true);
        if audit_connections {
            proxy.record_connections().await.map_err(proxy_err)?;
        }
        tokio::spawn(watch_side(format!("{} proxy", req.id), proxy.pid(), proxy.pidfd()));
        let cap_front = if req.cap_enabled {
            let (Some(path), Some(front_sock), Some(uid)) = (cfg.cap_front.clone(), cfg.cap_front_sock.clone(), slot.cap_uid) else {
                return Err((BootKind::CapFront, "capabilities are not configured".into()));
            };
            let listener = listen_for(&jail.cap_sock, slot.vm_uid).map_err(io_err)?;
            let spec = CapFrontSpec { path, front_sock, uid, gid: uid, listener: listener.as_raw_fd(), bounds: Bounds { mem_mib: req.limits.cap_front_mem_mib } };
            let front = CapFrontProcess::start(&self.spawner, spec).await.map_err(|e| (BootKind::CapFront, e.to_string()))?;
            tokio::spawn(watch_side(format!("{} front", req.id), front.pid(), front.pidfd()));
            Some(front)
        } else {
            None
        };

        let disk = std::fs::File::open(jail.root.join("work.ext4")).map_err(io_err)?;
        let (stdin_r, stdin_w) = io::pipe().map_err(io_err)?;
        let (con_r, con_w) = io::pipe().map_err(io_err)?;
        let con = tokio::net::unix::pipe::Receiver::from_owned_fd(OwnedFd::from(con_r)).map_err(io_err)?;
        let mut cmd = self.command(req, jail, &opts);
        cmd.stdin(Stdio::from(stdin_r)).stdout(Stdio::from(con_w)).stderr(Stdio::piped());
        let clock = Drift::from_now();
        let mut child = self.spawner.spawn(cmd).await.map_err(|e| (BootKind::Jailer, format!("the VM's helper: {e}")))?;
        let started = Instant::now();
        let pid = child.id();
        let pidfd = Arc::new(os::Pidfd::open(pid).map_err(io_err)?);
        // Its few words, and libkrun's, go to the runner's log: escaped, and a bounded count of them.
        let (has_released, released) = tokio::sync::oneshot::channel();
        if let Some(words) = child.stderr.take() {
            let id = req.id.to_string();
            let words = tokio::process::ChildStderr::from_std(words).map_err(io_err)?;
            tokio::spawn(async move {
                let mut words = tokio::io::BufReader::new(words);
                let (mut said, mut has_released) = (0, Some(has_released));
                // Read to its end, so that it never blocks on us; but a helper that has been
                // taken over does not get to fill the runner's log.
                while let Ok(Some(line)) = proxy::read_line_bounded(&mut words).await {
                    said += 1;
                    if line.as_deref().is_some_and(|l| l.trim_ascii_end() == b"helper: released") {
                        has_released.take().map(|t| t.send(()));
                    }
                    if let (Some(line), true) = (line, said <= HELPER_LINES_MAX) {
                        tracing::info!(id, "{:?}", String::from_utf8_lossy(&line[..line.len().min(400)]).trim_end());
                    }
                }
                if said > HELPER_LINES_MAX {
                    tracing::warn!(id, lines = said, "the helper said more than was logged");
                }
            });
        }
        tokio::spawn(watch_helper(req.id.to_string(), pid, req.vcpus, self.memory(req), disk, req.disk_size_bytes, pidfd.clone()));
        let cpu = Arc::new(OnceLock::new());
        let exit = wait_with_usage(child, cpu.clone()).map_err(io_err)?;
        let (_counts, console) = console::spawn(con, Jail::console_path(&cfg.state_dir, req.id), req.limits.console_keep_bytes, req.console_lock.clone(), req.fresh_console);
        proxy::end_the_guest_with_its_proxy(proxy.exit_watch(), exit.clone(), pidfd.clone());
        if let Some(cf) = &cap_front {
            cap::end_the_guest_with_its_cap_front(cf.exit_watch(), exit.clone(), pidfd.clone());
        }
        let guest = HelperGuest {
            id: req.id.to_string(),
            pid,
            pidfd,
            slot,
            jail: jail.clone(),
            disk: req.disk.to_path_buf(),
            audit_connections,
            proxy: tokio::sync::Mutex::new(Some(proxy)),
            cap_front: tokio::sync::Mutex::new(cap_front),
            stdin: Mutex::new(Some(stdin_w)),
            console: Mutex::new(Some(console)),
            exit,
            cpu,
            slots: self.slots.clone(),
        };
        // As the jailer's guests are waited for: the agent's ready frame, asked for until the limit.
        let deadline = started + req.limits.ready_timeout();
        loop {
            if let Waited::Exited(status) = guest.exit_now() {
                return Err((BootKind::Exited, format!("the process ended before ready, {}", proxy::describe(status))));
            }
            let last = match agent::connect(&guest.endpoint(), Duration::from_secs(1)).await {
                Err(e @ agent::AgentError::NotTheGuest) => return Err((BootKind::Ready, e.to_string())),
                Err(e) => e.to_string(),
                Ok(mut conn) => match agent::read_ready(&mut conn.stream, Duration::from_secs(2)).await {
                    Ok(ready) => {
                        // It said so before the guest read a disk; the line may still be on its way here.
                        if !matches!(tokio::time::timeout(RELEASE_WAIT, released).await, Ok(Ok(()))) {
                            return Err((BootKind::Ready, "the VM's helper did not give up Mach messages".into()));
                        }
                        tokio::spawn(keep_the_clock(req.id.to_string(), guest.endpoint(), clock, guest.exit.clone()));
                        let boot_ms = started.elapsed().as_millis() as u64;
                        tracing::info!(id = req.id, slot = slot.n, boot_ms, work = ready.work.unwrap_or("?"), "the guest is ready, in its helper");
                        return Ok(Booted { handle: Box::new(guest), started, boot_ms, work: ready.work, image, audit_connections });
                    }
                    Err(e @ agent::AgentError::Version { .. }) => return Err((BootKind::Ready, e.to_string())),
                    Err(e) => e.to_string(),
                },
            };
            if Instant::now() >= deadline {
                return Err((BootKind::Ready, format!("no ready frame within {} s (last: {last})", req.limits.ready_timeout().as_secs())));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Launcher for HelperLauncher {
    fn boot<'a>(&'a self, req: BootRequest<'a>) -> BoxFut<'a, Result<Booted, BootError>> {
        Box::pin(self.boot_inner(req))
    }

    fn clear<'a>(&'a self, id: &'a str) -> BoxFut<'a, bool> {
        Box::pin(async move {
            // Copied out: the lock is not held over the wait.
            let slot = self.slots.lock().unwrap().get(id).cloned();
            if let Some(slot) = slot {
                if !swept(uids(&slot)).await {
                    tracing::error!(id, slot = slot.n, "a process of the guest's slot survives SIGKILL: its directory is left as it is");
                    return false;
                }
                self.slots.lock().unwrap().remove(id);
            }
            match jail_of(&self.cfg.state_dir, id).remove() {
                Ok(()) => true,
                Err(e) => {
                    tracing::error!(id, error = %e, "the directory the guest left was not removed");
                    false
                }
            }
        })
    }

    /// The added slots' uids swept, as the start sweeps every slot's: a process left there (by
    /// a runner of an earlier config, or anyone) must not meet the slot's next guest.
    fn slots_added(&self, slots: &[u16]) -> Result<(), String> {
        for &n in slots {
            let uids = uids(&self.cfg.slot(n));
            if matches!(pids_of(&uids), Ok(p) if p.is_empty()) {
                continue;
            }
            let stuck = sweep(&uids);
            if !stuck.is_empty() {
                return Err(format!("slot {n}: processes under its uids {uids:?} would not end ({stuck:?})"));
            }
            tracing::warn!(slot = n, "what ran under an added slot's uids was killed");
        }
        Ok(())
    }

    /// The guests' records, and this launcher's own `slot` files.
    fn slots_named(&self, state_dir: &Path) -> u16 {
        let own = std::fs::read_dir(run_dir(state_dir))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| std::fs::read_to_string(e.path().join("slot")).ok()?.trim().parse::<u16>().ok())
            .map(|n| n.saturating_add(1))
            .max()
            .unwrap_or(0);
        crate::runtime::slots_named_by_records(state_dir).max(own)
    }

    /// Every slot's uids swept, whatever the last runner's records say, up to the highest slot a
    /// record names where that is past `slots` (the start locked those uids too). A guest is
    /// named by its directory's `slot` file.
    fn reconcile(&self) -> Option<Stale> {
        // More than one, where an earlier guest's directory would not go.
        let mut names: HashMap<u16, Vec<String>> = HashMap::new();
        let mut stale = Vec::new();
        for entry in std::fs::read_dir(run_dir(&self.cfg.state_dir)).into_iter().flatten().flatten() {
            let slot = std::fs::read_to_string(entry.path().join("slot")).ok().and_then(|s| s.parse().ok());
            let Some(id) = entry.file_name().to_str().filter(|n| crate::id::valid_id(n)).map(str::to_string) else { continue };
            if let Some(n) = slot {
                names.entry(n).or_default().push(id.clone());
            }
            stale.push(id);
        }
        let (mut cleared, mut left) = (0, Vec::new());
        for n in 0..self.cfg.slots.max(self.slots_named(&self.cfg.state_dir)) {
            let uids = uids(&self.cfg.slot(n));
            let was = pids_of(&uids);
            if matches!(&was, Ok(p) if p.is_empty()) {
                continue;
            }
            let stuck = sweep(&uids);
            let ids = names.get(&n).cloned().unwrap_or_else(|| vec![format!("slot-{n}")]);
            if stuck.is_empty() {
                tracing::warn!(?ids, slot = n, pids = ?was, "what the last runner's guest left running was killed");
                cleared += 1;
            } else {
                // Which of them it is cannot be told: all stay.
                left.extend(ids.into_iter().map(|id| (id, stuck.clone())));
            }
        }
        // The directories go once nothing runs in them: a stuck one's stays, and all of them do
        // while a stuck slot's guest has no name.
        let nameless = left.iter().any(|(id, _)| !stale.contains(id));
        for id in stale.iter().filter(|_| !nameless).filter(|id| !left.iter().any(|(l, _)| l == *id)) {
            if let Err(e) = jail_of(&self.cfg.state_dir, id).remove() {
                tracing::warn!(id, error = %e, "a stale guest's directory was not removed");
            }
        }
        Some((cleared, left))
    }
}

struct HelperGuest {
    id: String,
    pid: u32,
    pidfd: Arc<os::Pidfd>,
    slot: Slot,
    jail: Jail,
    disk: PathBuf,
    audit_connections: bool,
    proxy: tokio::sync::Mutex<Option<ProxyProcess>>,
    cap_front: tokio::sync::Mutex<Option<CapFrontProcess>>,
    /// Its end is the helper's: held while the guest runs, and the kernel's to close if the
    /// runner dies.
    stdin: Mutex<Option<io::PipeWriter>>,
    console: Mutex<Option<tokio::task::JoinHandle<io::Result<()>>>>,
    exit: watch::Receiver<Option<Option<ExitStatus>>>,
    slots: Slots,
    /// The whole run's CPU time, once it has ended.
    cpu: Arc<OnceLock<u64>>,
}

impl HelperGuest {
    fn endpoint(&self) -> agent::Endpoint {
        agent::Endpoint { path: self.jail.vsock.clone(), pid: self.pid, uid: self.slot.vm_uid, gid: self.slot.vm_uid, pidfd: Some(self.pidfd.clone()), handshake: false }
    }

    /// The proxy's last word and both sides' end: counters, records, whether each is gone.
    async fn end_sides(&self) -> (Option<Counters>, Collected, bool, bool) {
        let (counters, connections) = match self.proxy.lock().await.take() {
            Some(p) => {
                let s = p.shutdown_collecting().await;
                (s.counters, s.connections)
            }
            None => (None, if self.audit_connections { Collected::on() } else { Collected::off() }),
        };
        let proxy_gone = swept(vec![self.slot.proxy_uid]).await;
        if let Some(cf) = self.cap_front.lock().await.take() {
            let _ = cf.shutdown().await;
        }
        let front_gone = match self.slot.cap_uid {
            Some(uid) => swept(vec![uid]).await,
            None => true,
        };
        (counters, connections, proxy_gone, front_gone)
    }
}

impl GuestHandle for HelperGuest {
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
            let answer = match self.proxy.lock().await.as_mut() {
                Some(p) => p.ask_counters().await.map_err(|e| e.to_string())?,
                None => return Err("the proxy is gone".into()),
            };
            answer.counters().await.map_err(|e| e.to_string())
        })
    }

    fn cpu_usec(&self) -> Option<u64> {
        if let Some(whole) = self.cpu.get() {
            return Some(*whole);
        }
        let now = cpu_of(self.pid);
        // Reaped while it was read: the pid may have been another's by then.
        self.cpu.get().copied().or(now)
    }

    fn agent_endpoint(&self) -> Option<agent::Endpoint> {
        Some(self.endpoint())
    }

    fn shutdown_sides(&self) -> BoxFut<'_, (Option<Counters>, Collected)> {
        Box::pin(async move {
            let (counters, connections, _, _) = self.end_sides().await;
            (counters, connections)
        })
    }

    fn finish(&self) -> BoxFut<'_, Final> {
        Box::pin(async move {
            let (counters, connections, proxy_gone, front_gone) = self.end_sides().await;
            self.stdin.lock().unwrap().take();
            // The helper is gone; what it may have left under its uid goes too, and with it the
            // last writer of the console.
            let guest_gone = swept(vec![self.slot.vm_uid]).await;
            let console = self.console.lock().unwrap().take();
            if let Some(task) = console {
                let _ = tokio::time::timeout(CONSOLE_DRAIN_WAIT, task).await;
            }
            if let Err(e) = Jail::park_disk(&self.disk) {
                tracing::warn!(id = %self.id, error = %e, "the disk was not taken back");
            }
            if proxy_gone && front_gone && guest_gone {
                self.slots.lock().unwrap().remove(&self.id);
                if let Err(e) = self.jail.remove() {
                    tracing::warn!(id = %self.id, error = %e, "the guest's directory was not removed");
                }
            } else {
                tracing::error!(id = %self.id, slot = self.slot.n, proxy_gone, front_gone, guest_gone, "a process of the slot survived SIGKILL: its directory stays, its slot quarantined");
            }
            Final { cpu_usec: self.cpu_usec(), cpu_wait_usec: None, counters, connections, cap_front_survived: !front_gone, proxy_survived: !proxy_gone, guest_survived: !guest_gone, oom_kills: None }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_the_jailers_on_the_helpers_console() {
        let opts = crate::vmconfig::BootOpts { cap_enabled: true, ..Default::default() };
        let line = cmdline(&opts);
        assert!(line.starts_with("console=hvc0 ") && !line.contains("ttyS0"), "{line}");
        assert_eq!(line.replace("hvc0", "ttyS0"), crate::vmconfig::boot_args_with(&opts));
    }

    #[test]
    fn a_guests_directory_is_beside_the_state_directory() {
        let jail = jail_of(Path::new("/var/lib/x"), "v-1");
        assert_eq!(jail.vsock, Path::new("/var/lib/x.vm/v-1/root/agent.sock"));
    }

    #[test]
    fn the_whole_runs_cpu_time_is_known_once_it_has_ended() {
        let child = Command::new("sh").args(["-c", "i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done; exit 3"]).spawn().unwrap();
        let cpu = Arc::new(OnceLock::new());
        let mut exit = wait_with_usage(child, cpu.clone()).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let status = rt.block_on(async { exit.wait_for(|s| s.is_some()).await.unwrap().unwrap().unwrap() });
        assert_eq!(status.code(), Some(3));
        assert!(*cpu.get().unwrap() > 0);
    }

    #[test]
    fn a_clock_that_cannot_be_set_is_tried_ever_less_often() {
        let start = std::time::Instant::now();
        let (mut again, mut now) = (Again::now(start), start);
        let waits: Vec<u64> = (0..8)
            .map(|_| {
                again.later(now);
                let wait = again.at - now;
                now = again.at;
                wait.as_secs()
            })
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
        again = Again::now(now);
        assert!(again.at <= now);
        again.later(now);
        assert_eq!(again.at - now, Duration::from_secs(1), "from the start again");
    }

    #[test]
    fn a_sleep_and_a_clock_set_either_way_are_how_far_a_guests_clock_is_off() {
        let right = Drift::from_now();
        let (hour, minute) = (Duration::from_secs(3600), Duration::from_secs(60));
        assert_eq!(right.off(right.wall + hour, right.awake + hour), Duration::ZERO);
        assert_eq!(right.off(right.wall + hour, right.awake + minute), hour - minute);
        assert_eq!(right.off(right.wall - minute, right.awake), minute);
    }

    /// Of a child, this same test again, that does nothing else: beside this one other tests take and free memory.
    #[test]
    fn a_processs_memory_is_counted_by_its_regions() {
        use std::io::{BufRead, BufReader, Write};
        const CHILD: &str = "HOSTSIDE_TEST_HOLDS_MEMORY";
        const HELD: usize = 64 << 20;
        if std::env::var_os(CHILD).is_some() {
            // Whatever stalls, the child ends, and with it the test's every wait for it.
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_secs(60));
                std::process::exit(9);
            });
            let mut lines = std::io::stdin().lines();
            println!("\nempty");
            lines.next();
            let held = std::hint::black_box(vec![1u8; HELD]);
            println!("\nholds");
            lines.next();
            drop(held);
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "helper::tests::a_processs_memory_is_counted_by_its_regions", "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut until = |word: &str| assert!(said.any(|l| l.unwrap() == word), "the child ended before it said {word}");
        until("empty");
        let before = crate::macos::memory_of(child.id(), 0).unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"\n").unwrap();
        until("holds");
        let more = crate::macos::memory_of(child.id(), 0).unwrap().saturating_sub(before);
        let quick = crate::macos::memory_of(child.id(), u64::MAX).unwrap();
        drop(stdin);
        assert!(child.wait().unwrap().success());
        assert!((60 << 20..90 << 20).contains(&more), "{more}");
        assert!(quick >= HELD as u64, "{quick}");
        assert!(crate::macos::memory_of(4_000_000, 0).is_err());
    }

    #[test]
    fn a_process_is_found_by_its_uid() {
        // Others' processes are root's alone to look at: anybody else gets the error, never "none".
        if !os::is_root() {
            return assert_eq!(pids_of(&[4_000_000_000]).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
        assert!(pids_of(&[os::euid()]).unwrap().contains(&std::process::id()));
        assert_eq!(pids_of(&[4_000_000_000]).unwrap(), Vec::<u32>::new());
    }
}
