//! The boot, as PID 1. There is no systemd in a sandbox (proposal 0003,
//! section 4): the agent is the init, and these are its steps, each logged
//! with its time on the console:
//!
//! 1. `/proc`, `/sys` and `/dev` mounted, for the agent's own use.
//! 2. The kernel's command line read; the agent's keys parsed.
//! 3. **The workspace**: `e2fsck -p` on the disk the command line names,
//!    then `e2fsck -p -y` if errors were left, then the mount at `/work`.
//!    A blank disk is formatted (its journal left unwritten only when the
//!    command line says `hostside.new_workspace`: the runner made the disk in this
//!    create, so it is zeros); a damaged one is never reformatted, and is
//!    mounted read-only if it mounts at all. The check is the guest's, on
//!    the guest's own kernel: the host never parses a disk (the review's
//!    F-1, wall H-8). Then a device larger than the filesystem on it (the
//!    runner grew the disk while the guest was stopped) is `resize2fs`ed,
//!    before the mount.
//! 4. **A writable root by overlayfs**: the base the kernel booted, `ro`,
//!    as the lower layer; the upper and work directories on the workspace,
//!    under `/work/.sb`; or on a tmpfs if there is no workspace. Then
//!    `pivot_root` into it, and the workspace is moved to `/work` inside.
//! 5. The pseudo-filesystems mounted in the new root; `lo` brought up (the
//!    bridge's address is on it); the hostname set; `/tmp` left on the
//!    overlay, so it lasts and is bounded by the workspace's size.
//! 6. The bridge; on a workspace mounted read-write, `/work/.sb` held by the
//!    agent and covered with an empty tmpfs ([`cover_sb`]); then the listener; the accept loop, for the life
//!    of the guest. A fault before it is a boot that failed: the agent says so and
//!    ends the guest, which the runner sees as the VM's exit.

use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use crate::cmd;
use crate::cmdline;
use crate::exec;
use crate::log;
use crate::state::{State, Work};
use crate::vsock::Listener;

pub const NEW_ROOT: &str = "/mnt/root";
pub const OLD_ROOT: &str = "/mnt/root/oldroot";
pub const WS_MOUNT: &str = "/mnt/ws";
pub const UPPER_TMPFS: &str = "/mnt/upper";

pub fn boot() -> ! {
    let start = std::time::Instant::now();
    log::open();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
    let build = crate::BUILD.map(|b| format!(", build {b}")).unwrap_or_default();
    log!("pid 1, protocol version {}{build}", hostside_proto::proto::VERSION);

    // 1. What the agent needs to see.
    mkdir("/proc", 0o555);
    if mount("none", "/proc", "proc", 0, "").is_err() {
        fail("no /proc".into());
    }
    mkdir("/sys", 0o555);
    try_mount("none", "/sys", "sysfs", 0, "");
    if !Path::new("/dev/null").exists() {
        // devtmpfs is mounted by the kernel where its config says so; where
        // it does not, here.
        try_mount("devtmpfs", "/dev", "devtmpfs", 0, "mode=755");
    }

    // 2. The command line.
    let cmdline = std::fs::read_to_string("/proc/cmdline").unwrap_or_default();
    let cfg = match cmdline::parse(&cmdline) {
        Ok(cfg) => cfg,
        Err(e) => fail(format!("the kernel's command line: {e}")),
    };
    log!(
        "configuration read: work {}, port {}, proxy {} at cid {}, bridge {}, cap {}",
        cfg.work_dev,
        cfg.port,
        cfg.proxy_port,
        cfg.host_cid,
        cfg.bridge.map(|b| b.to_string()).unwrap_or_else(|| "none".into()),
        cfg.cap_port.map(|p| p.to_string()).unwrap_or_else(|| "none".into()),
    );

    // 3. The workspace. Its mount point, and the overlay's, live on a tmpfs
    //    over /mnt: the base root is read-only, and these go with the old
    //    root after the pivot.
    if let Err(e) = mount("none", "/mnt", "tmpfs", 0, "mode=0755,size=64m") {
        fail(format!("no tmpfs over /mnt for the boot's mount points: {e}"));
    }
    let (work, _fresh) = workspace(&cfg.work_dev, cfg.new_workspace);
    log!("workspace: {}", work.as_str());
    if work != Work::None {
        apply_import(work);
    }

    // 4. The writable root.
    let (upper, workdir) = match work {
        // Without a writable workspace (none, or read-only) the upper is
        // a tmpfs: what a command installs lasts the guest, not the workspace.
        Work::None | Work::Ro => {
            mkdir(UPPER_TMPFS, 0o700);
            if let Err(e) = mount("none", UPPER_TMPFS, "tmpfs", 0, "mode=0700,size=64m") {
                fail(format!("no tmpfs for the overlay's upper: {e}"));
            }
            mkdir(&format!("{UPPER_TMPFS}/upper"), 0o755);
            mkdir(&format!("{UPPER_TMPFS}/work"), 0o755);
            (format!("{UPPER_TMPFS}/upper"), format!("{UPPER_TMPFS}/work"))
        }
        Work::Rw => (format!("{WS_MOUNT}/.sb/root/upper"), format!("{WS_MOUNT}/.sb/root/work")),
    };
    mkdir(NEW_ROOT, 0o755);
    let options = format!("lowerdir=/,upperdir={upper},workdir={workdir}");
    if let Err(e) = mount("overlay", NEW_ROOT, "overlay", 0, &options) {
        fail(format!("the overlay: {e}"));
    }
    mkdir(OLD_ROOT, 0o700);
    if unsafe { libc::syscall(libc::SYS_pivot_root, c"/mnt/root".as_ptr(), c"/mnt/root/oldroot".as_ptr()) } < 0 {
        fail(format!("pivot_root: {}", std::io::Error::last_os_error()));
    }
    if unsafe { libc::chdir(c"/".as_ptr()) } < 0 {
        fail("chdir".into());
    }
    // The workspace, at /work in the new root, before the old root goes.
    if work != Work::None {
        mkdir("/work", 0o755);
        if mount(OLD_ROOT, "/work", "", libc::MS_MOVE, "").is_err() {
            // The mount is at /oldroot/mnt/ws.
            if mount("/oldroot/mnt/ws", "/work", "", libc::MS_MOVE, "").is_err() {
                fail("moving the workspace to /work".into());
            }
        }
    }
    if unsafe { libc::umount2(c"/oldroot".as_ptr(), libc::MNT_DETACH) } < 0 {
        log!("the old root would not detach: {}", std::io::Error::last_os_error());
    }

    // 5. The new root's filesystems.
    try_mount("none", "/proc", "proc", 0, "");
    try_mount("none", "/sys", "sysfs", 0, "");
    try_mount("devtmpfs", "/dev", "devtmpfs", 0, "mode=755");
    // The links every shell expects and devtmpfs does not make: without them
    // `<(…)` and `> /dev/stderr` fail in a guest. One that is there already
    // is left as it is.
    for (target, link) in [("/proc/self/fd", "/dev/fd"), ("/proc/self/fd/0", "/dev/stdin"), ("/proc/self/fd/1", "/dev/stdout"), ("/proc/self/fd/2", "/dev/stderr")] {
        if let Err(e) = std::os::unix::fs::symlink(target, link) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                log!("{link}: {e}");
            }
        }
    }
    mkdir("/dev/pts", 0o755);
    try_mount("devpts", "/dev/pts", "devpts", 0, "gid=5,mode=620,ptmxmode=000");
    mkdir("/dev/shm", 0o1777);
    try_mount("none", "/dev/shm", "tmpfs", 0, "mode=1777");
    mkdir("/dev/mqueue", 0o755);
    try_mount("mqueue", "/dev/mqueue", "mqueue", 0, "");
    mkdir("/run", 0o755);
    try_mount("none", "/run", "tmpfs", 0, "mode=755,size=64m");
    mkdir("/tmp", 0o1777);
    if let Some(dev) = &cfg.bundle_dev {
        if let Err(e) = ensure_owned_dir("/opt/bundle", 0, 0, 0o755, "/opt/bundle") {
            fail(format!("/opt/bundle: {e}"));
        }
        let flags = libc::MS_RDONLY | libc::MS_NOATIME | libc::MS_NODEV | libc::MS_NOSUID;
        match mount(dev, "/opt/bundle", "ext4", flags, "") {
            Ok(()) => log!("bundle: {dev} mounted at /opt/bundle (ext4, ro)"),
            Err(e_ext4) => {
                log!("bundle: {dev} ext4 mount failed ({e_ext4}); trying squashfs");
                match mount(dev, "/opt/bundle", "squashfs", flags, "") {
                    Ok(()) => log!("bundle: {dev} mounted at /opt/bundle (squashfs, ro)"),
                    Err(e_sq) => {
                        fail(format!("bundle {dev} could not mount (ext4: {e_ext4}; squashfs: {e_sq})"));
                    }
                }
            }
        }
    }
    lo_up();
    set_hostname();
    log!("root ready");
    // Before anything reads the time that a command will compare its own with.
    crate::clock::start();

    // 6. The bridge, the reaper, the optional boot daemon, the listener; the
    //    detached commands the last boot left, read into the agent's table;
    //    then the loop.

    let mut cfg = cfg;
    let bridge = match cfg.bridge {
        Some(addr) => match crate::bridge::Bridge::start(addr, cfg.host_cid, cfg.proxy_port) {
            Ok(b) => {
                log!("bridge on {}", b.address());
                cfg.bridge = Some(b.address());
                Some(b)
            }
            Err(e) => fail(format!("the bridge: {e}")),
        },
        None => None,
    };
    let cap = match cfg.cap_port {
        Some(port) => match crate::cap::Cap::start(cfg.host_cid, port) {
            Ok(c) => {
                log!("cap socket {} and {} -> cid {} port {}", crate::cap::CAP_SOCK, crate::cap::CAP_URL, cfg.host_cid, port);
                Some(c)
            }
            Err(e) => fail(format!("the cap listener: {e}")),
        },
        None => None,
    };
    // Before any command runs: the real `.sb` held, and covered at /work/.sb.
    if work == Work::Rw {
        if let Some(sb) = cover_sb(Path::new("/work")) {
            crate::files::hold_sb(sb);
        }
    }
    exec::start_reaper();
    if let Some(path) = &cfg.daemon_entrypoint {
        let bridge_url = cfg.bridge.map(|a| a.to_string());
        let cap_sock = cfg.cap_port.map(|_| crate::cap::CAP_SOCK);
        // Its output is kept on a workspace that takes writes; with none, it goes nowhere,
        // as it did before there was a log. A log that cannot be made does not stop the daemon.
        let pipes = if work == Work::Rw {
            match crate::cmd::daemon_log() {
                Ok(p) => Some(p),
                Err(e) => {
                    log!("daemon log: not made ({}); the daemon's output is not kept", e.kind());
                    None
                }
            }
        } else {
            log!("daemon log: the workspace is not writable; the daemon's output is not kept");
            None
        };
        match exec::spawn_daemon(path, bridge_url.as_deref(), cap_sock, pipes) {
            Ok(pid) => log!("daemon started: {path} (pid {pid})"),
            Err(e) => fail(format!("daemon {path}: {e}")),
        }
    }
    let listener = match Listener::bind(cfg.port, 16) {
        Ok(l) => l,
        Err(e) => fail(format!("the vsock listener on port {}: {e}", cfg.port)),
    };
    log!("listening on vsock port {}; ready", listener.port());
    let cache_keep_mib = cfg.cache_keep_mib;
    let state = Arc::new(State::new(cfg, work, start, start.elapsed().as_millis()));
    let _ = bridge;
    let _ = cap;
    cmd::boot(&state);
    crate::mem::watch();
    // Only with the runner's word: without it no cgroup2 is mounted and nothing is reclaimed.
    if let Some(mib) = cache_keep_mib {
        crate::cache::start(mib);
    }
    crate::serve::serve(listener, state)
}

fn fail(why: String) -> ! {
    log!("boot failed: {why}; ending the guest in 10 s");
    std::thread::sleep(std::time::Duration::from_secs(10));
    crate::halt::reboot()
}

fn mkfs_args(dev: &str, new_workspace: bool) -> Vec<&str> {
    let mut args = vec!["/usr/sbin/mke2fs", "-q", "-t", "ext4", "-F"];
    if new_workspace {
        args.extend(["-E", "lazy_journal_init=1"]);
    }
    args.push(dev);
    args
}

/// The workspace disk: checked by the guest's own `e2fsck`, formatted if
/// blank, mounted at [`WS_MOUNT`]. `new_workspace` (the runner made the disk in
/// this create) lets the format leave the journal unwritten. Also: whether it
/// was formatted now (its root is then the sandbox user's).
fn workspace(dev: &str, new_workspace: bool) -> (Work, bool) {
    mkdir(WS_MOUNT, 0o755);
    if std::fs::File::open(dev).is_err() {
        log!("workspace: {dev} cannot be opened: {}; commands run on the image alone", std::io::Error::last_os_error());
        return (Work::None, false);
    }
    let mut fresh = false;
    // Whether the disk may be mounted read-write: e2fsck's word, and only
    // then. A disk it could not repair whole is read-only if it mounts at
    // all, never reformatted.
    let mut writable = true;
    match superblock(dev) {
        Ok(true) => {
            let mut rc = run(&["/usr/sbin/e2fsck", "-p", dev]);
            if rc >= 4 {
                log!("workspace: e2fsck -p left errors (exit {rc}); e2fsck -f -y");
                rc = run(&["/usr/sbin/e2fsck", "-f", "-y", dev]);
            }
            log!("workspace: e2fsck exit {rc}");
            writable = rc < 4;
        }
        Ok(false) => {
            log!("workspace: blank; mkfs.ext4");
            if run(&mkfs_args(dev, new_workspace)) != 0 {
                log!("workspace: mkfs failed");
                return (Work::None, false);
            }
            fresh = true;
        }
        Err(e) => {
            log!("workspace: the superblock cannot be read: {e}");
            return (Work::None, false);
        }
    }
    // A filesystem smaller than its device is grown to it, before the mount.
    if writable {
        resize(dev);
    }
    // The options are flags: since 6.12 ext4's parser refuses the old
    // `noatime` string ("Unknown parameter").
    if writable {
        match mount(dev, WS_MOUNT, "ext4", libc::MS_NOATIME, "") {
            Ok(()) => {
                agent_dirs();
                return (Work::Rw, fresh);
            }
            Err(e) => log!("workspace: a read-write mount failed: {e}; read-only"),
        }
    }
    if let Err(e) = mount(dev, WS_MOUNT, "ext4", libc::MS_RDONLY | libc::MS_NOATIME, "") {
        log!("workspace: no mount: {e}");
        return (Work::None, false);
    };
    (Work::Ro, false)
}

/// The agent's own directory on a workspace mounted read-write, and the
/// workspace's own mode. `/work` is root's, `1777` like `/tmp`: the sandbox
/// user makes its entries there and renames none but its own, so `.sb`
/// stays the agent's (a user who could rename it aside would put a symlink
/// where an upload is staged: the review of 2026-11-29). `.sb` must be a
/// directory of root's in mode 0700; anything else there (a symlink left
/// by an older boot, before this rule) is removed. A command that walks
/// `/work` meets the cover the boot puts over `.sb` ([`cover_sb`]), not this.
fn agent_dirs() {
    let _ = std::os::unix::fs::chown(WS_MOUNT, Some(0), Some(0));
    let _ = std::fs::set_permissions(WS_MOUNT, std::fs::Permissions::from_mode(0o1777));
    let sb = format!("{WS_MOUNT}/.sb");
    let sound = std::fs::symlink_metadata(&sb).map(|md| {
        use std::os::unix::fs::MetadataExt;
        md.is_dir() && !md.file_type().is_symlink() && md.uid() == 0 && md.mode() & 0o777 == 0o700
    });
    if matches!(sound, Ok(false)) {
        log!("workspace: .sb is not the agent's; removed and made again");
        let _ = std::fs::remove_dir_all(&sb);
        let _ = std::fs::remove_file(&sb);
    }
    for d in ["/.sb", "/.sb/root", "/.sb/stage", "/.sb/cmd", "/.sb/daemon"] {
        mkdir(&format!("{WS_MOUNT}{d}"), 0o700);
    }
    // The overlay's root takes its mode from the upper directory's root, so
    // that one is 0755 like the base's (under .sb, which is the agent's alone).
    for d in ["/.sb/root/upper", "/.sb/root/work"] {
        mkdir(&format!("{WS_MOUNT}{d}"), 0o755);
    }
}

/// The most `imported` the boot copies into the cover: the record of an
/// import, which holds a sandbox's name and a time. A larger one is not
/// copied, and the console says so.
pub const IMPORTED_MAX: u64 = 16 * 1024;

/// Keeps the agent's directory out of reach of a command that walks `/work`
/// (`chmod -R`, `chown -R`, `rm -rf` as root), which would otherwise leave it
/// in a mode the next boot does not trust, and the overlay of the root's
/// changes thrown away with it. In this order:
///
/// 1. `.sb` opened beneath `work`'s own mount: the descriptor that comes
///    back, and every path through it, is on that mount, so the agent's
///    rename from its staging into `/work` is on one mount. The agent reaches
///    it by `/proc/self/fd/N` where a path is needed, so that path must lead
///    to that very directory (no `/proc`, and it does not).
/// 2. `<work>/.sb` covered with an empty tmpfs of its own, root's `0700` and
///    small, writable so a recursive command over it succeeds. What root runs
///    that needs the real one (`hostside-bundle`) takes the cover off in a
///    mount namespace of its own.
/// 3. `imported`, the record of an import the CLI reads by its name after the
///    boot that applied it, copied into the cover (root's `0600`, up to
///    [`IMPORTED_MAX`]).
///
/// `None` when step 1 or 2 fails: it is logged, nothing is covered, and the
/// agent goes on by the name `/work/.sb`, as before the cover.
fn cover_sb(work: &Path) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(work)
        .and_then(|w| crate::files::open_beneath(w.as_raw_fd(), c".sb", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0));
    let sb = match opened {
        Ok(fd) => fd,
        Err(e) => {
            log!("workspace: .sb will not open ({}); it is not covered", e.kind());
            return None;
        }
    };
    let held = std::fs::File::from(sb.try_clone().ok()?).metadata();
    let by_proc = std::fs::metadata(format!("/proc/self/fd/{}", sb.as_raw_fd()));
    match (held, by_proc) {
        (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()) => {}
        _ => {
            log!("workspace: .sb cannot be reached by /proc/self/fd; it is not covered");
            return None;
        }
    }
    let cover = work.join(".sb").to_string_lossy().into_owned();
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if let Err(e) = mount("none", &cover, "tmpfs", flags, "mode=0700,size=64k,nr_inodes=64") {
        log!("workspace: .sb not covered ({}); it is used by its name", e.kind());
        return None;
    }
    log!("workspace: .sb covered at {cover}");
    copy_imported(&sb, &work.join(".sb/imported"));
    Some(sb)
}

/// `imported` from the real `.sb` (`sb`) to `to` in the cover, root's `0600`,
/// when there is one of at most [`IMPORTED_MAX`] bytes; a fault is logged.
fn copy_imported(sb: &std::os::fd::OwnedFd, to: &Path) {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let mut from = match crate::files::open_regular(sb.as_raw_fd(), c"imported") {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => return log!("workspace: .sb/imported not copied into the cover ({})", e.kind()),
    };
    let mut bytes = Vec::new();
    if let Err(e) = Read::take(&mut from, IMPORTED_MAX + 1).read_to_end(&mut bytes) {
        return log!("workspace: .sb/imported not copied into the cover ({})", e.kind());
    }
    if bytes.len() as u64 > IMPORTED_MAX {
        return log!("workspace: .sb/imported is over {IMPORTED_MAX} bytes; not copied into the cover");
    }
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(to)
        .and_then(|mut f| f.write_all(&bytes));
    if let Err(e) = written {
        log!("workspace: .sb/imported not copied into the cover ({})", e.kind());
    }
}

/// Apply a staged bundle import on `/mnt/ws` before the root overlay mounts.
/// On a read-only workspace with no `.sb` (or no `.sb/import`), boot goes on
/// unchanged; an import that cannot be applied ends the guest.
fn apply_import(work: Work) {
    use hostside_agent::bundle_apply::{apply, Applied};
    use rustix::fs::{openat, Mode, OFlags, CWD};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let work_fd = match openat(CWD, WS_MOUNT, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(e) => fail(format!("opening the workspace for import: {}", std::io::Error::from(e))),
    };
    let sb_fd = match openat(&work_fd, c".sb", flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) if work == Work::Ro => return,
        Err(e) => fail(format!("opening .sb for import: {}", std::io::Error::from(e))),
    };
    match apply(&sb_fd, &work_fd) {
        Ok(Applied::Nothing) => {}
        Ok(Applied::Removed) => log!("import: unmarked import removed"),
        Ok(Applied::Done) => log!("import: applied"),
        Err(e) => fail(format!("applying the import: {e}")),
    }
}

/// After `e2fsck`, before the mount: the runner may have grown the disk
/// while the guest was stopped, and the filesystem on it is then smaller
/// than the device. `resize2fs` grows it to the device: a boot step, logged
/// with its sizes in blocks. A failure is logged, and the boot goes on with
/// the filesystem as it was.
fn resize(dev: &str) {
    let (dev_bytes, blocks, block_size) = match sizes(dev) {
        Ok(s) => s,
        Err(e) => {
            log!("workspace: the device's size cannot be read ({}); the filesystem is left as it is", e.kind());
            return;
        }
    };
    let dev_blocks = dev_bytes / block_size as u64;
    if dev_blocks <= blocks {
        return;
    }
    log!("workspace: the device holds {dev_blocks} blocks and the filesystem {blocks} (of {block_size} bytes); resize2fs");
    let rc = run(&["/usr/sbin/resize2fs", "-f", dev]);
    match sizes(dev) {
        Ok((_, now, _)) => log!("workspace: resize2fs exit {rc}; the filesystem holds {now} blocks"),
        Err(_) => log!("workspace: resize2fs exit {rc}; the filesystem's size cannot be read back"),
    }
}

/// `BLKGETSIZE64` (`_IOR(0x12, 114, size_t)`, linux/fs.h): a block device's
/// size in bytes. The libc crate has no constant for it.
const BLKGETSIZE64: libc::c_ulong = 0x8008_1272;

/// The device's size in bytes, and the ext filesystem's on it: its blocks
/// and its block size, from the superblock at byte 1024.
fn sizes(dev: &str) -> std::io::Result<(u64, u64, u32)> {
    use std::io::{Read, Seek};
    use std::os::fd::AsRawFd;
    let mut f = File::open(dev)?;
    let mut dev_bytes: u64 = 0;
    if unsafe { libc::ioctl(f.as_raw_fd(), BLKGETSIZE64 as _, &mut dev_bytes as *mut u64) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    f.seek(std::io::SeekFrom::Start(1024))?;
    let mut sb = [0u8; 1024];
    f.read_exact(&mut sb)?;
    let (blocks, block_size) = superblock_sizes(&sb)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "not an ext filesystem"))?;
    Ok((dev_bytes, blocks, block_size))
}

/// An ext2/3/4 superblock's size: its blocks (the high half when there is
/// one) and its block size. `None` without the magic (0xEF53) or with a
/// block size the kernel has not.
fn superblock_sizes(sb: &[u8]) -> Option<(u64, u32)> {
    if sb.len() < 340 || u16::from_le_bytes([sb[56], sb[57]]) != 0xEF53 {
        return None;
    }
    let lo = u32::from_le_bytes([sb[4], sb[5], sb[6], sb[7]]) as u64;
    let hi = u32::from_le_bytes([sb[336], sb[337], sb[338], sb[339]]) as u64;
    let log = u32::from_le_bytes([sb[24], sb[25], sb[26], sb[27]]);
    if log > 6 {
        return None;
    }
    Some(((hi << 32) | lo, 1024 << log))
}

/// Whether the device carries ext2/3/4's magic (0xEF53 at byte 1080).
fn superblock(dev: &str) -> std::io::Result<bool> {
    use std::io::Seek;
    let mut f = File::open(dev)?;
    f.seek(std::io::SeekFrom::Start(1080))?;
    let mut buf = [0u8; 2];
    f.read_exact(&mut buf)?;
    Ok(buf == [0x53, 0xEF])
}

/// Runs a program to its end, with nothing open but the console, and
/// returns its exit code.
fn run(argv: &[&str]) -> i32 {
    let mut status = 0;
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            crate::exec::close_fds(3, u32::MAX);
            let console = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if console >= 0 {
                libc::dup2(console, 0);
                libc::dup2(console, 1);
                libc::dup2(console, 2);
                if console > 2 {
                    libc::close(console);
                }
            }
            let cargs: Vec<std::ffi::CString> = argv.iter().map(|a| std::ffi::CString::new(*a).unwrap()).collect();
            let mut args: Vec<*const libc::c_char> = cargs.iter().map(|a| a.as_ptr()).collect();
            args.push(std::ptr::null());
            libc::execvp(args[0], args.as_ptr());
            libc::_exit(127);
        }
    }
    if pid < 0 {
        return 127;
    }
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            // A helper killed by a signal did not finish: never a success.
            return if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 99 };
        }
        if r < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return 127;
        }
    }
}

#[cfg(test)]
fn is_valid_owned_dir(path: &str, uid: u32, gid: u32, mode: u32) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|md| {
        use std::os::unix::fs::MetadataExt;
        md.is_dir()
            && !md.file_type().is_symlink()
            && md.uid() == uid
            && md.gid() == gid
            && (md.mode() & 0o7777) == mode
    })
}

pub(crate) fn ensure_owned_dir(path: &str, uid: u32, gid: u32, mode: u32, label: &str) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            use std::os::unix::fs::MetadataExt;
            let sound = md.is_dir()
                && !md.file_type().is_symlink()
                && md.uid() == uid
                && md.gid() == gid
                && (md.mode() & 0o7777) == mode;
            if !sound {
                log!("{label} is not owned/moded cleanly; removed and made again");
                if md.is_dir() && !md.file_type().is_symlink() {
                    std::fs::remove_dir_all(path)?;
                } else {
                    std::fs::remove_file(path)?;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match std::fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let dir = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(path)?;
    // SAFETY: `fchown(2)` on the descriptor this call just opened; `dir` is that descriptor.
    if unsafe { libc::fchown(dir.as_raw_fd(), uid, gid) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    dir.set_permissions(std::fs::Permissions::from_mode(mode))?;
    let md = dir.metadata()?;
    if !md.is_dir() || md.uid() != uid || md.gid() != gid || (md.mode() & 0o7777) != mode {
        return Err(std::io::Error::other(format!("{label}: ownership/mode verification failed")));
    }
    Ok(())
}

pub(crate) fn mkdir(path: &str, mode: libc::mode_t) {
    use std::os::unix::fs::DirBuilderExt;
    if let Err(e) = std::fs::DirBuilder::new().mode(mode).create(path) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            log!("mkdir {path}: {e}");
        }
    }
}

/// A mount whose failure is said and borne: the root's filesystems after
/// the pivot, where a missing one costs a tool, not the boot.
fn try_mount(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: &str) {
    if let Err(e) = mount(source, target, fstype, flags, data) {
        log!("{target}: not mounted: {e}");
    }
}

pub(crate) fn mount(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> std::io::Result<()> {
    let s = std::ffi::CString::new(source).unwrap();
    let t = std::ffi::CString::new(target).unwrap();
    let f = std::ffi::CString::new(fstype).unwrap();
    let d = std::ffi::CString::new(data).unwrap();
    let rc = unsafe {
        libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), flags, d.as_ptr() as *const libc::c_void)
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `lo` up, by ioctl: no iproute2 needed.
fn lo_up() {
    #[repr(C)]
    struct IfReq {
        name: [u8; 16],
        flags: u16,
        _pad: [u8; 22],
    }
    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return;
        }
        let mut req = IfReq { name: [0; 16], flags: 0, _pad: [0; 22] };
        req.name[..2].copy_from_slice(b"lo");
        if libc::ioctl(fd, SIOCGIFFLAGS as _, &mut req as *mut IfReq) == 0 {
            req.flags |= libc::IFF_UP as u16 | 0x40 /* IFF_RUNNING */;
            let _ = libc::ioctl(fd, SIOCSIFFLAGS as _, &mut req as *mut IfReq);
        }
        libc::close(fd);
    }
}

/// The guest's name, the same in every guest. The image's `/etc/hosts` has it
/// (image/build.sh), on [`HOSTNAME_ADDR`], so it resolves with no resolver;
/// and a command's `NO_PROXY` has both (exec.rs), so what a command sends to
/// its own machine by name does not go to the proxy.
pub const HOSTNAME: &str = "sandbox";
/// The loopback address the image's `/etc/hosts` gives [`HOSTNAME`].
pub const HOSTNAME_ADDR: &str = "127.0.1.1";

/// The hostname, set once. The kernel's own is `(none)`, a name nothing
/// resolves: `sudo` said so on stderr at every use. A failure is logged, and
/// the boot goes on with the kernel's.
fn set_hostname() {
    if unsafe { libc::sethostname(HOSTNAME.as_ptr() as *const libc::c_char, HOSTNAME.len()) } < 0 {
        log!("the hostname: {}", std::io::Error::last_os_error());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A superblock as mke2fs writes one: 4 KiB blocks unless said else.
    fn superblock_bytes(blocks: u32, log_block_size: u32, magic: u16) -> Vec<u8> {
        let mut sb = vec![0u8; 1024];
        sb[4..8].copy_from_slice(&blocks.to_le_bytes());
        sb[24..28].copy_from_slice(&log_block_size.to_le_bytes());
        sb[56..58].copy_from_slice(&magic.to_le_bytes());
        sb
    }

    #[test]
    fn a_superblock_says_its_size() {
        assert_eq!(superblock_sizes(&superblock_bytes(262_144, 2, 0xEF53)), Some((262_144, 4096)));
        assert_eq!(superblock_sizes(&superblock_bytes(1_048_576, 0, 0xEF53)), Some((1_048_576, 1024)));
        assert_eq!(superblock_sizes(&superblock_bytes(16, 6, 0xEF53)), Some((16, 65536)));
        let mut sb = superblock_bytes(0xFFFF_FFFF, 2, 0xEF53);
        sb[336..340].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(superblock_sizes(&sb), Some(((3u64 << 32) | 0xFFFF_FFFF, 4096)), "the high half counts");
        assert_eq!(superblock_sizes(&superblock_bytes(262_144, 2, 0x0000)), None, "no magic");
        assert_eq!(superblock_sizes(&superblock_bytes(262_144, 7, 0xEF53)), None, "no such block size");
        assert_eq!(superblock_sizes(&superblock_bytes(262_144, 2, 0xEF53)[..300]), None, "cut short");
    }

    #[test]
    fn the_resize_is_for_a_larger_device_only() {
        // The decision of resize(): the device's blocks over the filesystem's, at its block size.
        let decide = |dev_bytes: u64, blocks: u64, block_size: u32| dev_bytes / block_size as u64 > blocks;
        assert!(!decide(1 << 30, 262_144, 4096), "a 1 GiB device and a 1 GiB filesystem: nothing to do");
        assert!(decide((1 << 30) + (64 << 20), 262_144, 4096), "64 MiB more device: resize");
        assert!(!decide((1 << 30) - 4096, 262_144, 4096), "a device a block short (never seen): nothing");
    }

    /// The cover, as root in a mount namespace of its own: a recursive
    /// command over the workspace meets the cover and succeeds, the real
    /// `.sb` keeps its mode and its files, and the agent's staging, through
    /// the descriptor held from before the cover, renames into the workspace
    /// (on one mount), where the same rename from another mount of that
    /// directory is `EXDEV`. An import's record is copied into the cover,
    /// root's `0600`; one over the bound is not.
    #[test]
    fn a_recursive_command_over_the_workspace_meets_the_cover() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::process::Command;
        const ENV_KEY: &str = "HOSTSIDE_INIT_COVER_IN_UNSHARE";
        if std::env::var_os(ENV_KEY).is_none() {
            if !Command::new("unshare").args(["-Urm", "true"]).status().is_ok_and(|s| s.success()) {
                eprintln!("unshare -Urm not permitted; skipping the cover's test");
                return;
            }
            // The directory is this process's, outside the namespace: the child's mounts are
            // gone when it has ended, and only then can the directory be removed.
            let tmp = tempfile::tempdir().unwrap();
            let out = Command::new("unshare")
                .args(["-Urm", "--"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "init::tests::a_recursive_command_over_the_workspace_meets_the_cover", "--nocapture"])
                .env(ENV_KEY, tmp.path())
                .output()
                .unwrap();
            assert!(out.status.success(), "unshare child failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            return;
        }
        let base = std::path::PathBuf::from(std::env::var_os(ENV_KEY).unwrap()).join("d");
        // A workspace as a mount of its own, as the disk is, with the agent's directory on it.
        let workspace = |name: &str| {
            let work = base.join(name);
            std::fs::create_dir_all(&work).unwrap();
            mount("none", work.to_str().unwrap(), "tmpfs", 0, "mode=1777").unwrap();
            for d in [".sb", ".sb/stage", ".sb/root", ".sb/root/upper"] {
                mkdir(work.join(d).to_str().unwrap(), 0o700);
            }
            std::fs::write(work.join(".sb/root/upper/installed"), b"kept").unwrap();
            work
        };
        let work = workspace("work");
        std::fs::create_dir(work.join("project")).unwrap();

        let sb = cover_sb(&work).expect("the real .sb, held");
        assert_eq!(std::fs::read_dir(work.join(".sb")).unwrap().count(), 0, "the cover is empty: no import, no record");
        let real = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&sb));
        let real = Path::new(&real);
        assert_eq!(std::fs::read(real.join("root/upper/installed")).unwrap(), b"kept");

        let sh = |script: &str| Command::new("sh").arg("-c").arg(script).arg("sh").arg(&work).status().unwrap();
        assert!(sh(r#"chmod -R a+rwX "$1""#).success(), "chmod -R over the cover succeeds");
        assert!(sh(r#"chown -R 0:0 "$1""#).success(), "chown -R over the cover succeeds");
        assert_eq!(std::fs::metadata(real).unwrap().mode() & 0o7777, 0o700, "the real .sb keeps its mode");
        assert_eq!(std::fs::metadata(real.join("root/upper")).unwrap().mode() & 0o7777, 0o700);
        assert!(!sh(r#"rm -rf "$1/.sb""#).success(), "rm -rf meets the cover's mount: busy");
        assert_eq!(std::fs::read(real.join("root/upper/installed")).unwrap(), b"kept", "and destroys nothing");

        // The agent's staging, through the held descriptor's path, renames into the workspace.
        crate::files::hold_sb(sb);
        let open_dir = |p: &Path| std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC).open(p).unwrap();
        let stage = crate::files::sb_path().join("stage");
        std::fs::write(stage.join("up"), b"upload").unwrap();
        let (stage_fd, dest) = (open_dir(&stage), open_dir(&work.join("project")));
        let moved = rustix::fs::renameat(&stage_fd, "up", &dest, "up");
        assert_eq!(moved, Ok(()), "staging through the held descriptor is on /work's mount");
        assert_eq!(std::fs::read(work.join("project/up")).unwrap(), b"upload");
        // Another mount of the same directory: the same rename from it is EXDEV.
        let other = base.join("other");
        std::fs::create_dir(&other).unwrap();
        mount(stage.to_str().unwrap(), other.to_str().unwrap(), "", libc::MS_BIND, "").unwrap();
        std::fs::write(other.join("up2"), b"upload").unwrap();
        assert_eq!(rustix::fs::renameat(open_dir(&other), "up2", &dest, "up2"), Err(rustix::io::Errno::XDEV));

        // An import's record is copied into the cover, root's 0600; one over the bound is not.
        let imported = workspace("imported");
        std::fs::write(imported.join(".sb/imported"), br#"{"sandbox":"old","exported_at":"2026-12-30T00:00:00Z"}"#).unwrap();
        let _held = cover_sb(&imported).expect("covered");
        let copy = std::fs::metadata(imported.join(".sb/imported")).unwrap();
        assert_eq!((copy.mode() & 0o7777, copy.uid()), (0o600, 0));
        assert_eq!(std::fs::read(imported.join(".sb/imported")).unwrap(), br#"{"sandbox":"old","exported_at":"2026-12-30T00:00:00Z"}"#);
        assert_eq!(std::fs::read_dir(imported.join(".sb")).unwrap().count(), 1, "the record alone");
        let large = workspace("large");
        std::fs::write(large.join(".sb/imported"), vec![b'x'; IMPORTED_MAX as usize + 1]).unwrap();
        let _held = cover_sb(&large).expect("covered");
        assert!(!large.join(".sb/imported").exists(), "over the bound: not copied");

        // No /proc: the agent could not reach the held directory by a path, so nothing is
        // covered and nothing held, and the agent goes on by the name.
        mount("none", "/proc", "tmpfs", 0, "").unwrap();
        let bare = workspace("bare");
        let held = cover_sb(&bare);
        let _ = rustix::mount::unmount("/proc", rustix::mount::UnmountFlags::empty());
        assert!(held.is_none(), "nothing held");
        assert_eq!(std::fs::read(bare.join(".sb/root/upper/installed")).unwrap(), b"kept", "and nothing covered");
    }

    #[test]
    fn ensure_owned_dir_replaces_symlinks_and_files_and_fixes_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };

        // 1. Fresh creation.
        let target = dir.join("owned");
        let t_str = target.to_str().unwrap();
        ensure_owned_dir(t_str, uid, gid, 0o700, "test dir").unwrap();
        assert!(is_valid_owned_dir(t_str, uid, gid, 0o700));
        let md = std::fs::symlink_metadata(&target).unwrap();
        assert!(md.is_dir() && !md.file_type().is_symlink());
        assert_eq!(md.mode() & 0o7777, 0o700);

        // 2. Symlink replaced without touching symlink target.
        std::fs::remove_dir_all(&target).unwrap();
        let outside = dir.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"ok").unwrap();
        std::os::unix::fs::symlink(&outside, &target).unwrap();
        assert!(!is_valid_owned_dir(t_str, uid, gid, 0o700));
        ensure_owned_dir(t_str, uid, gid, 0o700, "test dir").unwrap();
        let md = std::fs::symlink_metadata(&target).unwrap();
        assert!(md.is_dir() && !md.file_type().is_symlink());
        assert_eq!(md.mode() & 0o7777, 0o700);
        assert!(outside.join("keep").exists());

        // 3. Wrong mode (including sticky/setgid bits) replaced cleanly.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o2700)).unwrap();
        assert!(!is_valid_owned_dir(t_str, uid, gid, 0o700));
        ensure_owned_dir(t_str, uid, gid, 0o700, "test dir").unwrap();
        assert_eq!(std::fs::symlink_metadata(&target).unwrap().mode() & 0o7777, 0o700);

        // 4. Plain file replaced cleanly.
        std::fs::remove_dir_all(&target).unwrap();
        std::fs::write(&target, b"not a dir").unwrap();
        ensure_owned_dir(t_str, uid, gid, 0o700, "test dir").unwrap();
        assert!(std::fs::symlink_metadata(&target).unwrap().is_dir());

    }
}

#[cfg(test)]
mod lazy_journal_tests {
    #[test]
    fn only_new_workspace_skips_journal_zeroing() {
        assert!(super::mkfs_args("/dev/test", true).contains(&"lazy_journal_init=1"));
        assert!(!super::mkfs_args("/dev/test", false).contains(&"lazy_journal_init=1"));
    }
}
