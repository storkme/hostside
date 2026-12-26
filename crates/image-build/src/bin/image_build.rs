//! image-build: one guest, once, whose work disk becomes the guest image.
//!
//!   image-build --proxy F --kernel F --root F --kit F --out F --size-mib N --allow NAME...
//!               [--cpus N] [--mem MIB] [--minutes N] [--quiet-secs N] [--uid N] [--proxy-uid N]
//!               macOS: --helper F [--dir D]      Linux: --jailer F --firecracker F --dir D
//!
//! It does what the runner does for a sandbox, less all it does not need: a directory for the guest, the proxy on its socket
//! with a list of names, and the guest: on a Mac the helper under its Seatbelt profile, on Linux Firecracker through the
//! jailer (--dir is then the jailer's chroot base, on the filesystem of --kernel, --root and --kit, which are linked into the
//! jail, and of --out). As root, guest and proxy each get a uid of their own.
//! The guest's console comes out on stdout. The build is good only if the guest says so: its last word is `image: done`.
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio, exit};

/// Ends the build by unwinding, so that what was started and made is undone on the way (`main`).
fn die(why: impl std::fmt::Display) -> ! {
    eprintln!("image-build: {why}");
    std::panic::resume_unwind(Box::new(()))
}

/// As long as the runner waits for a proxy.
const PROXY_READY: std::time::Duration = std::time::Duration::from_secs(10);

trait OrDie<T> {
    fn or_die(self, what: &str) -> T;
}
impl<T, E: std::fmt::Display> OrDie<T> for Result<T, E> {
    fn or_die(self, what: &str) -> T {
        self.unwrap_or_else(|e| die(format!("{what}: {e}")))
    }
}

/// The guest's directory and what was started: gone whatever way this ends, but that a SIGKILL leaves the directory.
struct Work {
    dir: PathBuf,
    kids: Vec<Child>, // the proxy, the guest, and on Linux the guard, in this order
    over: std::sync::Arc<std::sync::Mutex<bool>>, // the helper is about to be waited for, or was
}
impl Work {
    fn end(&mut self) {
        *self.over.lock().unwrap_or_else(|e| e.into_inner()) = true;
        for c in &mut self.kids {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn as_uid(cmd: &mut Command, uid: Option<u32>) {
    let Some(uid) = uid else { return };
    // SAFETY: system calls alone.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) < 0 || libc::setgid(uid) < 0 || libc::setuid(uid) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// What a program under another's control wrote, for the terminal: no control bytes.
fn clean(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).trim_end().chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// What the guest needs to start its script, and no more: the kit is a tar on the third disk, read as it is.
fn boot_args(console: &str) -> String {
    let init = "mount -t devtmpfs d /dev; mount -t tmpfs t /tmp && mkdir /tmp/kit && tar -xf /dev/vdc -C /tmp/kit && exec /bin/bash /tmp/kit/init.sh; echo b > /proc/sysrq-trigger";
    format!("{console} loglevel=4 panic=1 ro root=/dev/vda init=/bin/bash -- -c \"{init}\"")
}

/// Where the guest's files are, and the command that starts it: the part that is not the same on the two systems.
#[cfg(target_os = "macos")]
mod host {
    use super::*;
    pub const OWN: &[&str] = &["helper"];

    pub fn dir(root: bool) -> Option<PathBuf> {
        // A short path: a socket's name holds 103 bytes on a Mac.
        let base = if root { "/private/var/db" } else { "/private/tmp" };
        Some(Path::new(base).join(format!("hostside-image.{}", std::process::id())))
    }

    /// The directory that is the guest's, its disk and the proxy's socket.
    pub fn places(dir: &Path, _: &dyn Fn(&str) -> PathBuf) -> (PathBuf, PathBuf, PathBuf) {
        (dir.to_path_buf(), dir.join("work.img"), dir.join("proxy.sock"))
    }

    pub fn guest(dir: &Path, path: &dyn Fn(&str) -> PathBuf, cpus: u32, mem: u32, _: u64, uid: Option<u32>) -> Command {
        let mut helper = Command::new("/usr/sbin/taskpolicy");
        helper.arg("-m").arg((2 * mem + 256).to_string()).arg(path("helper")).current_dir(dir).env_clear();
        helper.arg("--dir").arg(dir).arg("--kernel").arg(path("kernel")).arg("--root").arg(path("root")).arg("--work").arg(dir.join("work.img"));
        helper.arg("--bundle").arg(path("kit"));
        helper.args(["--cpus", &cpus.to_string(), "--mem", &mem.to_string(), "--cmdline", &boot_args("console=hvc0")]);
        as_uid(&mut helper, uid);
        helper
    }

    pub fn cut() -> impl Fn() -> Option<String> + Send + Clone + 'static {
        || None
    }

    pub fn be_guard() {}

    /// The helper ends itself when its stdin does, however that comes about.
    pub fn guard(_: &Child) -> Option<Child> {
        None
    }
}

#[cfg(target_os = "linux")]
mod host {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicI32, Ordering};
    pub const OWN: &[&str] = &["jailer", "firecracker"];
    const ID: &str = "build";

    pub fn dir(_: bool) -> Option<PathBuf> {
        None
    }

    /// The jail, which is the guest's, with its disk and the proxy's socket in it, where Firecracker looks for the guest's port 1080.
    /// Its place under `dir` is the jailer's own rule: `<the program's name>/<id>/root`.
    pub fn places(dir: &Path, path: &dyn Fn(&str) -> PathBuf) -> (PathBuf, PathBuf, PathBuf) {
        let jail = dir.join(path("firecracker").file_name().unwrap()).join(ID).join("root");
        // `dev` stays root's: the jailer makes the nodes in it.
        std::fs::create_dir_all(jail.join("dev")).or_die("the jail");
        (jail.clone(), jail.join("work.ext4"), jail.join("v.sock_1080"))
    }

    pub fn guest(dir: &Path, path: &dyn Fn(&str) -> PathBuf, cpus: u32, mem: u32, disk: u64, _: Option<u32>) -> Command {
        let (firecracker, jail) = (path("firecracker"), places(dir, path).0);
        for (key, name) in [("kernel", "vmlinux"), ("root", "root.img"), ("kit", "kit.tar")] {
            std::fs::hard_link(path(key), jail.join(name)).or_die(key);
            std::fs::set_permissions(jail.join(name), PermissionsExt::from_mode(0o444)).or_die(key);
        }
        // The console is ttyS0 on arm64 too: builds were run on both architectures.
        // The disk is good only once the build is, and is then synced as a whole: the guest's own flushes do nothing.
        let vm = serde_json::json!({
            "boot-source": { "kernel_image_path": "/vmlinux",
                "boot_args": boot_args("console=ttyS0 reboot=k i8042.noaux i8042.nomux i8042.dumbkbd") },
            "drives": [
                { "drive_id": "root", "path_on_host": "/root.img", "is_root_device": true, "is_read_only": true },
                { "drive_id": "work", "path_on_host": "/work.ext4", "is_root_device": false, "is_read_only": false, "cache_type": "Unsafe" },
                { "drive_id": "kit", "path_on_host": "/kit.tar", "is_root_device": false, "is_read_only": true },
            ],
            "machine-config": { "vcpu_count": cpus, "mem_size_mib": mem, "smt": false },
            "vsock": { "guest_cid": 3, "uds_path": "/v.sock" },
        });
        std::fs::write(jail.join("vm.json"), vm.to_string()).or_die("vm.json");
        std::fs::set_permissions(jail.join("vm.json"), PermissionsExt::from_mode(0o644)).or_die("vm.json");
        // Root's until the jailer gives itself up: it needs root to make the jail's nodes and to chroot. No cgroup of its own,
        // as the runner's guests have: it is one guest, for minutes, that is given no memory but --mem and ends with this program
        // (`guard`); build-in-vm.sh leaves room beside --mem for Firecracker and the proxy.
        let uid = std::fs::metadata(&jail).or_die("the jail").uid().to_string(); // the jail is the guest's
        let mut jailer = Command::new(path("jailer"));
        jailer.current_dir("/").env_clear().args(["--id", ID, "--uid", &uid, "--gid", &uid]);
        jailer.arg("--exec-file").arg(firecracker).arg("--chroot-base-dir").arg(dir);
        jailer.args(["--resource-limit", &format!("fsize={disk}"), "--", "--config-file", "/vm.json", "--no-api"]);
        jailer
    }

    static CAME: AtomicI32 = AtomicI32::new(0);
    extern "C" fn came(signal: libc::c_int) {
        CAME.store(signal, Ordering::Relaxed);
    }

    /// Says why the build is to stop, once it is: HUP, INT or TERM came, or the script that started it has ended.
    /// A program started from here has the signals' defaults again, as an exec does to a signal with a handler.
    pub fn cut() -> impl Fn() -> Option<String> + Send + Clone + 'static {
        for s in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
            // SAFETY: the handler stores one atomic, which is all right at any moment.
            unsafe { libc::signal(s, came as extern "C" fn(libc::c_int) as libc::sighandler_t) };
        }
        let parent = std::os::unix::process::parent_id();
        move || match CAME.load(Ordering::Relaxed) {
            0 if std::os::unix::process::parent_id() == parent => None,
            0 => Some("the script that started it has ended".into()),
            s => Some(format!("signal {s}")),
        }
    }

    const GUARD: &str = "hostside-image-guard";

    /// Ends the guest if this program is killed outright. A parent-death signal would not: the kernel clears it when the jailer
    /// gives up root. So a process of its own (and in its own group) holds the guest's pidfd, as its stdout, and the read end
    /// of a pipe from here, as its stdin.
    pub fn guard(guest: &Child) -> Option<Child> {
        // SAFETY: a system call that makes a new descriptor, which is nobody else's. The guest was not waited for: the pid is its.
        let fd = unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, guest.id() as libc::pid_t, 0);
            if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(OwnedFd::from_raw_fd(fd as i32)) }
        };
        let mut guard = Command::new("/proc/self/exe");
        guard.arg0(GUARD).process_group(0).current_dir("/").env_clear();
        guard.stdin(Stdio::piped()).stdout(fd.or_die("the guest's pidfd")).stderr(Stdio::null());
        Some(guard.spawn().or_die("the guest's guard"))
    }

    /// In the guard: waits for the pipe's end, which comes however the build ends, and kills the guest if it is still there.
    pub fn be_guard() {
        if std::env::args().next().as_deref() != Some(GUARD) {
            return;
        }
        let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
        // SAFETY: a system call alone, on the pidfd that this was started with.
        unsafe { libc::syscall(libc::SYS_pidfd_send_signal, 1, libc::SIGKILL, std::ptr::null::<libc::siginfo_t>(), 0) };
        exit(0)
    }
}

fn main() {
    host::be_guard();
    let cut = host::cut();
    let (mut one, mut allow) = (std::collections::HashMap::new(), Vec::new());
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_else(|| die(format!("{k}: a value")));
        match k.as_str() {
            "--allow" => allow.push(v),
            k if host::OWN.contains(&k.trim_start_matches("--")) => {
                one.insert(k[2..].to_string(), v);
            }
            "--dir" | "--proxy" | "--kernel" | "--root" | "--kit" | "--out" | "--size-mib" | "--cpus" | "--mem" | "--minutes" | "--quiet-secs" | "--uid" | "--proxy-uid" => {
                one.insert(k[2..].to_string(), v);
            }
            _ => die(format!("unknown argument {k}")),
        }
    }
    let need = |k: &str| one.get(k).cloned().unwrap_or_else(|| die(format!("--{k} is needed")));
    let num = |k: &str, or: u32| one.get(k).map_or(or, |v| v.parse().or_die(k));
    let path = |k: &str| std::fs::canonicalize(need(k)).or_die(k);
    let uid = one.get("uid").map(|v| v.parse::<u32>().or_die("--uid"));
    let proxy_uid = one.get("proxy-uid").map(|v| v.parse::<u32>().or_die("--proxy-uid"));
    // SAFETY: it takes nothing and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    if root != uid.is_some() || root != proxy_uid.is_some() {
        die("as root, and only then, --uid and --proxy-uid are needed");
    }
    let out = PathBuf::from(need("out"));

    // Made anew, or not at all.
    let dir = one.get("dir").map(PathBuf::from).or_else(|| host::dir(root)).unwrap_or_else(|| die("--dir is needed"));
    std::fs::create_dir(&dir).or_die("the guest's directory");
    std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).or_die("the guest's directory");
    let mut w = Work { dir: dir.clone(), kids: Vec::new(), over: Default::default() };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (own, disk, sock) = host::places(&dir, &path);
        let size = u64::from(num("size-mib", 4096)) << 20;
        let f = std::fs::File::create_new(&disk).or_die("the disk");
        f.set_len(size).or_die("the disk");
        std::fs::set_permissions(&disk, PermissionsExt::from_mode(0o600)).or_die("the disk");
        let listener = UnixListener::bind(&sock).or_die("the proxy's socket");
        std::fs::set_permissions(&own, PermissionsExt::from_mode(0o700)).or_die("the guest's directory");
        if let Some(u) = uid {
            for p in [&own, &disk, &sock] {
                chown(p, Some(u), Some(u)).or_die("the guest's files");
            }
        }

        let mut proxy = Command::new(path("proxy"));
        proxy.args(["--tls-name-check", "enforce"]).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped());
        let fd = listener.as_raw_fd();
        as_uid(&mut proxy, proxy_uid);
        // SAFETY: system calls alone. dup2 leaves fd 3 open over the exec.
        unsafe {
            proxy.pre_exec(move || {
                let r = if fd == 3 { libc::fcntl(3, libc::F_SETFD, 0) } else { libc::dup2(fd, 3) };
                if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
            });
        }
        // On Linux it is not handed the terminal: what it says is shown as the guest's words are.
        if cfg!(target_os = "linux") {
            proxy.stderr(Stdio::piped());
        }
        let mut proxy = proxy.spawn().or_die("the proxy");
        if let Some(said) = proxy.stderr.take() {
            std::thread::spawn(move || {
                let (mut said, mut buf) = (BufReader::new(said), Vec::new());
                while matches!((&mut said).take(4096).read_until(b'\n', &mut buf), Ok(1..)) {
                    println!("proxy: {}", clean(&buf));
                    buf.clear();
                }
            });
        }
        let mut to_proxy = proxy.stdin.take().unwrap();
        let mut from_proxy = BufReader::new(proxy.stdout.take().unwrap());
        w.kids.push(proxy);
        writeln!(to_proxy, "{}", serde_json::json!({ "op": "policy", "names": allow, "ports": [443], "any_name": false })).or_die("the proxy");
        // One line, `ready`. It says nothing more, so its end is all there is to read of it then.
        let gone = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (tell, told) = std::sync::mpsc::channel();
        let proxy_gone = gone.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = from_proxy.read_line(&mut line);
            let _ = tell.send(line);
            let _ = std::io::copy(&mut from_proxy, &mut std::io::sink());
            proxy_gone.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        match told.recv_timeout(PROXY_READY) {
            Ok(line) if line.contains("\"ready\":true") => {}
            Ok(_) => die("the proxy did not start"),
            Err(_) => die(format!("the proxy did not say that it is ready in {} s", PROXY_READY.as_secs())),
        }

        // Its two outputs are one: Firecracker and the jailer say why they fail on the second.
        let (console, end) = std::io::pipe().or_die("the console");
        let mut guest = host::guest(&dir, &path, num("cpus", 4), num("mem", 4096), size, uid);
        guest.stdin(Stdio::piped()).stdout(end.try_clone().or_die("the console"));
        if cfg!(target_os = "linux") {
            guest.stderr(end);
        } else {
            drop(end);
        }
        let mut helper = guest.spawn().or_die("the guest");
        drop(guest); // and with it this side's hold on the console's end
        let _hold = helper.stdin.take();
        let mut console = BufReader::new(console);
        // A guest that hangs, or that has lost its network, is ended, and the build with it.
        // The guest says each minute that it is at work while bytes move (init.sh), so nothing for --quiet-secs is no progress; apt tells of each package that it cannot fetch, for a long time, and that is none either.
        let quiet = std::time::Duration::from_secs(num("quiet-secs", 600).into());
        let moved = std::sync::Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
        let over = w.over.clone();
        let (last, cut_too) = (moved.clone(), cut.clone());
        let (pid, most) = (helper.id() as i32, num("minutes", 120));
        w.kids.push(helper);
        w.kids.extend(host::guard(&w.kids[1]));
        std::thread::spawn(move || {
            let start = std::time::Instant::now();
            let why = loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if *over.lock().unwrap() {
                    return;
                } else if let Some(why) = cut_too() {
                    break why;
                } else if start.elapsed().as_secs() >= 60 * u64::from(most) {
                    break format!("not done in {most} minutes");
                } else if gone.load(std::sync::atomic::Ordering::Relaxed) {
                    break "the proxy, the guest's way to the network, has ended".into();
                } else if last.lock().unwrap().elapsed() >= quiet {
                    break format!("no progress for {} s: is the network there?", quiet.as_secs());
                }
            };
            // Held over the kill, and `w.end` takes it before it waits for the helper: so the pid is still the helper's.
            let over = over.lock().unwrap();
            if *over {
                return;
            }
            eprintln!("image-build: {why}: ended");
            // SAFETY: a system call alone.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        });
        let mut done = false;
        let mut buf = Vec::new();
        // The console is the guest's: a line is cut at 4 KiB, and control bytes do not reach the terminal.
        while (&mut console).take(4096).read_until(b'\n', &mut buf).or_die("the console") > 0 {
            let line = clean(&buf);
            println!("{line}");
            if !line.starts_with("Ign:") && !line.starts_with("Err:") {
                *moved.lock().unwrap() = std::time::Instant::now();
            }
            // The last word of the build's own decides: a step may print anything, and the kernel may say more as it goes.
            if line.starts_with("image: ") {
                done = line == "image: done";
            }
            buf.clear();
        }
        *w.over.lock().unwrap() = true;
        if !done {
            die("the guest ended without saying that the image is done");
        }
        let _ = w.kids[1].wait();
        if let Some(why) = cut() {
            die(why);
        }
        let f = std::fs::File::open(&disk).or_die("the image");
        f.sync_all().or_die("the image");
        if root {
            chown(&disk, Some(0), Some(0)).or_die("the image");
        }
        std::fs::set_permissions(&disk, PermissionsExt::from_mode(0o444)).or_die("the image");
        std::fs::rename(&disk, &out).or_die("the image, to its place (on the same volume?)");
    }));
    w.end();
    if r.is_err() {
        exit(1)
    }
}
