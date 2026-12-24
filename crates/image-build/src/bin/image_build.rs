//! image-build: one guest, once, whose work disk becomes the guest image. On the Mac.
//!
//!   image-build --helper F --profile F --proxy F --kernel F --root F --kit F --out F --size-mib N
//!               --allow NAME... [--cpus N] [--mem MIB] [--uid N] [--proxy-uid N]
//!
//! It does what the runner does for a sandbox, less all it does not need: a directory for the guest, the proxy on its socket
//! with a list of names, the helper under its Seatbelt profile. As root, helper and proxy each get a uid of their own.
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

trait OrDie<T> {
    fn or_die(self, what: &str) -> T;
}
impl<T, E: std::fmt::Display> OrDie<T> for Result<T, E> {
    fn or_die(self, what: &str) -> T {
        self.unwrap_or_else(|e| die(format!("{what}: {e}")))
    }
}

/// The guest's directory and the two processes: gone whatever way this ends, but for a SIGKILL.
struct Work {
    dir: PathBuf,
    kids: Vec<Child>,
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

fn main() {
    let (mut one, mut allow) = (std::collections::HashMap::new(), Vec::new());
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_else(|| die(format!("{k}: a value")));
        match k.as_str() {
            "--allow" => allow.push(v),
            "--dir" | "--helper" | "--proxy" | "--kernel" | "--root" | "--kit" | "--out" | "--size-mib" | "--cpus" | "--mem" | "--minutes" | "--uid" | "--proxy-uid" => {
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

    // A short path: a socket's name holds 103 bytes on a Mac. Made anew, or not at all.
    let base = if root { "/private/var/db" } else { "/private/tmp" };
    let dir = one.get("dir").map_or_else(|| Path::new(base).join(format!("hostside-image.{}", std::process::id())), PathBuf::from);
    std::fs::create_dir(&dir).or_die("the guest's directory");
    std::fs::set_permissions(&dir, PermissionsExt::from_mode(0o700)).or_die("the guest's directory");
    let mut w = Work { dir: dir.clone(), kids: Vec::new(), over: Default::default() };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let disk = dir.join("work.img");
        let f = std::fs::File::create_new(&disk).or_die("the disk");
        f.set_len(u64::from(num("size-mib", 4096)) << 20).or_die("the disk");
        std::fs::set_permissions(&disk, PermissionsExt::from_mode(0o600)).or_die("the disk");
        let listener = UnixListener::bind(dir.join("proxy.sock")).or_die("proxy.sock");
        if let Some(u) = uid {
            for p in [&dir, &disk, &dir.join("proxy.sock")] {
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
        let mut proxy = proxy.spawn().or_die("the proxy");
        let mut to_proxy = proxy.stdin.take().unwrap();
        let mut from_proxy = BufReader::new(proxy.stdout.take().unwrap());
        w.kids.push(proxy);
        writeln!(to_proxy, "{}", serde_json::json!({ "op": "policy", "names": allow, "ports": [443], "any_name": false })).or_die("the proxy");
        let mut line = String::new();
        from_proxy.read_line(&mut line).or_die("the proxy");
        if !line.contains("\"ready\":true") {
            die("the proxy did not start");
        }

        // What the guest needs to start its script, and no more: the kit is a tar on the third disk, read as it is.
        let init = "mount -t devtmpfs d /dev; mount -t tmpfs t /tmp && mkdir /tmp/kit && tar -xf /dev/vdc -C /tmp/kit && exec /bin/bash /tmp/kit/init.sh; echo b > /proc/sysrq-trigger";
        let cmdline = format!("console=hvc0 loglevel=4 panic=1 ro root=/dev/vda init=/bin/bash -- -c \"{init}\"");
        let mut helper = Command::new("/usr/sbin/taskpolicy");
        let mem = num("mem", 4096);
        helper.arg("-m").arg((2 * mem + 256).to_string()).arg(path("helper")).current_dir(&dir).env_clear();
        helper.arg("--dir").arg(&dir).arg("--kernel").arg(path("kernel")).arg("--root").arg(path("root")).arg("--work").arg(&disk);
        helper.arg("--bundle").arg(path("kit"));
        helper.args(["--cpus", &num("cpus", 4).to_string(), "--mem", &mem.to_string(), "--cmdline", &cmdline]);
        helper.stdin(Stdio::piped()).stdout(Stdio::piped());
        as_uid(&mut helper, uid);
        let mut helper = helper.spawn().or_die("the helper");
        let _hold = helper.stdin.take();
        let mut console = BufReader::new(helper.stdout.take().unwrap());
        // A guest that hangs, or that has lost its network, is ended, and the build with it.
        // The guest says each minute that it is at work while bytes move (init.sh), so nothing for QUIET is no progress; apt tells of each package that it cannot fetch, for a long time, and that is none either.
        // The proxy says nothing more, so its end is all there is to read of it.
        const QUIET: std::time::Duration = std::time::Duration::from_secs(600);
        let moved = std::sync::Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
        let gone = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (proxy_gone, over) = (gone.clone(), w.over.clone());
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from_proxy, &mut std::io::sink());
            proxy_gone.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        let last = moved.clone();
        let (pid, most) = (helper.id() as i32, num("minutes", 120));
        std::thread::spawn(move || {
            let start = std::time::Instant::now();
            let why = loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if *over.lock().unwrap() {
                    return;
                } else if start.elapsed().as_secs() >= 60 * u64::from(most) {
                    break format!("not done in {most} minutes");
                } else if gone.load(std::sync::atomic::Ordering::Relaxed) {
                    break "the proxy, the guest's way to the network, has ended".into();
                } else if last.lock().unwrap().elapsed() >= QUIET {
                    break format!("no progress for {} minutes: is the network there?", QUIET.as_secs() / 60);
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
        w.kids.push(helper);
        let mut done = false;
        let mut buf = Vec::new();
        // The console is the guest's: a line is cut at 4 KiB, and control bytes do not reach the terminal.
        while (&mut console).take(4096).read_until(b'\n', &mut buf).or_die("the console") > 0 {
            let line = String::from_utf8_lossy(&buf);
            let line: String = line.trim_end().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
            println!("{line}");
            if !line.starts_with("Ign:") && !line.starts_with("Err:") {
                *moved.lock().unwrap() = std::time::Instant::now();
            }
            done |= line == "image: done"; // the kernel may say more as it goes
            buf.clear();
        }
        *w.over.lock().unwrap() = true;
        if !done {
            die("the guest ended without saying that the image is done");
        }
        let _ = w.kids.last_mut().unwrap().wait();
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
