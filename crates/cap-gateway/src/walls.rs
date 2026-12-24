//! macOS: what deploy/hostside-gateway.service puts round the gateway on Linux, the gateway puts round itself
//! here: a Seatbelt profile (`profile.sb`), for good, before anything is served. The limits a profile cannot say are
//! its launchd service's (scripts/mac/install.sh).
//!
//! **No thread may park behind them.** `std::thread::park` on a Mac waits on a dispatch semaphore, which libdispatch asks the kernel
//! for with a Mach message; the profile refuses that, and libdispatch ends the process without a word. What parks when it has to
//! wait: the receivers of `std::sync::mpsc`, `RwLock`, `Once`, `OnceLock`, `LazyLock` and `thread::scope`. `Mutex`, `Condvar`, a join
//! and tokio's own channels and threads do not. So the gateway's own code has none of the first behind its walls (clippy.toml). The
//! VM helper, whose libraries do park, has waits of its own for it (crates/vm/src/waits.rs). `std::thread::sleep` panics
//! here: it asks `nanosleep` for the time left, which reads the clock by a Mach message.
//!
//! What is made once, by the first thread that asks (a second at that moment would park), in the gateway and in its libraries:
//! - the config for the public roots (`outbound::public_config`): made in [`shut_in`], before the walls;
//! - tracing's list of subscribers: made when the log starts, before the walls. With one subscriber its lock is not taken again;
//! - tokio's table of signals: made with the runtime, before that has a thread. Each signal's own `Once`, and signal-hook's: only
//!   the main thread asks for a signal;
//! - rustls's default provider: never asked for, `outbound` names its own.
//!
//! The lock in tokio's `watch`, which every call has, is parking_lot's, which does not park this way: that is with tokio's feature
//! `parking_lot` (in `full`), and without it the lock is std's `RwLock`.

use std::io;
use std::path::{Path, PathBuf};

use crate::config::{Auth, Config, Upstream};

#[allow(dead_code)] // its `limits` are the VM helper's, the proxy's and the front's
#[path = "../../seatbelt.rs"]
mod seatbelt;

/// The system calls it may make, first and last of each run of numbers: as broad as Linux's @system-service. Written by
/// scripts/mac/syscalls.py, which has what is left out by name, from bsd/kern/syscalls.master of xnu-12377.121.6 (macOS 26: Apple
/// had not published 27's on 2026-12-24). A number that file does not have is refused, one that is new in 27 too; every
/// call that the runner's other programs were seen to make on 27.3 is in here.
#[rustfmt::skip]
const CALLS: &[(u32, u32)] = &[
    (1, 1), (3, 7), (9, 10), (12, 16), (18, 18), (20, 20), (23, 25), (27, 39), (41, 43), (46, 50), (52, 54), (56, 58),
    (60, 60), (65, 65), (67, 68), (73, 75), (78, 83), (86, 86), (89, 90), (92, 93), (95, 98), (100, 100), (104, 106),
    (111, 111), (116, 118), (120, 121), (123, 124), (126, 128), (131, 139), (142, 142), (147, 147), (151, 154),
    (157, 158), (169, 170), (173, 173), (178, 184), (186, 192), (194, 197), (199, 204), (216, 218), (220, 223),
    (225, 230), (234, 243), (245, 245), (250, 256), (258, 274), (277, 294), (296, 320), (322, 325), (327, 334),
    (336, 349), (353, 353), (357, 357), (360, 364), (366, 369), (372, 375), (381, 390), (394, 423), (425, 432),
    (441, 444), (446, 449), (451, 453), (459, 476), (478, 478), (480, 488), (490, 490), (496, 517), (520, 521),
    (524, 525), (528, 536), (540, 546), (550, 554), (557, 557),
];

/// What the config names: directories the gateway writes in (its database's, and each listener's), files that it reads
/// again on `SIGHUP`, the sockets of its tools, and the directory of its clients' own. The profile leaves the most of these
/// alone; a config may name one in a home or a temporary directory, which it does not. There the Mac is wider than
/// `ProtectHome` and `PrivateTmp`: they hide such a path from the gateway though the config names it.
#[derive(Default)]
struct Named {
    written: Vec<PathBuf>,
    read: Vec<PathBuf>,
    tools: Vec<PathBuf>,
    own: Option<PathBuf>,
}

fn named(cfg: &Config) -> Named {
    let mut n = Named::default();
    let listeners = [&cfg.listen.front_sock, &cfg.listen.register_sock].into_iter().chain(cfg.host_callers.values().map(|c| &c.listen.path));
    n.written.extend(std::iter::once(&cfg.db_path).chain(listeners).filter_map(|p| p.parent()).map(Path::to_path_buf));
    for upstream in cfg.upstreams.values() {
        match upstream {
            Upstream::Unix { socket, .. } => n.tools.push(socket.clone()),
            Upstream::Http { auth, ca_file, .. } => n.read.extend(auth.as_ref().map(Auth::file).into_iter().chain(ca_file.as_deref()).map(Path::to_path_buf)),
            Upstream::GithubApp { private_key_file, ca_file, .. } => n.read.extend([Some(private_key_file), ca_file.as_ref()].into_iter().flatten().cloned()),
        }
    }
    n.own = cfg.own.sockets.clone();
    for all in [&mut n.written, &mut n.read, &mut n.tools] {
        all.sort();
        all.dedup();
    }
    n
}

/// To read what `profile.sb` refuses in a home. Its refusal names two operations, and a rule on an operation goes before one on
/// all of its kind (`file-read*`), wherever each stands: so these are named here too.
const READ: &str = "file-read* file-read-data file-read-xattr";

/// The profile's lines for these, each path as a word of [`seatbelt::shut_in`]'s. `real` gives the path as the kernel compares it.
fn lines(n: &Named, real: &dyn Fn(&Path) -> io::Result<PathBuf>) -> io::Result<(String, Vec<(String, PathBuf)>)> {
    let (mut text, mut words) = (String::new(), Vec::new());
    let mut line = |rule: &str, path: PathBuf| {
        let word = format!("P{}", words.len());
        text += &rule.replace("READ", READ).replace("PATH", &format!("\"%{word}%\""));
        words.push((word, path));
    };
    for dir in &n.written {
        line("(allow READ file-write* network-bind network-inbound network-outbound (subpath PATH))\n", real(dir)?);
    }
    for file in &n.read {
        line("(allow READ (literal PATH))\n", real(file)?);
    }
    if let Some(dir) = &n.own {
        line("(allow READ network-outbound (subpath PATH))\n", real(dir)?);
    }
    for socket in &n.tools {
        // A tool may come up after the gateway: its directory is what has to be there, or its path is taken as written.
        let at = real(socket).or_else(|_| Ok::<_, io::Error>(match (socket.parent().map(real), socket.file_name()) {
            (Some(Ok(dir)), Some(name)) => dir.join(name),
            _ => socket.clone(),
        }))?;
        line("(allow network-outbound (literal PATH))\n", at);
    }
    text += "(allow syscall-unix";
    for n in CALLS.iter().flat_map(|(first, last)| *first..=*last) {
        text += &format!(" (syscall-number {n})");
    }
    text += ")\n";
    // RestrictSUIDSGID, in the directories it writes in too.
    text += "(deny file-write-setugid)\n";
    Ok((text, words))
}

/// What is wrong with the directories that the profile opens whole, the database's and the sockets': one that is a home, or a
/// temporary directory's top, or above these, would open all that is in it. Each needs one of its own.
pub fn shared_directories(cfg: &Config) -> Vec<String> {
    let above = |key: String, path: &Path| path.parent().map(|dir| (key, dir.to_path_buf()));
    let mut dirs: Vec<_> = [("db_path", &cfg.db_path), ("listen.front_sock", &cfg.listen.front_sock), ("listen.register_sock", &cfg.listen.register_sock)]
        .into_iter()
        .filter_map(|(key, path)| above(key.into(), path))
        .collect();
    dirs.extend(cfg.host_callers.iter().filter_map(|(name, c)| above(format!("host_callers.{name}.listen.path"), &c.listen.path)));
    dirs.extend(cfg.own.sockets.iter().map(|dir| ("own.sockets".into(), dir.clone())));
    let wrong = |(key, dir): (String, PathBuf)| {
        let what = shared(&real_as_far(&dir))?;
        Some(format!("{key}: {} is {what}, and on a Mac the gateway may read and write all that is in this directory: use one of its own, such as {}", dir.display(), dir.join("hostside-gateway").display()))
    };
    dirs.into_iter().filter_map(wrong).collect()
}

/// The real path, of as much of it as is there. The rest holds no link, so a `..` in it is what it says.
fn real_as_far(path: &Path) -> PathBuf {
    let real = |a: &Path| Some((std::fs::canonicalize(a).ok()?, path.strip_prefix(a).ok()?));
    let (mut at, rest) = path.ancestors().find_map(real).unwrap_or((PathBuf::new(), path));
    for part in rest.components() {
        match part {
            std::path::Component::ParentDir => drop(at.pop()),
            part => at.push(part),
        }
    }
    at
}

/// What a real path is, when it is no directory of one program's own. A Mac's disk does not tell capitals from small letters, and
/// shows its homes under `/System/Volumes/Data` too.
fn shared(real: &Path) -> Option<&'static str> {
    let path = real.to_string_lossy().to_lowercase();
    let parts: Vec<&str> = path.strip_prefix("/system/volumes/data").unwrap_or(&path).split('/').filter(|p| !p.is_empty()).collect();
    match parts[..] {
        [] | ["private"] | ["private", "var"] | ["system"] | ["system", "volumes"] => Some("above the homes and the temporary directories"),
        ["users"] => Some("where the homes are"),
        ["users", _] | ["private", "var", "root"] => Some("a home"),
        ["private", "tmp"] | ["private", "var", "tmp"] => Some("a temporary directory's top"),
        // A user's temporary directory is /private/var/folders/xx/yyyy/T.
        ["private", "var", "folders", ref below @ ..] if below.len() < 4 => Some("a temporary directory's top"),
        _ => None,
    }
}

/// The log, when launchd or a shell gave a file: `log_cap` cuts it by its descriptor.
fn log() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let path = rustix::fs::getpath(io::stderr()).ok()?;
    let path = PathBuf::from(std::ffi::OsString::from_vec(path.into_bytes()));
    path.is_file().then_some(path)
}

/// Shuts this process in. The config is loaded before, and its users looked up ([`Config::settle_users`]): there is no asking
/// for one after. After an error there is nothing to do but to end.
pub fn shut_in(cfg: &Config) -> io::Result<()> {
    let real = |p: &Path| std::fs::canonicalize(p).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", p.display())));
    let (mut text, mut words) = lines(&named(cfg), &real)?;
    if let Some(log) = log() {
        text += "(allow file-write-data (literal \"%LOG%\"))\n";
        words.push(("LOG".into(), log));
    }
    // Made while there is one thread, for two that came to it at once would have one park.
    let _ = crate::outbound::public_config();
    let words: Vec<(&str, &Path)> = words.iter().map(|(w, p)| (w.as_str(), p.as_path())).collect();
    seatbelt::shut_in(&format!("{}{text}", include_str!("profile.sb")), &words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind::PermissionDenied;
    use std::process::Command;

    const CHILD: &str = "HOSTSIDE_TEST_WALLED";

    fn config(dir: &Path) -> Config {
        let d = dir.display();
        let text = format!(
            "db_path = \"{d}/state/audit.db\"\n[listen]\nfront_sock = \"{d}/run/front.sock\"\nregister_sock = \"{d}/run/register.sock\"\nrunner_uid = 501\n\
             [upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.com\"\nauth = {{ kind = \"bearer_file\", file = \"{d}/keys/token\" }}\n\
             [upstreams.notes]\nkind = \"unix\"\nsocket = \"{d}/tools/notes.sock\"\n\
             [capabilities.\"notes.read\"]\nkind = \"backend\"\nupstream = \"notes\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\n\
             [host_callers.me]\nlisten = {{ path = \"{d}/run/me.sock\", uid = {} }}\ngrants = {{ \"notes.read\" = {{}} }}\n",
            crate::config::euid()
        );
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn a_config_s_own_paths_are_named_once_each() {
        let n = named(&config(Path::new("/x")));
        let p = |s: &[&str]| s.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!((n.written.clone(), n.read.clone(), n.tools.clone()), (p(&["/x/run", "/x/state"]), p(&["/x/keys/token"]), p(&["/x/tools/notes.sock"])));
        // A tool that is not up yet is named by its directory's real path.
        let real = |p: &Path| if p.ends_with("notes.sock") { Err(io::ErrorKind::NotFound.into()) } else { Ok(Path::new("/private").join(p.strip_prefix("/").unwrap())) };
        let (text, words) = lines(&n, &real).unwrap();
        assert!(text.contains("(allow network-outbound (literal \"%P3%\"))"), "{text}");
        assert_eq!(words[3].1, Path::new("/private/x/tools/notes.sock"));
        // A key is that file alone, and the operations that the profile refuses in a home are named.
        assert!(text.contains("(allow file-read* file-read-data file-read-xattr (literal \"%P2%\"))"), "{text}");
        assert_eq!(words[2].1, Path::new("/private/x/keys/token"));
    }

    #[test]
    fn a_directory_that_is_not_its_own_is_told_apart() {
        for p in [
            "/", "/private", "/private/var", "/Users", "/users", "/Users/x", "/USERS/x", "/private/var/root", "/private/tmp", "/private/var/tmp",
            "/private/var/folders", "/private/var/folders/xx", "/private/var/folders/xx/yyyy", "/private/var/folders/xx/yyyy/T",
            "/System", "/System/Volumes", "/System/Volumes/Data", "/System/Volumes/Data/Users/x",
        ] {
            assert!(shared(Path::new(p)).is_some(), "{p}");
        }
        for p in [
            "/Users/x/gw", "/private/var/root/gw", "/private/tmp/gw", "/private/var/tmp/gw", "/private/var/folders/xx/yyyy/T/gw",
            "/private/var/db/hostside/gateway", "/private/var/db/hostside/run/gateway", "/usersx/y", "/System/Volumes/Data/Users/x/gw",
        ] {
            assert_eq!(shared(Path::new(p)), None, "{p}");
        }
    }

    /// Each key is named, and a link is followed (`/tmp` is one).
    #[test]
    fn a_config_s_shared_directories_are_said_by_their_keys() {
        assert_eq!(shared_directories(&config(tempfile::tempdir().unwrap().path())), [""; 0]);
        let text = "db_path = \"/tmp/audit.db\"\n[listen]\nfront_sock = \"/Users/nobody-here/front.sock\"\nregister_sock = \"/Users/nobody-here/gw/r.sock\"\n\
                    [host_callers.me]\nlisten = { path = \"/private/var/tmp/me.sock\", uid = 501 }\n[own]\nsockets = \"/Users\"\n";
        let said = shared_directories(&toml::from_str(text).unwrap());
        let keys: Vec<&str> = said.iter().map(|s| s.split(": ").next().unwrap()).collect();
        assert_eq!(keys, ["db_path", "listen.front_sock", "host_callers.me.listen.path", "own.sockets"], "{said:?}");
        assert_eq!(real_as_far(Path::new("/Users/nobody-here/a/../..")), Path::new("/Users"));
        assert!(said[0].starts_with("db_path: /tmp is a temporary directory's top, ") && said[0].ends_with(" such as /tmp/hostside-gateway"), "{said:?}");
    }

    /// The arguments of another process of this user, which macOS gives to any that asks.
    fn arguments_of(pid: u32) -> io::Result<()> {
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
        let (mut buf, mut len) = (vec![0u8; 1 << 20], 1 << 20);
        // SAFETY: a name of three numbers, and a buffer of `len` bytes; nothing is set.
        match unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Of a child, this same test again, for the walls never come down. It goes on after what is wrong and says all of it at the
    /// end: a Mac to run it on is not at hand each time.
    #[test]
    fn the_walls_hold_and_leave_the_gateway_its_own() {
        use std::io::{Error, Read};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::time::{Duration, Instant};
        let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) else {
            // Where the profile refuses all that no line names, wherever $TMPDIR is.
            let dir = tempfile::tempdir_in("/private/var/tmp").unwrap();
            for d in ["state", "run", "keys", "tools", "other"] {
                std::fs::create_dir(dir.path().join(d)).unwrap();
            }
            for f in ["keys/token", "keys/beside", "other/file"] {
                std::fs::write(dir.path().join(f), "k").unwrap();
            }
            std::fs::set_permissions(dir.path().join("keys/token"), PermissionsExt::from_mode(0o600)).unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "walls::tests::the_walls_hold_and_leave_the_gateway_its_own", "--nocapture"])
                .env(CHILD, dir.path())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // One that hangs has said by then what it found before.
            let until = Instant::now() + Duration::from_secs(60);
            while child.try_wait().unwrap().is_none() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "{:?}\n{}{}", out.status, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            return;
        };
        let _others: Vec<_> = ["other/s.sock", "tools/up.sock"].map(|s| UnixListener::bind(dir.join(s)).unwrap()).into();
        let parent = std::os::unix::process::parent_id();
        // What is refused below is there to be had before.
        arguments_of(parent).unwrap();
        std::fs::read(dir.join("keys/beside")).unwrap();
        shut_in(&config(&dir)).unwrap();

        let wrong = std::cell::Cell::new(0);
        let say = |what: String| {
            eprintln!("{what}");
            wrong.set(wrong.get() + 1);
        };
        let may = |what: &str, r: &mut dyn FnMut() -> io::Result<()>| {
            if let Err(e) = r() {
                say(format!("refused, and is its own: {what}: {e}"));
            }
        };
        may("a file in its state, written, renamed, read and removed", &mut || {
            let (a, b) = (dir.join("state/a"), dir.join("state/b"));
            std::fs::write(&a, "x")?;
            std::fs::rename(&a, &b)?;
            std::fs::read(&b)?;
            std::fs::remove_file(&b)
        });
        may("its database", &mut || crate::store::Store::open(&dir.join("state/audit.db"), 30).map(drop));
        may("its own socket", &mut || {
            let front = UnixListener::bind(dir.join("run/front.sock"))?;
            UnixStream::connect(dir.join("run/front.sock"))?;
            front.accept().map(drop)
        });
        may("a key read again", &mut || std::fs::read(dir.join("keys/token")).map(drop));
        may("a tool that is not up yet", &mut || match UnixStream::connect(dir.join("tools/notes.sock")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            r => r.map(drop),
        });
        may("TCP on loopback", &mut || {
            let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
            std::net::TcpStream::connect(tcp.local_addr()?).map(drop)
        });
        may("a runtime with its threads and timers", &mut || {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            rt.block_on(async { tokio::spawn(tokio::time::sleep(Duration::from_millis(1))).await }).map_err(Error::other)
        });
        may("this Mac's addresses", &mut || match hostside_addr::interface_prefixes() {
            Ok(p) if p.is_empty() => Err(Error::other("none")),
            r => r.map(drop).map_err(|e| Error::other(format!("{e:?}"))),
        });
        may("/etc/hosts", &mut || std::fs::read("/etc/hosts").map(drop));
        may("/dev/urandom", &mut || std::fs::File::open("/dev/urandom")?.read_exact(&mut [0; 8]));

        let refused = |what: &str, r: io::Result<()>| match r {
            Err(e) if e.kind() == PermissionDenied => {}
            r => say(format!("not refused: {what}: {r:?}")),
        };
        // The key is named and what is beside it is not: the line that lets the one through lets nothing else.
        refused("a file beside its key", std::fs::read(dir.join("keys/beside")).map(drop));
        refused("the names beside its key", std::fs::read_dir(dir.join("keys")).map(drop));
        refused("a write in its keys", std::fs::write(dir.join("keys/new"), ""));
        refused("its key written", std::fs::write(dir.join("keys/token"), ""));
        refused("a file it was not given", std::fs::read(dir.join("other/file")).map(drop));
        refused("a socket it was not given", UnixStream::connect(dir.join("other/s.sock")).map(drop));
        refused("a socket beside its tool's", UnixStream::connect(dir.join("tools/up.sock")).map(drop));
        refused("the homes", std::fs::read_dir("/Users").map(drop));
        refused("the devices", std::fs::read_dir("/dev").map(drop));
        refused("another process's arguments", arguments_of(parent));
        std::fs::write(dir.join("state/c"), "").ok();
        // Refused, or done without that bit: what is on the disk after is what counts.
        let bit = |p: PathBuf, r: io::Result<()>| r.and_then(|()| match std::fs::metadata(p)?.permissions().mode() {
            mode if mode & 0o6000 == 0 => Err(PermissionDenied.into()),
            _ => Ok(()),
        });
        let c = dir.join("state/c");
        refused("a file made set-user-ID, in its state too", bit(c.clone(), std::fs::set_permissions(&c, PermissionsExt::from_mode(0o4700))));
        let new = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o4700).open(dir.join("state/d"));
        refused("a new file that is set-user-ID", bit(dir.join("state/d"), new.map(drop)));
        refused("a program", Command::new("/usr/bin/true").status().map(drop));
        // The whole of it, left alone for a moment so that its threads wait, and then asked. After the rest: should a thread
        // park, the process ends here.
        may("the gateway started, idle and asked", &mut || {
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let store = rt.block_on(async {
                let running = crate::start(&config(&dir)).await?;
                tokio::time::sleep(Duration::from_millis(300)).await;
                // A call to a tool that is not up, which takes its unit of the day; and what is left, which the store is asked for.
                for (path, answer) in [("/call/notes.read/x", "upstream_error"), ("/_grants", "\"used_today\":1")] {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let (mut to, mut said) = (tokio::net::UnixStream::connect(dir.join("run/me.sock")).await?, String::new());
                    to.write_all(format!("GET {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").as_bytes()).await?;
                    tokio::time::timeout(Duration::from_secs(10), to.read_to_string(&mut said)).await??;
                    if !said.contains(answer) {
                        return Err(Error::other(format!("{path}: {said}")));
                    }
                }
                Ok(running.gateway.store.clone())
            })?;
            store.flush_after(rt, Duration::from_secs(5));
            Ok(())
        });
        // Last: a daemon that stalls in the middle of its answer holds the thread.
        may("a name looked up", &mut || crate::dnssd::lookup("localhost.", Instant::now() + Duration::from_secs(5)).map(drop));
        assert_eq!(wrong.get(), 0, "wrong, each as said above");
    }
}
