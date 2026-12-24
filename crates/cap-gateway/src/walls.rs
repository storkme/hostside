//! macOS: what deploy/hostside-gateway.service puts round the gateway on Linux, the gateway puts round itself
//! here: a Seatbelt profile (`profile.sb`), for good, before anything is served. The limits a profile cannot say are
//! its launchd service's (scripts/mac/install.sh).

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
/// again on `SIGHUP`, and the sockets of its tools. The profile leaves the most of these alone; a config may name one in a
/// home or a temporary directory, which it does not.
#[derive(Default)]
struct Named {
    written: Vec<PathBuf>,
    read: Vec<PathBuf>,
    tools: Vec<PathBuf>,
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
    if let Some(dir) = &cfg.own.sockets {
        n.read.push(dir.clone());
        n.tools.push(dir.clone());
    }
    for all in [&mut n.written, &mut n.read, &mut n.tools] {
        all.sort();
        all.dedup();
    }
    n
}

/// The profile's lines for these, each path as a word of [`seatbelt::shut_in`]'s. `real` gives the path as the kernel compares it.
fn lines(n: &Named, real: &dyn Fn(&Path) -> io::Result<PathBuf>) -> io::Result<(String, Vec<(String, PathBuf)>)> {
    let (mut text, mut words) = (String::new(), Vec::new());
    let mut line = |rule: &str, path: PathBuf| {
        let word = format!("P{}", words.len());
        text += &rule.replace("PATH", &format!("(subpath \"%{word}%\")"));
        words.push((word, path));
    };
    for dir in &n.written {
        line("(allow file-read* file-write* network-bind network-inbound network-outbound PATH)\n", real(dir)?);
    }
    for file in &n.read {
        line("(allow file-read* PATH)\n", real(file)?);
    }
    for socket in &n.tools {
        // A tool may come up after the gateway: its directory is what has to be there, or its path is taken as written.
        let at = real(socket).or_else(|_| Ok::<_, io::Error>(match (socket.parent().map(real), socket.file_name()) {
            (Some(Ok(dir)), Some(name)) => dir.join(name),
            _ => socket.clone(),
        }))?;
        line("(allow network-outbound PATH)\n", at);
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
            "db_path = \"{d}/state/audit.db\"\n[listen]\nfront_sock = \"{d}/run/front.sock\"\nregister_sock = \"{d}/run/register.sock\"\n\
             [upstreams.api]\nkind = \"http\"\nbase = \"https://api.example.com\"\nauth = {{ kind = \"bearer_file\", file = \"{d}/keys/token\" }}\n\
             [upstreams.notes]\nkind = \"unix\"\nsocket = \"{d}/tools/notes.sock\"\n"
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
        assert!(text.contains("(allow network-outbound (subpath \"%P3%\"))"), "{text}");
        assert_eq!(words[3].1, Path::new("/private/x/tools/notes.sock"));
    }

    /// Of a child, this same test again, for the walls never come down.
    #[test]
    fn the_walls_hold_and_leave_the_gateway_its_own() {
        let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let dir = tempfile::tempdir().unwrap();
            for d in ["state", "run", "keys", "tools", "other"] {
                std::fs::create_dir(dir.path().join(d)).unwrap();
            }
            std::fs::write(dir.path().join("keys/token"), "k").unwrap();
            std::fs::write(dir.path().join("other/file"), "o").unwrap();
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "walls::tests::the_walls_hold_and_leave_the_gateway_its_own", "--nocapture"])
                .env(CHILD, dir.path())
                .output()
                .unwrap();
            assert!(out.status.success(), "{:?}\n{}{}", out.status, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            return;
        };
        let outside = std::os::unix::net::UnixListener::bind(dir.join("other/s.sock")).unwrap();
        shut_in(&config(&dir)).unwrap();
        // Its own: the database's directory, its sockets, a key read again, a tool that comes up later, IP, its addresses.
        std::fs::write(dir.join("state/audit.db"), "x").unwrap();
        std::fs::rename(dir.join("state/audit.db"), dir.join("state/b")).unwrap();
        std::fs::remove_file(dir.join("state/b")).unwrap();
        let front = std::os::unix::net::UnixListener::bind(dir.join("run/front.sock")).unwrap();
        std::os::unix::net::UnixStream::connect(dir.join("run/front.sock")).unwrap();
        front.accept().unwrap();
        assert_eq!(std::fs::read(dir.join("keys/token")).unwrap(), b"k");
        assert_ne!(std::os::unix::net::UnixStream::connect(dir.join("tools/notes.sock")).unwrap_err().kind(), PermissionDenied);
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        assert!(!hostside_addr::interface_prefixes().unwrap().is_empty());
        std::thread::spawn(|| ()).join().unwrap();
        std::fs::read("/etc/hosts").unwrap();
        // Not its own.
        let refused = |what: &str, r: io::Result<()>| assert_eq!(r.map_err(|e| e.kind()), Err(PermissionDenied), "{what}");
        refused("a write in its keys", std::fs::write(dir.join("keys/new"), ""));
        refused("a file it was not given", std::fs::read(dir.join("other/file")).map(drop));
        refused("a socket it was not given", std::os::unix::net::UnixStream::connect(dir.join("other/s.sock")).map(drop));
        refused("the homes", std::fs::read_dir("/Users").map(drop));
        refused("a program", Command::new("/usr/bin/true").status().map(drop));
        drop(outside);
    }
}
