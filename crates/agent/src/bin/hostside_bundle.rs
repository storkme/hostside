//! `hostside-bundle`: packs a stopped-and-resumed sandbox's workspace into a bundle, and unpacks
//! one into a fresh sandbox (docs/proposals/0018). Root runs it in the guest for `hostside export`
//! and `hostside import`; the bundle goes through a Unix socket the broker's stream reaches. How
//! it is called is between it and the CLI, and may change with them.

use hostside_agent::bundle_ns;
use hostside_agent::bundle_pack::{self, Options};
use hostside_agent::bundle_unpack;
use rustix::fs::{Mode, OFlags, CWD};
use std::io::{self, BufWriter, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const USAGE: &str = "usage: hostside-bundle pack --upper DIR --work DIR --socket PATH [--manifest JSON] [--with-caches] [--exclude PATH]... [--bundle-disk DIR]
       hostside-bundle unpack --into DIR --size N --socket PATH";

/// How long it waits for the CLI to connect. Without a bound, a CLI that died before it did would
/// leave a command running, and with it a sandbox the idle sweep never stops.
const CONNECT: Duration = Duration::from_secs(60);
/// The manifest's own cap (0018, §4).
const MANIFEST_MAX: u64 = 1024 * 1024;

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return;
    }
    if let Err(e) = run(args) {
        eprintln!("hostside-bundle: {e}");
        std::process::exit(1);
    }
}

fn run(args: Vec<std::ffi::OsString>) -> Result<(), String> {
    let mut args = args.into_iter();
    let verb = args.next().unwrap_or_default();
    let (mut upper, mut work, mut into, mut socket) = (None, None, None, None);
    let (mut size, mut manifest) = (None::<u64>, None::<Vec<u8>>);
    let mut opts = Options::default();
    let pack = match verb.to_str() {
        Some("pack") => true,
        Some("unpack") => false,
        _ => return Err(USAGE.into()),
    };
    while let Some(flag) = args.next() {
        let flag = flag.to_string_lossy().into_owned();
        if pack && flag == "--with-caches" {
            opts.with_caches = true;
            continue;
        }
        let value = args.next().ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))?;
        match (pack, flag.as_str()) {
            (_, "--socket") => socket = Some(PathBuf::from(value)),
            (true, "--upper") => upper = Some(PathBuf::from(value)),
            (true, "--work") => work = Some(PathBuf::from(value)),
            (true, "--manifest") => manifest = Some(value.into_vec()),
            (true, "--exclude") => opts.exclude.push(value.into()),
            (true, "--bundle-disk") => opts.bundle_disk = value.into(),
            (false, "--into") => into = Some(PathBuf::from(value)),
            (false, "--size") => size = Some(value.to_str().and_then(|v| v.parse().ok()).ok_or("--size is not a number")?),
            _ => return Err(format!("unknown argument {flag}\n{USAGE}")),
        }
    }
    // Before anything is opened: the cover of the agent's directory taken off, in a mount
    // namespace of this process's own, when a path it was given is under it.
    let given: Vec<&Path> = [&upper, &work, &into, &socket].into_iter().flatten().map(PathBuf::as_path).collect();
    if bundle_ns::names(&given, Path::new(bundle_ns::SB)) {
        bundle_ns::uncover(Path::new(bundle_ns::SB))?;
    }
    let socket = socket.ok_or("--socket is missing")?;
    let answer = if pack {
        let upper = dir(&upper.ok_or("--upper is missing")?)?;
        let work = dir(&work.ok_or("--work is missing")?)?;
        let manifest = match manifest {
            Some(m) => m,
            None => {
                let mut m = Vec::new();
                io::stdin().lock().take(MANIFEST_MAX + 1).read_to_end(&mut m).map_err(|e| format!("reading the manifest: {e}"))?;
                m
            }
        };
        if manifest.len() as u64 > MANIFEST_MAX {
            return Err("the manifest is over 1 MiB".into());
        }
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest).map_err(|e| format!("the manifest is not JSON: {e}"))?;
        if let Some(recorded) = manifest.get_mut("recorded").and_then(|r| r.as_object_mut()) {
            recorded.insert("os".into(), os_release().into());
        }
        let mut out = BufWriter::with_capacity(256 * 1024, connected(&socket)?);
        let report = bundle_pack::pack(&upper, &work, &opts, manifest, &mut out).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| format!("sending the bundle: {e}"))?;
        out.get_ref().shutdown(Shutdown::Write).map_err(|e| format!("ending the bundle: {e}"))?;
        serde_json::to_string(&report)
    } else {
        let into = into.ok_or("--into is missing")?;
        let size = size.ok_or("--size is missing")?;
        match std::fs::DirBuilder::new().mode(0o700).create(&into) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(format!("making {}: {e}", into.display())),
            _ => {}
        }
        let into = dir(&into)?;
        // Exactly the file's bytes: the CLI keeps its half open until this command has ended, so
        // an end of the stream is a cut, never the file's end.
        let input = Exactly { inner: connected(&socket)?, left: size };
        let stats = bundle_unpack::unpack(&into, input, None).map_err(|e| e.to_string())?;
        serde_json::to_string(&serde_json::json!({"entries": stats.entries, "unpacked_bytes": stats.unpacked_bytes, "os": os_release()}))
    };
    println!("{}", answer.map_err(|e| e.to_string())?);
    Ok(())
}

/// This guest's system and its release, `ubuntu 24.04`. An import says so when the two differ.
fn os_release() -> Option<String> {
    os_of(&std::fs::read_to_string("/etc/os-release").ok()?)
}

fn os_of(text: &str) -> Option<String> {
    let of = |key: &str| {
        let value = text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='))?.trim().trim_matches(['"', '\'']);
        (!value.is_empty() && value.len() <= 64).then_some(value)
    };
    Some(format!("{} {}", of("ID")?, of("VERSION_ID")?))
}

fn dir(path: &Path) -> Result<OwnedFd, String> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(CWD, path, flags, Mode::empty()).map_err(|e| format!("opening {}: {}", path.display(), io::Error::from(e)))
}

/// `left` bytes of `inner`, then the end; an end before that is an error.
struct Exactly {
    inner: UnixStream,
    left: u64,
}

impl Read for Exactly {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = buf.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        if want == 0 {
            return Ok(0);
        }
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("the stream ended {} bytes early", self.left)));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// The one connection to `path`, whose directory this makes, root's alone. The socket and the
/// directory are gone once it is taken: nobody else can come.
fn connected(path: &Path) -> Result<UnixStream, String> {
    let parent = path.parent().filter(|p| p.is_absolute()).ok_or("--socket is not an absolute path")?;
    // Made new, never taken as found: what is there may be another user's.
    std::fs::DirBuilder::new().mode(0o700).create(parent).map_err(|e| format!("making {}: {e}", parent.display()))?;
    let taken = accept(path);
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir(parent);
    taken.map_err(|e| format!("waiting on {}: {e}", path.display()))
}

fn accept(path: &Path) -> io::Result<UnixStream> {
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let end = Instant::now() + CONNECT;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(e),
        }
        if Instant::now() >= end {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "nothing connected in 60 s"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::os_of;

    #[test]
    fn the_os_release_is_its_id_and_version() {
        assert_eq!(os_of("PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n").as_deref(), Some("ubuntu 24.04"));
        assert_eq!(os_of("ID=arch\n"), None);
        assert_eq!(os_of("ID=\nVERSION_ID=1\n"), None);
    }
}
