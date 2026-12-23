//! `hostside cp`: a file or a directory in (`PUT …/files`, a tar.gz the
//! agent unpacks under a directory), or one file out (`GET …/files`, the
//! file's bytes). The API has no archive form for a read, so a copy out is
//! of one regular file.

use crate::api::{pct, sb, Client, Error};
use bytes::Bytes;
use flate2::write::GzEncoder;
use http_body_util::BodyExt;
use hyper::Method;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The most this client builds in memory for one upload; the broker's own
/// cap (`hostside status`, "upload at most") is smaller and is the one that counts.
const BUILD_MAX: usize = 256 << 20;

/// Where an upload lands: the directory the API is given (`cwd`, absolute;
/// none means the sandbox's own) and the archive's top entry under it.
#[derive(Debug, PartialEq)]
pub struct Dest {
    pub cwd: Option<String>,
    pub entry: String,
}

/// The local side's last component.
fn base_of(local: &str) -> Option<String> {
    Path::new(local.trim_end_matches('/')).file_name().map(|n| n.to_string_lossy().into_owned())
}

/// `PATH` ending in `/` (or `.`, or empty) is a directory, and the copy goes
/// in it under the local name; otherwise `PATH` is the copy's own name. A
/// relative `PATH` is under the sandbox's working directory.
pub fn dest(remote: &str, local: &str) -> Result<Dest, String> {
    let is_dir = remote.is_empty() || remote.ends_with('/') || remote == "." || remote.ends_with("/.");
    let (dir, name) = if is_dir {
        let name = base_of(local)
            .filter(|n| n != "." && n != ".." && local != "-")
            .ok_or_else(|| "name the file in the sandbox: PATH cannot end in / here".to_string())?;
        (remote.trim_end_matches('.').trim_end_matches('/').to_string(), name)
    } else {
        match remote.rsplit_once('/') {
            Some((d, n)) => (d.to_string(), n.to_string()),
            None => (String::new(), remote.to_string()),
        }
    };
    if name == ".." {
        return Err("PATH cannot end in ..".into());
    }
    if remote.starts_with('/') {
        let cwd = if dir.is_empty() { "/".to_string() } else { dir };
        return Ok(Dest { cwd: Some(cwd), entry: name });
    }
    let parts: Vec<&str> = dir.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    let entry = parts.into_iter().chain(std::iter::once(name.as_str())).collect::<Vec<_>>().join("/");
    Ok(Dest { cwd: None, entry })
}

fn header(kind: tar::EntryType, mode: u32, mtime: u64, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_mode(mode & 0o777);
    h.set_mtime(mtime);
    h.set_size(size);
    h.set_uid(0);
    h.set_gid(0);
    h
}

type Tar = tar::Builder<GzEncoder<Vec<u8>>>;

fn too_big(t: &Tar) -> bool {
    t.get_ref().get_ref().len() > BUILD_MAX
}

/// A tree, as entries under `name`: directories, regular files and symlinks
/// (kept as links; the agent takes one only if it stays inside the copy).
/// Anything else stops the copy, since the agent would refuse it.
fn add_tree(t: &mut Tar, path: &Path, name: &str, follow: bool, tally: &mut Tally) -> Result<(), String> {
    let meta = if follow { fs::metadata(path) } else { fs::symlink_metadata(path) }
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mtime = meta.mtime().max(0) as u64;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut h = header(tar::EntryType::Symlink, 0o777, mtime, 0);
        t.append_link(&mut h, name, &target).map_err(|e| format!("{}: {e}", path.display()))?;
    } else if ft.is_dir() {
        let mut h = header(tar::EntryType::Directory, meta.permissions().mode(), mtime, 0);
        t.append_data(&mut h, format!("{name}/"), std::io::empty()).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut kids: Vec<_> = fs::read_dir(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        kids.sort_by_key(|k| k.file_name());
        for k in kids {
            let kname = k.file_name().to_string_lossy().into_owned();
            add_tree(t, &k.path(), &format!("{name}/{kname}"), false, tally)?;
            if too_big(t) {
                return Err(format!("{} is too large to upload", path.display()));
            }
        }
    } else if ft.is_file() {
        let f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut h = header(tar::EntryType::Regular, meta.permissions().mode(), mtime, meta.len());
        t.append_data(&mut h, name, f.take(meta.len())).map_err(|e| format!("{}: {e}", path.display()))?;
        tally.files += 1;
        tally.bytes += meta.len();
    } else {
        return Err(format!(
            "{}: not a file, a directory or a symlink (the sandbox takes no other kind)",
            path.display()
        ));
    }
    Ok(())
}

/// What an upload holds: its regular files, and their bytes before they are compressed.
#[derive(Debug, Default, PartialEq)]
pub struct Tally {
    pub files: u64,
    pub bytes: u64,
}

/// The tar.gz of one upload.
#[cfg(test)]
pub fn archive(local: &str, entry: &str) -> Result<Vec<u8>, String> {
    archive_counted(local, entry).map(|(gz, _)| gz)
}

/// The tar.gz of one upload, and what is in it.
pub fn archive_counted(local: &str, entry: &str) -> Result<(Vec<u8>, Tally), String> {
    let mut tally = Tally::default();
    let mut t = tar::Builder::new(GzEncoder::new(Vec::new(), flate2::Compression::default()));
    t.follow_symlinks(false);
    if local == "-" {
        let mut data = Vec::new();
        std::io::stdin().take(BUILD_MAX as u64 + 1).read_to_end(&mut data).map_err(|e| format!("stdin: {e}"))?;
        if data.len() > BUILD_MAX {
            return Err("stdin is too large to upload".into());
        }
        let now = crate::units::now_ms().max(0) as u64 / 1000;
        let mut h = header(tar::EntryType::Regular, 0o644, now, data.len() as u64);
        t.append_data(&mut h, entry, data.as_slice()).map_err(|e| format!("stdin: {e}"))?;
        tally.files = 1;
        tally.bytes = data.len() as u64;
    } else {
        // The path named is followed if it is a link, as cp does; links inside a directory are kept.
        add_tree(&mut t, Path::new(local), entry, true, &mut tally)?;
    }
    let gz = t.into_inner().map_err(|e| format!("the archive: {e}"))?;
    gz.finish().map(|gz| (gz, tally)).map_err(|e| format!("the archive: {e}"))
}

pub async fn upload(c: &Client, local: &str, name: &str, remote: &str) -> Result<Option<String>, Error> {
    let d = dest(remote, local).map_err(Error::other)?;
    let (body, tally) = archive_counted(local, &d.entry).map_err(Error::other)?;
    let mut path = sb(name, "/files");
    if let Some(cwd) = &d.cwd {
        path.push_str(&format!("?cwd={}", pct(cwd, true)));
    }
    let single = local == "-" || fs::metadata(local).map(|m| !m.is_dir()).unwrap_or(true);
    let resp = c.send(Method::PUT, &path, Some((Bytes::from(body), "application/gzip"))).await?;
    let status = resp.status();
    let bytes = crate::api::read_all(resp.into_body()).await?;
    if status.is_success() {
        let at = match &d.cwd {
            Some(cwd) => format!("{}/{}", cwd.trim_end_matches('/'), d.entry),
            None => d.entry.clone(),
        };
        let n = tally.files;
        return Ok(Some(format!("copied {n} file{} ({}) to {name}:{at}", if n == 1 { "" } else { "s" }, crate::units::fmt_bytes(tally.bytes))));
    }
    let e = crate::api::refusal(status.as_u16(), bytes);
    // A file onto a directory is refused whole, with nothing written: say how to copy into it.
    if single && !remote.ends_with('/') && e.code() == Some("broker_bad_request") {
        return Err(Error::other(format!("{e}\n  (if {remote} is a directory, end it with / to copy into it)")));
    }
    Err(e)
}

/// Where a download lands: `LOCAL`, or the remote name inside `LOCAL` when
/// it is a directory (or ends in `/`).
pub fn local_target(local: &str, remote: &str) -> Result<PathBuf, String> {
    let into_dir = local.ends_with('/') || Path::new(local).is_dir();
    if !into_dir {
        return Ok(PathBuf::from(local));
    }
    let name = remote
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| format!("{remote:?} does not name a file"))?;
    Ok(Path::new(local).join(name))
}

static TEMP_N: AtomicU64 = AtomicU64::new(0);
const TEMP_TRIES: usize = 8;

/// A random suffix for a temporary copy-out file.
fn temp_suffix() -> String {
    let mut bytes = [0u8; 8];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{nanos:x}-{:x}", TEMP_N.fetch_add(1, Ordering::Relaxed))
}

/// A new temporary file in `dir` for a copy out of `fname`: created
/// exclusively, never through a link, under a random name.
fn create_temp(dir: &Path, fname: &str) -> Result<(PathBuf, fs::File), String> {
    let mut last = None;
    for _ in 0..TEMP_TRIES {
        let tmp = dir.join(format!(".{fname}.hostside-{}", temp_suffix()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
        {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some((tmp, e)),
            Err(e) => return Err(format!("{}: {e}", tmp.display())),
        }
    }
    let (tmp, e) = last.expect("TEMP_TRIES is at least one");
    Err(format!("{}: {e}", tmp.display()))
}

/// The file's bytes on the disk before its rename. `sync_all` on macOS asks the drive itself
/// (`F_FULLFSYNC`), which a file system that cannot (a network share) refuses, each with an
/// error of its own: there, a plain `fsync` is what the system has.
pub fn sync_file(f: &fs::File) -> std::io::Result<()> {
    match f.sync_all() {
        Err(e) if cfg!(target_os = "macos") && matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::ENOTTY | libc::EINVAL)) => Ok(rustix::fs::fsync(f)?),
        r => r,
    }
}

pub async fn download(c: &Client, name: &str, remote: &str, local: &str) -> Result<Option<String>, Error> {
    if remote.is_empty() || remote.ends_with('/') {
        return Err(Error::other("a copy out is of one file: name it (BOX:PATH, not a directory)"));
    }
    let path = format!("{}?path={}", sb(name, "/files"), pct(remote, true));
    let resp = c.open(Method::GET, &path, None).await?;
    let mut body = resp.into_body();
    if local == "-" {
        let mut out = std::io::stdout().lock();
        let mut bytes = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| Error::other(format!("the file's transfer broke off: {e}")))?;
            if let Ok(data) = frame.into_data() {
                out.write_all(&data).map_err(|e| Error::other(format!("stdout: {e}")))?;
                bytes += data.len() as u64;
            }
        }
        out.flush().map_err(|e| Error::other(format!("stdout: {e}")))?;
        return Ok(Some(format!("copied 1 file ({}) to stdout", crate::units::fmt_bytes(bytes))));
    }
    let target = local_target(local, remote).map_err(Error::other)?;
    let dir = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let fname = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // Written aside and renamed at the end: a transfer that breaks leaves no short file that looks whole.
    let (tmp, mut f) = create_temp(dir, &fname).map_err(Error::other)?;
    let result = async {
        let mut bytes = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| Error::other(format!("the file's transfer broke off (nothing was written): {e}")))?;
            if let Ok(data) = frame.into_data() {
                f.write_all(&data).map_err(|e| Error::other(format!("{}: {e}", tmp.display())))?;
                bytes += data.len() as u64;
            }
        }
        sync_file(&f).map_err(|e| Error::other(format!("{}: {e}", tmp.display())))?;
        fs::rename(&tmp, &target).map_err(|e| Error::other(format!("{}: {e}", target.display())))?;
        Ok(bytes)
    }
    .await;
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    let bytes = result?;
    Ok(Some(format!("copied 1 file ({}) to {}", crate::units::fmt_bytes(bytes), target.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(cwd: Option<&str>, entry: &str) -> Dest {
        Dest { cwd: cwd.map(String::from), entry: entry.into() }
    }

    #[test]
    fn where_an_upload_lands() {
        assert_eq!(dest("/work/sandbox/a.txt", "x.txt"), Ok(d(Some("/work/sandbox"), "a.txt")));
        assert_eq!(dest("/work/sandbox/", "dir/x.txt"), Ok(d(Some("/work/sandbox"), "x.txt")));
        assert_eq!(dest("/work/sandbox/", "src/"), Ok(d(Some("/work/sandbox"), "src")));
        assert_eq!(dest("a.txt", "x.txt"), Ok(d(None, "a.txt")));
        assert_eq!(dest("sub/dir/a.txt", "x.txt"), Ok(d(None, "sub/dir/a.txt")));
        assert_eq!(dest("./sub//", "x.txt"), Ok(d(None, "sub/x.txt")));
        assert_eq!(dest("", "x.txt"), Ok(d(None, "x.txt")));
        assert_eq!(dest(".", "x.txt"), Ok(d(None, "x.txt")));
        assert!(dest("/work/", "-").is_err(), "stdin has no name of its own");
        assert_eq!(dest("/work/in.txt", "-"), Ok(d(Some("/work"), "in.txt")));
        assert!(dest("/work/", "..").is_err());
        assert!(dest("/work/..", "x").is_err());
    }

    #[test]
    fn where_a_download_lands() {
        let tmp = std::env::temp_dir();
        assert_eq!(local_target("out.txt", "/work/a.txt"), Ok(PathBuf::from("out.txt")));
        assert_eq!(local_target(tmp.to_str().unwrap(), "/work/a.txt"), Ok(tmp.join("a.txt")));
        assert_eq!(local_target("newdir/", "a.txt"), Ok(PathBuf::from("newdir/a.txt")));
    }

    #[tokio::test]
    async fn a_copy_out_does_not_follow_a_link_at_the_old_temp_name() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("hostside-cp-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let target = root.join("out.txt");
        let victim = root.join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        let old_tmp = root.join(format!(".out.txt.hostside-{}", std::process::id()));
        symlink(&victim, &old_tmp).unwrap();

        let api = root.join("api.sock");
        let listener = std::os::unix::net::UnixListener::bind(&api).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").unwrap();
        });

        let c = Client::new(&api);
        download(&c, "box", "/work/out.txt", target.to_str().unwrap()).await.unwrap();
        server.join().unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched", "the planted link's target was written through");
        assert_eq!(fs::read(&target).unwrap(), b"hello", "the copy did not land at the target");
        assert!(fs::symlink_metadata(&target).unwrap().file_type().is_file(), "the target is not a regular file");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn archives_hold_files_dirs_and_links() {
        let root = std::env::temp_dir().join(format!("hostside-cp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("tree/sub")).unwrap();
        fs::write(root.join("tree/a.txt"), b"alpha").unwrap();
        fs::write(root.join("tree/sub/b.sh"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(root.join("tree/sub/b.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("a.txt", root.join("tree/link")).unwrap();
        let gz = archive(root.join("tree").to_str().unwrap(), "dest").unwrap();
        let mut a = tar::Archive::new(flate2::read::GzDecoder::new(gz.as_slice()));
        let mut seen = Vec::new();
        for e in a.entries().unwrap() {
            let mut e = e.unwrap();
            let p = e.path().unwrap().to_string_lossy().into_owned();
            let kind = e.header().entry_type();
            let mode = e.header().mode().unwrap();
            let mut body = String::new();
            if kind.is_file() {
                e.read_to_string(&mut body).unwrap();
            }
            let link = e.link_name().unwrap().map(|l| l.to_string_lossy().into_owned());
            seen.push((p, format!("{kind:?}"), mode, body, link));
        }
        let names: Vec<&str> = seen.iter().map(|s| s.0.as_str()).collect();
        assert_eq!(names, ["dest/", "dest/a.txt", "dest/link", "dest/sub/", "dest/sub/b.sh"]);
        assert_eq!(seen[1].3, "alpha");
        assert_eq!(seen[2].4.as_deref(), Some("a.txt"));
        assert_eq!(seen[4].2 & 0o777, 0o755);
        // A fifo is refused before anything is sent.
        let fifo = root.join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(archive(fifo.to_str().unwrap(), "f").unwrap_err().contains("not a file"));
        let _ = fs::remove_dir_all(&root);
    }
}
