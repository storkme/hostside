//! Files in and out, over the control connection: `files_put`, a tar to a
//! directory under `/work`, and `files_get`, one file from under it.
//!
//! In: the tar is staged on the workspace under `.sb`, checked whole, then
//! unpacked and moved in ([`crate::tarput`]); the workspace is where an
//! upload goes and the only place it may. Out: one regular file, opened
//! under `/work` with `openat2`'s `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`,
//! so a symlink of the sandbox's own leads nowhere, and cut off by
//! [`GET_MAX`] as a refusal before a byte, never as a short file.
//!
//! Nothing here reads a path through a symlink the sandbox made, and
//! nothing of a file is logged.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};

use hostside_proto::frame;
use hostside_proto::proto::{code, ty, FilesGet, FilesPut, Format};

use crate::conn::{read_frame, Conn};
use crate::state::{State, Work};
use crate::tarput::{self, Refusal};
use crate::vsock::Stream;

/// Where the workspace is mounted.
pub const WORK: &str = hostside_proto::proto::WORK;

/// The agent's own directory, `/work/.sb`, as the boot opened it beneath
/// `/work`'s own mount before covering that name with an empty tmpfs
/// ([`crate::init`]): the agent's every use of `.sb` goes through it, never
/// through the name. Unset when the workspace is not read-write.
static SB: OnceLock<OwnedFd> = OnceLock::new();

/// Keeps the descriptor of the real `.sb` for the life of the agent; once.
pub(crate) fn hold_sb(fd: OwnedFd) {
    let _ = SB.set(fd);
}

/// A descriptor of the agent's directory: a copy of the one held from boot,
/// or, where the boot held none, `.sb` opened beneath `/work`, no symlink.
pub(crate) fn sb_dir() -> io::Result<OwnedFd> {
    if let Some(fd) = SB.get() {
        return fd.try_clone();
    }
    let work = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC).open(WORK)?;
    open_beneath(work.as_raw_fd(), c".sb", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0)
}

/// A path to the agent's directory for what takes a path: the held
/// descriptor's `/proc/self/fd/N`, which leads to that directory on `/work`'s
/// own mount (so a rename from it into `/work` is on one mount), or
/// `/work/.sb` where the boot held none.
pub(crate) fn sb_path() -> PathBuf {
    match SB.get() {
        Some(fd) => PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd())),
        None => PathBuf::from("/work/.sb"),
    }
}
/// The most tar the agent takes, whole: above the broker's own cap on an
/// upload unpacked (512 MiB), so the broker's caps govern.
pub const PUT_MAX: u64 = 1 << 30;
/// The most file the agent sends; over it is a refusal, not a cut.
pub const GET_MAX: u64 = 64 << 20;
/// Who an upload's files belong to: the sandbox user.
pub const USER: (u32, u32) = (1000, 1000);

type Archive = tar::Archive<Box<dyn Read + Send>>;

/// `files_put`: reads the tar from `reader` after the request, answers `ok`
/// or `error`, and writes nothing unless the whole upload passed.
pub fn put(conn: &Arc<Conn>, reader: &mut Stream, req: FilesPut, state: &Arc<State>) {
    match state.work() {
        Work::None => return conn.refuse(code::WORK_UNAVAILABLE, "no workspace is mounted"),
        Work::Ro => return conn.refuse(code::WORK_UNAVAILABLE, "the workspace is read-only"),
        Work::Rw => {}
    }
    // The path is judged before a byte is read; the directory is made only
    // once the upload has passed, so a refused upload leaves nothing.
    let parts = match dest_parts(&req.path) {
        Ok(p) => p,
        Err((c, m)) => return conn.refuse(c, m),
    };
    if let Some(size) = req.size {
        if size > PUT_MAX {
            return conn.refuse(code::TOO_LARGE, format!("the tar is {size} bytes; the most is {PUT_MAX}"));
        }
    }
    let stage = sb_path().join("stage");
    if let Err(e) = std::fs::create_dir_all(&stage) {
        return conn.refuse(code::IO_ERROR, format!("staging directory: {e}"));
    }
    let sb = match sb_dir() {
        Ok(dir) => dir,
        Err(e) => return conn.refuse(code::IO_ERROR, format!("staging directory: {}", e.kind())),
    };
    let stage_fd = match open_beneath(sb.as_raw_fd(), c"stage", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0) {
        Ok(dir) => dir,
        Err(e) => return conn.refuse(code::IO_ERROR, format!("staging directory: {}", e.kind())),
    };
    let n = state.next_stage();
    let tar_path = stage.join(format!("{n}.tar"));
    let tree_path = stage.join(format!("{n}"));
    let tar_name = std::ffi::CString::new(format!("{n}.tar")).expect("a numeric staging name");
    let mut tar_file = match create_staging_tar(&stage_fd, &tar_name) {
        Ok(file) => file,
        Err(e) => return conn.refuse(code::IO_ERROR, format!("a write to the workspace: {e}")),
    };
    let cleanup = |conn: &Arc<Conn>, c: &str, m: String| {
        let _ = std::fs::remove_file(&tar_path);
        let _ = std::fs::remove_dir_all(&tree_path);
        conn.refuse(c, m)
    };

    // The tar, as it comes, onto the workspace.
    let total = match receive_tar(reader, &mut tar_file) {
        Ok(Some(total)) => total,
        Ok(None) => {
            let _ = std::fs::remove_file(&tar_path);
            return conn.refuse(code::TOO_LARGE, format!("the tar is over {PUT_MAX} bytes"));
        }
        Err(Refused::Connection) => {
            // The host's going, or a frame that is not the protocol's: said
            // already, and there may be nobody to tell.
            let _ = std::fs::remove_file(&tar_path);
            return;
        }
        Err(Refused::Disk) => {
            let _ = std::fs::remove_file(&tar_path);
            return conn.refuse(code::DISK_FULL, "the workspace has no room for the tar");
        }
        Err(Refused::Write(e)) => {
            let _ = std::fs::remove_file(&tar_path);
            return conn.refuse(code::IO_ERROR, format!("a write to the workspace: {e}"));
        }
    };

    // Pass 1: the whole archive, judged. A gzip stream is capped as it is
    // expanded, by the same PUT_MAX, so a bomb is refused, not expanded.
    let (archive, hit) = match open_archive(&mut tar_file, &req.format) {
        Ok(a) => a,
        Err(e) => return cleanup(conn, code::IO_ERROR, format!("the staged tar: {}", e.kind())),
    };
    let stats = match tarput::validate(archive, parts.is_empty()) {
        Ok(s) => s,
        Err(Refusal::Escape) => return cleanup(conn, code::ESCAPE, "an entry would leave the destination".into()),
        Err(Refusal::Unsupported) => {
            return cleanup(conn, code::UNSUPPORTED_ENTRY, "an entry is of a kind not taken".into())
        }
        Err(Refusal::BadTar) if hit.load(std::sync::atomic::Ordering::SeqCst) => {
            return cleanup(conn, code::TOO_LARGE, format!("the tar expands past {PUT_MAX} bytes"))
        }
        Err(Refusal::BadTar) => return cleanup(conn, code::BAD_REQUEST, "not a tar".into()),
    };
    // Pass 2: everything written beside the workspace. The messages are
    // closed: the tar's own errors name paths.
    if let Err(e) = std::fs::create_dir(&tree_path) {
        return cleanup(conn, code::IO_ERROR, format!("staging directory: {}", e.kind()));
    }
    let (archive, hit) = match open_archive(&mut tar_file, &req.format) {
        Ok(a) => a,
        Err(e) => return cleanup(conn, code::IO_ERROR, format!("the staged tar: {}", e.kind())),
    };
    if let Err(e) = tarput::extract(archive, &tree_path, USER, parts.is_empty()) {
        if hit.load(std::sync::atomic::Ordering::SeqCst) {
            return cleanup(conn, code::TOO_LARGE, format!("unpacking: {}", e.kind()));
        }
        return match caused_by_the_upload(&e) {
            Some((c, m)) => cleanup(conn, c, m.into()),
            None => cleanup(conn, code::IO_ERROR, format!("unpacking: {}", e.kind())),
        };
    }
    let _ = std::fs::remove_file(&tar_path);
    // Pass 3: into the destination, made now, one component at a time
    // through a directory's own descriptor: a symlink put in the way by
    // the sandbox's own code between one step and the next is never walked.
    let dest = match dest_make(&parts) {
        Ok(d) => d,
        Err((c, m)) => {
            let _ = std::fs::remove_dir_all(&tree_path);
            return conn.refuse(c, m);
        }
    };
    if let Err(e) = tarput::merge(&tree_path, dest) {
        let _ = std::fs::remove_dir_all(&tree_path);
        return match caused_by_the_upload(&e) {
            Some((c, m)) => conn.refuse(c, m),
            None => conn.refuse(code::IO_ERROR, format!("moving into place: {}", e.kind())),
        };
    }
    let files = stats.files + stats.dirs + stats.symlinks;
    let _ = conn.send_json(ty::OK, &serde_json::json!({ "files": files, "bytes": total }));
}

/// Why the tar stopped arriving.
enum Refused {
    /// The connection is gone, or a frame is not the protocol's.
    Connection,
    /// The workspace has no room (ENOSPC, EDQUOT).
    Disk,
    /// Another write fault.
    Write(io::Error),
}

fn create_staging_tar(dir: impl AsFd, name: &std::ffi::CStr) -> io::Result<File> {
    // A previous boot may have left this name behind. Unlink the entry itself,
    // including a symlink, without following it; other failures are not ignored.
    match rustix::fs::unlinkat(&dir, name, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    open_beneath(dir.as_fd().as_raw_fd(), name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).map(File::from)
}

/// Writes data frames to the staging file until the `end` frame. `Ok(None)` is over
/// the cap.
fn receive_tar(reader: &mut Stream, file: &mut File) -> Result<Option<u64>, Refused> {
    let mut total = 0u64;
    loop {
        let (t, payload) = match read_frame(reader) {
            Ok(Some(f)) => f,
            Ok(None) | Err(()) => return Err(Refused::Connection),
        };
        match t {
            ty::DATA => {
                total += payload.len() as u64;
                if total > PUT_MAX {
                    return Ok(None);
                }
                if let Err(e) = file.write_all(&payload) {
                    let full = matches!(e.raw_os_error(), Some(libc::ENOSPC) | Some(libc::EDQUOT));
                    crate::log!("files_put: a write to the workspace failed: {}", e.kind());
                    return Err(if full { Refused::Disk } else { Refused::Write(e) });
                }
            }
            ty::END => return Ok(Some(total)),
            _ => {
                crate::log!(
                    "refused: {} (a {} frame where data was looked for)",
                    code::UNKNOWN_FRAME,
                    ty::name(t)
                );
                return Err(Refused::Connection);
            }
        }
    }
}

type Hit = std::sync::Arc<std::sync::atomic::AtomicBool>;

/// The staged tar as an archive; for `tar.gz`, the stream is expanded under
/// a cap of [`PUT_MAX`] bytes, and `hit` is set if the cap is met.
fn open_archive(file: &mut File, format: &Format) -> io::Result<(Archive, Hit)> {
    file.seek(SeekFrom::Start(0))?;
    let file = file.try_clone()?;
    let hit = Hit::default();
    let read: Box<dyn Read + Send> = match format {
        Format::Tar => Box::new(file),
        Format::TarGz => Box::new(Capped { inner: flate2::read::GzDecoder::new(file), left: PUT_MAX, hit: Hit::clone(&hit) }),
    };
    Ok((tar::Archive::new(read), hit))
}

/// A reader over another that fails, once, past a number of bytes: a gzip
/// bomb's expansion is refused, not spent.
struct Capped<R> {
    inner: R,
    left: u64,
    hit: Hit,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max = buf.len().min(self.left as usize + 1);
        let n = self.inner.read(&mut buf[..max])?;
        if n as u64 > self.left {
            self.hit.store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(io::Error::other("over the cap"));
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Opens `name` under the directory `dir`, through no symlink and never
/// above it (`openat2`: `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), so a
/// symlink the sandbox's own code put in the way is refused, not walked.
/// `mode` is a file's when it is made (`O_CREAT`).
pub(crate) fn open_beneath(dir: RawFd, name: &std::ffi::CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<OwnedFd> {
    let how = OpenHow { flags: flags as u64, mode: mode as u64, resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS };
    // SAFETY: `how` is the `#[repr(C)]` `struct open_how` the kernel reads,
    // passed with its size; `dir` is an open descriptor and `name` a live C
    // string for the call.
    let fd = unsafe {
        libc::syscall(libc::SYS_openat2, dir, name.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>())
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Open only a regular file, inspecting its inode before any potentially blocking open.
pub(crate) fn open_regular(dir: RawFd, name: &std::ffi::CStr) -> io::Result<File> {
    open_regular_mode(dir, name, false)
}

/// As `open_regular`, but also allow truncation and other writes to the same inode.
pub(crate) fn open_regular_mode(dir: RawFd, name: &std::ffi::CStr, write: bool) -> io::Result<File> {
    let fd = open_beneath(dir, name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0)?;
    let meta = File::from(fd.try_clone()?).metadata()?;
    if meta.file_type().is_symlink() { return Err(io::Error::from_raw_os_error(libc::ELOOP)); }
    if !meta.is_file() { return Err(io::Error::from_raw_os_error(libc::EINVAL)); }
    std::fs::OpenOptions::new().read(true).write(write).custom_flags(libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// Whether an `open_beneath` fault means "a symlink, or not a directory,
/// is in the way".
pub(crate) fn is_in_the_way(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR) | Some(libc::EXDEV) | Some(libc::EAGAIN))
}

/// The errno an error carries, or the one under it: the tar crate wraps an unpack's error with
/// the entry's name, and the wrapper has none of its own.
fn errno_of(e: &io::Error) -> Option<i32> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(c) = cur {
        if let Some(n) = c.downcast_ref::<io::Error>().and_then(io::Error::raw_os_error) {
            return Some(n);
        }
        cur = c.source();
    }
    None
}

/// What of an unpack's failure is the upload's own doing, in the protocol's words and in a
/// closed sentence (the tar's errors name paths, so none is passed on): a name the filesystem
/// cannot hold, or a path that something already there is in the way of. Anything else is a
/// fault of the workspace, `io_error`.
fn caused_by_the_upload(e: &io::Error) -> Option<(&'static str, &'static str)> {
    match errno_of(e)? {
        libc::ENAMETOOLONG => Some((code::BAD_REQUEST, "an entry's name is too long for the filesystem")),
        libc::ELOOP | libc::ENOTDIR | libc::EISDIR | libc::ENOTEMPTY | libc::EEXIST => {
            Some((code::NOT_UNDER_WORK, "an entry's path has something in its way that is not a directory, or a directory where a file goes"))
        }
        _ => None,
    }
}

/// The destination's components, judged: under `/work`, relative, no `..`,
/// so an upload is refused before a byte is read.
fn dest_parts(path: &str) -> Result<Vec<std::ffi::OsString>, (&'static str, String)> {
    let bad = |c: &'static str, m: &str| Err((c, m.to_string()));
    let rest = if path == WORK {
        ""
    } else if let Some(r) = path.strip_prefix("/work/") {
        r
    } else {
        return bad(code::NOT_UNDER_WORK, "the path is not under /work");
    };
    if path.len() > 4096 || path.contains('\0') {
        return bad(code::BAD_REQUEST, "the path is too long or holds a NUL");
    }
    let mut parts = Vec::new();
    for c in Path::new(std::ffi::OsStr::from_bytes(rest.as_bytes())).components() {
        match c {
            Component::Normal(name) if parts.is_empty() && name == ".sb" => {
                return bad(code::NOT_UNDER_WORK, "the path is not under /work")
            }
            Component::Normal(name) if name.len() > 255 => {
                return bad(code::BAD_REQUEST, "a component of the path is too long for the filesystem")
            }
            Component::Normal(name) => parts.push(name.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return bad(code::NOT_UNDER_WORK, "the path does not stay under /work")
            }
        }
    }
    Ok(parts)
}

/// The directory an upload goes to: made one component at a time from
/// `/work`, each opened through its parent's descriptor, through no
/// symlink, an existing component being a directory. The descriptor of the
/// directory is what comes back: everything after is relative to it.
fn dest_make(parts: &[std::ffi::OsString]) -> Result<OwnedFd, (&'static str, String)> {
    let bad = |c: &'static str, m: String| Err((c, m));
    let work = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(WORK) {
        Ok(w) => w,
        Err(e) => return bad(code::IO_ERROR, format!("/work: {}", e.kind())),
    };
    let mut cur = OwnedFd::from(work);
    for part in parts {
        let name = match std::ffi::CString::new(part.as_bytes()) {
            Ok(n) => n,
            Err(_) => return bad(code::BAD_REQUEST, "the path holds a NUL".into()),
        };
        loop {
            match open_beneath(cur.as_raw_fd(), &name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC, 0) {
                Ok(fd) => {
                    cur = fd;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let rc = unsafe { libc::mkdirat(cur.as_raw_fd(), name.as_ptr(), 0o755) };
                    if rc < 0 {
                        let e = io::Error::last_os_error();
                        if e.kind() == io::ErrorKind::AlreadyExists {
                            continue; // made by another upload: opened on the next turn
                        }
                        return bad(code::IO_ERROR, format!("mkdir: {}", e.kind()));
                    }
                    unsafe {
                        libc::fchownat(cur.as_raw_fd(), name.as_ptr(), USER.0, USER.1, libc::AT_SYMLINK_NOFOLLOW);
                    }
                }
                Err(e) if is_in_the_way(&e) => {
                    return bad(code::NOT_UNDER_WORK, "a component of the path is not a directory".into())
                }
                Err(e) => return bad(code::IO_ERROR, format!("open: {}", e.kind())),
            }
        }
    }
    Ok(cur)
}

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}
// linux/openat2.h, as the kernel's header has them.
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;

/// `files_get`: one file, as `file`, `data` frames and `end`; or a refusal.
pub fn get(conn: &Arc<Conn>, _reader: &mut Stream, req: FilesGet, state: &Arc<State>) {
    if state.work() == Work::None {
        return conn.refuse(code::WORK_UNAVAILABLE, "no workspace is mounted");
    }
    get_from(conn, req, Path::new(WORK));
}

fn get_from(conn: &Arc<Conn>, req: FilesGet, work_root: &Path) {
    let Some(relative) = req.path.strip_prefix("/work/") else {
        return conn.refuse(code::NOT_UNDER_WORK, "the path is not a file under /work");
    };
    if req.path.len() > 4096 || relative.is_empty() {
        return conn.refuse(code::NOT_UNDER_WORK, "the path is not a file under /work");
    }
    if Path::new(relative).components().any(|c| !matches!(c, Component::Normal(_)))
        || Path::new(relative).components().next() == Some(Component::Normal(std::ffi::OsStr::new(".sb"))) {
        return conn.refuse(code::NOT_UNDER_WORK, "the path does not stay under /work");
    }
    let Ok(cpath) = std::ffi::CString::new(relative) else {
        return conn.refuse(code::BAD_REQUEST, "the path holds a NUL");
    };
    let dir = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(work_root) {
        Ok(d) => d,
        Err(e) => return conn.refuse(code::IO_ERROR, format!("/work: {}", e.kind())),
    };
    let opened = open_regular(dir.as_raw_fd(), &cpath);
    drop(dir);
    let mut file = match opened {
        Ok(file) => file,
        Err(e) => {
            let c = match e.raw_os_error() {
                Some(libc::ENOENT) | Some(libc::ENOTDIR) => code::NO_SUCH_FILE,
                Some(libc::ELOOP) => code::SYMLINK,
                Some(libc::EINVAL) => code::NOT_A_FILE,
                Some(libc::EXDEV) | Some(libc::EAGAIN) => code::NOT_UNDER_WORK,
                _ => code::IO_ERROR,
            };
            return conn.refuse(c, format!("open: {}", e.kind()));
        }
    };
    let Ok(md) = file.metadata() else {
        return conn.refuse(code::IO_ERROR, "stat");
    };
    if !md.is_file() {
        return conn.refuse(code::NOT_A_FILE, "not a regular file");
    }
    let size = md.size();
    if size > GET_MAX {
        return conn.refuse(code::TOO_LARGE, format!("the file is {size} bytes; the most is {GET_MAX}"));
    }
    if conn.send_json(ty::FILE, &serde_json::json!({ "size": size })).is_err() {
        return;
    }
    // Exactly the announced size is sent, and no more than GET_MAX: a file
    // that grows is cut at its announced size, one that shrinks ends the
    // connection without `end` (a broken transfer, never a short file that
    // looks whole).
    let want = size.min(GET_MAX);
    let mut buf = vec![0u8; frame::DATA_MAX];
    let mut sent = 0u64;
    while sent < want {
        let take = buf.len().min((want - sent) as usize);
        let n = match file.read(&mut buf[..take]) {
            Ok(0) => {
                crate::log!("files_get: the file shrank after {sent} bytes; the connection ends");
                conn.close();
                return;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                crate::log!("files_get: a read failed after {sent} bytes");
                conn.close();
                return;
            }
        };
        if conn.send(ty::DATA, &buf[..n]).is_err() {
            return;
        }
        sent += n as u64;
    }
    let _ = conn.send(ty::END, &[]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_refuses_agent_directory() {
        let state = Arc::new(State::new(crate::cmdline::Config::default(), Work::Rw, std::time::Instant::now(), 0));
        for path in ["/work/.sb/foo", "/work/./.sb/foo", "/work//.sb/foo"] {
            let (agent, mut host) = Stream::pair().unwrap();
            let (conn, mut reader) = Conn::new(agent).unwrap();
            get(&conn, &mut reader, FilesGet { path: path.into() }, &state);
            let Ok(Ok(frame::Found::Frame(kind, body))) = frame::read(&mut host) else { panic!("expected refusal") };
            assert_eq!(kind, ty::ERROR);
            let err: hostside_proto::proto::Error = serde_json::from_slice(&body).unwrap();
            assert_eq!(err.code, code::NOT_UNDER_WORK);
        }
    }

    #[test]
    fn fifo_is_refused_without_opening_it_for_reading() {
        let dir = std::env::temp_dir().join(format!("hostside-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        rustix::fs::mkfifoat(rustix::fs::CWD, dir.join("fifo"), rustix::fs::Mode::from_raw_mode(0o600)).unwrap();
        let (agent, mut host) = Stream::pair().unwrap();
        let (conn, _) = Conn::new(agent).unwrap();
        let root = dir.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            get_from(&conn, FilesGet { path: "/work/fifo".into() }, &root);
            tx.send(()).unwrap();
        });
        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        let Ok(Ok(frame::Found::Frame(kind, body))) = frame::read(&mut host) else { panic!("expected refusal") };
        assert_eq!(kind, ty::ERROR);
        let err: hostside_proto::proto::Error = serde_json::from_slice(&body).unwrap();
        assert_eq!(err.code, code::NOT_A_FILE);
        let parent = File::open(&dir).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = open_regular(parent.as_raw_fd(), c"fifo").unwrap_err().raw_os_error();
            tx.send(result).unwrap();
        });
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap(), Some(libc::EINVAL));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn upload_refuses_agent_directory() {
        for path in ["/work/.sb/stage", "/work/.sb", "/work/./.sb/stage", "/work//.sb/stage"] {
            assert_eq!(dest_parts(path).err().map(|e| e.0), Some(code::NOT_UNDER_WORK), "{path}");
        }
        assert!(dest_parts("/work/.sb-other").is_ok());
        assert!(dest_parts("/work/project/.sb").is_ok());
    }

    #[test]
    fn staging_tar_replaces_a_stale_file_after_restart() {
        let dir = std::env::temp_dir().join(format!("hostside-stage-stale-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("1.tar"), b"stale upload").unwrap();
        let stage = File::open(&dir).unwrap();
        let mut file = create_staging_tar(&stage, c"1.tar").unwrap();
        file.write_all(b"new upload").unwrap();
        assert_eq!(std::fs::read(dir.join("1.tar")).unwrap(), b"new upload");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn staging_tar_does_not_follow_a_planted_link() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("hostside-stage-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, b"untouched").unwrap();
        let path = dir.join("1.tar");
        symlink(&target, &path).unwrap();
        let stage = File::open(&dir).unwrap();
        let mut replaced = create_staging_tar(&stage, c"1.tar").unwrap();
        replaced.write_all(b"new tar").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        assert_eq!(std::fs::read(&path).unwrap(), b"new tar");
        let mut file = create_staging_tar(&stage, c"2.tar").unwrap();
        assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
        assert!(open_beneath(stage.as_raw_fd(), c"2.tar", libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC, 0o600).is_err());
        std::fs::create_dir(dir.join("3.tar")).unwrap();
        assert!(create_staging_tar(&stage, c"3.tar").is_err());
        {
            let mut builder = tar::Builder::new(&mut file);
            builder.finish().unwrap();
        }
        for _ in 0..2 {
            let (mut archive, _) = open_archive(&mut file, &Format::Tar).unwrap();
            assert_eq!(archive.entries().unwrap().count(), 0);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn judged(path: &str) -> Result<Vec<String>, &'static str> {
        // dest_for's judgement of the path alone, with no workspace.
        let rest = if path == WORK {
            ""
        } else if let Some(r) = path.strip_prefix("/work/") {
            r
        } else {
            return Err(code::NOT_UNDER_WORK);
        };
        let mut names = Vec::new();
        for c in Path::new(rest).components() {
            match c {
                Component::Normal(n) => names.push(n.to_string_lossy().into_owned()),
                Component::CurDir => {}
                _ => return Err(code::NOT_UNDER_WORK),
            }
        }
        Ok(names)
    }

    #[test]
    fn paths_under_work() {
        assert_eq!(judged("/work").unwrap(), Vec::<String>::new());
        assert_eq!(judged("/work/a/b").unwrap(), ["a", "b"]);
        assert_eq!(judged("/work/./a").unwrap(), ["a"]);
        assert_eq!(judged("/etc"), Err(code::NOT_UNDER_WORK));
        assert_eq!(judged("/work/../etc"), Err(code::NOT_UNDER_WORK));
        assert_eq!(judged("/workx"), Err(code::NOT_UNDER_WORK));
        assert_eq!(judged("work/a"), Err(code::NOT_UNDER_WORK));
    }

    #[test]
    fn what_an_upload_itself_caused_is_the_clients_and_a_fault_stays_one() {
        use std::io::Write;
        // A real unpack of a member whose name no filesystem holds (300 bytes in one component).
        let dir = std::env::temp_dir().join(format!("hostside-files-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            let mut h = tar::Header::new_gnu();
            h.set_size(2);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_cksum();
            b.append_data(&mut h, "x".repeat(300), &b"hi"[..]).unwrap();
            b.finish().unwrap();
        }
        let archive = tar::Archive::new(&tar_bytes[..]);
        let err = tarput::extract(archive, &dir, (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw()), false).unwrap_err();
        assert_eq!(caused_by_the_upload(&err).map(|c| c.0), Some(code::BAD_REQUEST), "{err:?}");
        // A directory member with a name no filesystem holds: told the same way.
        let mut tar_dir = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_dir);
            let mut h = tar::Header::new_gnu();
            h.set_size(0);
            h.set_mode(0o755);
            h.set_entry_type(tar::EntryType::Directory);
            h.set_cksum();
            b.append_data(&mut h, format!("{}/", "d".repeat(300)), &b""[..]).unwrap();
            b.finish().unwrap();
        }
        let dir3 = dir.join("third");
        std::fs::create_dir_all(&dir3).unwrap();
        let archive = tar::Archive::new(&tar_dir[..]);
        let err = tarput::extract(archive, &dir3, (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw()), false).unwrap_err();
        assert_eq!(caused_by_the_upload(&err).map(|c| c.0), Some(code::BAD_REQUEST), "{err:?}");
        // A destination component too long is the request's own fault, before a byte is read.
        let long = format!("/work/{}", "a".repeat(300));
        assert_eq!(dest_parts(&long).err().map(|e| e.0), Some(code::BAD_REQUEST));
        // A file where a later member needs a directory.
        let mut tar_bytes = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_bytes);
            for (name, body) in [("a", &b"x"[..]), ("a/b", &b"y"[..])] {
                let mut h = tar::Header::new_gnu();
                h.set_size(body.len() as u64);
                h.set_mode(0o644);
                h.set_entry_type(tar::EntryType::Regular);
                h.set_cksum();
                b.append_data(&mut h, name, body).unwrap();
            }
            b.finish().unwrap();
        }
        let dir2 = dir.join("second");
        std::fs::create_dir_all(&dir2).unwrap();
        let archive = tar::Archive::new(&tar_bytes[..]);
        let err = tarput::extract(archive, &dir2, (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw()), false).unwrap_err();
        let got = caused_by_the_upload(&err).map(|c| c.0);
        assert!(got == Some(code::NOT_UNDER_WORK) || got.is_none(), "{err:?}");
        // Faults are faults: no errno, or one that is the workspace's.
        assert_eq!(caused_by_the_upload(&io::Error::other("x")), None);
        assert_eq!(caused_by_the_upload(&io::Error::from_raw_os_error(libc::ENOSPC)), None);
        assert_eq!(caused_by_the_upload(&io::Error::from_raw_os_error(libc::EIO)), None);
        assert_eq!(caused_by_the_upload(&io::Error::from_raw_os_error(libc::ENAMETOOLONG)).map(|c| c.0), Some(code::BAD_REQUEST));
        for n in [libc::ELOOP, libc::ENOTDIR, libc::EISDIR] {
            assert_eq!(caused_by_the_upload(&io::Error::from_raw_os_error(n)).map(|c| c.0), Some(code::NOT_UNDER_WORK));
        }
        let _ = std::io::stdout().flush();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fault_of_the_staging_tree_is_not_told_as_the_uploads() {
        // The staging root replaced by a regular file: ENOTDIR, an errno the upload's own faults
        // are told by, here of the agent's own tree, which no member's path caused.
        let root = std::env::temp_dir().join(format!("hostside-staging-file-{}", std::process::id()));
        std::fs::write(&root, b"x").unwrap();
        let dst = std::fs::File::open("/").unwrap();
        let err = tarput::merge(&root, OwnedFd::from(dst)).unwrap_err();
        let _ = std::fs::remove_file(&root);
        assert_eq!(caused_by_the_upload(&err), None, "{err:?}");
    }

    #[test]
    fn formats() {
        assert_eq!(serde_json::from_str::<FilesPut>(r#"{"path":"/work"}"#).unwrap().format, Format::Tar);
        assert_eq!(
            serde_json::from_str::<FilesPut>(r#"{"path":"/work","format":"tar.gz"}"#).unwrap().format,
            Format::TarGz
        );
        assert!(serde_json::from_str::<FilesPut>(r#"{"path":"/work","format":"zip"}"#).is_err());
        assert!(serde_json::from_str::<FilesGet>(r#"{}"#).is_err());
    }

    #[test]
    fn an_upload_without_a_work_directory_is_an_io_error() {
        // `/work` that will not open (here: not there, as on a host without one) is refused in
        // the protocol's words; its -1 was wrapped as a descriptor, which std panics on.
        if Path::new(WORK).exists() {
            return; // a machine with a /work of its own: nothing to show
        }
        let refused = dest_make(&["a".into()]).err().map(|(c, _)| c);
        assert_eq!(refused, Some(code::IO_ERROR));
    }
}
