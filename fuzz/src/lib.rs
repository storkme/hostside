//! What the fuzz targets share: a reader of the fuzzer's bytes as choices, a stream that comes
//! in pieces, a scratch directory, and a maker of tars whose sums and digests are right, so
//! that a target gets past the checks a random byte never would.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub mod tarball;

/// The fuzzer's bytes, taken from the front as choices. Past the end every choice is 0.
pub struct Src<'a>(pub &'a [u8]);

impl<'a> Src<'a> {
    pub fn u8(&mut self) -> u8 {
        self.take(1).first().copied().unwrap_or(0)
    }

    pub fn u16(&mut self) -> u16 {
        u16::from(self.u8()) << 8 | u16::from(self.u8())
    }

    pub fn u64(&mut self) -> u64 {
        (0..8).fold(0, |n, _| n << 8 | u64::from(self.u8()))
    }

    /// At most `n` bytes.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        head
    }

    /// Bytes under a one-byte length.
    pub fn bytes(&mut self) -> &'a [u8] {
        let n = usize::from(self.u8());
        self.take(n)
    }

    pub fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[usize::from(self.u8()) % of.len()]
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// `data` in pieces whose lengths follow from `seed`: 0 is one piece, 1 is a byte at a time.
pub fn pieces(data: &[u8], seed: u8) -> Vec<Vec<u8>> {
    if seed == 0 {
        return vec![data.to_vec()];
    }
    let mut at = 0;
    let mut state = u32::from(seed);
    let mut out = Vec::new();
    while at < data.len() {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let r = (state >> 16) as usize;
        let n = match (seed, r % 4) {
            (1, _) => 1,
            (_, 0) => 1 + r / 4 % 7,
            (_, 1) => 1 + r / 4 % 600,
            _ => 1 + r / 4 % 9000,
        };
        let end = (at + n).min(data.len());
        out.push(data[at..end].to_vec());
        at = end;
    }
    out
}

/// A connection in memory: what it reads comes a piece at a time, what is written is kept.
pub struct Io {
    pub coming: VecDeque<Vec<u8>>,
    pub written: Vec<u8>,
}

impl Io {
    pub fn new(data: &[u8], seed: u8) -> Io {
        Io { coming: pieces(data, seed).into(), written: Vec::new() }
    }

    /// The bytes nobody read.
    pub fn left(&self) -> usize {
        self.coming.iter().map(Vec::len).sum()
    }

    fn next(&mut self, room: usize) -> Vec<u8> {
        let Some(mut piece) = self.coming.pop_front() else { return Vec::new() };
        if piece.len() > room {
            self.coming.push_front(piece.split_off(room));
        }
        piece
    }
}

impl AsyncRead for Io {
    fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() > 0 {
            let piece = self.next(buf.remaining());
            buf.put_slice(&piece);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Io {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let piece = self.next(buf.len());
        buf[..piece.len()].copy_from_slice(&piece);
        Ok(piece.len())
    }
}

/// Runs a future on this process's one runtime.
pub fn block_on<F: Future>(f: F) -> F::Output {
    use std::sync::OnceLock;
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime")).block_on(f)
}

/// A directory of this process's own, in memory, emptied by the target that uses it. One that a
/// crash left behind is removed by the next process that starts (`run.sh` clears them too).
pub fn scratch(what: &str) -> PathBuf {
    let root = std::env::var_os("HOSTSIDE_FUZZ_SCRATCH").map_or_else(|| PathBuf::from("/dev/shm"), PathBuf::from);
    let dir = root.join(format!("hsfuzz-{what}-{}", std::process::id()));
    wipe(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    dir
}

/// Removes a tree, whatever modes the target gave its directories. Follows no link.
pub fn wipe(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else { return };
    if !meta.is_dir() {
        std::fs::remove_file(path).expect("a scratch file removed");
        return;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).expect("a scratch directory opened");
    for entry in std::fs::read_dir(path).expect("a scratch directory read") {
        wipe(&entry.expect("a scratch entry").path());
    }
    std::fs::remove_dir(path).expect("a scratch directory removed");
}

/// Everything about a tree that a stray write would change: each path with its kind, mode,
/// size, inode, change time and, of a file, its bytes.
pub fn picture(root: &Path) -> Vec<(PathBuf, String)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(path) = todo.pop() {
        let m = std::fs::symlink_metadata(&path).expect("the path is there");
        let bytes = if m.is_file() { std::fs::read(&path).expect("a file read") } else { Vec::new() };
        out.push((path.clone(), format!("{:o} {} {} {}.{} {bytes:?}", m.mode(), m.len(), m.ino(), m.ctime(), m.ctime_nsec())));
        if m.is_dir() {
            todo.extend(std::fs::read_dir(&path).expect("a directory read").map(|e| e.expect("an entry").path()));
        }
    }
    out.sort();
    out
}

/// This process's user and group.
pub fn me() -> (u32, u32) {
    (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw())
}
