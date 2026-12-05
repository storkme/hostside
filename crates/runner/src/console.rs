//! The console: what Firecracker writes to its stdout and stderr, which is
//! the guest's serial port. It is **guest content** (a guest's root can write
//! any bytes to its serial port): kept for debugging in
//! `<state_dir>/vms/<id>/console.log`, root's 0600, its last
//! `console_keep_bytes` only, never logged and never shipped, and read with
//! `cat -v`. The runner reads the pipe as it comes and keeps the file from
//! growing past twice the keep size, compacting it to its tail.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

/// A console file that keeps its tail.
pub struct Console {
    file: File,
    len: u64,
    keep: u64,
    written: u64,
}

impl Console {
    /// Opens (or truncates) `path`, mode 0600.
    pub fn create(path: &Path, keep: usize) -> std::io::Result<Console> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(true).mode(0o600).open(path)?;
        linux_chmod(path)?;
        Ok(Console { file, len: 0, keep: keep as u64, written: 0 })
    }

    pub fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.len >= self.keep.saturating_mul(2) {
            self.compact()?;
        }
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(bytes)?;
        self.len += bytes.len() as u64;
        self.written += bytes.len() as u64;
        Ok(())
    }

    /// Cuts the file to its last `keep` bytes.
    pub fn compact(&mut self) -> std::io::Result<()> {
        if self.len <= self.keep {
            return Ok(());
        }
        let start = self.len - self.keep;
        let mut tail = vec![0u8; self.keep as usize];
        self.file.seek(SeekFrom::Start(start))?;
        self.file.read_exact(&mut tail)?;
        self.file.rewind()?;
        self.file.write_all(&tail)?;
        self.file.set_len(tail.len() as u64)?;
        self.len = tail.len() as u64;
        Ok(())
    }

    /// How many bytes came in all (for the log: a count, never a line).
    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn kept(&self) -> u64 {
        self.len
    }
}

fn linux_chmod(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut p = std::fs::metadata(path)?.permissions();
    p.set_mode(0o600);
    std::fs::set_permissions(path, p)
}

/// Spawns the reader of a guest's console pipe: everything that comes is appended to the file
/// (kept as above) until the pipe's end, then the file is compacted one last time.
pub fn spawn<R>(mut pipe: R, path: PathBuf, keep: usize) -> (Arc<ConsoleCounts>, JoinHandle<std::io::Result<()>>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let counts = Arc::new(ConsoleCounts::default());
    let counts2 = counts.clone();
    let handle = tokio::spawn(async move {
        let mut console = Console::create(&path, keep)?;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = match pipe.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            console.append(&buf[..n])?;
            counts2.bytes.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        console.compact()?;
        tracing::debug!(bytes = console.written(), kept = console.kept(), "console closed");
        Ok(())
    });
    (counts, handle)
}

/// What may be logged of a console: how much came in.
#[derive(Default)]
pub struct ConsoleCounts {
    pub bytes: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        let mut c = Console::create(&path, 16).unwrap();
        c.append(b"0123456789").unwrap();
        c.append(b"abcdefghij").unwrap(); // 20: over 2*16? no: 2*16 = 32
        c.compact().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"456789abcdefghij", "the last 16");
        c.append(b"KLMNOPQRST").unwrap();
        c.append(b"UVWXYZ").unwrap(); // 26, then 32: at 2*16, not yet over
        let kept = std::fs::read(&path).unwrap();
        assert_eq!(kept.len(), 32);
        c.append(b"0123456789").unwrap(); // 32 >= 2*16: compacted to the last 16 first, then 26
        c.append(b"!").unwrap();
        let kept = std::fs::read(&path).unwrap();
        assert_eq!(kept.len(), 27, "{}", String::from_utf8_lossy(&kept));
        assert!(kept.ends_with(b"KLMNOPQRSTUVWXYZ0123456789!"), "{}", String::from_utf8_lossy(&kept));
        c.compact().unwrap();
        let kept = std::fs::read(&path).unwrap();
        assert_eq!(kept.len(), 16);
        assert!(kept.ends_with(b"0123456789!"));
        assert_eq!(c.written(), 47);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[tokio::test]
    async fn the_reader_closes_at_the_pipe_s_end() {
        use tokio::io::AsyncWriteExt;
        let (mut w, r) = tokio::io::duplex(64);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vms/x/console.log");
        let (counts, h) = spawn(r, path.clone(), 8);
        w.write_all(b"hello console world").await.unwrap();
        drop(w);
        h.await.unwrap().unwrap();
        assert_eq!(counts.bytes.load(std::sync::atomic::Ordering::Relaxed), 19);
        assert_eq!(std::fs::read(&path).unwrap(), b"le world", "kept the last 8");
    }
}
