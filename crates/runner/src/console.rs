//! The console: what Firecracker writes to its stdout and stderr, which is
//! the guest's serial port. It is **guest content** (a guest's root can write
//! any bytes to its serial port): kept in `<state_dir>/vms/<id>/console.log`,
//! root's 0600, its last `console_keep_bytes` only, never logged and never
//! shipped, read with `cat -v`, and served to the sandbox's own client alone
//! (`GET /v1/vms/{id}/console`, through the broker). The runner reads the
//! pipe as it comes and keeps the file from growing past twice the keep size,
//! compacting it to its tail. The first compaction that drops bytes leaves
//! `console.cut` beside it, empty: the file no longer starts at its first byte.
//!
//! The console runs across the guest's boots. A create's boot starts the file
//! empty and removes the mark; a start of a guest that has booted before goes
//! on where the last boot left it, the mark with it (what was dropped stays
//! dropped), so a crash's last words are still there after the guest is
//! started again. Each boot writes one line of the runner's own first, before
//! anything of the guest's: [`boot_line`], with the boot's time and nothing a
//! guest chose. (A guest can write the same bytes to its serial port: the line
//! marks a boot for a reader, it proves none.)
//!
//! The writer (the pipe's reader) and every reader of the file take the
//! guest's [`Lock`], so a read never sees a compaction half done, nor a file
//! a create's boot is emptying.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

/// The console's file, in a guest's directory (and in a kept one: `kept.rs`).
pub const LOG: &str = "console.log";
/// The mark of a console whose start was dropped: empty, beside [`LOG`].
pub const CUT: &str = "console.cut";

/// A guest's console lock: its writer holds it for each write (a compaction included), a
/// reader for its read, a delete that keeps the console for the move.
pub type Lock = Arc<Mutex<()>>;

pub fn new_lock() -> Lock {
    Arc::new(Mutex::new(()))
}

fn locked(lock: &Lock) -> std::sync::MutexGuard<'_, ()> {
    lock.lock().unwrap_or_else(|e| e.into_inner())
}

/// A console file that keeps its tail.
pub struct Console {
    file: File,
    cut_path: PathBuf,
    lock: Lock,
    len: u64,
    keep: u64,
    written: u64,
    cut: bool,
}

impl Console {
    /// Opens `path`, mode 0600, for a boot. `fresh` (a create's) empties it and removes the
    /// cut mark beside it; otherwise (a start of a guest that booted before) it goes on from
    /// its end, and a mark that is there stays.
    pub fn open(path: &Path, keep: usize, lock: Lock, fresh: bool) -> io::Result<Console> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let cut_path = path.with_file_name(CUT);
        let (file, len, cut) = {
            let _l = locked(&lock);
            if fresh {
                match std::fs::remove_file(&cut_path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(fresh)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(io::Error::other("the console is not a regular file"));
            }
            linux_chmod(path)?;
            let cut = !fresh && std::fs::symlink_metadata(&cut_path).is_ok();
            (file, meta.len(), cut)
        };
        Ok(Console { file, cut_path, lock, len, keep: keep as u64, written: 0, cut })
    }

    /// Writes the boot's line ([`boot_line`]), on a line of its own: after a newline if what
    /// is there does not end with one (a carriage return at its end is not one: `\r\n`
    /// follows it). Not counted in [`Console::written`], the guest's bytes.
    pub fn mark_boot(&mut self, now_ms: i64) -> io::Result<()> {
        let lock = self.lock.clone();
        let _l = locked(&lock);
        let mut line = Vec::with_capacity(64);
        if self.len > 0 {
            let mut last = [0u8; 1];
            self.file.seek(SeekFrom::End(-1))?;
            self.file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                line.push(b'\n');
            }
        }
        line.extend_from_slice(boot_line(now_ms).as_bytes());
        self.append_locked(&line)
    }

    pub fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let lock = self.lock.clone();
        let _l = locked(&lock);
        self.append_locked(bytes)?;
        self.written += bytes.len() as u64;
        Ok(())
    }

    fn append_locked(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.len >= self.keep.saturating_mul(2) {
            self.compact_locked()?;
        }
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(bytes)?;
        self.len += bytes.len() as u64;
        Ok(())
    }

    /// Cuts the file to its last `keep` bytes.
    pub fn compact(&mut self) -> io::Result<()> {
        let lock = self.lock.clone();
        let _l = locked(&lock);
        self.compact_locked()
    }

    fn compact_locked(&mut self) -> io::Result<()> {
        if self.len <= self.keep {
            return Ok(());
        }
        // The mark first: a runner that dies between the two leaves a mark on a file not yet
        // cut, which says less than it could, never more.
        if !self.cut {
            OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&self.cut_path)?;
            self.cut = true;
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

/// The runner's line at the start of each boot's console: its time, RFC 3339 UTC to the
/// second, and nothing else. ASCII, ending with a newline.
pub fn boot_line(now_ms: i64) -> String {
    let t = now_ms.div_euclid(1000);
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("hostside-runner: boot at {y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z\n", secs / 3600, secs % 3600 / 60, secs % 60)
}

fn linux_chmod(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut p = std::fs::metadata(path)?.permissions();
    p.set_mode(0o600);
    std::fs::set_permissions(path, p)
}

/// A read of a console: its last bytes, and whether anything before them was dropped.
#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub bytes: Vec<u8>,
    /// The bytes do not start at the console's first byte: the file was cut to its tail (its
    /// [`CUT`] mark), or this read left out its start (`keep`, or the `tail` it was asked).
    pub cut: bool,
}

/// Reads the console in `dir` (`dir/console.log`, `dir/console.cut`): its last `keep` bytes at
/// most, and at most `tail` when one is asked. `None` when there is no console file. The
/// caller holds the guest's lock while the console may be written.
pub fn read(dir: &Path, keep: u64, tail: Option<u64>) -> io::Result<Option<Snapshot>> {
    let path = dir.join(LOG);
    let mut file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("the console is not a regular file"));
    }
    let len = meta.len();
    let n = len.min(keep).min(tail.unwrap_or(u64::MAX));
    file.seek(SeekFrom::Start(len - n))?;
    let mut bytes = Vec::with_capacity(n as usize);
    file.take(n).read_to_end(&mut bytes)?;
    let marked = std::fs::symlink_metadata(dir.join(CUT)).is_ok();
    let cut = marked || (bytes.len() as u64) < len;
    Ok(Some(Snapshot { bytes, cut }))
}

/// Spawns the reader of a guest's console pipe for a boot: the file is opened (`fresh` for a
/// create's boot, [`Console::open`]) and the boot's line written, then everything that comes
/// is appended (kept as above) until the pipe's end, and the file is compacted one last time.
pub fn spawn<R>(mut pipe: R, path: PathBuf, keep: usize, lock: Lock, fresh: bool) -> (Arc<ConsoleCounts>, JoinHandle<io::Result<()>>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let counts = Arc::new(ConsoleCounts::default());
    let counts2 = counts.clone();
    let handle = tokio::spawn(async move {
        let mut console = Console::open(&path, keep, lock, fresh)?;
        console.mark_boot(crate::meta::now_ms())?;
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
        let mut c = Console::open(&path, 16, new_lock(), true).unwrap();
        c.append(b"0123456789").unwrap();
        c.append(b"abcdefghij").unwrap(); // 20: over 2*16? no: 2*16 = 32
        assert!(!dir.path().join(CUT).exists(), "nothing dropped yet");
        c.compact().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"456789abcdefghij", "the last 16");
        assert!(dir.path().join(CUT).exists(), "the start was dropped: marked");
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
        assert_eq!(std::fs::metadata(dir.path().join(CUT)).unwrap().permissions().mode() & 0o777, 0o600);
        // A start of the guest goes on where it was, the mark with it.
        drop(c);
        let mut c = Console::open(&path, 16, new_lock(), false).unwrap();
        assert_eq!(c.kept(), 16);
        c.append(b"+").unwrap();
        assert!(std::fs::read(&path).unwrap().ends_with(b"0123456789!+"));
        assert!(dir.path().join(CUT).exists(), "what was dropped stays dropped");
        drop(c);
        // A create's boot starts the file anew, and its mark with it.
        let c = Console::open(&path, 16, new_lock(), true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        assert!(!dir.path().join(CUT).exists(), "a new guest's console is whole");
        drop(c);
    }

    #[test]
    fn each_boot_starts_with_the_runner_s_line() {
        // 2026-12-09T08:07:06Z, and the first second of 1970.
        assert_eq!(boot_line(1_796_803_626_000 + 999), "hostside-runner: boot at 2026-12-09T08:07:06Z\n");
        assert_eq!(boot_line(0), "hostside-runner: boot at 1970-01-01T00:00:00Z\n");
        assert_eq!(boot_line(951_782_400_000), "hostside-runner: boot at 2000-02-29T00:00:00Z\n");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LOG);
        let mut c = Console::open(&path, 1024, new_lock(), true).unwrap();
        c.mark_boot(0).unwrap();
        c.append(b"Kernel panic - not syncing: sysrq triggered crash").unwrap(); // no newline at its end
        assert_eq!(c.written(), 49, "the guest's bytes alone");
        drop(c);
        let mut c = Console::open(&path, 1024, new_lock(), false).unwrap();
        c.mark_boot(1000).unwrap();
        c.append(b"booted again\n").unwrap();
        drop(c);
        let mut c = Console::open(&path, 1024, new_lock(), false).unwrap();
        c.mark_boot(2000).unwrap();
        assert_eq!(
            String::from_utf8(std::fs::read(&path).unwrap()).unwrap(),
            "hostside-runner: boot at 1970-01-01T00:00:00Z\n\
             Kernel panic - not syncing: sysrq triggered crash\n\
             hostside-runner: boot at 1970-01-01T00:00:01Z\n\
             booted again\n\
             hostside-runner: boot at 1970-01-01T00:00:02Z\n"
        );
        // A guest's last byte a carriage return: a newline still comes before the line, so a
        // reader of lines that end at a newline has the boot line on one of its own.
        drop(c);
        std::fs::write(&path, b"login: \r").unwrap();
        let mut c = Console::open(&path, 1024, new_lock(), false).unwrap();
        c.mark_boot(0).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"login: \r\nhostside-runner: boot at 1970-01-01T00:00:00Z\n");
        // A file the runner did not make is not followed.
        drop(c);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &path).unwrap();
        assert!(Console::open(&path, 1024, new_lock(), false).is_err());
        assert!(!dir.path().join("elsewhere").exists());
    }

    #[test]
    fn a_read_is_the_tail_and_says_whether_the_start_went() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(dir.path(), 16, None).unwrap(), None, "no console file: none");
        let path = dir.path().join(LOG);
        let mut c = Console::open(&path, 16, new_lock(), true).unwrap();
        c.append(b"hello").unwrap();
        assert_eq!(read(dir.path(), 16, None).unwrap(), Some(Snapshot { bytes: b"hello".to_vec(), cut: false }));
        // A tail shorter than the console leaves its start out: cut.
        assert_eq!(read(dir.path(), 16, Some(3)).unwrap(), Some(Snapshot { bytes: b"llo".to_vec(), cut: true }));
        assert_eq!(read(dir.path(), 16, Some(5)).unwrap(), Some(Snapshot { bytes: b"hello".to_vec(), cut: false }));
        assert_eq!(read(dir.path(), 16, Some(0)).unwrap(), Some(Snapshot { bytes: vec![], cut: true }));
        // Between compactions the file holds up to twice the keep: a read gives the keep.
        c.append(b"0123456789abcdefghij").unwrap(); // 25
        let r = read(dir.path(), 16, None).unwrap().unwrap();
        assert_eq!(r.bytes, b"456789abcdefghij");
        assert!(r.cut);
        // Compacted, the mark says so for every read after, a whole one included.
        c.compact().unwrap();
        let r = read(dir.path(), 16, None).unwrap().unwrap();
        assert_eq!(r.bytes.len(), 16);
        assert!(r.cut, "the file is a tail");
    }

    #[tokio::test]
    async fn the_reader_closes_at_the_pipe_s_end() {
        use tokio::io::AsyncWriteExt;
        let (mut w, r) = tokio::io::duplex(64);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vms/x/console.log");
        let (counts, h) = spawn(r, path.clone(), 128, new_lock(), true);
        w.write_all(b"hello console world").await.unwrap();
        drop(w);
        h.await.unwrap().unwrap();
        assert_eq!(counts.bytes.load(std::sync::atomic::Ordering::Relaxed), 19);
        let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        assert!(text.starts_with("hostside-runner: boot at ") && text.ends_with("Z\nhello console world"), "{text}");
        assert!(!dir.path().join("vms/x/console.cut").exists());
        // The next boot's reader goes on after it, and keeps the last 64 as before.
        let (mut w, r) = tokio::io::duplex(64);
        let (_, h) = spawn(r, path.clone(), 32, new_lock(), false);
        w.write_all(b"second boot").await.unwrap();
        drop(w);
        h.await.unwrap().unwrap();
        let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        assert!(text.ends_with("Z\nsecond boot") && text.len() == 32, "{text}");
        assert!(dir.path().join("vms/x/console.cut").exists());
    }
}
