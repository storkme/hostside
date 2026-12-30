//! A client's own copy of the base image, for `share_base_image` (docs/runner.md, *A shared
//! root*). The guests of a client with the setting boot from one read-only virtio-pmem device
//! with DAX: the host's page cache of the file is mapped into each of them, so they share it.
//! Guests that map one file can time each other's use of it (Flush+Reload). So each client
//! gets a file of its own, and no other client's guest, nor one without the setting, ever
//! opens it.
//!
//! The copy is `<state_dir>/shared-images/<key>/base.ext4`. `<key>` is what the broker sends
//! for the client: the SHA-256 of its name, 64 lower-case hex. The runner never sees the name,
//! and takes nothing else as a key, so a key is always a safe path. It is made at the first boot that needs
//! it, under a temporary name, then renamed. It is root's, 0444, and its bytes were hashed as
//! they were written and found to be the image's. Two boots at once make one copy: the second
//! waits for the first. The runner's start removes every copy (`clear_all`): a copy never
//! outlives the runner that made it, and nothing a killed runner left is trusted.
//!
//! The bytes are read and written, never cloned. `copy_file_range` (which `std::fs::copy`
//! uses) may make a reflink on XFS or btrfs. A reflink shares blocks on the drive. On those
//! filesystems each file still has its own page cache, so guests of two clients would not
//! share cached pages. But that is the filesystem's choice, and some filesystems share cached
//! pages between files with the same blocks. A plain copy is a separate file on every
//! filesystem. Runs of zeros are left as holes, so the copy takes about the space the image's
//! data does.

use std::collections::HashMap;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::image::Ident;
use crate::os::off_the_async_thread;
use crate::runtime::by;

/// The directory of every copy, under the state directory.
pub const DIR: &str = "shared-images";
/// A copy's name in its client's directory.
const FILE: &str = "base.ext4";
/// How many bytes are written between two `fdatasync`s: the copy's dirty pages stay few, so
/// that they never press on the guests' memory in the runner's unit.
const SYNC_EVERY: u64 = 256 << 20;

/// The temporary files' names: one per copy.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// A client's copy, as it was made and checked.
#[derive(Clone, Debug)]
pub struct Copy {
    pub path: PathBuf,
    /// The copy's identity right after its rename. A jail's hard link has the same.
    pub ident: Ident,
    /// The image's hash, which the copy's bytes were found to have.
    pub hash: String,
}

/// Why no copy came back.
#[derive(Debug, PartialEq, Eq)]
pub enum CopyError {
    /// The state filesystem has no room for it over its reserve.
    NoRoom(String),
    /// The boot's deadline, or the longest such a wait may take, came first. A copy under way goes on, and is kept for the next boot.
    Deadline,
    /// Anything else, in the host's words.
    Failed(String),
}

/// Whether `key` is one the broker makes for a client: 64 lower-case hex digits.
pub fn valid_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every client's copy, made and kept by the runner.
pub struct SharedImages {
    /// `<state_dir>/shared-images`
    root: PathBuf,
    /// The configured image.
    image: PathBuf,
    /// Each client's copy, by key, under a lock of its own: held for the whole copy.
    copies: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<Copy>>>>>,
    /// Bytes reserved for copies under way, not yet written (`Reservation`).
    in_flight: Arc<Mutex<u64>>,
    /// Whether every copy an earlier runner left is gone (`clear_all`). Until it is, no copy is
    /// made or used. The lock is held for a removal, so none runs beside a copy.
    cleared: Arc<Mutex<bool>>,
    /// Copies made, for the tests.
    made: Arc<AtomicU64>,
    /// For the tests: the copy's thread panics once its room is reserved.
    #[cfg(test)]
    panic_in_copy: std::sync::atomic::AtomicBool,
}

/// Room taken for one copy, out of `SharedImages::in_flight`. Lowered after each write:
/// ext4 and XFS take a write's bytes off their free space at once, before any sync, so what is
/// counted twice is one write (1 MiB at most) for as long as it runs, on the side of refusing.
/// No lock is held over a write: one that hangs holds up its own copy alone. What is left goes
/// back when it is dropped, however the copy ends, a panic of its thread included.
struct Reservation {
    left: u64,
    pool: Arc<Mutex<u64>>,
}

impl Reservation {
    /// `n` of the reserved bytes are written.
    fn wrote(&mut self, n: u64) {
        let n = n.min(self.left);
        self.left -= n;
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        *p = p.saturating_sub(n);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.wrote(self.left);
    }
}

/// The most a copy of a file of `len` bytes, `blocks` 512-byte blocks of it allocated, may
/// write. The copy writes only 4 KiB blocks that hold a byte that is not zero, and a hole reads
/// as zeros, so each block it writes lies on allocated bytes: on a filesystem of 4 KiB blocks
/// (ext4's and XFS's default) no more than they are. The copy is stopped rather than pass it.
fn need_of(len: u64, blocks: u64) -> u64 {
    let round = |n: u64| n.div_ceil(BLOCK) * BLOCK;
    round(blocks.saturating_mul(512)).min(round(len))
}

/// The copy's unit: zeros are skipped, and runs of other blocks written, 4 KiB at a time.
const BLOCK: u64 = 4096;

/// Removes `root` whole, whatever is in it, unfollowed.
fn remove_all(root: &Path) -> io::Result<()> {
    off_the_async_thread();
    match std::fs::symlink_metadata(root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(root),
        Ok(_) => std::fs::remove_file(root),
    }
}

impl SharedImages {
    pub fn new(state_dir: &Path, image: PathBuf) -> SharedImages {
        SharedImages {
            root: state_dir.join(DIR),
            image,
            copies: Mutex::new(HashMap::new()),
            in_flight: Arc::new(Mutex::new(0)),
            cleared: Arc::new(Mutex::new(false)),
            made: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            panic_in_copy: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Where the copy of a client's key is, made or not. The key is checked by the caller.
    pub fn path_of(&self, key: &str) -> PathBuf {
        debug_assert!(valid_key(key));
        self.root.join(key).join(FILE)
    }

    /// How many copies were made.
    pub fn made(&self) -> u64 {
        self.made.load(Ordering::SeqCst)
    }

    /// At the runner's start, before any boot: every copy goes, and whatever a runner killed
    /// mid-copy left. A guest of a process that survived its kill keeps its jail's link: its
    /// file lives on with it, by no name a boot reads. If it fails, no copy is made or used
    /// until a later try succeeds: the next boot that asks for a copy tries again.
    pub fn clear_all(&self) -> io::Result<()> {
        let mut cleared = self.cleared.lock().unwrap_or_else(|e| e.into_inner());
        remove_all(&self.root)?;
        *cleared = true;
        self.copies.lock().unwrap().clear();
        Ok(())
    }

    /// The copy for the client's `key`, checked to hold the image whose hash is `want`: the one
    /// made already, or one made now. A boot that finds a copy under way waits for it until
    /// `deadline`, and `runtime::IMAGE_WAIT` at most. Room is asked as for a disk: the state filesystem keeps `reserve` free over
    /// the copy's bytes. Everything that touches the file system runs in a blocking task.
    pub async fn ensure(&self, key: &str, want: &str, reserve: u64, deadline: Option<Instant>) -> Result<Copy, CopyError> {
        if !valid_key(key) {
            return Err(CopyError::Failed("a key that is not 64 lower-case hex".into()));
        }
        let key = key.to_string();
        let lock = self.copies.lock().unwrap().entry(key.clone()).or_default().clone();
        let held = by(deadline, lock.lock_owned()).await.ok_or(CopyError::Deadline)?;
        let (image, root, want, made, pool, cleared) = (self.image.clone(), self.root.clone(), want.to_string(), self.made.clone(), self.in_flight.clone(), self.cleared.clone());
        #[cfg(test)]
        let panic_in_copy = self.panic_in_copy.load(Ordering::SeqCst);
        // The lock goes into the copy's thread: a boot dropped mid-copy neither frees it early
        // nor loses the copy, which is kept for the next boot. That is on purpose.
        let work = tokio::task::spawn_blocking(move || {
            let mut held = held;
            if let Some(c) = held.as_ref() {
                if c.hash == want && Ident::of(&c.path).ok() == Some(c.ident) {
                    return Ok(c.clone());
                }
                tracing::info!(key, "the client's copy of the image is not the image now: a new one is made");
            }
            *held = None;
            // The copies an earlier runner left go first; none is made while they are there.
            {
                let mut done = cleared.lock().unwrap_or_else(|e| e.into_inner());
                if !*done {
                    remove_all(&root).map_err(|e| CopyError::Failed(format!("the copies of the image an earlier runner left could not be removed ({e}), and no guest boots from a shared image until they are")))?;
                    *done = true;
                    tracing::info!("the copies of the image an earlier runner left are removed");
                }
            }
            let st = crate::os::stat(&image).map_err(|e| CopyError::Failed(format!("the image: {e}")))?;
            let need = need_of(st.size, st.blocks);
            let mut room = reserve_room(&pool, &root, need, reserve)?;
            #[cfg(test)]
            if panic_in_copy {
                panic!("the copy's thread panics (a test)");
            }
            let dir = root.join(&key);
            let c = copy_into(&image, &dir, &want, &mut room).map_err(CopyError::Failed)?;
            drop(room);
            made.fetch_add(1, Ordering::SeqCst);
            tracing::info!(key, "a client's copy of the image is made");
            *held = Some(c.clone());
            Ok(c)
        });
        match by(deadline, work).await {
            None => Err(CopyError::Deadline),
            Some(Ok(r)) => r,
            Some(Err(e)) => Err(CopyError::Failed(format!("the copy's thread: {e}"))),
        }
    }
}

/// Takes `need` bytes of the state filesystem's room for a copy, if it has them over its
/// reserve and over the other copies' reservations. The bytes are reserved first and the free
/// space read after, with no lock held: of two copies at once the later to reserve counts the
/// earlier, and bytes written in between count twice, on the side of refusing.
fn reserve_room(pool: &Arc<Mutex<u64>>, root: &Path, need: u64, reserve: u64) -> Result<Reservation, CopyError> {
    off_the_async_thread();
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root).map_err(|e| CopyError::Failed(format!("the copies' directory: {e}")))?;
    let taken = {
        let mut p = pool.lock().unwrap_or_else(|e| e.into_inner());
        *p += need;
        *p
    };
    // Given back when dropped, on a refusal too.
    let room = Reservation { left: need, pool: pool.clone() };
    let free = crate::os::statfs_available(root).map_err(|e| CopyError::Failed(format!("the state filesystem: {e}")))?;
    if free < reserve.saturating_add(taken) {
        return Err(CopyError::NoRoom(format!("the state filesystem has {free} bytes free: a copy of the image takes up to {need}, over its reserve")));
    }
    Ok(room)
}

#[cfg(test)]
thread_local! {
    /// For a test: this thread's next write of a copy waits for a message, or for the sender's end.
    static STALLED_WRITE: std::cell::RefCell<Option<std::sync::mpsc::Receiver<()>>> = const { std::cell::RefCell::new(None) };
}

/// A copy's write. No lock another client's copy takes may be held here.
fn write_run(to: &std::fs::File, run: &[u8], at: u64) -> io::Result<()> {
    #[cfg(test)]
    if let Some(wait) = STALLED_WRITE.with(|s| s.borrow_mut().take()) {
        let _ = wait.recv();
    }
    to.write_all_at(run, at)
}

/// Copies `image` into `dir` as `base.ext4`, hashing every byte it reads; the copy is renamed
/// into place only if that hash is `want` and the image did not change under the read.
fn copy_into(image: &Path, dir: &Path, want: &str, room: &mut Reservation) -> Result<Copy, String> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| format!("the copy's directory: {e}"))?;
    let tmp = dir.join(format!(".{FILE}.{}.{}.tmp", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let result = copy_checked(image, dir, &tmp, want, room);
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// The runs of 4 KiB blocks of `chunk` that hold a byte that is not zero, as (start, end).
fn data_runs(chunk: &[u8]) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (i, block) in chunk.chunks(BLOCK as usize).enumerate() {
        if block.iter().all(|b| *b == 0) {
            continue;
        }
        let (start, end) = (i * BLOCK as usize, i * BLOCK as usize + block.len());
        match runs.last_mut() {
            Some(last) if last.1 == start => last.1 = end,
            _ => runs.push((start, end)),
        }
    }
    runs
}

fn copy_checked(image: &Path, dir: &Path, tmp: &Path, want: &str, room: &mut Reservation) -> Result<Copy, String> {
    let before = Ident::of(image).map_err(|e| format!("the image: {e}"))?;
    let mut from = std::fs::File::open(image).map_err(|e| format!("the image: {e}"))?;
    let to = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(tmp).map_err(|e| format!("the copy: {e}"))?;
    let write_err = |e: io::Error| format!("the copy: {e}");
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let (mut at, mut unsynced, mut written) = (0u64, 0u64, 0u64);
    let limit = room.left;
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("the image: {e}")),
        };
        let chunk = &buf[..n];
        hash.update(chunk);
        // Zeros are a hole: nothing written, the length set at the end.
        for (start, end) in data_runs(chunk) {
            let len = (end - start) as u64;
            if written + len > limit {
                return Err(format!("the copy would write more than the {limit} bytes reserved for it"));
            }
            write_run(&to, &chunk[start..end], at + start as u64).map_err(write_err)?;
            room.wrote(len);
            written += len;
            unsynced += len;
        }
        if unsynced >= SYNC_EVERY {
            to.sync_data().map_err(write_err)?;
            unsynced = 0;
        }
        at += n as u64;
    }
    to.set_len(at).map_err(write_err)?;
    if Ident::of(image).ok() != Some(before) || at != before.size {
        return Err("the image changed while it was copied".into());
    }
    let got = hex(&hash.finalize());
    if got != want {
        return Err(format!("the copy's bytes hash to {got}, not to the image's {want}"));
    }
    to.set_permissions(std::fs::Permissions::from_mode(0o444)).map_err(write_err)?;
    to.sync_all().map_err(write_err)?;
    drop(to);
    let path = dir.join(FILE);
    std::fs::rename(tmp, &path).map_err(|e| format!("the copy's rename: {e}"))?;
    crate::os::sync_path(dir).map_err(|e| format!("the copy's directory: {e}"))?;
    let ident = Ident::of(&path).map_err(|e| format!("the copy: {e}"))?;
    Ok(Copy { path, ident, hash: got })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::ASYNC_THREAD;
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;

    /// An image of `len` bytes with data at its start and at 3 MiB, holes elsewhere.
    fn image(dir: &Path, len: u64) -> (PathBuf, String) {
        let path = dir.join("base.ext4");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(len).unwrap();
        f.write_all_at(b"the superblock", 1024).unwrap();
        f.write_all_at(&[7u8; 4096], 3 << 20).unwrap();
        drop(f);
        let hash = crate::image::sha256_file(&path).unwrap();
        (path, hash)
    }

    fn later() -> Option<Instant> {
        Some(Instant::now() + Duration::from_secs(60))
    }

    /// The key the broker makes for a client's name.
    fn key(client: &str) -> String {
        hex(&Sha256::digest(client.as_bytes()))
    }

    #[tokio::test]
    async fn only_a_key_of_64_hex_is_a_path() {
        assert!(valid_key(&key("../../etc")));
        for bad in ["", "alice", "../../etc", &key("a").to_uppercase(), &format!("{}/", &key("a")[..63]), &format!("{}0", key("a"))] {
            assert!(!valid_key(bad), "{bad:?}");
        }
        let s = SharedImages::new(Path::new("/var/lib/r"), PathBuf::from("/i"));
        assert_eq!(s.path_of(&key("a")), Path::new("/var/lib/r/shared-images").join(key("a")).join("base.ext4"));
        assert!(matches!(s.ensure("../x", &"0".repeat(64), 1, later()).await, Err(CopyError::Failed(_))));
    }

    #[tokio::test]
    async fn a_copy_is_a_file_of_its_own_with_the_images_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 8 << 20);
        let state = dir.path().join("state");
        let s = SharedImages::new(&state, img.clone());
        let c = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap();
        assert_eq!(c.path, s.path_of(&key("alice")));
        assert_eq!(c.hash, hash);
        assert_eq!(std::fs::read(&c.path).unwrap(), std::fs::read(&img).unwrap());
        let (m, mi) = (std::fs::metadata(&c.path).unwrap(), std::fs::metadata(&img).unwrap());
        assert_ne!(m.ino(), mi.ino(), "never a link of the image");
        assert_eq!(m.nlink(), 1);
        assert_eq!(m.mode() & 0o7777, 0o444);
        assert_eq!(m.uid(), crate::os::euid());
        // APFS keeps no hole this small, and only Linux shares an image (`shares_base_image`).
        #[cfg(target_os = "linux")]
        assert!(m.blocks() * 512 <= 2 << 20, "two chunks of data, the rest holes: {} bytes", m.blocks() * 512);
        assert_eq!(std::fs::metadata(state.join(DIR)).unwrap().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(c.path.parent().unwrap()).unwrap().mode() & 0o777, 0o700);
        // Nothing else is in the client's directory: the temporary file was renamed.
        assert_eq!(std::fs::read_dir(c.path.parent().unwrap()).unwrap().count(), 1);
        // Asked again: the same copy, not made again.
        let again = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap();
        assert_eq!(again.ident, c.ident);
        assert_eq!(s.made(), 1);
        // Another client: a copy of its own, another inode.
        let bob = s.ensure(&key("bob"), &hash, 1, later()).await.unwrap();
        assert_ne!(bob.path, c.path);
        assert_ne!(bob.ident.ino, c.ident.ino);
        assert_eq!(s.made(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_boots_at_once_make_one_copy() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 64 << 20);
        let s = Arc::new(SharedImages::new(&dir.path().join("state"), img));
        let k = key("alice");
        let (a, b) = tokio::join!(s.ensure(&k, &hash, 1, later()), s.ensure(&k, &hash, 1, later()));
        assert_eq!(a.unwrap().ident, b.unwrap().ident);
        assert_eq!(s.made(), 1);
    }

    #[tokio::test]
    async fn a_copy_whose_bytes_are_not_the_images_is_refused_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (img, _) = image(dir.path(), 4 << 20);
        let s = SharedImages::new(&dir.path().join("state"), img);
        let e = s.ensure(&key("alice"), &"0".repeat(64), 1, later()).await.unwrap_err();
        assert!(matches!(&e, CopyError::Failed(m) if m.contains("not to the image's")), "{e:?}");
        let d = s.path_of(&key("alice")).parent().unwrap().to_path_buf();
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "no copy and no temporary file");
        assert_eq!(*s.in_flight.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn no_room_over_the_reserve_is_refused_before_a_byte_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let s = SharedImages::new(&dir.path().join("state"), img);
        let e = s.ensure(&key("alice"), &hash, u64::MAX / 2, later()).await.unwrap_err();
        assert!(matches!(e, CopyError::NoRoom(_)), "{e:?}");
        assert!(!s.path_of(&key("alice")).parent().unwrap().exists());
        assert_eq!(*s.in_flight.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_new_image_makes_a_new_copy_and_a_copy_changed_behind_is_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let s = SharedImages::new(&dir.path().join("state"), img.clone());
        let first = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap();
        // A jail's link of the first copy, as a running guest holds it.
        let link = dir.path().join("jail-link");
        std::fs::hard_link(&first.path, &link).unwrap();
        // The image replaced: its new hash makes a new copy; the guest's link keeps the old file.
        std::fs::remove_file(&img).unwrap();
        let (_, hash2) = image(dir.path(), 6 << 20);
        let second = s.ensure(&key("alice"), &hash2, 1, later()).await.unwrap();
        assert_ne!(second.ident, first.ident);
        assert_eq!(second.hash, hash2);
        assert_eq!(std::fs::metadata(&link).unwrap().ino(), first.ident.ino);
        assert_eq!(std::fs::metadata(&link).unwrap().len(), 4 << 20);
        // The copy removed behind the runner's back: made again.
        std::fs::remove_file(&second.path).unwrap();
        let third = s.ensure(&key("alice"), &hash2, 1, later()).await.unwrap();
        assert!(third.path.exists());
        assert_eq!(s.made(), 3);
    }

    #[tokio::test]
    async fn the_start_removes_every_copy_and_what_a_killed_copy_left() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let state = dir.path().join("state");
        let s = SharedImages::new(&state, img.clone());
        let c = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap();
        // What a runner killed mid-copy leaves: a temporary file beside the copy.
        std::fs::write(c.path.with_file_name(".base.ext4.1.0.tmp"), b"half").unwrap();
        // A new runner over the same state: nothing of the last one's is trusted.
        let s2 = SharedImages::new(&state, img);
        s2.clear_all().unwrap();
        assert!(!state.join(DIR).exists());
        let fresh = s2.ensure(&key("alice"), &hash, 1, later()).await.unwrap();
        assert_eq!(s2.made(), 1);
        assert_eq!(std::fs::read_dir(fresh.path.parent().unwrap()).unwrap().count(), 1);
        // A state with no copies at all: nothing to do.
        let empty = tempfile::tempdir().unwrap();
        SharedImages::new(empty.path(), PathBuf::from("/none")).clear_all().unwrap();
    }

    #[tokio::test]
    async fn a_deadline_that_comes_first_is_answered_and_the_copy_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let s = SharedImages::new(&dir.path().join("state"), img);
        let k = key("alice");
        // Another boot holds the client's lock (a copy under way).
        let lock = s.copies.lock().unwrap().entry(k).or_default().clone();
        let held = lock.clone().lock_owned().await;
        let e = s.ensure(&key("alice"), &hash, 1, Some(Instant::now() + Duration::from_millis(50))).await.unwrap_err();
        assert_eq!(e, CopyError::Deadline);
        drop(held);
        assert!(s.ensure(&key("alice"), &hash, 1, later()).await.is_ok());
    }

    /// Fix 1: a byte in each MiB costs a 4 KiB block of the copy, not the MiB; the room asked
    /// is a bound the writes cannot pass, and a copy that would pass it stops.
    #[tokio::test]
    async fn zeros_are_skipped_by_4_kib_and_the_room_asked_bounds_the_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("base.ext4");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(16 << 20).unwrap();
        for mib in 0..16u64 {
            f.write_all_at(b"x", (mib << 20) + 5000).unwrap();
        }
        drop(f);
        let hash = crate::image::sha256_file(&path).unwrap();
        let s = SharedImages::new(&dir.path().join("state"), path.clone());
        let c = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap();
        // Not on APFS, as above.
        #[cfg(target_os = "linux")]
        {
            let used = std::fs::metadata(&c.path).unwrap().blocks() * 512;
            assert!(used <= 16 * 2 * BLOCK, "a 4 KiB block a byte: {used} bytes");
        }
        assert_eq!(std::fs::read(&c.path).unwrap(), std::fs::read(&path).unwrap());
        // A reservation of exactly the bound is enough for the whole copy.
        let m = std::fs::metadata(&path).unwrap();
        let need = need_of(m.len(), m.blocks());
        let mut exact = Reservation { left: need, pool: Arc::new(Mutex::new(need)) };
        assert!(copy_into(&path, &dir.path().join("exact"), &hash, &mut exact).is_ok());
        assert_eq!(need_of(10_000, 1), BLOCK, "rounded up to a block");
        assert_eq!(need_of(5000, 1 << 20), 2 * BLOCK, "never more than the file's length");
        // A reservation smaller than what the copy writes: stopped, nothing left behind.
        let pool = Arc::new(Mutex::new(BLOCK));
        let mut room = Reservation { left: BLOCK, pool: pool.clone() };
        let d = dir.path().join("small");
        let e = copy_into(&path, &d, &hash, &mut room).unwrap_err();
        assert!(e.contains("more than the 4096 bytes reserved"), "{e}");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        drop(room);
        assert_eq!(*pool.lock().unwrap(), 0);
    }

    /// Fix 2: a reservation is lowered after each write, and the rest comes back however the copy
    /// ends, a panic included.
    #[tokio::test]
    async fn a_reservation_is_lowered_after_each_write_and_given_back_on_a_panic() {
        let pool = Arc::new(Mutex::new(100));
        let mut room = Reservation { left: 100, pool: pool.clone() };
        room.wrote(30);
        assert_eq!((room.left, *pool.lock().unwrap()), (70, 70));
        room.wrote(500);
        assert_eq!((room.left, *pool.lock().unwrap()), (0, 0), "never below what it holds");
        *pool.lock().unwrap() = 40;
        let room = Reservation { left: 40, pool: pool.clone() };
        let _ = std::thread::spawn(move || {
            let _room = room;
            panic!("a copy's thread");
        })
        .join();
        assert_eq!(*pool.lock().unwrap(), 0, "given back by the unwinding");
        // The same through `ensure`.
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let s = SharedImages::new(&dir.path().join("state"), img);
        s.panic_in_copy.store(true, Ordering::SeqCst);
        let e = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap_err();
        assert!(matches!(&e, CopyError::Failed(m) if m.contains("the copy's thread")), "{e:?}");
        assert_eq!(*s.in_flight.lock().unwrap(), 0);
        s.panic_in_copy.store(false, Ordering::SeqCst);
        assert!(s.ensure(&key("alice"), &hash, 1, later()).await.is_ok(), "the lock and the room are free again");
        assert_eq!(*s.in_flight.lock().unwrap(), 0);
    }

    /// A client's copy that hangs in a write holds up no other client's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_copy_whose_write_hangs_holds_up_no_other_clients() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let s = SharedImages::new(&dir.path().join("state"), img.clone());
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (pool, d, h) = (s.in_flight.clone(), dir.path().join("hung"), hash.clone());
        let need = 4 << 20;
        *pool.lock().unwrap() += need;
        let hung = std::thread::spawn(move || {
            STALLED_WRITE.with(|s| *s.borrow_mut() = Some(wait));
            copy_into(&img, &d, &h, &mut Reservation { left: need, pool }).is_ok()
        });
        // Its temporary file is there: it is at its first write.
        let tmp = dir.path().join("hung");
        while std::fs::read_dir(&tmp).map(|d| d.count()).unwrap_or(0) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let bob = s.ensure(&key("bob"), &hash, 1, Some(Instant::now() + Duration::from_secs(10))).await;
        assert!(bob.is_ok(), "{bob:?}");
        assert!(!hung.is_finished(), "the other copy still hangs");
        drop(go);
        assert!(hung.join().unwrap(), "and completes once its write does");
        assert_eq!(*s.in_flight.lock().unwrap(), 0);
    }

    /// A refusal for room gives back what it reserved, and counts what others hold.
    #[test]
    fn room_is_reserved_before_the_free_space_is_read_and_given_back_on_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let pool = Arc::new(Mutex::new(u64::MAX / 4));
        assert!(matches!(reserve_room(&pool, dir.path(), BLOCK, 1), Err(CopyError::NoRoom(_))), "another copy holds the room");
        assert_eq!(*pool.lock().unwrap(), u64::MAX / 4);
        *pool.lock().unwrap() = 0;
        let room = reserve_room(&pool, dir.path(), BLOCK, 1).unwrap();
        assert_eq!(*pool.lock().unwrap(), BLOCK);
        drop(room);
        assert_eq!(*pool.lock().unwrap(), 0);
    }

    /// Fix 3: no file system call of `ensure` runs on the thread that polls it, whether it
    /// makes a copy, finds one made, or is refused for room.
    #[test]
    fn ensure_touches_the_file_system_on_a_blocking_thread_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let s = SharedImages::new(&dir.path().join("state"), img);
        rt.block_on(async {
            ASYNC_THREAD.with(|f| f.set(true));
            assert!(s.ensure(&key("alice"), &hash, 1, later()).await.is_ok());
            assert!(s.ensure(&key("alice"), &hash, 1, later()).await.is_ok(), "found made");
            assert!(matches!(s.ensure(&key("bob"), &hash, u64::MAX / 2, later()).await, Err(CopyError::NoRoom(_))));
            ASYNC_THREAD.with(|f| f.set(false));
        });
    }

    /// Fix 4: when the start could not remove the copies left, no copy is made or used until a
    /// later try does; the next boot that asks for one tries again.
    #[tokio::test]
    async fn copies_that_could_not_be_removed_refuse_every_shared_boot_until_they_are() {
        if crate::os::is_root() {
            eprintln!("skipping: root removes what the test makes unremovable");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (img, hash) = image(dir.path(), 4 << 20);
        let state = dir.path().join("state");
        // What an earlier runner left, in a directory this process cannot empty.
        let left = state.join(DIR).join(key("old"));
        std::fs::create_dir_all(&left).unwrap();
        std::fs::write(left.join("base.ext4"), b"an old copy").unwrap();
        std::fs::set_permissions(&left, std::fs::Permissions::from_mode(0o500)).unwrap();
        let s = SharedImages::new(&state, img);
        assert!(s.clear_all().is_err());
        let e = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap_err();
        assert!(matches!(&e, CopyError::Failed(m) if m.contains("could not be removed") && m.contains("no guest boots from a shared image")), "{e:?}");
        assert!(!s.path_of(&key("alice")).exists(), "no copy made beside what was left");
        assert_eq!(s.made(), 0);
        // Removable now: the next shared boot removes it, and makes its own copy.
        std::fs::set_permissions(&left, std::fs::Permissions::from_mode(0o700)).unwrap();
        let c = s.ensure(&key("alice"), &hash, 1, later()).await.unwrap();
        assert!(!left.exists(), "what was left is gone");
        assert_eq!(std::fs::read(&c.path).unwrap().len(), 4 << 20);
        assert_eq!(s.made(), 1);
    }
}
