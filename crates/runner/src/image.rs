//! The image's hash (docs/runner.md, *The image*): SHA-256 of the file the runner boots guests
//! from, kept with the file's identity (device, inode, size, mtime) so that a replaced file is
//! hashed again and an unchanged one never is. One hash is made at a time, under a lock of its
//! own; a caller that finds the identity unchanged takes the hash kept.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

/// What `stat` says of a file that tells a replaced one from the same: its device, inode,
/// size and mtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ident {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

impl Ident {
    pub fn of(path: &Path) -> std::io::Result<Ident> {
        crate::os::off_the_async_thread();
        let m = std::fs::metadata(path)?;
        Ok(Ident { dev: m.dev(), ino: m.ino(), size: m.size(), mtime_sec: m.mtime(), mtime_nsec: m.mtime_nsec() })
    }
}

/// The image a boot's jail linked: its identity, and the path to read it by (the jail's own
/// link, which is the inode the guest boots from, whatever has become of the configured path).
#[derive(Clone, Debug)]
pub struct Linked {
    pub ident: Ident,
    pub path: PathBuf,
}

/// The hash of the file at `path`, 64 lower-case hex.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// What the image was built without, by its ext4 label (`image/build.sh --without rust` writes
/// `without-rust`): `["rust"]`, or nothing for any other ext4 file, as an image from before the
/// label holds everything. None for a file that is not ext4, cannot be read, or whose label
/// names something this runner does not know.
pub fn built_without(path: &Path) -> Option<Vec<&'static str>> {
    use std::os::unix::fs::FileExt;
    // The superblock is at 1024: its magic at 56, its label's 16 bytes at 120.
    let mut sb = [0u8; 136];
    std::fs::File::open(path).and_then(|f| f.read_exact_at(&mut sb, 1024)).ok()?;
    if sb[56..58] != [0x53, 0xef] {
        return None;
    }
    let label = &sb[120..136];
    let label = &label[..label.iter().position(|b| *b == 0).unwrap_or(16)];
    match label.strip_prefix(b"without-") {
        None => Some(vec![]),
        Some(b"rust") => Some(vec!["rust"]),
        Some(_) => None,
    }
}

#[derive(Default)]
struct Kept {
    /// The identity the hash was made at.
    ident: Option<Ident>,
    hash: Option<String>,
    /// The last attempt failed (so its log line is written once, not at every health).
    failed: bool,
}

/// The runner's image hash and its identity.
pub struct ImageHash {
    path: PathBuf,
    kept: Arc<Mutex<Kept>>,
    /// Held by whoever hashes: one at a time. Taken before the hash is read again, so a caller
    /// that waited finds the hash its predecessor made.
    one_at_a_time: Arc<tokio::sync::Mutex<()>>,
    /// Hashes made, and the most at once, for the tests.
    made: Arc<AtomicU64>,
    running: Arc<AtomicU64>,
    most_at_once: Arc<AtomicU64>,
}

impl ImageHash {
    /// The image hashed now, before anything else runs: the runner's start (docs/runner.md,
    /// *The image*). A file that cannot be hashed leaves the hash null, logged.
    pub fn new(path: PathBuf) -> ImageHash {
        let this = ImageHash {
            path,
            kept: Arc::new(Mutex::new(Kept::default())),
            one_at_a_time: Arc::new(tokio::sync::Mutex::new(())),
            made: Arc::new(AtomicU64::new(0)),
            running: Arc::new(AtomicU64::new(0)),
            most_at_once: Arc::new(AtomicU64::new(0)),
        };
        match Ident::of(&this.path) {
            Ok(before) => match sha256_file(&this.path) {
                Ok(hash) if Ident::of(&this.path).ok() == Some(before) => {
                    this.made.fetch_add(1, Ordering::SeqCst);
                    *this.kept.lock().unwrap() = Kept { ident: Some(before), hash: Some(hash), failed: false };
                }
                // Replaced while it was read: the first health or boot hashes it again.
                Ok(_) => this.made.store(1, Ordering::SeqCst),
                Err(e) => this.failed(&e),
            },
            Err(e) => this.failed(&e),
        }
        this
    }

    /// How many hashes have been made, and the most that ran at one time.
    pub fn made(&self) -> u64 {
        self.made.load(Ordering::SeqCst)
    }

    /// Hashes under way now.
    pub fn running(&self) -> u64 {
        self.running.load(Ordering::SeqCst)
    }

    pub fn most_at_once(&self) -> u64 {
        self.most_at_once.load(Ordering::SeqCst)
    }

    fn kept_for(&self, ident: &Ident) -> Option<Option<String>> {
        let k = self.kept.lock().unwrap();
        (k.ident.as_ref() == Some(ident)).then(|| k.hash.clone())
    }

    /// The hash of the file at the configured path now: the one kept while its identity holds,
    /// else made anew. None, with the reason logged, for a file that cannot be read.
    pub async fn current(&self) -> Option<String> {
        let path = self.path.clone();
        self.of(&path).await
    }

    /// What the file at the configured path now was built without ([`built_without`]).
    pub fn without(&self) -> Option<Vec<&'static str>> {
        built_without(&self.path)
    }

    /// The hash of the file `linked` names (a jail's link of the image): the one kept when the
    /// identity is the one the boot reported, else made anew from the link; and only if the
    /// file read still has the identity the boot reported, else None (a hash of some other
    /// file is never a guest's).
    pub async fn of_linked(&self, linked: &Linked) -> Option<String> {
        if let Some(h) = self.kept_for(&linked.ident) {
            return h;
        }
        self.hash_and_keep(&linked.path, Some(linked.ident)).await
    }

    async fn of(&self, path: &Path) -> Option<String> {
        match Ident::of(path) {
            Ok(ident) => {
                if let Some(h) = self.kept_for(&ident) {
                    return h;
                }
                self.hash_and_keep(path, None).await
            }
            Err(e) => {
                self.failed(&e);
                let mut k = self.kept.lock().unwrap();
                k.ident = None;
                k.hash = None;
                None
            }
        }
    }

    fn failed(&self, e: &std::io::Error) {
        let mut k = self.kept.lock().unwrap();
        if !k.failed {
            k.failed = true;
            tracing::warn!(path = %self.path.display(), error = %e, "the image cannot be hashed: its hash is null until it can");
        }
    }

    /// Takes the one-at-a-time lock, reads the kept hash again (another caller may have made
    /// it while this one waited), and else hashes `path` on a thread of its own. The lock moves
    /// into that thread's work and goes with its end, whether or not the caller is still there
    /// to hear of it: a caller dropped mid-hash neither frees the lock early nor loses the hash
    /// (it is kept, for the next). `expect`, when given, is the identity the file must have.
    /// A file that changed under the read is read again, up to three times (not with `expect`).
    async fn hash_and_keep(&self, path: &Path, expect: Option<Ident>) -> Option<String> {
        let one = self.one_at_a_time.clone().lock_owned().await;
        // Another caller may have hashed this file while this one waited for the lock.
        if let Some(i) = expect.or_else(|| Ident::of(path).ok()) {
            if let Some(h) = self.kept_for(&i) {
                return h;
            }
        }
        let (path, kept, made, running, most) = (path.to_path_buf(), self.kept.clone(), self.made.clone(), self.running.clone(), self.most_at_once.clone());
        let shown = self.path.clone();
        let work = tokio::task::spawn_blocking(move || {
            let _one = one;
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            let result = Self::hash_stable(&path, expect, &made, &kept, &shown);
            running.fetch_sub(1, Ordering::SeqCst);
            result
        });
        match work.await {
            Ok(r) => r,
            Err(e) => {
                self.failed(&std::io::Error::other(e.to_string()));
                None
            }
        }
    }

    fn hash_stable(path: &Path, expect: Option<Ident>, made: &AtomicU64, kept: &Mutex<Kept>, shown: &Path) -> Option<String> {
        let fail = |e: &std::io::Error| {
            let mut k = kept.lock().unwrap();
            if !k.failed {
                k.failed = true;
                tracing::warn!(path = %shown.display(), error = %e, "the image cannot be hashed: its hash is null until it can");
            }
        };
        for _ in 0..3 {
            let before = match Ident::of(path) {
                Ok(i) => i,
                Err(e) => {
                    fail(&e);
                    return None;
                }
            };
            if expect.is_some_and(|e| e != before) {
                tracing::warn!(path = %shown.display(), "the file the boot linked is no longer the one it reported: its hash is null");
                return None;
            }
            let hashed = sha256_file(path);
            made.fetch_add(1, Ordering::SeqCst);
            let hash = match hashed {
                Ok(h) => h,
                Err(e) => {
                    fail(&e);
                    return None;
                }
            };
            if Ident::of(path).ok() == Some(before) {
                let mut k = kept.lock().unwrap();
                k.ident = Some(before);
                k.hash = Some(hash.clone());
                k.failed = false;
                return Some(hash);
            }
            if expect.is_some() {
                return None;
            }
        }
        fail(&std::io::Error::other("the file kept changing while it was hashed"));
        None
    }
}
