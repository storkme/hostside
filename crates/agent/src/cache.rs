//! The guest's file cache, kept near the amount the runner names (`hostside.cache_keep_mib`).
//!
//! The guest's kernel keeps the files it read and wrote in memory until it needs the room. In
//! a build that fills all of the guest's memory, and the host never gets it back. With the
//! word, a thread of the agent's own looks at the cache every [`LOOK_EVERY`]. When the cache
//! is more than [`MARGIN`] over the amount, it asks the kernel to reclaim the excess, at most
//! [`STEP`] at a time, through `memory.reclaim` of the guest's root cgroup. The kernel then
//! drops the files it used least lately. The guest has no swap, so only cached files and the
//! kernel's own caches can go. The memory freed is reported to the host by the balloon
//! device's free page reporting (the runner turns it on with the word).
//!
//! It is no limit. Nothing here writes `memory.high` or `memory.max`, and nothing is killed
//! or slowed: the guest's programs can still use all of its memory, and its cache grows again
//! between two looks. A file read again after it was dropped is read from the disk again.
//!
//! What it counts is `Active(file)` and `Inactive(file)` of `/proc/meminfo`, less `Dirty` and
//! `Writeback`. Files on tmpfs and shared memory are not among them (they cannot be dropped:
//! there is no swap), and dirty pages would have to be written first.
//!
//! The period and the margin were chosen so that the same files are not dropped and read
//! again all the time:
//! - The kernel drops the files used least lately. Files a job uses again and again are read
//!   again only when they do not fit in the amount; no period or margin helps then, a larger
//!   amount does.
//! - [`MARGIN`]: a pass starts only once the cache is 128 MiB over the amount, and ends at the
//!   amount. A cache that stays just over the amount is not trimmed at each look, and each
//!   pass frees at least two [`STEP`]s. It is a fixed number, not a share of the amount, so a
//!   small amount does not mean a pass at every look.
//! - [`LOOK_EVERY`]: 5 s. A build writes tens of MiB a second, so the cache passes the amount by
//!   a few hundred MiB at most before it is trimmed. The spike of 2026-12-26 dropped the whole
//!   cache every 10 s and that may have slowed a small build, while every 30 s did not seem
//!   to; a pass here drops only the excess, the oldest files first, so it can look more often.
//!   A look is one read of `/proc/meminfo`.
//!
//! Both are guesses to be measured on real VMs, and named so that they can be changed.
//!
//! A failure (no cgroup2, no `memory.reclaim`, an error writing it) is said once on the
//! console and tried again every [`AFTER_FAILURE`]. When the kernel gives back less than was
//! asked (`EAGAIN`), the pass ends and the next look is after [`AFTER_SHORT`]. Nothing here
//! stops the agent: the thread only ever sleeps, reads and writes.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The least amount the word may name, as the runner and the broker take it.
pub const KEEP_MIN_MIB: u32 = 64;
/// How often the thread looks at the cache.
pub const LOOK_EVERY: Duration = Duration::from_secs(5);
/// How far over the amount the cache must be before a pass starts. The pass then takes it
/// down to the amount.
pub const MARGIN: u64 = 128 << 20;
/// The most asked of `memory.reclaim` in one write, so that no write stalls for long.
pub const STEP: u64 = 64 << 20;
/// The next look after the kernel gave back less than was asked.
pub const AFTER_SHORT: Duration = Duration::from_secs(30);
/// The next try after a failure.
pub const AFTER_FAILURE: Duration = Duration::from_secs(60);

/// Where the agent mounts cgroup2 for itself, under its own directory in `/run`.
const CGROUP_DIR: &str = "/run/hostside/cgroup";

/// Starts the thread that keeps the cache near `keep_mib` MiB. A thread that cannot be made
/// is said once; the agent goes on without it.
pub fn start(keep_mib: u32) {
    let spawned = std::thread::Builder::new().name("cache".into()).spawn(move || {
        let mut reclaim = Reclaim { file: None };
        let mut keeper = Keeper::new(u64::from(keep_mib) << 20);
        crate::log!("cache: keeping the file cache near {keep_mib} MiB: a look every {} s, a margin of {} MiB", LOOK_EVERY.as_secs(), MARGIN >> 20);
        loop {
            let outcome = keeper.pass(read, |bytes| reclaim.write(bytes));
            std::thread::sleep(keeper.after(outcome));
        }
    });
    if let Err(e) = spawned {
        crate::log!("cache: no thread, the cache is not kept: {e}");
    }
}

/// What one pass came to.
#[derive(Debug)]
pub enum Outcome {
    /// The cache was not over the amount and the margin: nothing was asked.
    Under,
    /// The excess was asked for and given back, or the cache fell to the amount meanwhile.
    Done,
    /// The kernel gave back less than was asked.
    Short,
    /// The cache could not be read, or the kernel could not be asked.
    Failed(String),
}

/// The cache's figures from `/proc/meminfo`, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileCache {
    pub active: u64,
    pub inactive: u64,
    pub dirty: u64,
    pub writeback: u64,
}

impl FileCache {
    /// What the kernel could drop at once: the cached files less what is still to be written.
    pub fn droppable(&self) -> u64 {
        (self.active + self.inactive).saturating_sub(self.dirty + self.writeback)
    }
}

/// The state between passes: the amount, and whether a failure or a success was said yet.
pub struct Keeper {
    keep: u64,
    failure_said: bool,
    success_said: bool,
    /// The lines said on the console, for the tests.
    said: u32,
}

impl Keeper {
    pub fn new(keep: u64) -> Keeper {
        Keeper { keep, failure_said: false, success_said: false, said: 0 }
    }

    /// One pass. `read` gives the cache's figures; `reclaim` asks the kernel for that many
    /// bytes. A pass asks at most the excess it first saw, so a cache that grows as fast as it
    /// is reclaimed does not keep it busy: the rest waits for the next look.
    pub fn pass(&self, mut read: impl FnMut() -> Option<FileCache>, mut reclaim: impl FnMut(u64) -> std::io::Result<()>) -> Outcome {
        let Some(first) = read() else {
            return Outcome::Failed("/proc/meminfo has no Active(file) and Inactive(file)".into());
        };
        let cache = first.droppable();
        if cache <= self.keep + MARGIN {
            return Outcome::Under;
        }
        let mut left = cache - self.keep;
        while left > 0 {
            let step = left.min(STEP);
            match reclaim(step) {
                Ok(()) => left -= step,
                Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => return Outcome::Short,
                Err(e) => return Outcome::Failed(format!("memory.reclaim: {e}")),
            }
            // Files removed meanwhile free the room by themselves: never more than the excess now.
            match read() {
                Some(now) if now.droppable() > self.keep => left = left.min(now.droppable() - self.keep),
                _ => break,
            }
        }
        Outcome::Done
    }

    /// How long to sleep after a pass, and the console's word on it: the first failure and the
    /// first success alone are said.
    pub fn after(&mut self, outcome: Outcome) -> Duration {
        match outcome {
            Outcome::Under => LOOK_EVERY,
            Outcome::Done => {
                if !self.success_said {
                    self.success_said = true;
                    self.said += 1;
                    crate::log!("cache: the first reclaim was done");
                }
                LOOK_EVERY
            }
            Outcome::Short => AFTER_SHORT,
            Outcome::Failed(why) => {
                if !self.failure_said {
                    self.failure_said = true;
                    self.said += 1;
                    crate::log!("cache: {why}; tried again every {} s, and not said again", AFTER_FAILURE.as_secs());
                }
                AFTER_FAILURE
            }
        }
    }
}

/// The root cgroup's `memory.reclaim`, opened once it could be.
struct Reclaim {
    file: Option<std::fs::File>,
}

impl Reclaim {
    fn write(&mut self, bytes: u64) -> std::io::Result<()> {
        if self.file.is_none() {
            self.file = Some(open_reclaim()?);
        }
        let file = self.file.as_mut().expect("opened above");
        // One write per request: the kernel reads the whole number at once.
        let r = file.write_all(bytes.to_string().as_bytes());
        if let Err(e) = &r {
            if e.raw_os_error() != Some(libc::EAGAIN) {
                // Opened again at the next try: the mount may have gone.
                self.file = None;
            }
        }
        r
    }
}

/// cgroup2 mounted where the agent alone puts it, and its root's `memory.reclaim` opened for
/// writing. The agent is the guest's init, so at its start nothing else has mounted cgroup2;
/// a mount the guest's programs make later is not used. Mounting it does not move or limit
/// any process: they all stay in the root cgroup, which has no limits.
fn open_reclaim() -> std::io::Result<std::fs::File> {
    let dir = Path::new(CGROUP_DIR);
    let file = reclaim_file(dir);
    if !file.exists() {
        crate::init::ensure_owned_dir(crate::cap::CAP_DIR, 0, 0, 0o755, crate::cap::CAP_DIR)?;
        match std::fs::create_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
        crate::init::mount("cgroup2", CGROUP_DIR, "cgroup2", flags, "").map_err(|e| std::io::Error::new(e.kind(), format!("mounting cgroup2: {e}")))?;
    }
    std::fs::OpenOptions::new().write(true).open(&file)
}

/// The file written: the root cgroup's `memory.reclaim`, and never any other.
fn reclaim_file(cgroup2: &Path) -> PathBuf {
    cgroup2.join("memory.reclaim")
}

/// The guest's cache, from `/proc/meminfo`.
fn read() -> Option<FileCache> {
    file_cache_of(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

/// [`read`] over the text of a `/proc/meminfo`, its kB in bytes. `Active(file)` and
/// `Inactive(file)` must be there; `Dirty` and `Writeback` are 0 when they are not.
pub fn file_cache_of(text: &str) -> Option<FileCache> {
    let (mut active, mut inactive, mut dirty, mut writeback) = (None, None, 0, 0);
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        let Some(kb) = fields.next().and_then(|v| v.parse::<u64>().ok()) else { continue };
        let bytes = kb.saturating_mul(1024);
        match name {
            "Active(file):" => active = Some(bytes),
            "Inactive(file):" => inactive = Some(bytes),
            "Dirty:" => dirty = bytes,
            "Writeback:" => writeback = bytes,
            _ => {}
        }
    }
    Some(FileCache { active: active?, inactive: inactive?, dirty, writeback })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const MIB: u64 = 1 << 20;

    fn cache(mib: u64) -> FileCache {
        FileCache { active: mib * MIB / 2, inactive: mib * MIB - mib * MIB / 2, dirty: 0, writeback: 0 }
    }

    fn eagain() -> std::io::Error {
        std::io::Error::from_raw_os_error(libc::EAGAIN)
    }

    #[test]
    fn the_cache_of_a_meminfo() {
        let text = "MemTotal:        4028724 kB\nMemFree:          101236 kB\nCached:          3000000 kB\nShmem:             10000 kB\nActive(anon):      50000 kB\nInactive(anon):    40000 kB\nActive(file):    1000000 kB\nInactive(file):  2000000 kB\nDirty:             30000 kB\nWriteback:         20000 kB\n";
        let c = file_cache_of(text).unwrap();
        assert_eq!(c, FileCache { active: 1000000 * 1024, inactive: 2000000 * 1024, dirty: 30000 * 1024, writeback: 20000 * 1024 });
        assert_eq!(c.droppable(), (3000000 - 50000) * 1024, "less what is still to be written; shmem and anon are not in it");
        assert_eq!(file_cache_of("Active(file): 1 kB\n"), None, "no Inactive(file)");
        assert_eq!(file_cache_of("Active(file): 1 kB\nInactive(file): 2 kB\n").unwrap().droppable(), 3 * 1024, "no Dirty is none");
        assert_eq!(FileCache { active: 1, inactive: 1, dirty: 5, writeback: 0 }.droppable(), 0);
        assert!(read().is_some_and(|c| c.droppable() < u64::MAX) || read().is_none(), "this host's own");
    }

    #[test]
    fn nothing_is_asked_under_the_amount_and_the_margin() {
        let k = Keeper::new(1024 * MIB);
        for mib in [0, 500, 1024, 1024 + 128] {
            let asked = Cell::new(0);
            let out = k.pass(|| Some(cache(mib)), |_| {
                asked.set(asked.get() + 1);
                Ok(())
            });
            assert!(matches!(out, Outcome::Under), "{mib}: {out:?}");
            assert_eq!(asked.get(), 0, "{mib}");
        }
    }

    #[test]
    fn the_excess_is_asked_in_steps_down_to_the_amount() {
        let k = Keeper::new(1024 * MIB);
        // 1024 + 300 MiB: 300 MiB asked, as 64, 64, 64, 64, 44, the cache falling with each.
        let now = Cell::new(1324 * MIB);
        let asked = RefCell::new(Vec::new());
        let out = k.pass(
            || Some(cache(now.get() / MIB)),
            |b| {
                asked.borrow_mut().push(b / MIB);
                now.set(now.get() - b);
                Ok(())
            },
        );
        assert!(matches!(out, Outcome::Done), "{out:?}");
        assert_eq!(*asked.borrow(), [64, 64, 64, 64, 44]);
        assert!(asked.borrow().iter().all(|b| b * MIB <= STEP));
        assert_eq!(now.get(), 1024 * MIB);
    }

    #[test]
    fn a_pass_asks_no_more_than_the_excess_it_first_saw() {
        // The cache grows by more than each write takes back: the pass still ends.
        let k = Keeper::new(256 * MIB);
        let now = Cell::new(1256 * MIB);
        let asked = Cell::new(0u64);
        let out = k.pass(
            || Some(cache(now.get() / MIB)),
            |b| {
                asked.set(asked.get() + b);
                assert!(asked.get() <= 4000 * MIB, "a pass that does not end");
                now.set(now.get() + 100 * MIB);
                Ok(())
            },
        );
        assert!(matches!(out, Outcome::Done));
        assert_eq!(asked.get(), 1000 * MIB, "the excess first seen, not what grew after it");
    }

    #[test]
    fn files_removed_meanwhile_shorten_the_pass() {
        let k = Keeper::new(256 * MIB);
        let reads = Cell::new(0);
        let asked = Cell::new(0u64);
        let out = k.pass(
            || {
                reads.set(reads.get() + 1);
                // After the first write, the job removed its files: the cache is under the amount.
                Some(cache(if reads.get() == 1 { 1256 } else { 100 }))
            },
            |b| {
                asked.set(asked.get() + b);
                Ok(())
            },
        );
        assert!(matches!(out, Outcome::Done));
        assert_eq!(asked.get(), STEP, "one write, then nothing more to take");
    }

    #[test]
    fn less_given_back_ends_the_pass_and_waits_longer() {
        let mut k = Keeper::new(256 * MIB);
        let asked = Cell::new(0);
        let out = k.pass(|| Some(cache(2048)), |_| {
            asked.set(asked.get() + 1);
            Err(eagain())
        });
        assert!(matches!(out, Outcome::Short), "{out:?}");
        assert_eq!(asked.get(), 1, "no second write in the same pass");
        assert_eq!(k.after(out), AFTER_SHORT);
        assert!(AFTER_SHORT > LOOK_EVERY);
    }

    #[test]
    fn a_failure_is_said_once_and_tried_less_often() {
        let mut k = Keeper::new(256 * MIB);
        let out = k.pass(|| Some(cache(2048)), |_| Err(std::io::Error::from_raw_os_error(libc::ENOENT)));
        assert!(matches!(out, Outcome::Failed(ref why) if why.contains("memory.reclaim")), "{out:?}");
        assert_eq!(k.after(out), AFTER_FAILURE);
        assert_eq!(k.after(Outcome::Failed("again".into())), AFTER_FAILURE);
        assert_eq!(k.said, 1, "said once");
        assert!(AFTER_FAILURE > LOOK_EVERY);
        // No meminfo to read is a failure too, and nothing is asked.
        let asked = Cell::new(0);
        let out = k.pass(|| None, |_| {
            asked.set(1);
            Ok(())
        });
        assert!(matches!(out, Outcome::Failed(_)));
        assert_eq!(asked.get(), 0);
        // After a success the period is the ordinary one again.
        assert_eq!(k.after(Outcome::Done), LOOK_EVERY);
        assert_eq!(k.after(Outcome::Done), LOOK_EVERY);
        assert_eq!(k.after(Outcome::Under), LOOK_EVERY);
        assert_eq!(k.said, 2, "the first success is said, once");
    }

    #[test]
    fn dirty_pages_are_not_asked_for() {
        let k = Keeper::new(256 * MIB);
        // 2 GiB cached, all but 300 MiB of it still to be written: under the amount and margin.
        let dirty = FileCache { active: 1024 * MIB, inactive: 1024 * MIB, dirty: 1500 * MIB, writeback: 248 * MIB };
        assert_eq!(dirty.droppable(), 300 * MIB);
        let out = k.pass(|| Some(dirty), |_| panic!("nothing is asked"));
        assert!(matches!(out, Outcome::Under));
    }

    /// The only file the thread writes is `memory.reclaim` of the cgroup root it mounted:
    /// never `memory.high` or `memory.max`.
    #[test]
    fn the_file_written_is_memory_reclaim() {
        assert_eq!(reclaim_file(Path::new(CGROUP_DIR)), Path::new("/run/hostside/cgroup/memory.reclaim"));
        let source = include_str!("cache.rs");
        let code = &source[..source.find("#[cfg(test)]").unwrap()];
        for limit in ["memory.high", "memory.max", "memory.min", "memory.low"] {
            let quoted = format!("\"{limit}");
            assert!(!code.contains(&quoted), "{limit} is never written");
        }
    }
}
