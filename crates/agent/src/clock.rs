//! The guest's clock, kept to the host's. The kernel takes the time at the boot and then counts
//! by itself: what the host corrects of its own clock later (NTP, 20 ppm on one machine, 1.7 s
//! a day) never reaches it. The host's time is read from KVM's PTP clock, a hypercall behind
//! `/dev/ptpN`: no network, and nothing the guest says goes to the host.
//!
//! A clock set by someone inside is theirs: it is seen at the next look, and the agent leaves
//! the clock alone from then to the guest's end.

use std::fs::File;
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use rustix::time::{clock_gettime, clock_gettime_dynamic, ClockId, DynamicClockId, Timespec};

/// How often the clock is looked at.
const EVERY: Duration = Duration::from_secs(60);

const MS: i64 = 1_000_000;

/// From here on the clock is set at once: the host's was set, or stood still in a sleep. Less is
/// slewed, by the kernel's 0.5 ms a second, so that no program sees time jump or go back.
const STEP: i64 = 500 * MS;

/// The look at the boot is before any command runs, so a jump harms nobody: it sets anything from this on.
const BOOT_STEP: i64 = MS;

/// The wall clock moved this much against the monotonic one, and not by the agent: it was set inside.
const SET_INSIDE: i64 = 100 * MS;

/// A look that took longer than this says too little of either clock.
const WINDOW: i64 = 10 * MS;

/// One look, in ns.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Look {
    /// The host's time less the guest's.
    off: i64,
    /// The guest's wall clock less its monotonic one. A slew moves both alike; only setting the clock changes it.
    base: i64,
}

#[derive(Debug, PartialEq)]
enum Act {
    Set,
    Slew,
    /// Set by someone inside.
    Theirs,
}

/// What to do after `look`. `base` is what the agent last knew it to be; at the boot nobody
/// inside can have moved it yet.
fn decide(look: Look, base: i64, at_boot: bool) -> Act {
    let step = if at_boot { BOOT_STEP } else { STEP };
    if !at_boot && (look.base - base).abs() >= SET_INSIDE {
        Act::Theirs
    } else if look.off.abs() >= step {
        Act::Set
    } else {
        Act::Slew
    }
}

/// Sets the clock right, and starts the thread that keeps it so. Called before the first
/// command. Without KVM's clock (a guest on a Mac, whose runner sets the clock after a sleep)
/// or without a thread the guest runs as before.
pub fn start() {
    let Some(host) = open(Path::new("/sys/class/ptp"), Path::new("/dev")) else {
        crate::log!("clock: no clock of the host's here, the guest's is not kept");
        return;
    };
    // Known before the first look, which may fail: a clock set inside is then still seen at the next.
    let mut keeper = Keeper { host, base: base(), failed: false };
    keeper.pass(true);
    let spawned = std::thread::Builder::new().name("clock".into()).spawn(move || loop {
        std::thread::sleep(EVERY);
        if !keeper.pass(false) {
            return;
        }
    });
    if let Err(e) = spawned {
        crate::log!("clock: no thread, the clock is not kept: {e}");
    }
}

/// KVM's PTP clock: the kernel may have others, of a network card's, that tell another time.
fn open(class: &Path, dev: &Path) -> Option<File> {
    for entry in std::fs::read_dir(class).ok()?.flatten() {
        let name = std::fs::read_to_string(entry.path().join("clock_name")).unwrap_or_default();
        if name.trim() == "KVM virtual PTP" {
            return File::open(dev.join(entry.file_name())).ok();
        }
    }
    None
}

struct Keeper {
    host: File,
    base: i64,
    failed: bool,
}

impl Keeper {
    /// One look and what follows from it; `false` when the clock is no longer the agent's.
    fn pass(&mut self, at_boot: bool) -> bool {
        match self.try_pass(at_boot) {
            Ok(on) => {
                self.failed = false;
                on
            }
            Err(e) => {
                if !self.failed {
                    crate::log!("clock: not kept, tried again every {} s: {e}", EVERY.as_secs());
                }
                self.failed = true;
                true
            }
        }
    }

    fn try_pass(&mut self, at_boot: bool) -> std::io::Result<bool> {
        let Some(look) = look(&self.host)? else { return Ok(true) };
        match decide(look, self.base, at_boot) {
            Act::Theirs => {
                crate::log!("clock: set inside the guest, left alone from now on");
                return Ok(false);
            }
            Act::Set => {
                step(look.off)?;
                self.base = look.base + look.off;
                // A step this way leaves the last slew running.
                slew(0)?;
                crate::log!("clock: set to the host's, by {} ms", look.off / MS);
            }
            // `base` stays: small sets inside add up against it.
            Act::Slew => slew(look.off)?,
        }
        Ok(true)
    }
}

/// The clocks read together, the quickest of a few tries; `None` when none was quick enough.
fn look(host: &File) -> std::io::Result<Option<Look>> {
    let mut best: Option<(i64, Look)> = None;
    for _ in 0..5 {
        let mono = ns(clock_gettime(ClockId::Monotonic));
        let before = ns(clock_gettime(ClockId::Realtime));
        let theirs = ns(clock_gettime_dynamic(DynamicClockId::Dynamic(host.as_fd()))?);
        let after = ns(clock_gettime(ClockId::Realtime));
        let took = ns(clock_gettime(ClockId::Monotonic)) - mono;
        // The wall clock went as the monotonic one did, or it was set in between.
        let alike = (0..=took).contains(&(after - before));
        if took <= WINDOW && alike && best.is_none_or(|(t, _)| took < t) {
            best = Some((took, Look { off: theirs - (before + (after - before) / 2), base: before - mono }));
        }
    }
    Ok(best.map(|(_, look)| look))
}

/// The guest's wall clock less its monotonic one, the quickest of a few tries.
fn base() -> i64 {
    let one = || {
        let mono = ns(clock_gettime(ClockId::Monotonic));
        let wall = ns(clock_gettime(ClockId::Realtime));
        (ns(clock_gettime(ClockId::Monotonic)) - mono, wall - mono)
    };
    (1..5).fold(one(), |best, _| best.min(one())).1
}

/// Has the kernel work `off` ns into the clock, in place of what is left of the last slew.
fn slew(off: i64) -> std::io::Result<()> {
    adjust(libc::ADJ_OFFSET_SINGLESHOT, off / 1000, Timespec { tv_sec: 0, tv_nsec: 0 })
}

/// Moves the clock by `off` ns at once: the kernel adds it, so a thread that is descheduled
/// before the call does not set a time that has passed.
fn step(off: i64) -> std::io::Result<()> {
    adjust(libc::ADJ_SETOFFSET | libc::ADJ_NANO, 0, timespec(off))
}

fn adjust(modes: libc::c_uint, offset: i64, by: Timespec) -> std::io::Result<()> {
    // SAFETY: `timex` is integers alone, for which zero is a value, and the kernel reads and writes
    // no more than the one it is given, which lives past the call.
    let rc = unsafe {
        let mut t: libc::timex = std::mem::zeroed();
        t.modes = modes;
        t.offset = offset;
        t.time.tv_sec = by.tv_sec;
        t.time.tv_usec = by.tv_nsec; // nanoseconds, by ADJ_NANO
        libc::adjtimex(&mut t)
    };
    if rc < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

fn ns(t: Timespec) -> i64 {
    t.tv_sec * 1_000_000_000 + t.tv_nsec
}

fn timespec(ns: i64) -> Timespec {
    Timespec { tv_sec: ns.div_euclid(1_000_000_000), tv_nsec: ns.rem_euclid(1_000_000_000) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(off: i64, base: i64) -> Look {
        Look { off: off * MS, base: base * MS }
    }

    const BASE: i64 = 1000 * MS;

    #[test]
    fn the_boot_sets_what_later_looks_slew() {
        assert_eq!(decide(at(-46, 1000), BASE, true), Act::Set);
        assert_eq!(decide(at(0, 1000), BASE, true), Act::Slew);
        for off in [-499, -46, 0, 46, 499] {
            assert_eq!(decide(at(off, 1000), BASE, false), Act::Slew, "{off}");
        }
    }

    #[test]
    fn a_clock_far_off_is_set_whichever_way() {
        for off in [-3_600_000, -500, 500, 3_600_000] {
            assert_eq!(decide(at(off, 1000), BASE, false), Act::Set, "{off}");
        }
    }

    #[test]
    fn a_clock_set_inside_is_theirs() {
        // Set an hour on, and set back by less than the agent would itself set.
        assert_eq!(decide(at(-3_600_000, 3_601_000), BASE, false), Act::Theirs);
        assert_eq!(decide(at(200, 800), BASE, false), Act::Theirs);
        // What a slow look may be wrong by is not taken for it.
        assert_eq!(decide(at(5, 1010), BASE, false), Act::Slew);
    }

    #[test]
    fn the_base_is_the_same_from_read_to_read() {
        assert!((base() - base()).abs() < SET_INSIDE);
    }

    #[test]
    fn only_kvms_clock_is_taken() {
        let dir = std::env::temp_dir().join(format!("hostside-clock-{}", std::process::id()));
        let (class, dev) = (dir.join("class"), dir.join("dev"));
        assert!(open(&class, &dev).is_none(), "a kernel without ptp");
        std::fs::create_dir_all(class.join("ptp0")).unwrap();
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("ptp0"), "").unwrap();
        std::fs::write(class.join("ptp0/clock_name"), "e1000e\n").unwrap();
        assert!(open(&class, &dev).is_none(), "a network card's");
        std::fs::create_dir_all(class.join("ptp1")).unwrap();
        std::fs::write(class.join("ptp1/clock_name"), "KVM virtual PTP\n").unwrap();
        assert!(open(&class, &dev).is_none(), "no device for it");
        std::fs::write(dev.join("ptp1"), "").unwrap();
        assert!(open(&class, &dev).is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_time_there_and_back() {
        for n in [0, 1, -1, 1_798_671_194_123_456_789] {
            assert_eq!(ns(timespec(n)), n);
        }
        assert_eq!(timespec(-1).tv_sec, -1);
    }
}
