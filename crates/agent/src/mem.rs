//! The guest's memory: what it has, and the most it has needed since the boot, so that whoever
//! made the sandbox can choose its size.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// How often the watcher looks. A need that comes and goes between two looks is missed.
const EVERY: Duration = Duration::from_secs(1);

/// The most needed at any look since the boot, in bytes; 0 before the first.
static PEAK: AtomicU64 = AtomicU64::new(0);

/// Looks every [`EVERY`] from now to the guest's end. Without its thread the peak is what
/// [`peak`]'s own looks saw, which could be far too low: none is then given.
pub fn watch() {
    let spawned = std::thread::Builder::new().name("mem".into()).spawn(|| loop {
        look();
        std::thread::sleep(EVERY);
    });
    if let Err(e) = spawned {
        crate::log!("no peak memory: {e}");
    }
}

fn look() {
    if let Some((total, available)) = read() {
        PEAK.fetch_max(total.saturating_sub(available).max(1), Ordering::Relaxed);
    }
}

/// The most memory needed at once since the boot; `None` when the watcher never read any.
pub fn peak() -> Option<u64> {
    let watched = PEAK.load(Ordering::Relaxed);
    if watched == 0 {
        return None;
    }
    let (total, available) = read()?;
    Some(peak_of(watched, total, available, crate::cmd::oom_kills().is_some_and(|n| n > 0)))
}

/// [`peak`] over its readings. A kernel that killed a process for want of memory had none left,
/// whatever the looks around it saw: the peak is then all there is.
fn peak_of(watched: u64, total: u64, available: u64, oom_killed: bool) -> u64 {
    if oom_killed { total } else { watched.max(total.saturating_sub(available)) }
}

/// The guest's total and available memory in bytes, from `/proc/meminfo`.
pub fn read() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    meminfo_of(&text)
}

/// [`read`] over the text of a `/proc/meminfo`: its `MemTotal` and
/// `MemAvailable`, in kB there, in bytes here.
fn meminfo_of(text: &str) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        let Some(kb) = fields.next().and_then(|v| v.parse::<u64>().ok()) else { continue };
        match name {
            "MemTotal:" => total = Some(kb * 1024),
            "MemAvailable:" => available = Some(kb * 1024),
            _ => {}
        }
    }
    Some((total?, available?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_of_a_meminfo() {
        let text = "MemTotal:        1023724 kB\nMemFree:          701236 kB\nMemAvailable:    793804 kB\nBuffers:           13824 kB\n";
        assert_eq!(meminfo_of(text), Some((1023724 * 1024, 793804 * 1024)));
        assert_eq!(meminfo_of("MemTotal: 1 kB\n"), None, "no MemAvailable");
        assert_eq!(meminfo_of(""), None);
        assert_eq!(meminfo_of("MemTotal: x kB\nMemAvailable: 1 kB\n"), None);
        assert!(read().map(|(t, a)| t > 0 && a > 0 && a <= t).unwrap_or(true), "this host's own");
    }

    #[test]
    fn the_peak_is_the_highest_look_and_all_of_it_after_an_oom_kill() {
        assert_eq!(peak_of(700, 1000, 600, false), 700, "an earlier look");
        assert_eq!(peak_of(300, 1000, 600, false), 400, "this one");
        assert_eq!(peak_of(300, 1000, 600, true), 1000, "a kill between two looks");
    }
}
