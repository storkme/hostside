//! How this process's threads wait, without a Mach message. std parks a thread on a dispatch
//! semaphore, which makes a Mach one at its first wait and ends it with another message; and Apple's
//! `nanosleep` reads the clock by a message where the time left is asked for, as std does. Once the
//! guest reads a disk the process may send none ([`crate::boot`]). The linker takes a program's own function
//! before the system's of the same name, so std, and libkrun through it, wait by these; the
//! system's libraries keep their own. A libkrun that calls dispatch for more than this does not link.

use std::ffi::c_int;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

pub struct Semaphore {
    count: Mutex<isize>,
    more: Condvar,
}

const FOREVER: u64 = u64::MAX;

/// A time here is a wait: nanoseconds from the call that takes it. std makes one just before each.
// SAFETY: std's own declaration of it, and no other caller is in the program.
#[unsafe(no_mangle)]
extern "C" fn dispatch_time(_now: u64, delta: i64) -> u64 {
    delta.max(0) as u64
}

// SAFETY: as `dispatch_time`.
#[unsafe(no_mangle)]
extern "C" fn dispatch_semaphore_create(value: isize) -> *mut Semaphore {
    Box::into_raw(Box::new(Semaphore { count: Mutex::new(value), more: Condvar::new() }))
}

/// 0, or 1 when the time was over first.
///
/// # Safety
///
/// `s` is `dispatch_semaphore_create`'s and not released, as for the two below.
// SAFETY: as `dispatch_time`.
#[unsafe(no_mangle)]
unsafe extern "C" fn dispatch_semaphore_wait(s: *mut Semaphore, wait: u64) -> isize {
    // SAFETY: the caller's word.
    let s = unsafe { &*s };
    let mut count = s.count.lock().unwrap();
    if wait == FOREVER {
        count = s.more.wait_while(count, |c| *c <= 0).unwrap();
    } else {
        count = s.more.wait_timeout_while(count, Duration::from_nanos(wait), |c| *c <= 0).unwrap().0;
    }
    if *count <= 0 {
        return 1;
    }
    *count -= 1;
    0
}

/// # Safety
///
/// As for the wait.
// SAFETY: as `dispatch_time`.
#[unsafe(no_mangle)]
unsafe extern "C" fn dispatch_semaphore_signal(s: *mut Semaphore) -> isize {
    // SAFETY: the caller's word.
    let s = unsafe { &*s };
    *s.count.lock().unwrap() += 1;
    s.more.notify_one();
    0
}

/// # Safety
///
/// As for the wait, and nobody uses it after.
// SAFETY: as `dispatch_time`; std releases nothing but its semaphores.
#[unsafe(no_mangle)]
unsafe extern "C" fn dispatch_release(s: *mut Semaphore) {
    // SAFETY: the caller's word: it was a Box's.
    drop(unsafe { Box::from_raw(s) });
}

/// The whole time, always: no signal has a handler here that would cut it short.
///
/// # Safety
///
/// `time` is a caller's `timespec`; `left` is not used.
// SAFETY: as the system's, with the same arguments.
#[unsafe(no_mangle)]
unsafe extern "C" fn nanosleep(time: *const libc::timespec, _left: *mut libc::timespec) -> c_int {
    // SAFETY: the caller's word.
    let t = unsafe { &*time };
    let (nobody, never) = (Mutex::new(()), Condvar::new());
    let wait = Duration::new(t.tv_sec.max(0) as u64, t.tv_nsec.clamp(0, 999_999_999) as u32);
    drop(never.wait_timeout_while(nobody.lock().unwrap(), wait, |()| true));
    0
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    #[test]
    fn threads_park_wake_and_sleep_by_these() {
        let t0 = Instant::now();
        std::thread::park_timeout(Duration::from_millis(30));
        std::thread::sleep(Duration::from_millis(30));
        assert!(t0.elapsed() >= Duration::from_millis(60) && t0.elapsed() < Duration::from_secs(5));
        let t = std::thread::spawn(std::thread::park);
        std::thread::sleep(Duration::from_millis(20));
        t.thread().unpark();
        t.join().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || (0..10_000).for_each(|n| tx.send(n).unwrap()));
        assert_eq!(rx.iter().sum::<i32>(), 49_995_000);
        t.join().unwrap();
        assert!(!super::dispatch_semaphore_create(0).is_null());
    }
}
