//! What the process does to itself before it makes a VM: limits, its end with the runner's, and
//! its Seatbelt profile.

use std::io::{self, Read};
use std::path::Path;

use crate::args::Args;
use crate::{boot, seatbelt};

/// No file longer than the disk already is (the runner has set the same before, so that it holds
/// if this process never gets here); descriptors for 256 connections at three each at most, and
/// what the VM itself has.
pub fn limits(a: &Args) -> io::Result<()> {
    seatbelt::limits(std::fs::metadata(&a.work)?.len())
}

/// A fault is the end of the process, at once, and so of the guest: the runner hears of it as of any end. Left as
/// it is, Rust's handler of a bad memory access asks for the default and returns to fault again; the profile
/// refuses it that (sigaction), and one CPU is busy with it for ever. And a panic ends no more than its thread:
/// without one of libkrun's the guest hangs.
pub fn die_of_a_fault() {
    // SAFETY: the default action, and no memory is touched.
    unsafe {
        libc::signal(libc::SIGSEGV, libc::SIG_DFL);
        libc::signal(libc::SIGBUS, libc::SIG_DFL);
    }
    std::panic::set_hook(Box::new(|panic| {
        // Its words if there is room for them now: it waits for no reader, and for no thread that holds stderr.
        let words = format!("helper: {}\n", panic.to_string().replace('\n', " "));
        // SAFETY: a number, and this string's own bytes; then it ends the process, and nothing after it runs.
        unsafe {
            libc::fcntl(2, libc::F_SETFL, libc::O_NONBLOCK);
            libc::write(2, words.as_ptr().cast(), words.len());
            libc::_exit(101)
        }
    }));
}

/// macOS has no parent-death signal: the runner holds our stdin's other end, and its end (however
/// it comes) is ours.
pub fn die_with_the_runner() {
    std::thread::spawn(|| {
        let mut b = [0u8; 64];
        while matches!(io::stdin().read(&mut b), Ok(n) if n > 0) {}
        // SAFETY: it ends the process, guest and all, and nothing after it runs.
        unsafe { libc::_exit(9) }
    });
}

/// The profile is built in: there is no file to change and none to forget.
pub fn shut_in(a: &Args) -> io::Result<()> {
    let real = |p: &Path| std::fs::canonicalize(p);
    let bundle = a.bundle.as_deref().unwrap_or(Path::new("/dev/null"));
    let (dir, kernel, root, work, bundle) = (real(&a.dir)?, real(&a.kernel)?, real(&a.root)?, real(&a.work)?, real(bundle)?);
    let token = boot::issue()?;
    seatbelt::shut_in(include_str!("profile.sb"), &[("DIR", &dir), ("KERNEL", &kernel), ("ROOT", &root), ("WORK", &work), ("BUNDLE", &bundle)])?;
    boot::keep(token);
    Ok(())
}
