//! The end of the guest, clean: every other process ended, everything
//! synced, the kernel's restart, which Firecracker sees as the guest's
//! exit. The workspace's journal is left for `e2fsck -p` at the next boot
//! (the overlay holds the disk open to the end, so it cannot be unmounted
//! whole), and a journal clean of writes is that check's quickest case.

pub fn reboot() -> ! {
    kill_all();
    unsafe {
        libc::sync();
    }
    crate::log!("synced; rebooting");
    loop {
        unsafe {
            if libc::reboot(libc::RB_AUTOBOOT) == 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            crate::log!("reboot: {e}; power off");
            if libc::reboot(libc::RB_POWER_OFF) == 0 {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    loop {
        std::thread::park();
    }
}

/// Every process but PID 1: by the numeric directories of `/proc`, each
/// killed whole (its group), so nothing writes to the workspace after.
fn kill_all() {
    let me = std::process::id() as i32;
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return;
    };
    let mut n = 0;
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if pid == me {
            continue;
        }
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            libc::kill(-pid, libc::SIGKILL);
        }
        n += 1;
    }
    // Reap what was ours to reap; the rest is the kernel's to finish.
    loop {
        if unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } <= 0 {
            break;
        }
    }
    crate::log!("halt: {n} processes ended");
}
