//! What code that took the helper over would do, for the proof that it dies of it, alone.

use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::time::Duration;

/// Until the stack ends.
#[allow(unconditional_recursion)]
fn fault(n: u64) -> u64 {
    std::hint::black_box([n; 64])[7] + fault(std::hint::black_box(n + 1)) + 1
}

/// For the proof alone (`--features hostile`): a helper that turns on its host once a file `turn` in
/// its directory says how, as code that took it over would.
pub fn turn_when_told(dir: PathBuf) {
    std::thread::spawn(move || {
        let how = loop {
            match std::fs::read_to_string(dir.join("turn")) {
                Ok(how) if !how.is_empty() => break how,
                _ => std::thread::sleep(Duration::from_millis(200)),
            }
        };
        match how.trim() {
            "cpu" => (0..16).for_each(|_| drop(std::thread::spawn(|| while std::hint::black_box(true) {}))),
            // `burst ON OFF`: every core for ON ms, then nothing for OFF ms, for ever.
            how if how.starts_with("burst ") => {
                let ms: Vec<u64> = how.split_whitespace().skip(1).map(|n| n.parse().unwrap()).collect();
                loop {
                    let until = std::time::Instant::now() + Duration::from_millis(ms[0]);
                    let spin = move || while std::hint::black_box(std::time::Instant::now() < until) {};
                    (0..16).map(|_| std::thread::spawn(spin)).collect::<Vec<_>>().into_iter().for_each(|t| t.join().unwrap());
                    std::thread::sleep(Duration::from_millis(ms[1]));
                }
            }
            "mach" => eprintln!("hostile mach: {:#x}", crate::boot::send_nowhere()),
            how if how.starts_with("regain ") => {
                eprintln!("hostile regain: {:#x}", crate::boot::regain(&how[7..]));
            }
            // Not an attack but a fault, each as it comes: the end of the helper, and at once.
            // SAFETY: the process ends here.
            "fault segv" => unsafe { std::ptr::null_mut::<u8>().wrapping_add(8).write_volatile(1) },
            // SAFETY: the process ends here.
            "fault bus" => unsafe { libc::raise(libc::SIGBUS); },
            // SAFETY: the process ends here.
            "fault text" => unsafe { (fault as *const () as *mut u8).write_volatile(1) },
            // SAFETY: the process ends here.
            "fault trap" => unsafe { std::arch::asm!("brk #1") },
            // SAFETY: the process ends here.
            "fault ill" => unsafe { std::arch::asm!("udf #0") },
            "fault abort" => std::process::abort(),
            "fault stack" => { fault(0); }
            "fault panic" => panic!("as one of libkrun's threads would"),
            // The same with nobody to read what it says: stderr's pipe is full, and a thread waits in a write to it.
            "fault panic-full" => {
                std::thread::spawn(|| loop {
                    eprintln!("{}", "x".repeat(1 << 20));
                });
                std::thread::sleep(Duration::from_secs(1));
                panic!("unheard")
            }
            "threads" => (0..1000).for_each(|_| drop(std::thread::Builder::new().stack_size(16384).spawn(|| std::thread::sleep(Duration::from_secs(600))))),
            "memory" => {
                let mut held = Vec::new();
                loop {
                    held.push(vec![1u8; 16 << 20]);
                }
            }
            // `hold N`: N MiB and no more, which the kernel's own limit lets it have.
            how if how.starts_with("hold ") => {
                let held = vec![1u8; how[5..].parse::<usize>().unwrap() << 20];
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    std::hint::black_box(&held);
                }
            }
            // More of the host's disk than its own; what it got is said, and held.
            "disk" => {
                let none = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
                // SAFETY: a number and this frame's struct.
                let lifted = unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &none) } == 0;
                let f = std::fs::OpenOptions::new().write(true).open(dir.join("work.ext4")).unwrap();
                let end = f.metadata().unwrap().len();
                let past = (0..256).take_while(|i| f.write_all_at(&vec![1; 1 << 20], end + (i << 20)).is_ok()).count();
                eprintln!("hostile disk: limit lifted {lifted}; {past} MiB past its end; length {end} then {}", f.metadata().unwrap().len());
            }
            // `signal PID...`: SIGCONT, then SIGKILL, to each.
            how if how.starts_with("signal ") => {
                for pid in how.split_whitespace().skip(1).map(|p| p.parse::<i32>().unwrap()) {
                    // SAFETY: two numbers; whom it reaches is what is being asked.
                    let [cont, kill] = [libc::SIGCONT, libc::SIGKILL].map(|s| if unsafe { libc::kill(pid, s) } == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap() });
                    eprintln!("hostile signal: {pid}: CONT {cont} KILL {kill}");
                }
            }
            how => panic!("{how}"),
        }
    });
}
