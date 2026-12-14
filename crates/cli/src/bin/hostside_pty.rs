//! `hostside-pty` runs inside the Linux sandbox image (see `hostside_pty/linux.rs`), so it is
//! built for Linux only. On other hosts (a Mac running the `hostside` client) the binary exists
//! so that `cargo build` of the package succeeds, and says so.

#[cfg(target_os = "linux")]
#[path = "hostside_pty/linux.rs"]
mod linux;

#[cfg(target_os = "linux")]
fn main() {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("hostside-pty: runs in the sandbox image, which is Linux; there is nothing to run here");
    std::process::exit(1);
}
