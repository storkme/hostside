//! `hostside-vm`: one guest of a Mac's runner, and the whole VMM (CONTRACT.md). libkrun on
//! Hypervisor.framework; no network device and none of libkrun's socket hijack: vsock ports to
//! Unix sockets alone. It takes nothing from anybody but its arguments, and before it makes the
//! VM it shuts itself in the profile it was built with (profile.sb).

#[cfg(target_os = "macos")]
mod args;
#[cfg(target_os = "macos")]
mod boot;
#[cfg(all(target_os = "macos", feature = "hostile"))]
mod hostile;
#[cfg(target_os = "macos")]
#[path = "../../seatbelt.rs"]
mod seatbelt;
#[cfg(target_os = "macos")]
mod vm;
#[cfg(target_os = "macos")]
mod waits;
#[cfg(target_os = "macos")]
mod walls;

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
#[allow(dead_code)]
mod build_stamp;

fn main() {
    if std::env::args().nth(1).as_deref().is_some_and(build_stamp::is_version_flag) {
        println!("{}", build_stamp::version_line("hostside-vm"));
        return;
    }
    #[cfg(target_os = "macos")]
    vm::run();
    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("hostside-vm: it runs guests on a Mac; here the runner starts Firecracker");
        std::process::exit(5);
    }
}
