//! The VM.

use std::fs::File;
use std::os::fd::AsFd;

use krun::*;

use crate::args::Args;
use crate::walls;

/// A few words to the runner's log, and the end: the codes are CONTRACT.md's.
fn end(code: i32, words: impl std::fmt::Display) -> ! {
    eprintln!("helper: {words}");
    std::process::exit(code)
}

pub fn run() -> ! {
    walls::die_of_a_fault();
    env_logger::Builder::from_env(env_logger::Env::new().default_filter_or("error")).init();
    let a = Args::parse(std::env::args().skip(1)).unwrap_or_else(|e| end(2, e));
    walls::limits(&a).unwrap_or_else(|e| end(8, format!("the limits: {e}")));
    walls::die_with_the_runner();
    walls::shut_in(&a).unwrap_or_else(|e| end(8, format!("the profile: {e}")));
    let vmm = build(&a).unwrap_or_else(|e| end(7, format!("the VM was not made: {e}")));
    #[cfg(feature = "hostile")]
    crate::hostile::turn_when_told(a.dir.clone());
    match vmm.run_and_exit() {
        Ok(never) => never,
        Err(e) => end(6, format!("the VM did not run: {e}")),
    }
}

fn build(a: &Args) -> std::result::Result<Vmm<'_>, Box<dyn std::error::Error>> {
    let mut dev = MmioDeviceManager::new();
    // The guest's console is our stdout; our own words go to stderr alone.
    let console: &'static File = Box::leak(Box::new(File::from(std::io::stdout().as_fd().try_clone_to_owned()?)));
    let mut cb = ConsoleDevice::builder();
    cb.add_inout_port("console", None, Some(console.as_fd()), Some(&TermSize { cols: 120, rows: 40 }))?;
    dev.add(cb.build()?);

    // In this order: vda, vdb, vdc.
    let disk = |name: &str, path: &std::path::Path| BlockDevice::new(name, path, DiskFormat::Raw);
    let mut root = disk("root", &a.root)?;
    root.set_read_only(true);
    dev.add(root);
    let mut work = disk("work", &a.work)?;
    // A guest's fsync is macOS's: the drive has the bytes, and may not have them on the platter.
    work.set_sync_mode(SyncMode::Relaxed);
    dev.add(work);
    if let Some(path) = &a.bundle {
        let mut bundle = disk("bundle", path)?;
        bundle.set_read_only(true);
        dev.add(bundle);
    }

    let mut vsock = VsockDevice::new(3, TsiFlags::empty())?;
    vsock.add_unix_port(2500, &a.dir.join("agent.sock"), true);
    vsock.add_unix_port(1080, &a.dir.join("proxy.sock"), false);
    vsock.add_unix_port(1081, &a.dir.join("cap.sock"), false);
    vsock.set_proxy_limit(256);
    vsock.set_send_queue_budget(32 << 20);
    dev.add(vsock);
    dev.add(RngDevice::new()?);
    // No ballooning: the guest reports the pages it freed, and the Mac has them back.
    let mut balloon = BalloonDevice::new()?;
    balloon.set_free_page_reporting_mode(FreePageReportingMode::Replace);
    dev.add(balloon);

    let payload = Payload::load_external(&a.kernel, KernelFormat::Raw, None, &a.cmdline)?;
    let mut b = VmmBuilder::new();
    b.vcpus(a.cpus)?.ram_mib(a.mem_mib)?.payload(payload).devices(dev).reset_exit_code(42);
    Ok(b.build()?)
}
