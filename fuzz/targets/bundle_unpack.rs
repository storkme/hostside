//! An imported bundle unpacked (crates/agent, bundle_unpack.rs) into a directory with
//! neighbours: whatever the bundle says, nothing outside the directory is made, changed or
//! removed, and the mark that says "whole" is there exactly when the unpack said so.
#![no_main]

use std::os::fd::OwnedFd;

use hostside_agent::bundle_unpack::unpack;
use hostside_fuzz::{me, picture, scratch, tarball, wipe, Src};
use libfuzzer_sys::fuzz_target;

const MAX: u64 = 1 << 21;

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let how = s.u8();
    let bytes = if how == 0xff { s.0.to_vec() } else { tarball::gzip(&tarball::bundle(&mut s, me()).tar) };

    let base = scratch("unpack");
    let into = base.join("in/to");
    std::fs::create_dir_all(&into).unwrap();
    std::fs::create_dir(base.join("outside")).unwrap();
    std::fs::write(base.join("outside/file"), b"untouched").unwrap();
    std::fs::write(base.join("in/a"), b"untouched").unwrap();
    let before = (picture(&base.join("outside")), std::fs::read(base.join("in/a")).unwrap());

    let fd = OwnedFd::from(std::fs::File::open(&into).unwrap());
    let said = unpack(&fd, &bytes[..], Some(MAX));

    assert_eq!((picture(&base.join("outside")), std::fs::read(base.join("in/a")).unwrap()), before, "written outside");
    let names = |p: &str| {
        let mut v: Vec<_> = std::fs::read_dir(base.join(p)).unwrap().map(|e| e.unwrap().file_name()).collect();
        v.sort();
        v
    };
    assert_eq!(names(""), ["in", "outside"]);
    assert_eq!(names("in"), ["a", "to"]);
    // The directory may have been given no mode for its owner; the mark is asked for by name.
    let marked = rustix::fs::statat(&fd, ".applied", rustix::fs::AtFlags::SYMLINK_NOFOLLOW).is_ok();
    assert_eq!(marked, said.is_ok(), "the mark, and what was said: {said:?}");
    if let Ok(stats) = said {
        assert!(names("in/to").iter().all(|n| n == "root" || n == "work" || n == ".applied"));
        assert!(stats.entries <= 200);
    }
    drop(fd);
    wipe(&base);
});
