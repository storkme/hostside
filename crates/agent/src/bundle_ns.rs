//! `hostside-bundle`'s own view of the agent's directory. The boot covers `/work/.sb` with an
//! empty tmpfs (the agent's `init.rs`), so that a command that walks `/work` does not reach it;
//! the helper, which packs the overlay's upper from there or unpacks an import into it, is given
//! paths under that name. Before it opens anything it enters a mount namespace of its own and
//! takes the cover off there alone: the rest of the guest keeps it.

use std::path::Path;

/// The agent's directory, as the CLI names it to the helper.
pub const SB: &str = "/work/.sb";

/// Whether any of `paths` is `sb` or under it, by components.
pub fn names(paths: &[&Path], sb: &Path) -> bool {
    paths.iter().any(|p| p.starts_with(sb))
}

/// This process into a mount namespace of its own, every mount in it private (so nothing done
/// here reaches the guest's), and the cover over `sb` unmounted in it. A `sb` that is no mount
/// point (a guest that covers nothing) is left as it is. `unshare` takes a process of one
/// thread: call it first thing.
pub fn uncover(sb: &Path) -> Result<(), String> {
    use rustix::mount::{mount_change, unmount, MountPropagationFlags, UnmountFlags};
    // SAFETY: only `NEWNS` (with the `FS` it implies) is unshared, never `FILES`: no descriptor
    // table is split, and the caller is the process's one thread.
    unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNS) }
        .map_err(|e| format!("a mount namespace of its own: {}", std::io::Error::from(e)))?;
    mount_change("/", MountPropagationFlags::PRIVATE | MountPropagationFlags::REC)
        .map_err(|e| format!("making its mounts private: {}", std::io::Error::from(e)))?;
    match unmount(sb, UnmountFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::INVAL) => Ok(()),
        Err(e) => Err(format!("uncovering {}: {}", sb.display(), std::io::Error::from(e))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    #[test]
    fn a_path_under_the_agents_directory_is_named() {
        let sb = Path::new(SB);
        assert!(names(&[Path::new("/work/.sb/root/upper")], sb));
        assert!(names(&[Path::new("/work"), Path::new("/work/.sb/import")], sb));
        assert!(names(&[Path::new("/work//.sb")], sb));
        assert!(!names(&[Path::new("/work"), Path::new("/work/.sb-other"), Path::new("/run/bundle-x/s")], sb));
        assert!(!names(&[Path::new("/tmp/work/.sb/import")], sb), "a test's own tree is not the guest's");
    }

    /// As root in a mount namespace: a child that uncovers sees the real directory, its parent
    /// still sees the cover; on a directory with no cover the child sees it as it is.
    #[test]
    fn the_helper_uncovers_for_itself_alone() {
        const ENV_KEY: &str = "HOSTSIDE_BUNDLE_NS_IN_UNSHARE";
        if std::env::var_os(ENV_KEY).is_none() {
            if !Command::new("unshare").args(["-Urm", "true"]).status().is_ok_and(|s| s.success()) {
                eprintln!("unshare -Urm not permitted; skipping the helper's namespace test");
                return;
            }
            let out = Command::new("unshare")
                .args(["-Urm", "--"])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "bundle_ns::tests::the_helper_uncovers_for_itself_alone", "--nocapture"])
                .env(ENV_KEY, "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "unshare child failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            return;
        }
        let base = std::env::temp_dir().join(format!("hostside-bundle-ns-{}", std::process::id()));
        let (covered, bare) = (base.join("covered/.sb"), base.join("bare/.sb"));
        for d in [&covered, &bare] {
            std::fs::create_dir_all(d.join("root/upper")).unwrap();
            std::fs::write(d.join("root/upper/installed"), b"kept").unwrap();
        }
        rustix::mount::mount("none", &covered, "tmpfs", rustix::mount::MountFlags::empty(), Some(c"mode=0700")).unwrap();
        assert!(!covered.join("root").exists(), "the cover is on");

        // The child does what the helper does, then lists the directory.
        let child_sees = |sb: &Path| {
            let sb_owned = sb.to_path_buf();
            let mut cmd = Command::new("ls");
            cmd.arg(sb.join("root/upper"));
            // SAFETY: the closure runs in the forked child, one thread, before exec; it makes
            // system calls alone and allocates only the message of an error it returns.
            unsafe { cmd.pre_exec(move || uncover(&sb_owned).map_err(std::io::Error::other)) };
            let out = cmd.output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(child_sees(&covered), "installed\n", "the helper sees the real directory");
        assert!(!covered.join("root").exists(), "and the cover is still on for everyone else");
        assert_eq!(child_sees(&bare), "installed\n", "no cover: EINVAL, and the directory as it is");
        rustix::mount::unmount(&covered, rustix::mount::UnmountFlags::empty()).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }
}
