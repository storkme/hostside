//! The jail: the directory the jailer will chroot into, built by the runner
//! before the jailer runs (the jailer takes a chroot that already exists, as
//! the trials' `06b-jailer-fg.sh` did). Its layout is the jailer's own,
//! `<state_dir>/jail/<exec file's name>/<id>/root`, and what is in it is
//! docs/runner.md's *State, and the jail*: hard links of the kernel, the
//! image and the workspace disk, and `vm.json`. The console and the sockets
//! live outside it or are made by Firecracker (`v.sock`).

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use crate::config::Slot;
use crate::os;
use crate::vmconfig;

#[derive(Clone, Debug)]
pub struct Jail {
    /// `<state_dir>/jail/firecracker/<id>`
    pub dir: PathBuf,
    /// `…/root`: the chroot.
    pub root: PathBuf,
    /// `…/root/v.sock`: Firecracker's vsock Unix socket, made by Firecracker.
    pub vsock: PathBuf,
    /// `…/root/v.sock_1080`: the proxy's listening socket, bound by the runner.
    pub proxy_sock: PathBuf,
    /// `…/root/v.sock_1081`: the capability front's listening socket, bound by the runner when `cap_enabled`.
    pub cap_sock: PathBuf,
}

impl Jail {
    pub fn new(state_dir: &Path, id: &str) -> Jail {
        let dir = state_dir.join("jail").join("firecracker").join(id);
        let root = dir.join("root");
        Jail {
            vsock: root.join("v.sock"),
            proxy_sock: root.join(format!("v.sock_{}", vmconfig::PROXY_PORT)),
            cap_sock: root.join(format!("v.sock_{}", vmconfig::CAP_PORT)),
            dir,
            root,
        }
    }

    /// The console of a guest: `<state_dir>/vms/<id>/console.log`.
    pub fn console_path(state_dir: &Path, id: &str) -> PathBuf {
        state_dir.join("vms").join(id).join("console.log")
    }

    /// Builds the jail in docs/runner.md's order. The disk is `vms/<id>/work.ext4`, linked in
    /// and given to the slot's uid (a hard link is the same inode: it is taken back at the end).
    ///
    /// The jail is made **new**: `<id>`, its `root` and `root/dev` must not be there (the caller
    /// removes what an earlier session left, refusing while a process of it still runs), and
    /// every directory is made and entered without following a symlink (`mkdirat`, then
    /// `openat` with `O_NOFOLLOW | O_DIRECTORY`); every entry is made through its directory's
    /// descriptor, `O_EXCL` or `EEXIST`. A jail a guest once owned is never built into.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        &self,
        kernel: &Path,
        image: &Path,
        disk: &Path,
        bundle: Option<&Path>,
        slot: Slot,
        vcpus: u32,
        mem_mib: u32,
        opts: &vmconfig::BootOpts,
    ) -> io::Result<()> {
        let base = self.dir.parent().expect("a jail's directory has a parent");
        let id = self.dir.file_name().and_then(|n| n.to_str()).expect("a jail's directory is named by its id");
        // `<state_dir>/jail/firecracker`: root's, made at the start; trusted down to here.
        fs::DirBuilder::new().recursive(true).mode(0o700).create(base)?;
        let base = os::Dir::open(base)?;
        let dir = base.make_dir(id, 0o700).map_err(|e| io::Error::new(e.kind(), format!("the jail's directory: {e}")))?;
        let root = dir.make_dir("root", 0o700)?;
        // `/dev` is root's 0755: the guest walks it to its nodes and writes nothing there.
        root.make_dir("dev", 0o755)?;
        root.hard_link(kernel, "vmlinux").map_err(|e| io::Error::new(e.kind(), format!("the kernel at {}: {e}", kernel.display())))?;
        root.set_entry("vmlinux", 0o444, None)?;
        root.hard_link(image, "rootfs.ext4").map_err(|e| io::Error::new(e.kind(), format!("the image at {}: {e}", image.display())))?;
        root.set_entry("rootfs.ext4", 0o444, None)?;
        if let Some(bundle_path) = bundle {
            root.hard_link(bundle_path, "bundle.img").map_err(|e| io::Error::new(e.kind(), format!("the bundle at {}: {e}", bundle_path.display())))?;
        }
        root.hard_link(disk, "work.ext4").map_err(|e| io::Error::new(e.kind(), format!("the disk at {}: {e}", disk.display())))?;
        root.set_entry("work.ext4", 0o600, Some((slot.vm_uid, slot.vm_uid)))?;
        let text = vmconfig::to_json(&vmconfig::vm_config_with(slot, vcpus, mem_mib, opts));
        root.write_new("vm.json", 0o644, text.as_bytes())?;
        // The jail's root is the slot's uid's once everything is in place (the jailer chmods it
        // again after its pivot).
        root.chmod(0o700)?;
        root.give_to(slot.vm_uid, slot.vm_uid)?;
        Ok(())
    }

    /// Removes the jail, whatever is in it (the console, the sockets, the links: the links go,
    /// the files stay). Nothing in it is followed: `remove_dir_all` unlinks a symlink it meets
    /// (std's walks by descriptors, `O_NOFOLLOW`), and a jail's directory that is itself a
    /// symlink is unlinked as one.
    pub fn remove(&self) -> io::Result<()> {
        match fs::symlink_metadata(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(m) if m.is_dir() => fs::remove_dir_all(&self.dir),
            Ok(_) => fs::remove_file(&self.dir),
        }
    }

    /// Whether anything of a jail is there (a directory, or whatever else holds its name).
    pub fn exists(&self) -> bool {
        fs::symlink_metadata(&self.dir).is_ok()
    }

    /// The disk's owner and mode while the guest is stopped: root's, 0600.
    pub fn park_disk(disk: &Path) -> io::Result<()> {
        if os::is_root() {
            os::chown(disk, 0, 0)?;
        }
        os::chmod(disk, 0o600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout() {
        let j = Jail::new(Path::new("/var/lib/hostside-runner"), "v-12");
        assert_eq!(j.dir, Path::new("/var/lib/hostside-runner/jail/firecracker/v-12"));
        assert_eq!(j.root, Path::new("/var/lib/hostside-runner/jail/firecracker/v-12/root"));
        assert_eq!(j.vsock, Path::new("/var/lib/hostside-runner/jail/firecracker/v-12/root/v.sock"));
        assert_eq!(j.proxy_sock, Path::new("/var/lib/hostside-runner/jail/firecracker/v-12/root/v.sock_1080"));
        assert_eq!(j.cap_sock, Path::new("/var/lib/hostside-runner/jail/firecracker/v-12/root/v.sock_1081"));
        assert_eq!(Jail::console_path(Path::new("/var/lib/hostside-runner"), "v-12"), Path::new("/var/lib/hostside-runner/vms/v-12/console.log"));
    }

    #[test]
    fn build_links_and_modes() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let vms = state.join("vms/v-1");
        std::fs::create_dir_all(&vms).unwrap();
        let images = state.join("images");
        std::fs::create_dir_all(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();
        std::fs::write(images.join("base.ext4"), b"i").unwrap();
        let disk = vms.join("work.ext4");
        std::fs::File::create(&disk).unwrap().set_len(1 << 20).unwrap();
        let jail = Jail::new(&state, "v-1");
        let slot = Slot { n: 0, vm_uid: 0, proxy_uid: 0, cap_uid: None, cid: 3 }; // uid 0: chown is a no-op for root and for the test
        jail.build(&images.join("vmlinux"), &images.join("base.ext4"), &disk, None, slot, 1, 1024, &vmconfig::BootOpts::default()).unwrap();
        use std::os::unix::fs::MetadataExt;
        let m = |p: &Path| std::fs::metadata(p).unwrap();
        assert_eq!(m(&state.join("jail")).mode() & 0o777, 0o700);
        assert_eq!(m(&state.join("jail/firecracker")).mode() & 0o777, 0o700);
        assert_eq!(jail.root.join("vmlinux").metadata().unwrap().ino(), images.join("vmlinux").metadata().unwrap().ino());
        assert_eq!(m(&jail.root.join("vmlinux")).mode() & 0o777, 0o444);
        assert_eq!(m(&jail.root.join("rootfs.ext4")).mode() & 0o777, 0o444);
        assert!(!jail.root.join("bundle.img").exists());
        assert_eq!(m(&jail.root.join("work.ext4")).ino(), m(&disk).ino(), "a hard link is the same inode");
        assert_eq!(m(&jail.root.join("work.ext4")).mode() & 0o777, 0o600);
        assert_eq!(m(&jail.root.join("vm.json")).mode() & 0o777, 0o644);
        let vm: serde_json::Value = serde_json::from_slice(&std::fs::read(jail.root.join("vm.json")).unwrap()).unwrap();
        assert_eq!(vm["vsock"]["guest_cid"], 3);
        assert_eq!(m(&jail.root).mode() & 0o777, 0o700);
        assert_eq!(m(&jail.root.join("dev")).mode() & 0o777, 0o755);
        assert_eq!(m(&jail.dir).mode() & 0o777, 0o700);
        // A second build over a jail that is there is refused: a jail is only ever made new.
        assert_eq!(jail.build(&images.join("vmlinux"), &images.join("base.ext4"), &disk, None, slot, 1, 1024, &vmconfig::BootOpts::default()).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        jail.remove().unwrap();
        assert!(!jail.dir.exists());
        assert!(images.join("vmlinux").exists() && disk.exists(), "the files stay");
    }

    #[test]
    fn build_with_bundle_and_boot_opts() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let vms = state.join("vms/v-2");
        std::fs::create_dir_all(&vms).unwrap();
        let images = state.join("images");
        std::fs::create_dir_all(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();
        std::fs::write(images.join("base.ext4"), b"i").unwrap();
        let bundle = images.join("bot.ext4");
        std::fs::write(&bundle, b"b").unwrap();
        let mut perms = std::fs::metadata(&bundle).unwrap().permissions();
        perms.set_mode(0o640);
        std::fs::set_permissions(&bundle, perms).unwrap();
        let disk = vms.join("work.ext4");
        std::fs::File::create(&disk).unwrap().set_len(1 << 20).unwrap();
        let jail = Jail::new(&state, "v-2");
        let slot = Slot { n: 0, vm_uid: 0, proxy_uid: 0, cap_uid: Some(0), cid: 3 };
        let opts = vmconfig::BootOpts {
            new_workspace: false,
            daemon_entrypoint: Some("/opt/bundle/bot-daemon".into()),
            bundle: true,
            cap_enabled: true,
            shared_root: false,
            cache_keep_mib: None,
        };
        jail.build(&images.join("vmlinux"), &images.join("base.ext4"), &disk, Some(&bundle), slot, 1, 1024, &opts).unwrap();
        let m = |p: &Path| std::fs::metadata(p).unwrap();
        assert_eq!(m(&jail.root.join("bundle.img")).ino(), m(&bundle).ino());
        assert_eq!(m(&bundle).mode() & 0o777, 0o640, "jail build must not chmod the host bundle inode");
        let vm: serde_json::Value = serde_json::from_slice(&std::fs::read(jail.root.join("vm.json")).unwrap()).unwrap();
        assert_eq!(vm["drives"].as_array().unwrap().len(), 3);
        assert_eq!(vm["drives"][2]["drive_id"], "bundle");
        let args = vm["boot-source"]["boot_args"].as_str().unwrap();
        assert!(!args.contains("sb.untrusted_sudo"), "{args}");
        assert!(args.contains("hostside.bundle=/dev/vdc"), "{args}");
        assert!(args.contains("hostside.daemon=/opt/bundle/bot-daemon"), "{args}");
        jail.remove().unwrap();
        assert!(bundle.exists(), "bundle source stays after jail removal");
    }

    #[test]
    fn a_shared_root_links_the_file_it_is_given_and_writes_a_pmem_root() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(state.join("vms/v-3")).unwrap();
        let images = state.join("images");
        std::fs::create_dir_all(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();
        std::fs::write(images.join("base.ext4"), b"i").unwrap();
        // The client's copy: another file than the configured image.
        let copy = state.join("shared-images/k/base.ext4");
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        std::fs::write(&copy, b"i").unwrap();
        let disk = state.join("vms/v-3/work.ext4");
        std::fs::write(&disk, b"").unwrap();
        let jail = Jail::new(&state, "v-3");
        let slot = Slot { n: 0, vm_uid: 0, proxy_uid: 0, cap_uid: None, cid: 3 };
        let opts = vmconfig::BootOpts { shared_root: true, ..vmconfig::BootOpts::default() };
        jail.build(&images.join("vmlinux"), &copy, &disk, None, slot, 1, 512, &opts).unwrap();
        let linked = std::fs::metadata(jail.root.join("rootfs.ext4")).unwrap();
        assert_eq!(linked.ino(), std::fs::metadata(&copy).unwrap().ino());
        assert_ne!(linked.ino(), std::fs::metadata(images.join("base.ext4")).unwrap().ino());
        assert_eq!(linked.mode() & 0o777, 0o444);
        let vm: serde_json::Value = serde_json::from_slice(&std::fs::read(jail.root.join("vm.json")).unwrap()).unwrap();
        assert_eq!(vm["pmem"][0]["path_on_host"], "/rootfs.ext4");
        assert_eq!(vm["pmem"][0]["root_device"], true);
        assert_eq!(vm["pmem"][0]["read_only"], true);
        assert_eq!(vm["drives"][0]["drive_id"], "work");
        assert!(vm["boot-source"]["boot_args"].as_str().unwrap().contains("rootflags=dax"));
        jail.remove().unwrap();
        assert!(copy.exists());
    }

    #[test]
    fn a_planted_symlink_is_never_followed() {
        // What a stale jail could hold: `root/dev` a symlink to a directory the jailer would then
        // mknod into. The build makes every directory new and enters none through a
        // symlink: removed first (as the launcher does), the planted link goes with it unfollowed.
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir_all(state.join("vms/v-1")).unwrap();
        let images = state.join("images");
        std::fs::create_dir_all(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();
        std::fs::write(images.join("base.ext4"), b"i").unwrap();
        let disk = state.join("vms/v-1/work.ext4");
        std::fs::write(&disk, b"").unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let jail = Jail::new(&state, "v-1");
        let slot = Slot { n: 0, vm_uid: 0, proxy_uid: 0, cap_uid: None, cid: 3 };
        // The jail's directory itself a symlink: refused, nothing made through it.
        std::fs::create_dir_all(jail.dir.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &jail.dir).unwrap();
        assert!(jail.build(&images.join("vmlinux"), &images.join("base.ext4"), &disk, None, slot, 1, 1024, &vmconfig::BootOpts::default()).is_err());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0, "nothing was made through the link");
        std::fs::remove_file(&jail.dir).unwrap();
        // `root/dev` a symlink in a jail that was left: the removal takes the link, not its target.
        std::fs::create_dir_all(&jail.root).unwrap();
        std::os::unix::fs::symlink(&elsewhere, jail.root.join("dev")).unwrap();
        std::fs::write(elsewhere.join("kept"), b"x").unwrap();
        jail.remove().unwrap();
        assert!(elsewhere.join("kept").exists(), "the link's target is untouched");
        jail.build(&images.join("vmlinux"), &images.join("base.ext4"), &disk, None, slot, 1, 1024, &vmconfig::BootOpts::default()).unwrap();
        assert!(std::fs::symlink_metadata(jail.root.join("dev")).unwrap().is_dir());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 1, "nothing was made in the link's target");
    }
}
