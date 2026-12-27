//! `vm.json`, the Firecracker configuration the runner writes into each jail
//! (`/vm.json`, read by Firecracker after the jailer dropped it to the
//! guest's uid). No logger and no metrics file: Firecracker's warnings go to
//! its stderr, which is the console.

use serde::Serialize;

use crate::config::Slot;

/// The agent's vsock port (`hostside.port`), the proxy's (`hostside.proxy`), and the capability front's (`hostside.cap`).
pub const AGENT_PORT: u16 = 2500;
pub const PROXY_PORT: u16 = 1080;
pub const CAP_PORT: u16 = 1081;

#[derive(Serialize, Debug)]
pub struct VmConfig {
    #[serde(rename = "boot-source")]
    pub boot_source: BootSource,
    pub drives: Vec<Drive>,
    /// The root as a virtio-pmem device (`share_base_image`): absent from the file when empty,
    /// so a guest without it gets the vm.json it always had.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pmem: Vec<Pmem>,
    #[serde(rename = "machine-config")]
    pub machine_config: MachineConfig,
    pub vsock: Vsock,
    /// The balloon device, for free page reporting alone (`guest_cache_keep_mib`): absent from
    /// the file when None, so a guest without the setting gets the vm.json it always had.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub balloon: Option<Balloon>,
}

#[derive(Serialize, Debug)]
pub struct BootSource {
    pub kernel_image_path: String,
    pub boot_args: String,
}

#[derive(Serialize, Debug)]
pub struct Drive {
    pub drive_id: &'static str,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
}

/// Firecracker's `pmem` entry. `read_only` makes its mapping of the file read-only.
#[derive(Serialize, Debug)]
pub struct Pmem {
    pub id: &'static str,
    pub path_on_host: String,
    pub root_device: bool,
    pub read_only: bool,
}

/// Firecracker's `balloon` entry, used for one thing: the guest's kernel tells Firecracker
/// which pages it freed (free page reporting), and Firecracker drops them from its memory.
/// Nothing else of the balloon is on.
/// - `amount_mib` 0: never inflated. The runner opens no API socket, so nobody can inflate it
///   later either.
/// - `deflate_on_oom` false: there is never anything to deflate. False also keeps the guest's
///   driver from hooking the guest's out-of-memory path for it.
/// - `stats_polling_interval_s` 0: no statistics. A past Firecracker fix was for a guest that
///   stalled the VMM through them.
/// - No free page hinting: Firecracker marks it a preview.
#[derive(Serialize, Debug)]
pub struct Balloon {
    pub amount_mib: u32,
    pub deflate_on_oom: bool,
    pub stats_polling_interval_s: u32,
    pub free_page_reporting: bool,
}

impl Balloon {
    pub const REPORTING_ONLY: Balloon = Balloon { amount_mib: 0, deflate_on_oom: false, stats_polling_interval_s: 0, free_page_reporting: true };
}

#[derive(Serialize, Debug)]
pub struct MachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub smt: bool,
}

#[derive(Serialize, Debug)]
pub struct Vsock {
    pub guest_cid: u32,
    pub uds_path: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootOpts {
    pub daemon_entrypoint: Option<String>,
    pub bundle: bool,
    pub cap_enabled: bool,
    pub new_workspace: bool,
    /// The root is the jail's `/rootfs.ext4` as a read-only virtio-pmem device, mounted with
    /// DAX (`share_base_image`), in place of the virtio-blk `rootfs` drive. The other drives
    /// move up a letter: the workspace is `/dev/vda`, the bundle `/dev/vdb`.
    pub shared_root: bool,
    /// `guest_cache_keep_mib`: the balloon device with free page reporting, reported in 4 KiB
    /// blocks, and the agent told to keep the guest's file cache near this many MiB.
    /// None: no balloon, and the command line as it always was.
    pub cache_keep_mib: Option<u32>,
}

/// Validates a guest daemon entrypoint path: absolute, `<= 256` bytes,
/// printable non-whitespace ASCII, no `..` component, and no double quote:
/// the path is a value on the kernel's command line, where a `"` opens a
/// quoted value that would take the arguments after it (`hostside.cap=…`, and what
/// Firecracker appends) into the path.
pub fn valid_daemon_entrypoint(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && path.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'"')
        && !path.split('/').any(|s| s == "..")
}

/// The kernel's command line, as docs/engine.md gives it.
pub fn boot_args() -> String {
    boot_args_with(&BootOpts::default())
}

pub fn boot_args_with(opts: &BootOpts) -> String {
    // The three `i8042.*` words are those of Firecracker's own default command line. Measured on a nested machine,
    // a boot without them spends 0.4 to 0.5 s between finding the controller's keyboard port and registering the
    // keyboard, and `i8042.dumbkbd` alone (the kernel only reads from the keyboard) takes that away; `noaux` and
    // `nomux` skip a mouse port and a multiplexer that Firecracker's controller does not have.
    // `reboot=k` does not depend on them: the reset is a write to the controller's port.
    //
    // `loglevel=5`: the kernel writes only its warnings and worse to the console. Every byte written there leaves
    // the VM (the serial port is emulated), and the boot's information lines, some 290 of them, were about half a
    // second of a boot on a nested machine. They are in the guest's own `dmesg` while it runs. `quiet` (errors and
    // worse) measured 0.02 s faster and would hide the kernel's warnings as well.
    //
    // With a shared root there is no `root=` word of the runner's: Firecracker adds its own for
    // a pmem root device (`root=/dev/pmem0`), and `rootflags=dax` has the kernel map the
    // image's pages instead of copying them into the guest's memory. The workspace and the
    // bundle are then the first and second virtio-blk drives.
    let (root, work, bundle) = if opts.shared_root { ("rootflags=dax", "/dev/vda", "/dev/vdb") } else { ("root=/dev/vda", "/dev/vdb", "/dev/vdc") };
    let mut parts: Vec<String> = format!(
        "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd \
         ro {root} init=/usr/local/bin/hostside-agent \
         hostside.work={work} hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2"
    )
    .split_whitespace()
    .map(str::to_string)
    .collect();
    if opts.new_workspace {
        parts.push("hostside.new_workspace".to_string());
    }
    if opts.bundle {
        parts.push(format!("hostside.bundle={bundle}"));
    }
    if let Some(path) = &opts.daemon_entrypoint {
        assert!(valid_daemon_entrypoint(path), "invalid daemon_entrypoint: {path:?}");
        parts.push(format!("hostside.daemon={path}"));
    }
    if opts.cap_enabled {
        parts.push(format!("hostside.cap={CAP_PORT}"));
    }
    if let Some(mib) = opts.cache_keep_mib {
        // The kernel reports free memory in blocks of 2 MiB by default, and memory free in
        // smaller pieces is never reported. Order 0 is 4 KiB: the spike of 2026-12-26 measured
        // 310 MiB held after a build against about 1 GiB with the default.
        parts.push("page_reporting.page_reporting_order=0".to_string());
        parts.push(format!("hostside.cache_keep_mib={mib}"));
    }
    parts.join(" ")
}

pub fn vm_config(slot: Slot, vcpus: u32, mem_mib: u32) -> VmConfig {
    vm_config_with(slot, vcpus, mem_mib, &BootOpts::default())
}

pub fn vm_config_with(slot: Slot, vcpus: u32, mem_mib: u32, opts: &BootOpts) -> VmConfig {
    let mut drives = Vec::new();
    let mut pmem = Vec::new();
    if opts.shared_root {
        pmem.push(Pmem { id: "rootfs", path_on_host: "/rootfs.ext4".into(), root_device: true, read_only: true });
    } else {
        drives.push(Drive { drive_id: "rootfs", path_on_host: "/rootfs.ext4".into(), is_root_device: true, is_read_only: true });
    }
    drives.push(Drive { drive_id: "work", path_on_host: "/work.ext4".into(), is_root_device: false, is_read_only: false });
    if opts.bundle {
        drives.push(Drive {
            drive_id: "bundle",
            path_on_host: "/bundle.img".into(),
            is_root_device: false,
            is_read_only: true,
        });
    }
    VmConfig {
        boot_source: BootSource { kernel_image_path: "/vmlinux".into(), boot_args: boot_args_with(opts) },
        drives,
        pmem,
        machine_config: MachineConfig { vcpu_count: vcpus, mem_size_mib: mem_mib, smt: false },
        vsock: Vsock { guest_cid: slot.cid, uds_path: "/v.sock".into() },
        // The balloon is no block device: it takes no `/dev/vd*` letter, and no pmem number.
        balloon: opts.cache_keep_mib.map(|_| Balloon::REPORTING_ONLY),
    }
}

pub fn to_json(vm: &VmConfig) -> String {
    serde_json::to_string(vm).expect("vm.json serializes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_workspace_word_is_bare_and_opt_in() {
        assert!(!boot_args().contains("hostside.new_workspace"));
        let args = boot_args_with(&BootOpts { new_workspace: true, ..BootOpts::default() });
        assert!(args.split_whitespace().any(|w| w == "hostside.new_workspace"));
    }

    #[test]
    fn the_shape_of_vm_json() {
        let slot = Slot { n: 1, vm_uid: 900001, proxy_uid: 910001, cap_uid: None, cid: 4 };
        let text = to_json(&vm_config(slot, 1, 1024));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["boot-source"]["kernel_image_path"], "/vmlinux");
        assert!(v["boot-source"]["boot_args"].as_str().unwrap().contains("hostside.cid=2"));
        assert_eq!(v["drives"][0]["path_on_host"], "/rootfs.ext4");
        assert_eq!(v["drives"][1]["is_read_only"], false);
        assert_eq!(v["drives"].as_array().unwrap().len(), 2);
        assert_eq!(v["machine-config"]["mem_size_mib"], 1024);
        assert_eq!(v["vsock"]["guest_cid"], 4);
        assert_eq!(v["vsock"]["uds_path"], "/v.sock");
        assert!(v.get("logger").is_none());
        assert_eq!(
            boot_args(),
            "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/hostside-agent hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2"
        );
    }

    /// A guest booted without a shared image gets this vm.json, byte for byte: the one the
    /// runner wrote before `share_base_image` was there.
    #[test]
    fn vm_json_without_a_shared_image_is_pinned() {
        let slot = Slot { n: 1, vm_uid: 900001, proxy_uid: 910001, cap_uid: None, cid: 4 };
        assert_eq!(
            to_json(&vm_config(slot, 2, 512)),
            r#"{"boot-source":{"kernel_image_path":"/vmlinux","boot_args":"console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/hostside-agent hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2"},"drives":[{"drive_id":"rootfs","path_on_host":"/rootfs.ext4","is_root_device":true,"is_read_only":true},{"drive_id":"work","path_on_host":"/work.ext4","is_root_device":false,"is_read_only":false}],"machine-config":{"vcpu_count":2,"mem_size_mib":512,"smt":false},"vsock":{"guest_cid":4,"uds_path":"/v.sock"}}"#
        );
        let opts = BootOpts { new_workspace: true, daemon_entrypoint: Some("/opt/bundle/d".into()), bundle: true, cap_enabled: true, ..BootOpts::default() };
        assert_eq!(
            to_json(&vm_config_with(slot, 1, 1024, &opts)),
            r#"{"boot-source":{"kernel_image_path":"/vmlinux","boot_args":"console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/hostside-agent hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 hostside.new_workspace hostside.bundle=/dev/vdc hostside.daemon=/opt/bundle/d hostside.cap=1081"},"drives":[{"drive_id":"rootfs","path_on_host":"/rootfs.ext4","is_root_device":true,"is_read_only":true},{"drive_id":"work","path_on_host":"/work.ext4","is_root_device":false,"is_read_only":false},{"drive_id":"bundle","path_on_host":"/bundle.img","is_root_device":false,"is_read_only":true}],"machine-config":{"vcpu_count":1,"mem_size_mib":1024,"smt":false},"vsock":{"guest_cid":4,"uds_path":"/v.sock"}}"#
        );
    }

    #[test]
    fn boot_opts_extend_boot_args_and_drives() {
        let slot = Slot { n: 2, vm_uid: 900002, proxy_uid: 910002, cap_uid: Some(920002), cid: 5 };
        let opts = BootOpts {
            new_workspace: false,
            daemon_entrypoint: Some("/opt/bundle/bot-daemon".into()),
            bundle: true,
            cap_enabled: true,
            shared_root: false,
            cache_keep_mib: None,
        };
        let args = boot_args_with(&opts);
        assert_eq!(
            args,
            "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/hostside-agent hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 hostside.bundle=/dev/vdc hostside.daemon=/opt/bundle/bot-daemon hostside.cap=1081"
        );
        let vm = vm_config_with(slot, 1, 1024, &opts);
        let v: serde_json::Value = serde_json::from_str(&to_json(&vm)).unwrap();
        assert_eq!(v["drives"].as_array().unwrap().len(), 3);
        assert_eq!(v["drives"][2]["drive_id"], "bundle");
        assert_eq!(v["drives"][2]["path_on_host"], "/bundle.img");
        assert_eq!(v["drives"][2]["is_root_device"], false);
        assert_eq!(v["drives"][2]["is_read_only"], true);

        assert!(valid_daemon_entrypoint("/opt/bundle/bot-daemon"));
        assert!(!valid_daemon_entrypoint("opt/bundle/bot-daemon"));
        assert!(!valid_daemon_entrypoint("/opt/bundle/bot daemon"));
        assert!(!valid_daemon_entrypoint("/opt/../bot"));
        assert!(!valid_daemon_entrypoint("/opt/bundle/bot\"daemon"), "a quote would take the next arguments into the value");
        assert!(!boot_args_with(&BootOpts { daemon_entrypoint: Some("/opt/bundle/bot-daemon".into()), bundle: true, cap_enabled: true, new_workspace: false, shared_root: false, cache_keep_mib: None }).contains('"'));
        assert!(!valid_daemon_entrypoint(&format!("/{}", "a".repeat(256))));
    }

    #[test]
    fn a_shared_root_is_a_read_only_pmem_device_and_the_drives_move_up() {
        let slot = Slot { n: 1, vm_uid: 900001, proxy_uid: 910001, cap_uid: None, cid: 4 };
        let opts = BootOpts { shared_root: true, ..BootOpts::default() };
        assert_eq!(
            to_json(&vm_config_with(slot, 2, 512, &opts)),
            r#"{"boot-source":{"kernel_image_path":"/vmlinux","boot_args":"console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro rootflags=dax init=/usr/local/bin/hostside-agent hostside.work=/dev/vda hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2"},"drives":[{"drive_id":"work","path_on_host":"/work.ext4","is_root_device":false,"is_read_only":false}],"pmem":[{"id":"rootfs","path_on_host":"/rootfs.ext4","root_device":true,"read_only":true}],"machine-config":{"vcpu_count":2,"mem_size_mib":512,"smt":false},"vsock":{"guest_cid":4,"uds_path":"/v.sock"}}"#
        );
        // With a bundle it is the second drive, and its name says so.
        let opts = BootOpts { shared_root: true, bundle: true, cap_enabled: true, ..BootOpts::default() };
        let args = boot_args_with(&opts);
        assert!(args.ends_with("hostside.work=/dev/vda hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 hostside.bundle=/dev/vdb hostside.cap=1081"), "{args}");
        assert_eq!(args.split_whitespace().filter(|w| w.starts_with("root=")).count(), 0, "Firecracker writes the root's word: {args}");
        let v: serde_json::Value = serde_json::from_str(&to_json(&vm_config_with(slot, 1, 1024, &opts))).unwrap();
        let drives = v["drives"].as_array().unwrap();
        assert_eq!(drives.iter().map(|d| d["drive_id"].as_str().unwrap()).collect::<Vec<_>>(), ["work", "bundle"]);
        assert!(drives.iter().all(|d| d["is_root_device"] == false));
        assert_eq!(v["pmem"].as_array().unwrap().len(), 1);
    }

    /// `guest_cache_keep_mib`: the balloon with free page reporting alone, the 4 KiB order and
    /// the agent's word, after every other word. Pinned byte for byte.
    #[test]
    fn a_cache_keep_adds_the_balloon_and_two_words() {
        let slot = Slot { n: 1, vm_uid: 900001, proxy_uid: 910001, cap_uid: None, cid: 4 };
        let opts = BootOpts { cache_keep_mib: Some(1536), ..BootOpts::default() };
        assert_eq!(
            to_json(&vm_config_with(slot, 2, 4096, &opts)),
            r#"{"boot-source":{"kernel_image_path":"/vmlinux","boot_args":"console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/hostside-agent hostside.work=/dev/vdb hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 page_reporting.page_reporting_order=0 hostside.cache_keep_mib=1536"},"drives":[{"drive_id":"rootfs","path_on_host":"/rootfs.ext4","is_root_device":true,"is_read_only":true},{"drive_id":"work","path_on_host":"/work.ext4","is_root_device":false,"is_read_only":false}],"machine-config":{"vcpu_count":2,"mem_size_mib":4096,"smt":false},"vsock":{"guest_cid":4,"uds_path":"/v.sock"},"balloon":{"amount_mib":0,"deflate_on_oom":false,"stats_polling_interval_s":0,"free_page_reporting":true}}"#
        );
    }

    /// Both settings: the root is still the pmem device, the workspace and the bundle still
    /// `/dev/vda` and `/dev/vdb`. The balloon takes no drive letter.
    #[test]
    fn a_cache_keep_with_a_shared_root_moves_no_drive() {
        let slot = Slot { n: 1, vm_uid: 900001, proxy_uid: 910001, cap_uid: None, cid: 4 };
        let opts = BootOpts { shared_root: true, bundle: true, cap_enabled: true, cache_keep_mib: Some(64), ..BootOpts::default() };
        assert_eq!(
            to_json(&vm_config_with(slot, 1, 1024, &opts)),
            r#"{"boot-source":{"kernel_image_path":"/vmlinux","boot_args":"console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro rootflags=dax init=/usr/local/bin/hostside-agent hostside.work=/dev/vda hostside.port=2500 hostside.proxy=1080 hostside.bridge=127.0.0.1:1080 hostside.cid=2 hostside.bundle=/dev/vdb hostside.cap=1081 page_reporting.page_reporting_order=0 hostside.cache_keep_mib=64"},"drives":[{"drive_id":"work","path_on_host":"/work.ext4","is_root_device":false,"is_read_only":false},{"drive_id":"bundle","path_on_host":"/bundle.img","is_root_device":false,"is_read_only":true}],"pmem":[{"id":"rootfs","path_on_host":"/rootfs.ext4","root_device":true,"read_only":true}],"machine-config":{"vcpu_count":1,"mem_size_mib":1024,"smt":false},"vsock":{"guest_cid":4,"uds_path":"/v.sock"},"balloon":{"amount_mib":0,"deflate_on_oom":false,"stats_polling_interval_s":0,"free_page_reporting":true}}"#
        );
    }

    /// Without the setting there is no balloon and neither word, whatever else is on.
    #[test]
    fn no_cache_keep_no_balloon() {
        let slot = Slot { n: 1, vm_uid: 900001, proxy_uid: 910001, cap_uid: None, cid: 4 };
        for shared_root in [false, true] {
            let opts = BootOpts { shared_root, bundle: true, cap_enabled: true, new_workspace: true, ..BootOpts::default() };
            let text = to_json(&vm_config_with(slot, 1, 1024, &opts));
            assert!(!text.contains("balloon"), "{text}");
            assert!(!text.contains("page_reporting"), "{text}");
            assert!(!text.contains("cache_keep"), "{text}");
        }
    }
}
