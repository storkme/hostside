//! `vm.json`, the Firecracker configuration the runner writes into each jail
//! (`/vm.json`, read by Firecracker after the jailer dropped it to the
//! guest's uid). No logger and no metrics file: Firecracker's warnings go to
//! its stderr, which is the console.

use serde::Serialize;

use crate::config::Slot;

/// The agent's vsock port (`sb.port`), the proxy's (`sb.proxy`), and the capability front's (`sb.cap`).
pub const AGENT_PORT: u16 = 2500;
pub const PROXY_PORT: u16 = 1080;
pub const CAP_PORT: u16 = 1081;

#[derive(Serialize, Debug)]
pub struct VmConfig {
    #[serde(rename = "boot-source")]
    pub boot_source: BootSource,
    pub drives: Vec<Drive>,
    #[serde(rename = "machine-config")]
    pub machine_config: MachineConfig,
    pub vsock: Vsock,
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
}

/// Validates a guest daemon entrypoint path: absolute, `<= 256` bytes,
/// printable non-whitespace ASCII, no `..` component, and no double quote:
/// the path is a value on the kernel's command line, where a `"` opens a
/// quoted value that would take the arguments after it (`sb.cap=…`, and what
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
    // compat(HS-36): the init path and the `sb.*` keys are the old names; an image of the last release knows only these,
    // and the agent of this one reads both (`hostside-agent` is in the image, `sb-agent` a link to it). Switch to
    // `init=/usr/local/bin/hostside-agent` and `hostside.*` when compat goes.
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
    let mut parts: Vec<String> = "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd \
         ro root=/dev/vda init=/usr/local/bin/sb-agent \
         sb.work=/dev/vdb sb.port=2500 sb.proxy=1080 sb.bridge=127.0.0.1:1080 sb.cid=2"
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if opts.new_workspace {
        parts.push("sb.new_workspace".to_string());
    }
    if opts.bundle {
        parts.push("sb.bundle=/dev/vdc".to_string());
    }
    if let Some(path) = &opts.daemon_entrypoint {
        assert!(valid_daemon_entrypoint(path), "invalid daemon_entrypoint: {path:?}");
        parts.push(format!("sb.daemon={path}"));
    }
    if opts.cap_enabled {
        parts.push(format!("sb.cap={CAP_PORT}"));
    }
    parts.join(" ")
}

pub fn vm_config(slot: Slot, vcpus: u32, mem_mib: u32) -> VmConfig {
    vm_config_with(slot, vcpus, mem_mib, &BootOpts::default())
}

pub fn vm_config_with(slot: Slot, vcpus: u32, mem_mib: u32, opts: &BootOpts) -> VmConfig {
    let mut drives = vec![
        Drive { drive_id: "rootfs", path_on_host: "/rootfs.ext4".into(), is_root_device: true, is_read_only: true },
        Drive { drive_id: "work", path_on_host: "/work.ext4".into(), is_root_device: false, is_read_only: false },
    ];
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
        machine_config: MachineConfig { vcpu_count: vcpus, mem_size_mib: mem_mib, smt: false },
        vsock: Vsock { guest_cid: slot.cid, uds_path: "/v.sock".into() },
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
        assert!(!boot_args().contains("sb.new_workspace"));
        let args = boot_args_with(&BootOpts { new_workspace: true, ..BootOpts::default() });
        assert!(args.split_whitespace().any(|w| w == "sb.new_workspace"));
    }

    #[test]
    fn the_shape_of_vm_json() {
        let slot = Slot { n: 1, vm_uid: 900001, proxy_uid: 910001, cap_uid: None, cid: 4 };
        let text = to_json(&vm_config(slot, 1, 1024));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["boot-source"]["kernel_image_path"], "/vmlinux");
        assert!(v["boot-source"]["boot_args"].as_str().unwrap().contains("sb.cid=2"));
        assert_eq!(v["drives"][0]["path_on_host"], "/rootfs.ext4");
        assert_eq!(v["drives"][1]["is_read_only"], false);
        assert_eq!(v["drives"].as_array().unwrap().len(), 2);
        assert_eq!(v["machine-config"]["mem_size_mib"], 1024);
        assert_eq!(v["vsock"]["guest_cid"], 4);
        assert_eq!(v["vsock"]["uds_path"], "/v.sock");
        assert!(v.get("logger").is_none());
        assert_eq!(
            boot_args(),
            "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/sb-agent sb.work=/dev/vdb sb.port=2500 sb.proxy=1080 sb.bridge=127.0.0.1:1080 sb.cid=2"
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
        };
        let args = boot_args_with(&opts);
        assert_eq!(
            args,
            "console=ttyS0 loglevel=5 reboot=k panic=1 i8042.noaux i8042.nomux i8042.dumbkbd ro root=/dev/vda init=/usr/local/bin/sb-agent sb.work=/dev/vdb sb.port=2500 sb.proxy=1080 sb.bridge=127.0.0.1:1080 sb.cid=2 sb.bundle=/dev/vdc sb.daemon=/opt/bundle/bot-daemon sb.cap=1081"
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
        assert!(!boot_args_with(&BootOpts { daemon_entrypoint: Some("/opt/bundle/bot-daemon".into()), bundle: true, cap_enabled: true, new_workspace: false }).contains('"'));
        assert!(!valid_daemon_entrypoint(&format!("/{}", "a".repeat(256))));
    }
}
