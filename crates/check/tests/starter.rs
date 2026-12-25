//! `install.sh --starter`'s three config files, as `scripts/starter.sh` writes them, read by the
//! built `hostside-check`: at a small, a middle and a large machine it finds no error and no
//! warning. Off the host: the users and the installed paths are not there.

use std::path::Path;
use std::process::Command;

fn starter(root: &Path, call: &str) -> String {
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!(". scripts/starter.sh; {call}"))
        .current_dir(root)
        .output()
        .expect("bash");
    assert!(out.status.success(), "{call}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf-8")
}

#[test]
fn hostside_check_accepts_what_the_starter_writes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let dir = tempfile::tempdir().expect("tempdir");
    const GIB: u64 = 1 << 30;
    let sizes = [(2048, 1, 8), (3900, 2, 15), (7987, 4, 30), (65536, 32, 900)];
    // Each size with the first place for the sandboxes' ids, and with the second.
    for ((mem_mib, cpus, free_gib), place) in sizes.into_iter().flat_map(|s| ["FIRST", "SECOND"].map(|p| (s, p))) {
        let free = free_gib * GIB;
        let conf_d = dir.path().join("conf.d");
        std::fs::create_dir_all(&conf_d).expect("conf.d");
        let gateway = dir.path().join("gateway.toml");
        std::fs::write(&gateway, starter(&root, "starter_gateway_config")).expect("write");
        let broker = dir.path().join("config.toml");
        let runner = dir.path().join("runner.toml");
        std::fs::write(&broker, starter(&root, "starter_broker_config dev")).expect("write");
        let text = starter(&root, &format!("starter_use_bases \"$STARTER_{place}_BASES\"; starter_runner_config vmlinux-6.18.62 sandbox-base.ext4 {mem_mib} {cpus} {free} gateway"));
        std::fs::write(&runner, text).expect("write");
        let out = Command::new(env!("CARGO_BIN_EXE_hostside-check"))
            .arg("--off-host")
            .arg("--broker")
            .arg(&broker)
            .arg("--runner")
            .arg(&runner)
            .arg("--gateway")
            .arg(&gateway)
            .arg("--gateway-conf-dir")
            .arg(&conf_d)
            .output()
            .expect("hostside-check");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{mem_mib} MiB, {free_gib} GiB: {said}");
        assert!(said.contains("hostside-check: no errors, no warnings"), "{mem_mib} MiB, {free_gib} GiB: {said}");
    }
}
