//! image_build on Linux with stand-ins for the jailer (and so the guest) and for the proxy: what it takes for a good
//! image, and that it leaves nothing behind whatever way it ends. No KVM and no root: the real ones are what
//! image/build-in-vm.sh runs.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const PROXY: &str = r#"read -r policy; printf '%s\n' "$policy" > policy; echo '{"ready":true}'; cat > /dev/null"#;

struct Bench(PathBuf);
impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Bench {
    /// `guest`: what the stand-in jailer does, in its jail ($jail), with its pid in the file `pid`.
    fn new(name: &str, guest: &str, proxy: &str) -> Bench {
        let dir = std::env::temp_dir().join(format!("ib-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = Bench(dir.canonicalize().unwrap());
        for f in ["kernel", "root", "kit", "firecracker"] {
            std::fs::write(b.0.join(f), f).unwrap();
        }
        let top = b.0.display();
        let jailer = format!("printf '%s\\n' \"$*\" > {top}/args; echo $$ > {top}/pid; jail={top}/vm/firecracker/build/root; cd {top}\n{guest}");
        for (f, text) in [("jailer", jailer), ("proxy", format!("cd {top}\n{proxy}"))] {
            std::fs::write(b.0.join(f), format!("#!/bin/bash\n{text}\n")).unwrap();
            std::fs::set_permissions(b.0.join(f), PermissionsExt::from_mode(0o755)).unwrap();
        }
        b
    }

    fn args(&self, more: &[&str]) -> Vec<String> {
        let mut a = Vec::new();
        for (k, f) in [("jailer", "jailer"), ("firecracker", "firecracker"), ("proxy", "proxy"), ("kernel", "kernel"), ("root", "root"), ("kit", "kit"), ("dir", "vm"), ("out", "image")] {
            a.extend([format!("--{k}"), self.0.join(f).display().to_string()]);
        }
        a.extend(["--size-mib", "1", "--allow", "one.example.com", "--allow", "two.example.com"].map(String::from));
        a.extend(more.iter().map(|s| s.to_string()));
        a
    }

    fn start(&self, more: &[&str]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_image_build")).args(self.args(more)).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    }

    fn pid(&self) -> String {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            match std::fs::read_to_string(self.0.join("pid")) {
                Ok(p) if p.ends_with('\n') => return p.trim().to_string(),
                _ => assert!(Instant::now() < until, "the guest did not start"),
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Failed, saying `why`, with no image, no directory and no guest left.
    fn failed(&self, out: &Output, why: &str) {
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{out:?}");
        assert!(said.contains(why), "not {why:?}: {said}");
        self.nothing_left();
        assert!(!self.0.join("image").exists(), "an image was made");
    }

    fn nothing_left(&self) {
        assert!(!self.0.join("vm").exists(), "the guest's directory stayed");
        if let Ok(pid) = std::fs::read_to_string(self.0.join("pid")) {
            let stat = std::fs::read_to_string(format!("/proc/{}/cmdline", pid.trim())).unwrap_or_default();
            assert!(!stat.contains("jailer"), "the guest still runs: {stat}");
        }
    }
}

#[test]
fn the_image_is_the_disk_of_a_guest_that_says_done() {
    let b = Bench::new(
        "done",
        r#"cat "$jail/vm.json" > vm.json; stat -c %a "$jail" "$jail/dev" "$jail/work.ext4" "$jail/v.sock_1080" "$jail/kit.tar" > modes
        printf 'made by the guest' | dd of="$jail/work.ext4" conv=notrunc 2>/dev/null
        printf 'a \033[31mred\007 line\r\n'; echo 'on the second output' >&2; echo 'image: done'; echo 'the kernel says more'"#,
        PROXY,
    );
    let out = b.start(&["--cpus", "3", "--mem", "1024"]).wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    b.nothing_left();
    let image = std::fs::read(b.0.join("image")).unwrap();
    assert!(image.len() == 1 << 20 && image.starts_with(b"made by the guest"));
    assert_eq!(std::fs::metadata(b.0.join("image")).unwrap().permissions().mode() & 0o777, 0o444);
    assert!(said.contains("a  [31mred  line\n") && said.contains("on the second output"), "{said}");
    let read = |f: &str| std::fs::read_to_string(b.0.join(f)).unwrap();
    let policy: serde_json::Value = serde_json::from_str(&read("policy")).unwrap();
    assert_eq!(policy, serde_json::json!({ "op": "policy", "names": ["one.example.com", "two.example.com"], "ports": [443], "any_name": false }));
    let vm: serde_json::Value = serde_json::from_str(&read("vm.json")).unwrap();
    assert_eq!(vm["machine-config"], serde_json::json!({ "vcpu_count": 3, "mem_size_mib": 1024, "smt": false }));
    let writable: Vec<_> = vm["drives"].as_array().unwrap().iter().filter(|d| d["is_read_only"] == false).map(|d| &d["path_on_host"]).collect();
    assert_eq!(writable, ["/work.ext4"]);
    assert_eq!(read("modes"), "700\n755\n600\n600\n444\n".replace("600\n600", &format!("600\n{:o}", 0o777 & !umask())));
    assert!(read("args").contains("--resource-limit fsize=1048576 -- --config-file /vm.json"), "{}", read("args"));
}

fn umask() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    u32::from_str_radix(status.lines().find_map(|l| l.strip_prefix("Umask:")).unwrap().trim(), 8).unwrap()
}

#[test]
fn a_guest_that_does_not_say_done_fails_the_build() {
    let b = Bench::new("undone", "echo 'image: FAILED (line 3)'; echo 'not image: done'", PROXY);
    b.failed(&b.start(&[]).wait_with_output().unwrap(), "without saying that the image is done");
    // Said by a step, and then the build failed, or went on and was cut short.
    for after in ["image: step 7 failed (100)\nimage: FAILED (line 27)", "image: step 7 took 3 s", "image: done, nearly"] {
        let b = Bench::new("undone2", &format!("echo 'image: done'; echo '{after}'"), PROXY);
        b.failed(&b.start(&[]).wait_with_output().unwrap(), "without saying that the image is done");
    }
}

#[test]
fn a_proxy_that_does_not_start_or_that_ends_fails_the_build() {
    let b = Bench::new("noproxy", "exec -a jailer sleep 60", "echo 'no such thing' >&2; exit 1");
    b.failed(&b.start(&[]).wait_with_output().unwrap(), "the proxy");
    assert!(!b.0.join("pid").exists(), "a guest was started without a proxy");
    let b = Bench::new("proxymute", "exec -a jailer sleep 60", "read -r policy; exec sleep 60");
    let start = Instant::now();
    b.failed(&b.start(&[]).wait_with_output().unwrap(), "the proxy did not say that it is ready in 10 s");
    assert!(start.elapsed() < Duration::from_secs(30) && !b.0.join("pid").exists());
    let b = Bench::new("proxyend", "exec -a jailer sleep 60", r#"read -r policy; echo '{"ready":true}'; sleep 1"#);
    b.failed(&b.start(&[]).wait_with_output().unwrap(), "the guest's way to the network, has ended");
}

#[test]
fn a_build_that_makes_no_progress_or_takes_too_long_is_ended() {
    // What apt says of each package it cannot fetch is no progress.
    let b = Bench::new("quiet", "for i in {1..600}; do echo \"Err:$i https://one.example.com\"; echo \"Ign:$i\"; sleep 0.1; done", PROXY);
    b.failed(&b.start(&["--quiet-secs", "2"]).wait_with_output().unwrap(), "no progress for 2 s");
    let b = Bench::new("long", "while :; do echo at work; sleep 0.1; done", PROXY);
    b.failed(&b.start(&["--minutes", "0"]).wait_with_output().unwrap(), "not done in 0 minutes");
}

#[test]
fn a_signal_or_the_end_of_the_script_ends_the_guest_and_leaves_nothing() {
    for (name, signal) in [("hup", "1"), ("int", "2"), ("term", "15")] {
        let b = Bench::new(name, "exec -a jailer sleep 60", PROXY);
        let child = b.start(&[]);
        b.pid();
        assert!(Command::new("kill").args([&format!("-{signal}"), &child.id().to_string()]).status().unwrap().success());
        b.failed(&child.wait_with_output().unwrap(), &format!("signal {signal}"));
    }
    let b = Bench::new("orphan", "exec -a jailer sleep 60", PROXY);
    // The script starts it, sees the guest start, and is gone.
    let script = format!("\"$@\" & until [ -s {}/pid ]; do sleep 0.1; done", b.0.display());
    let out = Command::new("bash").args(["-c", &script, "script", env!("CARGO_BIN_EXE_image_build")]).args(b.args(&[])).stdin(Stdio::null()).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("the script that started it has ended"), "{said}");
    b.nothing_left();
    assert!(!b.0.join("image").exists());
}

#[test]
fn the_guest_ends_with_a_build_that_is_killed_outright() {
    // The program alone, and its whole process group.
    for group in [false, true] {
        let b = Bench::new(if group { "kill9g" } else { "kill9" }, "exec -a jailer sleep 60", PROXY);
        let mut child = Command::new(env!("CARGO_BIN_EXE_image_build")).args(b.args(&[])).process_group(0).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let guest = b.pid();
        // The guest is a child of it, and so is the guard, once it is there.
        let guards = || {
            let kids = std::fs::read_to_string(format!("/proc/{0}/task/{0}/children", child.id())).unwrap();
            kids.split_whitespace().map(|p| std::fs::read_to_string(format!("/proc/{p}/cmdline")).unwrap_or_default()).filter(|c| c.starts_with("hostside-image-guard")).count()
        };
        let until = Instant::now() + Duration::from_secs(20);
        while guards() == 0 {
            assert!(Instant::now() < until, "no guard");
            std::thread::sleep(Duration::from_millis(20));
        }
        let whom = if group { format!("-{}", child.id()) } else { child.id().to_string() };
        assert!(Command::new("kill").args(["-9", "--", &whom]).status().unwrap().success());
        child.wait().unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while std::fs::read_to_string(format!("/proc/{guest}/cmdline")).unwrap_or_default().contains("jailer") {
            assert!(Instant::now() < until, "the guest outlived the build (group: {group})");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn what_it_needs_is_asked_for() {
    let b = Bench::new("args", "echo 'image: done'", PROXY);
    let run = |args: &[String]| Command::new(env!("CARGO_BIN_EXE_image_build")).args(args).output().unwrap();
    let all = b.args(&[]);
    for k in ["--jailer", "--firecracker", "--proxy", "--kernel", "--root", "--kit", "--dir", "--out"] {
        let at = all.iter().position(|a| a == k).unwrap();
        let some: Vec<_> = all.iter().enumerate().filter(|(i, _)| *i != at && *i != at + 1).map(|(_, a)| a.clone()).collect();
        b.failed(&run(&some), &format!("{k} is needed"));
    }
    b.failed(&run(&["--helper".into(), "x".into()]), "unknown argument --helper");
    // A directory that is there is another build's.
    std::fs::create_dir(b.0.join("vm")).unwrap();
    let out = run(&all);
    assert!(!out.status.success(), "{out:?}");
    assert!(b.0.join("vm").exists(), "another build's directory was removed");
}
