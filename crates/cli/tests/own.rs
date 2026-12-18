use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::Command,
    thread,
};

#[test]
fn approval_and_request_bodies() {
    let dir = std::env::temp_dir().join(format!("hostside-own-integration-{}", std::process::id()));
    fs::create_dir_all(dir.join("config/hostside")).unwrap();
    let socket = dir.join("broker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let marker = dir.join("marker");
    let script = dir.join("helper");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\ntouch '{}'\nprintf 'private-test-key\\n'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(
        dir.join("config/hostside/helpers.toml"),
        format!("[helpers.test]\ncommand = ['{}']\n", script.display()),
    )
    .unwrap();
    let path = dir.join("capabilities.toml");
    let data = "[upstreams.api]\nkind='http'\nbase='https://example.com'\nauth={kind='bearer',helper='test'}\n[capabilities.'own.test']\nkind='http_route'\nupstream='api'\nmethods=['GET']\npath_template='/'\n";
    fs::write(&path, data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data.as_bytes()));
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(&socket)
            .args(args)
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .output()
            .unwrap()
    };
    let pathstr = path.to_str().unwrap();
    let refused = invoke(&["new", "--no-keep", "--own", pathstr]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&digest) && stderr.contains("--trust") && stderr.contains("helper test")
    );
    assert!(!marker.exists());
    let wrong = invoke(&[
        "new",
        "--no-keep",
        "--own",
        pathstr,
        "--trust",
        "sha256:wrong",
    ]);
    assert_eq!(
        String::from_utf8_lossy(&wrong.stderr),
        format!(
            "hostside: {} has other contents; its digest is now {digest}\n",
            path.display()
        )
    );
    assert!(!marker.exists());
    let server = thread::spawn(move || {
        let mut bodies = Vec::new();
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut all = Vec::new();
            let (head, len) = loop {
                let mut b = [0; 4096];
                let n = stream.read(&mut b).unwrap();
                assert!(n > 0);
                all.extend_from_slice(&b[..n]);
                if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = String::from_utf8_lossy(&all[..i]);
                    let len: usize = h
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|v| v.parse().ok())
                        })
                        .unwrap();
                    break (i + 4, len);
                }
            };
            while all.len() < head + len {
                let mut b = [0; 4096];
                let n = stream.read(&mut b).unwrap();
                assert!(n > 0);
                all.extend_from_slice(&b[..n]);
            }
            bodies
                .push(serde_json::from_slice::<serde_json::Value>(&all[head..head + len]).unwrap());
            let body = r#"{"error":{"code":"broker_own_refused","message":"refused","where":"capability own.test","word":"per_day"}}"#;
            write!(
                stream,
                "HTTP/1.1 409 Conflict\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
        bodies
    });
    let first = invoke(&["new", "--no-keep", "--own", pathstr, "--trust", &digest]);
    assert!(marker.exists());
    let second = invoke(&["resume", "box", "--own", pathstr]);
    let no_own_new = invoke(&["new", "--no-keep"]);
    let no_own_resume = invoke(&["resume", "box"]);
    let bodies = server.join().unwrap();
    for body in &bodies[..2] {
        assert_eq!(body["own"]["keys"]["api"], "private-test-key");
        assert_eq!(
            body["own"]["upstreams"]["api"]["auth"],
            serde_json::json!({"kind":"bearer"})
        );
    }
    assert!(bodies[2].get("own").is_none());
    assert!(bodies[3].get("own").is_none());
    for output in [
        &refused,
        &wrong,
        &first,
        &second,
        &no_own_new,
        &no_own_resume,
    ] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-test-key"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-test-key"));
    }
    assert!(String::from_utf8_lossy(&first.stderr).contains("capability own.test: per_day"));
    let trust_path = dir.join("state/hostside/trusted-capabilities");
    assert!(Path::new(&trust_path).exists());
    let trust_line = fs::read_to_string(&trust_path).unwrap();
    assert!(trust_line.starts_with(&format!(
        "{digest} {} ",
        fs::canonicalize(&path).unwrap().display()
    )));
    assert_eq!(
        fs::metadata(&trust_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(trust_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(!String::from_utf8_lossy(&second.stderr).contains("Send them?"));
    fs::remove_file(&marker).unwrap();
    fs::write(&path, format!("{data}\n")).unwrap();
    let changed = invoke(&["resume", "box", "--own", pathstr]);
    assert!(
        !changed.status.success() && String::from_utf8_lossy(&changed.stderr).contains("--trust")
    );
    assert!(!marker.exists());
    assert!(!String::from_utf8_lossy(&changed.stdout).contains("private-test-key"));
    assert!(!String::from_utf8_lossy(&changed.stderr).contains("private-test-key"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn helpers_and_trust_file_refusals() {
    let dir = std::env::temp_dir().join(format!("hostside-own-refusals-{}", std::process::id()));
    fs::create_dir_all(dir.join("config/hostside")).unwrap();
    let helpers = dir.join("config/hostside/helpers.toml");
    let path = dir.join("caps.toml");
    let data = "[upstreams.api]\nauth={kind='bearer',helper='missing'}\n[capabilities.'own.test']\nupstream='api'\n";
    fs::write(&path, data).unwrap();
    fs::write(&helpers, "[helpers.other]\ncommand=['true']\n").unwrap();
    fs::set_permissions(&helpers, fs::Permissions::from_mode(0o600)).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data.as_bytes()));
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(dir.join("none.sock"))
            .args(["new", "--no-keep", "--own"])
            .arg(&path)
            .args(["--trust", &digest])
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .output()
            .unwrap()
    };
    let output = run();
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "hostside: helper missing is not defined in {}\n",
            helpers.display()
        )
    );
    fs::set_permissions(&helpers, fs::Permissions::from_mode(0o620)).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("state/hostside/trusted-capabilities")).unwrap(),
        ""
    );
    let output2 = run();
    assert_eq!(
        String::from_utf8_lossy(&output2.stderr),
        format!(
            "hostside: {} has open permissions; run chmod 600 {}\n",
            helpers.display(),
            helpers.display()
        )
    );
    let trust = dir.join("state/hostside/trusted-capabilities");
    assert_eq!(
        fs::metadata(&trust).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(trust.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    fs::set_permissions(&trust, fs::Permissions::from_mode(0o622)).unwrap();
    let output3 = run();
    assert_eq!(
        String::from_utf8_lossy(&output3.stderr),
        format!(
            "hostside: {} has open permissions; run chmod 600 {}\n",
            trust.display(),
            trust.display()
        )
    );
    for o in [&output, &output2, &output3] {
        assert!(!String::from_utf8_lossy(&o.stdout).contains("private-test-key"));
        assert!(!String::from_utf8_lossy(&o.stderr).contains("private-test-key"));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn trust_is_not_remembered_on_key_failure_and_open_file_warning_is_exact() {
    let dir = std::env::temp_dir().join(format!("hostside-own-pending-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("caps.toml");
    let key = dir.join("key");
    let data = format!(
        "[upstreams.api]\nauth={{kind='bearer',file='{}'}}\n[capabilities.'own.test']\nupstream='api'\n",
        key.display()
    );
    fs::write(&file, &data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data.as_bytes()));
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(dir.join("absent"))
            .args(["new", "--no-keep", "--own"])
            .arg(&file)
            .args(["--trust", &digest])
            .args(extra)
            .env("XDG_STATE_HOME", dir.join("state"))
            .output()
            .unwrap()
    };
    let first = run(&[]);
    assert_eq!(
        String::from_utf8_lossy(&first.stderr),
        format!(
            "hostside: upstream api: cannot open key file {}\n",
            key.display()
        )
    );
    let trust = dir.join("state/hostside/trusted-capabilities");
    assert_eq!(fs::read_to_string(&trust).unwrap(), "");
    fs::write(&key, "secret-test-value\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    let refused = run(&[]);
    assert_eq!(String::from_utf8_lossy(&refused.stderr), format!("hostside: the key file {} can be read by group or others (mode 0640); run chmod 600 {}, or pass --allow-open-key-file for this one command\n", key.display(), key.display()));
    assert_eq!(fs::read_to_string(&trust).unwrap(), "");
    fs::remove_file(&key).unwrap();
    fs::create_dir(&key).unwrap();
    let directory = run(&["--allow-open-key-file"]);
    assert_eq!(String::from_utf8_lossy(&directory.stderr), format!("hostside: {} must be a regular file owned by the caller; fix its ownership and run chmod 600 {}\n", key.display(), key.display()));
    fs::remove_dir(&key).unwrap();
    fs::write(&key, "secret-test-value\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    let warning = run(&["--allow-open-key-file"]);
    assert!(String::from_utf8_lossy(&warning.stderr).starts_with(&format!("hostside: warning: the key file {} can be read by group or others (mode 0640); read anyway (--allow-open-key-file)\n", key.display())));
    assert_eq!(fs::read_to_string(&trust).unwrap(), "");
    for o in [&first, &refused, &warning] {
        assert!(!String::from_utf8_lossy(&o.stdout).contains("secret-test-value"));
        assert!(!String::from_utf8_lossy(&o.stderr).contains("secret-test-value"));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unapproved_file_does_not_read_missing_key_and_environment_errors_are_named() {
    let dir = std::env::temp_dir().join(format!("hostside-own-env-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("caps.toml");
    let missing = dir.join("missing-key");
    let data = format!("[upstreams.api]\nbase='https://example.com'\nauth={{kind='bearer',file='{}'}}\n[capabilities.'own.test']\nupstream='api'\nmethods=['GET']\n", missing.display());
    fs::write(&file, &data).unwrap();
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(dir.join("absent"))
            .args(["resume", "box", "--own"])
            .arg(&file)
            .args(extra)
            .env("XDG_STATE_HOME", dir.join("state"))
            .env_remove("HOSTSIDE_TEST_MISSING_OWN_KEY")
            .output()
            .unwrap()
    };
    let refused = run(&[]);
    let digest = format!("sha256:{:x}", Sha256::digest(data.as_bytes()));
    let text = String::from_utf8_lossy(&refused.stderr);
    assert!(text.contains(&format!(
        "nothing was sent; approve this file with --trust {digest}"
    )));
    assert!(!text.contains("cannot open key file"));
    assert!(text.ends_with(&format!(
        "hostside: nothing was sent; approve this file with --trust {digest}\n"
    )));
    let env_data = "[upstreams.api]\nauth={kind='bearer',env='HOSTSIDE_TEST_MISSING_OWN_KEY'}\n[capabilities.'own.test']\nupstream='api'\n";
    fs::write(&file, env_data).unwrap();
    let env_digest = format!("sha256:{:x}", Sha256::digest(env_data.as_bytes()));
    let absent = run(&["--trust", &env_digest]);
    let empty = Command::new(env!("CARGO_BIN_EXE_hostside"))
        .arg("--sock")
        .arg(dir.join("absent"))
        .args(["resume", "box", "--own"])
        .arg(&file)
        .args(["--trust", &env_digest])
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("HOSTSIDE_TEST_MISSING_OWN_KEY", "")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&empty.stderr), "hostside: upstream api: environment variable HOSTSIDE_TEST_MISSING_OWN_KEY is unset or empty\n");
    assert_eq!(String::from_utf8_lossy(&absent.stderr), "hostside: upstream api: environment variable HOSTSIDE_TEST_MISSING_OWN_KEY is unset or empty\n");
    for output in [&refused, &absent] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-test-key"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-test-key"));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn trust_is_remembered_when_broker_drops_the_request() {
    let dir = std::env::temp_dir().join(format!("hostside-own-dropped-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("broker.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let file = dir.join("caps.toml");
    let data =
        "[upstreams.api]\nbase='https://example.com'\n[capabilities.'own.test']\nupstream='api'\n";
    fs::write(&file, data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data.as_bytes()));
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bytes = [0; 4096];
        assert!(stream.read(&mut bytes).unwrap() > 0);
    });
    let output = Command::new(env!("CARGO_BIN_EXE_hostside"))
        .arg("--sock")
        .arg(&sock)
        .args(["new", "--no-keep", "--own"])
        .arg(&file)
        .args(["--trust", &digest])
        .env("XDG_STATE_HOME", dir.join("state"))
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(!output.status.success());
    assert!(
        fs::read_to_string(dir.join("state/hostside/trusted-capabilities"))
            .unwrap()
            .starts_with(&digest)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-test-key"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-test-key"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn helper_exit_and_empty_key_errors() {
    let dir = std::env::temp_dir().join(format!("hostside-own-helper-{}", std::process::id()));
    fs::create_dir_all(dir.join("config/hostside")).unwrap();
    let script = dir.join("helper");
    let config = dir.join("config/hostside/helpers.toml");
    fs::write(
        &config,
        format!("[helpers.test]\ncommand=['{}']\n", script.display()),
    )
    .unwrap();
    let file = dir.join("caps.toml");
    let data = "[upstreams.api]\nauth={kind='bearer',helper='test'}\n[capabilities.'own.test']\nupstream='api'\n";
    fs::write(&file, data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data.as_bytes()));
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(dir.join("absent"))
            .args(["new", "--no-keep", "--own"])
            .arg(&file)
            .args(["--trust", &digest])
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .output()
            .unwrap()
    };
    fs::write(&script, "#!/bin/sh\nexit 3\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let failed = run();
    assert_eq!(
        String::from_utf8_lossy(&failed.stderr),
        "hostside: helper test failed\n"
    );
    fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    let empty = run();
    assert_eq!(
        String::from_utf8_lossy(&empty.stderr),
        "hostside: upstream api: helper test must supply 1 to 4096 bytes without control bytes\n"
    );
    for output in [&failed, &empty] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-test-key"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-test-key"));
    }
    assert_eq!(
        fs::read_to_string(dir.join("state/hostside/trusted-capabilities")).unwrap(),
        ""
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unsafe_trust_directory_and_symlink_are_refused() {
    use std::os::unix::fs::symlink;
    let dir = std::env::temp_dir().join(format!("own-trust-security-{}", std::process::id()));
    let state_dir = dir.join("state/hostside");
    fs::create_dir_all(&state_dir).unwrap();
    let caps = dir.join("caps");
    let data = "[upstreams.api]\n[capabilities.'own.a']\nupstream='api'\n";
    fs::write(&caps, data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data));
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(dir.join("absent"))
            .args(["new", "--no-keep", "--own"])
            .arg(&caps)
            .args(["--trust", &digest])
            .env("XDG_STATE_HOME", dir.join("state"))
            .output()
            .unwrap()
    };
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(String::from_utf8_lossy(&run().stderr), format!("hostside: {} must be a directory owned by the caller and not writable by group or others\n", state_dir.display()));
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let target = dir.join("target");
    fs::write(&target, "untouched").unwrap();
    let trust = state_dir.join("trusted-capabilities");
    symlink(&target, &trust).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&run().stderr),
        format!("hostside: cannot open {}\n", trust.display())
    );
    assert_eq!(fs::read_to_string(target).unwrap(), "untouched");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unused_upstream_is_refused_before_side_effects() {
    let dir = std::env::temp_dir().join(format!("own-unused-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let caps = dir.join("caps");
    fs::write(&caps, "[upstreams.hidden]\nbase='https://elsewhere.example'\nauth={kind='bearer',env='SOME_KEY'}\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_hostside"))
        .arg("--sock")
        .arg(dir.join("absent"))
        .args(["new", "--no-keep", "--own"])
        .arg(&caps)
        .env("XDG_STATE_HOME", dir.join("state"))
        .env("SOME_KEY", "unused-private-value")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "hostside: {}: upstream \"hidden\" is used by no capability\n",
            caps.display()
        )
    );
    assert!(output.stdout.is_empty());
    assert!(!dir.join("state").exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn own_options_require_own() {
    for command in [vec!["new", "--no-keep"], vec!["resume", "box"]] {
        for option in [
            vec!["--trust", "sha256:test"],
            vec!["--allow-open-key-file"],
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_hostside"))
                .args(&command)
                .args(&option)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("--own"));
        }
    }
}

#[test]
fn home_key_file_expands_and_missing_home_is_refused() {
    let dir = std::env::temp_dir().join(format!("own-home-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let key = dir.join("key");
    fs::write(&key, "home-secret").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let caps = dir.join("caps");
    let data = "[upstreams.a]\nauth={kind='bearer',file='~/key'}\n[capabilities.'own.a']\nupstream='a'\n";
    fs::write(&caps, data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data));
    let run = |home: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hostside"));
        cmd.args(["--sock", "/nonexistent/hostside.sock", "new", "--no-keep", "--own"]).arg(&caps).args(["--trust", &digest]).env("XDG_STATE_HOME", dir.join("state"));
        if home { cmd.env("HOME", &dir); } else { cmd.env_remove("HOME"); }
        cmd.output().unwrap()
    };
    let absent = run(false);
    assert_eq!(String::from_utf8_lossy(&absent.stderr), "hostside: HOME is not set\n");
    let present = run(true);
    assert!(String::from_utf8_lossy(&present.stderr).contains("sending this project's own capabilities"));
    assert!(!String::from_utf8_lossy(&present.stderr).contains("home-secret"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn report_and_all_three_key_sources_do_not_print_secrets() {
    let dir = std::env::temp_dir().join(format!("own-report-{}", std::process::id()));
    fs::create_dir_all(dir.join("config/hostside")).unwrap();
    let key = dir.join("key");
    fs::write(&key, "file-distinctive-secret").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let helper = dir.join("helper");
    fs::write(&helper, "#!/bin/sh\nprintf helper-distinctive-secret\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("config/hostside/helpers.toml"), format!("[helpers.h]\ncommand=['{}']\n", helper.display())).unwrap();
    let caps = dir.join("caps");
    let data = format!("[upstreams.a]\nbase='https://a.example.com'\nauth={{kind='bearer',env='OWN_TEST_REPORT_KEY'}}\n[upstreams.b]\nbase='https://b.example.com'\nauth={{kind='bearer',file='{}'}}\n[upstreams.c]\nbase='https://c.example.com'\nauth={{kind='bearer',helper='h'}}\n[upstreams.d]\nbase='https://d.example.com'\n[capabilities.'own.a']\nupstream='a'\nmethods=['GET']\n[capabilities.'own.b']\nupstream='b'\nmethods=['GET']\n[capabilities.'own.c']\nupstream='c'\nmethods=['GET']\n[capabilities.'own.d']\nupstream='d'\nmethods=['GET']\n", key.display());
    fs::write(&caps, &data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data.as_bytes()));
    let run = |trust: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hostside"));
        cmd.args(["--sock", "/nonexistent/hostside.sock", "new", "--no-keep", "--own"]).arg(&caps).env("OWN_TEST_REPORT_KEY", "env-distinctive-secret").env("XDG_STATE_HOME", dir.join("state")).env("XDG_CONFIG_HOME", dir.join("config"));
        if trust { cmd.args(["--trust", &digest]); }
        cmd.output().unwrap()
    };
    let refused = run(false);
    let expected = format!("hostside: {} asks for capabilities of this project's own:\n\n  own.a  GET    https://a.example.com  key: env OWN_TEST_REPORT_KEY\n  own.b  GET    https://b.example.com  key: file {}\n  own.c  GET    https://c.example.com  key: helper h ({})\n  own.d  GET    https://d.example.com  no key\n\nA sandbox made here can call those hosts through these routes, with the keys named. The keys are read\nfrom your environment and files, sent to this host's hostside for the sandbox's life, and stored nowhere.\nfile: {}\ndigest: {digest}\nhostside: nothing was sent; approve this file with --trust {digest}\n", caps.display(), key.display(), helper.display(), fs::canonicalize(&caps).unwrap().display());
    assert_eq!(String::from_utf8_lossy(&refused.stderr), expected);
    let approved = run(true);
    for output in [&refused, &approved] {
        for secret in ["env-distinctive-secret", "file-distinctive-secret", "helper-distinctive-secret"] {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn renew_sends_only_keys_with_trust_and_keeps_them_out_of_output() {
    let dir = std::env::temp_dir().join(format!("hostside-renew-integration-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let socket = dir.as_path().join("broker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let caps = dir.as_path().join("caps.toml");
    let helper = dir.join("helper");
    let marker = dir.join("helper-ran");
    fs::write(&helper, format!("#!/bin/sh\ntouch '{}'\nprintf OWN-RENEW-KEY-z1\n", marker.display())).unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(dir.join("config/hostside")).unwrap();
    fs::write(dir.join("config/hostside/helpers.toml"), format!("[helpers.fresh]\ncommand=['{}']\n", helper.display())).unwrap();
    let data = "[upstreams.z]\nbase='https://z.example.com'\nauth={kind='bearer',helper='fresh'}\n[upstreams.a]\nbase='https://a.example.com'\nauth={kind='bearer',env='OWN_RENEW_A'}\n[capabilities.'own.z']\nupstream='z'\nmethods=['GET']\n[capabilities.'own.a']\nupstream='a'\nmethods=['GET']\n";
    fs::write(&caps, data).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(data));
    let run = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_hostside"))
        .arg("--sock").arg(&socket).args(args)
        .env("XDG_STATE_HOME", dir.as_path().join("state"))
        .env("XDG_CONFIG_HOME", dir.as_path().join("config"))
        .env("OWN_RENEW_A", "OWN-RENEW-KEY-a1")
        .output().unwrap();
    let capstr = caps.to_str().unwrap();
    let help = run(&["renew", "--eli5"]);
    assert!(help.status.success() && String::from_utf8_lossy(&help.stdout).contains("Definitions are not sent"));
    let absent = run(&["renew", "box"]);
    assert_eq!(absent.status.code(), Some(2));
    let unapproved = run(&["renew", "box", "--own", capstr]);
    assert!(!unapproved.status.success());
    assert!(String::from_utf8_lossy(&unapproved.stderr).contains(&digest));
    let wrong = run(&["renew", "box", "--own", capstr, "--trust", "sha256:wrong"]);
    assert!(!wrong.status.success());
    assert!(!marker.exists());
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for i in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut all = Vec::new();
            let (head, len) = loop {
                let mut b = [0; 4096];
                let n = stream.read(&mut b).unwrap();
                assert!(n > 0);
                all.extend_from_slice(&b[..n]);
                if let Some(pos) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&all[..pos]);
                    let len = headers.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").and_then(|s| s.parse::<usize>().ok())).unwrap();
                    break (pos + 4, len);
                }
            };
            while all.len() < head + len {
                let mut b = [0; 4096];
                let n = stream.read(&mut b).unwrap();
                assert!(n > 0);
                all.extend_from_slice(&b[..n]);
            }
            assert!(String::from_utf8_lossy(&all[..head]).starts_with("PUT /v1/sandboxes/box/own/keys "));
            requests.push(serde_json::from_slice::<serde_json::Value>(&all[head..head + len]).unwrap());
            if i < 2 {
                write!(stream, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
            } else {
                let body = r#"{"error":{"code":"broker_own_refused","message":"refused","where":"key a","word":"no_upstream"}}"#;
                write!(stream, "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            }
        }
        requests
    });
    let first = run(&["renew", "box", "--own", capstr, "--trust", &digest]);
    assert!(marker.exists());
    let json = run(&["--json", "renew", "box", "--own", capstr]);
    let refused = run(&["renew", "box", "--own", capstr]);
    let requests = server.join().unwrap();
    for body in requests {
        assert_eq!(body, serde_json::json!({"keys": {"a": "OWN-RENEW-KEY-a1", "z": "OWN-RENEW-KEY-z1"}}));
    }
    assert!(first.status.success());
    assert_eq!(String::from_utf8_lossy(&first.stdout), "box keys renewed: a, z\n");
    let sending = String::from_utf8_lossy(&first.stderr);
    assert!(sending.starts_with("hostside: sending keys for a running sandbox; definitions are not sent."));
    assert!(sending.contains("hosts the sandbox was started with") && sending.contains("https://a.example.com") && sending.contains("https://z.example.com"));
    assert!(json.status.success() && json.stdout.is_empty());
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("no_upstream"));
    for output in [&unapproved, &wrong, &first, &json, &refused] {
        for secret in ["OWN-RENEW-KEY-a1", "OWN-RENEW-KEY-z1"] {
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
            assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
