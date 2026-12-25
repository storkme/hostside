//! The values a config may not have, and those it may have with a warning (HS-318): each refusal
//! names its key, and the client whose it is; a value that is odd but works is taken.

mod common;
use common::*;
use hostsided::config::Config;

/// A config with lines added at its top, to the runner, to the client, and at its end.
fn config(top: &str, runner: &str, client: &str, end: &str) -> String {
    format!(
        "db_path = \":memory:\"\n{top}\n[runners.host1]\nsocket = \"/run/hostside-runner/api.sock\"\n{runner}\n\
         [clients.a]\nlisten = {{ path = \"/run/hostside/a/api.sock\", uid = 1 }}\n{client}\n{end}\n"
    )
}

fn refused(text: &str) -> Vec<String> {
    Config::parse_all(text).err().unwrap_or_default()
}

/// The warnings `--check-config` gives of a config it takes.
fn warned(text: &str) -> Vec<String> {
    let cfg = Config::parse_all(text).unwrap_or_else(|p| panic!("{text}\n{p:#?}"));
    cfg.check_config_warnings_with("c.toml", &|_| Ok(7), true)
}

/// What the line reaches: the top, the runner, the client or the end.
fn at(place: &str, line: &str) -> String {
    match place {
        "top" => config(line, "", "", ""),
        "runner" => config("", line, "", ""),
        "client" => config("", "", line, ""),
        "end" => config("", "", "", line),
        _ => unreachable!(),
    }
}

#[test]
fn a_number_that_cannot_work_is_refused_by_its_key() {
    for (place, line, said) in [
        ("client", "timeout_max_ms = 0", "client a: timeout_max_ms must be at least 1: it is a session's whole lifetime, and 0 leaves no time to make a sandbox in"),
        ("client", "max_persistent = -8", "client a: max_persistent must be at least 0 (0: it keeps none)"),
        ("client", "protected_max = -1", "client a: protected_max must be at least 0 (0: it protects none)"),
        ("client", "persistent_unused_secs = 9223372036854775807", "client a: persistent_unused_secs must be at most 9223362036854775807 (0: idle time alone never deletes)"),
        ("end", "[budgets.b]\nmax_running = -1", "budget b: max_running must be at least 0 (0: nothing may run; leave it out for no cap)"),
        ("end", "[budgets.b]\ncpu_ms_day = -5", "budget b: cpu_ms_day must be at least 0 (0: nothing may run; leave it out for no cap)"),
        ("end", "[budgets.b]\ncpu_ms_month = -5", "budget b: cpu_ms_month must be at least 0 (0: nothing may run; leave it out for no cap)"),
        ("end", "[limits]\nclone_secs = 0", "limits.clone_secs must be at least 1: it is how long a create's git clone may take"),
        ("end", "[limits]\nclone_secs = 9223372036854775807", "limits.clone_secs must be at most 9223362036854775807: it is how long a create's git clone may take"),
        ("end", "[sweep]\nnetwork_open_secs = -1", "sweep.network_open_secs must be at least 0"),
        ("end", "[sweep]\npersistent_unused_secs = 9223372036854775807", "sweep.persistent_unused_secs must be at most 9223362036854775807 (0: idle time alone never deletes)"),
        ("end", "[sweep]\npersistent_warn_secs = 9223372036854775807", "sweep.persistent_warn_secs must be at most 9223362036854775807 (0: no warning before a kept sandbox is deleted for its age)"),
        ("end", "[sweep]\nreminder_secs = -1", "sweep.reminder_secs must be at least 0"),
        ("end", "[sweep]\nstarting_stale_secs = -1", "sweep.starting_stale_secs must be at least 0"),
        ("end", "[sweep]\nnotice_stale_secs = -1", "sweep.notice_stale_secs must be at least 0"),
        ("runner", "disk_reclaim_below_bytes = -1", "runner host1: disk_reclaim_below_bytes must be at least 0 (0: no disk-reclaim by it)"),
        ("runner", "disks_reclaim_target_bytes = -1", "runner host1: disks_reclaim_target_bytes must be at least 0 (0: disks_reclaim_above_bytes itself)"),
    ] {
        assert_eq!(refused(&at(place, line)), [said], "{line}");
    }
    // The default has nothing to be measured against, so the maximum alone is said.
    assert_eq!(refused(&at("client", "timeout_max_ms = 0\ntimeout_default_ms = 5")).len(), 1);
}

#[test]
fn a_value_that_works_and_may_surprise_is_taken_with_a_warning() {
    for (place, line, said) in [
        ("client", "extend_max_ms = 0", "client a: extend_max_ms is 0: "),
        ("client", "persistent_allowed = true", "client a: persistent_allowed is true and max_persistent is 0 (its default): it can keep no sandbox"),
        ("client", "persistent_allowed = true\nenvironments_max = 1", "client a: persistent_allowed is true and max_persistent is 0 (its default): it can keep no sandbox, and so can make no environment"),
        ("end", "[budgets.b]\nmax_running = 0", "budget b: max_running is 0: "),
        ("end", "[budgets.b]\ncpu_ms_day = 0", "budget b: cpu_ms_day is 0: "),
        ("end", "[limits]\nupload_max_bytes = 0", "limits.upload_max_bytes is 0: "),
        ("end", "[limits]\nupload_unpacked_max_bytes = 0", "limits.upload_unpacked_max_bytes is 0: "),
        ("end", "[limits]\nstream_byte_cap = 0", "limits.stream_byte_cap is 0: "),
        ("end", "[sweep]\nnetwork_open_secs = 0", "sweep.network_open_secs is 0: "),
        ("end", "[sweep]\nnetwork_open_secs = 200", "sweep.network_open_secs (200) is not more than sweep.network_warn_secs (300): "),
        ("end", "[sweep]\nreminder_secs = 0", "sweep.reminder_secs is 0: "),
        ("end", "[sweep]\nnetwork_warn_secs = -1", "sweep.network_warn_secs is -1: it works as 0, no warning; write 0"),
        ("end", "[sweep]\npersistent_warn_secs = -60", "sweep.persistent_warn_secs is -60: it works as 0, no warning; write 0"),
        ("end", "[sweep]\ninterval_secs = 0\n[profiles.p]\nallow = [\"a.example.com\"]\nopen_secs = 600", "profile p: open_secs does nothing with sweep.interval_secs = 0"),
        ("runner", "disk_reclaim_target_bytes = 5", "runner host1: disk_reclaim_target_bytes does nothing without disk_reclaim_below_bytes"),
        ("runner", "disks_reclaim_target_bytes = 5", "runner host1: disks_reclaim_target_bytes does nothing without disks_reclaim_above_bytes"),
    ] {
        let lines = warned(&at(place, line));
        assert_eq!(lines.len(), 1, "{line}: {lines:?}");
        assert!(lines[0].starts_with(&format!("c.toml: {said}")), "{line}: {lines:?}");
    }
    let lines = warned(&config("", "disk_reclaim_below_bytes = 5", "", "[sweep]\ninterval_secs = 0"));
    assert_eq!(lines, ["c.toml: runner host1: disk_reclaim_below_bytes does nothing with sweep.interval_secs = 0: no sweep runs to reclaim a disk"]);
}

/// 0 where the documents give it a meaning, and a number written for "no limit".
#[test]
fn what_the_documents_allow_is_taken_with_no_word() {
    for (place, line) in [
        ("client", "idle_secs = 0"),
        ("client", "persistent_unused_secs = 0"),
        ("client", "protected_max = 0"),
        ("client", "environments_max = 0"),
        ("client", "persistent_allowed = false\nmax_persistent = 0"),
        ("client", "trusted = true"),
        ("client", "timeout_max_ms = 9223372036854775807"),
        ("client", "extend_max_ms = 9223372036854775807"),
        ("client", "persistent_allowed = true\nmax_persistent = 9223372036854775807"),
        ("client", "idle_secs = 9223372036854775807"),
        ("end", "[logs]\nretention_secs = 0"),
        ("end", "[limits]\nsnapshot_expiration_max_ms = 0"),
        ("end", "[sweep]\ninterval_secs = 0"),
        ("end", "[sweep]\npersistent_unused_secs = 0"),
        ("end", "[sweep]\nnetwork_warn_secs = 0"),
        ("end", "[sweep]\npersistent_warn_secs = 0"),
        ("end", "[sweep]\nnetwork_open_secs = 9223372036854775807"),
        ("end", "[sweep]\nreminder_secs = 9223372036854775807"),
        ("end", "[sweep]\ndelete_delay_ms = 0"),
        ("runner", "disk_reclaim_below_bytes = 0\ndisk_reclaim_target_bytes = 0"),
    ] {
        assert_eq!(warned(&at(place, line)), Vec::<String>::new(), "{line}");
    }
}

#[test]
fn a_count_written_for_no_limit_stays_one_in_the_derived_workspaces_max() {
    let cfg = Config::parse_all(&at("client", "persistent_allowed = true\nmax_persistent = 9223372036854775807")).unwrap();
    assert_eq!(cfg.workspaces_max("a"), i64::MAX);
}

/// A client that asks for the longest time its config gives has a deadline, which the runner
/// judges; it was a panic here, or in a release a deadline in the past.
#[tokio::test]
async fn the_longest_timeout_of_a_config_that_sets_no_limit_is_a_deadline() {
    let h = start_with(|s| s.replace("timeout_max_ms = 600000\n", "timeout_max_ms = 9223372036854775807\n")).await;
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(serde_json::json!({"timeout_ms": i64::MAX}))).await;
    let text = String::from_utf8_lossy(&r.body).into_owned();
    assert!(r.status == 400 && text.contains("this host allows at most 1440 min per session"), "{} {text}", r.status);
}

#[test]
fn a_socket_path_has_one_spelling_and_fits_a_socket() {
    let client = |path: &str| refused(&config("", "", "", &format!("[clients.b]\nlisten = {{ path = \"{path}\", uid = 2 }}")));
    let control = |path: &str| refused(&config("", "", "", &format!("[control]\nlisten = {{ path = \"{path}\", uid = 2 }}")));
    for bad in ["/run/hostside//a/api.sock", "/run/./hostside/b.sock", "/run/hostside/x/../a/api.sock", "/run/hostside/b/"] {
        for (who, lines) in [("client b", client(bad)), ("control", control(bad))] {
            assert_eq!(lines, [format!("{who}: listen.path must have no `.`, `..` or empty part, so that it is compared with the other sockets' paths as it is written ({bad})")]);
        }
    }
    assert_eq!(client("b.sock"), ["client b: listen.path must be an absolute path"]);
    assert_eq!(control("b.sock"), ["control: listen.path must be an absolute path"]);
    let most = if cfg!(target_os = "macos") { 103 } else { 107 };
    let path = |n: usize| format!("/run/{}", "x".repeat(n - 5));
    assert_eq!(client(&path(most)), Vec::<String>::new());
    assert_eq!(client(&path(most + 1)), [format!("client b: listen.path is {} bytes, and a socket's path is at most {most} ({})", most + 1, path(most + 1))]);
    // A path the client's name makes, and the runner's.
    let long = "n".repeat(110);
    let lines = refused(&config("", "", "", &format!("[clients.{long}]\nlisten = {{ uid = 1 }}")));
    assert!(lines.len() == 1 && lines[0].starts_with(&format!("client {long}: listen.path is ")), "{lines:?}");
    let lines = refused(&config("", "", "", "").replace("/run/hostside-runner/api.sock", "/run/../api.sock"));
    assert!(lines.len() == 1 && lines[0].starts_with("runner host1: socket must have no `.`"), "{lines:?}");
}

#[test]
fn a_listener_on_a_runners_socket_is_refused() {
    let said = "listen.path /run/hostside-runner/api.sock is runner host1's socket: the broker would take the runner's place there, and reach no runner";
    let lines = refused(&config("", "", "", "[clients.b]\nlisten = { path = \"/run/hostside-runner/api.sock\", uid = 2 }"));
    assert_eq!(lines, [format!("client b: {said}")]);
    let lines = refused(&config("", "", "", "[control]\nlisten = { path = \"/run/hostside-runner/api.sock\", uid = 2 }"));
    assert_eq!(lines, [format!("control: {said}")]);
    // Two names for one runner are one runner: taken, and said.
    let lines = warned(&config("[runners.host2]\nsocket = \"/run/hostside-runner/api.sock\"", "", "runner = \"host1\"", ""));
    assert_eq!(lines, ["c.toml: runner host2: socket is runner host1's too: the two names are one runner"]);
}

#[test]
fn a_client_with_no_runner_named_among_several_is_named() {
    let lines = refused(&config("[runners.host2]\nsocket = \"/run/host2/api.sock\"", "", "", "[clients.b]\nrunner = \"host1\"\nlisten = { uid = 2 }"));
    assert_eq!(lines, ["client a: no runner is named: with more than one runner, every client names its runner (host1, host2)"]);
}

/// `--check-config` says of a pattern what the start would have stopped on, by the entry's place
/// and not its text, which may be the secret.
#[tokio::test]
async fn the_check_reads_the_secret_patterns() {
    let h = start().await;
    let good = std::fs::read_to_string(&h.config).unwrap();
    let file = h.dir.join("patterns.toml");
    for (patterns, said) in [
        (r#"["ok-[0-9]+", "[unclosed"]"#, "secret_patterns_extra: entry 2 is an invalid regex"),
        (r#"["x{1000}{1000}{1000}"]"#, "secret_patterns_extra: entry 1 is too large a regex"),
        (r#"["ok-[0-9]+", ""]"#, "secret_patterns_extra: entry 2 matches the empty string, so it would refuse what holds no secret"),
        (r#"["(secret)?"]"#, "secret_patterns_extra: entry 1 matches the empty string, so it would refuse what holds no secret"),
        (r#"["(?P<n>a)", "(?P<n>b)"]"#, "secret_patterns_extra: the entries do not make one regex together (they are too large, or two have a group of one name)"),
    ] {
        std::fs::write(&file, format!("secret_patterns_extra = {patterns}\n{good}")).unwrap();
        let (code, _, err) = check_config(&file);
        assert_eq!(code, Some(1), "{patterns}: {err}");
        assert_eq!(err.trim_end(), format!("hostsided: {}: {said}", file.display()));
    }
    std::fs::write(&file, format!("secret_patterns_extra = [\"ok-[0-9]+\"]\n{good}")).unwrap();
    assert_eq!(check_config(&file).0, Some(0));
}
