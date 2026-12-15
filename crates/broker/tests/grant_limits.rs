//! HS-120, the binary: a grant's `limits` is read by the gateway's keys and
//! value types when the config is loaded, so `hostsided --check-config`
//! refuses a typo or a value of the wrong type, naming the client, the grant
//! and the key, one line per key at fault; and a start (`--config PATH`)
//! refuses the same file with the same lines and starts nothing. Before, such
//! a config loaded, and the gateway refused the grant at the first create
//! (`bad_limits`): too late for an operator to catch. A TOML float that is
//! not finite (`nan`, `inf`) is refused the same way, on the table as written:
//! as JSON it would be `null`, which the gateway reads as a limit left out,
//! and the ceiling's number applies in its place. A `limits` that is not a
//! table (an array, whose items the gateway reads as the keys in order;
//! HS-120's recheck) is refused as one: no key is looked for.
//! What a value *is* (under 1, or over the capability's ceiling) is not the
//! broker's to judge, as it does not read the menu: such a grant loads here,
//! and is hostside-check's and the gateway's to refuse.

mod common;
use common::*;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A directory of this test's own, with its `config.toml`.
struct Cfg {
    dir: PathBuf,
    path: PathBuf,
}

impl Cfg {
    fn new(tag: &str) -> Cfg {
        let dir = std::env::temp_dir().join(format!("sbx-grant-limits-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        Cfg { dir, path }
    }

    /// The harness's config, with its paths under this directory.
    fn base(&self) -> String {
        base_config(
            self.dir.join("runner.sock").to_str().unwrap(),
            self.dir.to_str().unwrap(),
            1000,
        )
    }

    /// The harness's config and `assistant` with one grant, `chat.completions`, whose table
    /// is `grant`: its lines, or a `[clients.assistant.grants."chat.completions"]` table.
    fn text(&self, grant: &str) -> String {
        let grant = if grant.starts_with('[') {
            format!("{grant}\n")
        } else {
            format!("[clients.assistant.grants.\"chat.completions\"]\n{grant}\n")
        };
        format!("{}\n{grant}", self.base().trim_end_matches('\n'))
    }

    /// Written to the file, then `--check-config` on it: (exit code, stdout, stderr).
    fn check(&self, text: &str) -> (Option<i32>, String, String) {
        std::fs::write(&self.path, text).unwrap();
        check_config(&self.path)
    }

    fn shown(&self) -> String {
        self.path.display().to_string()
    }
}

impl Drop for Cfg {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const KEYS: &str =
    "the gateway takes per_day, per_minute, concurrent, body_max_bytes, response_max_bytes alone";

/// Refused grants, each with the lines of its refusal, without the fixed start
/// `hostsided: <path>: `: an unknown key, a value of the wrong type, several at
/// fault with good ones beside them, a float that is not finite (which JSON
/// would make a limit left out), the limits written as a sub-table, and a
/// `limits` that is not a table (the recheck's array among them).
fn refused() -> Vec<(&'static str, Vec<String>)> {
    vec![
        ("limits = { bogus = 1 }", vec![format!("client assistant: grant \"chat.completions\" limits: unknown key \"bogus\": {KEYS}")]),
        // The seen case: a good key beside the unknown one, which alone is said.
        ("limits = { per_day = 100, bogus = 1 }", vec![format!("client assistant: grant \"chat.completions\" limits: unknown key \"bogus\": {KEYS}")]),
        ("limits = { per_week = 100 }", vec![format!("client assistant: grant \"chat.completions\" limits: unknown key \"per_week\": {KEYS}")]),
        ("limits = { per_day = \"5\" }", vec!["client assistant: grant \"chat.completions\" limits: per_day = \"5\": a limit is a whole number".to_string()]),
        ("limits = { per_day = -1 }", vec!["client assistant: grant \"chat.completions\" limits: per_day = -1: a limit is a whole number".to_string()]),
        (
            "limits = { per_day = 5, concurrent = 1.5, max_secs = 60 }",
            vec![
                "client assistant: grant \"chat.completions\" limits: concurrent = 1.5: a limit is a whole number".to_string(),
                format!("client assistant: grant \"chat.completions\" limits: unknown key \"max_secs\": {KEYS}"),
            ],
        ),
        // The review's case: `nan` passed `--check-config`, and the ceiling applied in its place.
        ("limits = { per_day = nan }", vec!["client assistant: grant \"chat.completions\" limits: per_day = nan: a limit is a whole number".to_string()]),
        (
            "limits = { per_day = 100, per_minute = inf, concurrent = -inf }",
            vec![
                "client assistant: grant \"chat.completions\" limits: concurrent = -inf: a limit is a whole number".to_string(),
                "client assistant: grant \"chat.completions\" limits: per_minute = inf: a limit is a whole number".to_string(),
            ],
        ),
        ("limits = { per_day = 1979-05-27 }", vec!["client assistant: grant \"chat.completions\" limits: per_day = 1979-05-27: a limit is a whole number".to_string()]),
        (
            "[clients.assistant.grants.\"chat.completions\".limits]\nper_day = 5\nper_minute = nan",
            vec!["client assistant: grant \"chat.completions\" limits: per_minute = nan: a limit is a whole number".to_string()],
        ),
        // The recheck's case: an array, which the gateway's type would read as the keys in
        // order, the `nan` as a `per_day` left out.
        ("limits = [nan, 1, 1, 1, 1]", vec!["client assistant: grant \"chat.completions\" limits must be a table/object".to_string()]),
        ("limits = [1, 2]", vec!["client assistant: grant \"chat.completions\" limits must be a table/object".to_string()]),
        ("limits = 5", vec!["client assistant: grant \"chat.completions\" limits must be a table/object".to_string()]),
    ]
}

/// The lines as the binary prints them, each behind the program's name and the file.
fn printed(c: &Cfg, lines: &[String]) -> String {
    lines.iter().map(|l| format!("hostsided: {}: {l}\n", c.shown())).collect()
}

#[test]
fn check_config_refuses_a_bad_limit_naming_the_client_the_grant_and_the_key() {
    let c = Cfg::new("check");
    for (grant, lines) in refused() {
        let (code, out, err) = c.check(&c.text(grant));
        assert_eq!(code, Some(1), "{grant}: {out}{err}");
        assert!(out.is_empty(), "{grant}: {out}");
        assert_eq!(err, printed(&c, &lines), "{grant}");
    }
    // Two clients at fault, each its own line in the config's order, and the third's grant,
    // which is right, not said.
    let three = format!(
        "{}\n[clients.chatbot-a.grants.\"chat.completions\"]\nlimits = {{ per_day = \"x\" }}\n\n[clients.chatbot-b.grants.\"chat.completions\"]\nlimits = {{ per_day = 1 }}\n",
        c.text("limits = { bogus = 1 }")
    );
    let (code, out, err) = c.check(&three);
    assert_eq!(code, Some(1), "{out}{err}");
    assert!(out.is_empty(), "{out}");
    assert_eq!(
        err,
        printed(
            &c,
            &[
                format!("client assistant: grant \"chat.completions\" limits: unknown key \"bogus\": {KEYS}"),
                "client chatbot-a: grant \"chat.completions\" limits: per_day = \"x\": a limit is a whole number".to_string(),
            ]
        )
    );
    // Fixed: the file passes, stdout is the report alone, and the grant is in it; nothing of
    // its limits, which are the gateway's to judge.
    let (code, out, err) = c.check(&c.text(
        "limits = { per_day = 100, per_minute = 5, concurrent = 1, body_max_bytes = 1024, response_max_bytes = 4096 }",
    ));
    assert_eq!(code, Some(0), "{err}");
    assert!(err.is_empty(), "{err}");
    assert!(out.contains(&format!("config OK: {}: 3 client(s), 1 runner(s)\n", c.shown())), "{out}");
    assert!(
        out.lines().any(|l| l == "client assistant: grants chat.completions; none is given unless a create names it (no default_grant_set)"),
        "{out}"
    );
    assert!(
        !out.lines().filter(|l| l.starts_with("client ")).any(|l| l.contains("limits")),
        "nothing of the limits, which are the gateway's to judge: {out}"
    );
    // A value the broker does not judge, as it does not read the menu: 0, and the most a TOML
    // whole number can be. Loaded here; hostside-check and the gateway refuse it.
    for ok in ["limits = { per_day = 0 }", "limits = { per_day = 9223372036854775807 }"] {
        let (code, out, err) = c.check(&c.text(ok));
        assert_eq!(code, Some(0), "{ok}: {err}{out}");
    }
}

/// `hostsided --config PATH`: the start. Waited for as long as a refusal takes;
/// a broker still running after `secs` is killed, and the test fails on it.
/// (exit code, stderr)
fn start(path: &Path, secs: u64) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .arg("--config")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(secs);
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the broker is still running {secs} s after a start on {}: the config was not refused", path.display());
            }
        }
    };
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    (status.code(), err)
}

#[test]
fn a_start_refuses_the_same_config_and_starts_nothing() {
    let c = Cfg::new("start");
    for (grant, lines) in refused() {
        std::fs::write(&c.path, c.text(grant)).unwrap();
        let (code, err) = start(&c.path, 20);
        assert_eq!(code, Some(1), "{grant}: {err}");
        // The lines `--check-config` gives, and no log line: nothing was started.
        assert_eq!(err, printed(&c, &lines), "{grant}");
        assert!(!c.dir.join("broker.db").exists(), "{grant}: the database was made");
        assert!(!c.dir.join("assistant").exists(), "{grant}: a client's socket directory was made");
    }
}
