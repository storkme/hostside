//! The config's renames of 2026-12-06, end to end, and the `/v1` sizes under
//! both their names. The old key names are still taken, `--check-config` and
//! the start say each once, and a key under both names is refused.

mod common;
use common::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// A directory of this test's own, with its `config.toml`.
struct Cfg {
    dir: PathBuf,
    path: PathBuf,
}

impl Cfg {
    fn new(tag: &str, text: &str) -> Cfg {
        let dir = std::env::temp_dir().join(format!("sbx-names-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, text).unwrap();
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

    fn shown(&self) -> String {
        self.path.display().to_string()
    }
}

impl Drop for Cfg {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `hostsided --check-config PATH`: (exit code, stdout, stderr).
fn check(path: &Path) -> (Option<i32>, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .arg("--check-config")
        .arg(path)
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

/// The harness's config under the old key names of 2026-12-06, all seven at
/// least once, from the same text under the new ones. The harness's config
/// sets no create's default size, so the two are added under `chatbot-a`
/// (with its other sizes) before the rename; the values are the defaults the
/// broker would give, so the config means the same.
fn old_names(base: &str) -> String {
    base.replacen(
            "disk_mib_max = 8192\n",
            "disk_mib_max = 8192\nmem_mib_default = 512\ndisk_mib_default = 1024\n",
            1,
        )
        .replace("[budgets.", "[cap_groups.")
        .replace("budget = \"", "cap_group = \"")
        .replace("widen = \"own-profiles\"", "switch = \"own-profiles\"")
        .replace("mem_mib_max = 2048", "mem_mb_max = 2048")
        .replace("disk_mib_max = 8192", "disk_mb_max = 8192")
        .replace("mem_mib_default = 512", "mem_mb_default = 512")
        .replace("disk_mib_default = 1024", "disk_mb_default = 1024")
}

/// The seven renames, in the order the file made by `old_names` is said in:
/// the table, then the client keys as the config lists them, each where it
/// was first met (`assistant`'s `cap_group`, then all of `chatbot-a`'s).
const RENAMES: [(&str, &str); 7] = [
    ("cap_groups", "budgets"),
    ("cap_group", "budget"),
    ("switch", "widen"),
    ("mem_mb_max", "mem_mib_max"),
    ("mem_mb_default", "mem_mib_default"),
    ("disk_mb_max", "disk_mib_max"),
    ("disk_mb_default", "disk_mib_default"),
];

/// The line `--check-config` and the start say for an old key name.
fn said(path: &str, old: &str, new: &str) -> String {
    format!("{path}: `{old}` is now `{new}`; the old name is accepted for now")
}

/// `--check-config`'s line for an old key name: a warning on stderr, behind
/// the program's name, as hostside-gateway's are.
fn warning(path: &str, old: &str, new: &str) -> String {
    format!("hostsided: WARNING: {}", said(path, old, new))
}

#[test]
fn check_config_says_each_old_key_name_once_with_the_file() {
    let c = Cfg::new("said", "");
    // Under the new names only: nothing is said.
    std::fs::write(&c.path, c.base()).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("config OK"), "{out}");
    assert!(!out.contains("is now `"), "{out}");
    assert!(err.is_empty(), "{err}");
    // Under the old ones (three clients, so `cap_group` is in the file three
    // times): one line each on stderr, a warning behind the program's name,
    // and stdout the report alone; still a valid config.
    let old = old_names(&c.base());
    assert_ne!(old, c.base());
    // Every old name is in the file, and no new one beside it.
    for (old_key, _) in RENAMES {
        assert!(old.contains(old_key), "{old_key} is not in the file");
    }
    assert!(!old.contains("[budgets.") && !old.contains("budget = \"") && !old.contains("widen =") && !old.contains("_mib"), "{old}");
    std::fs::write(&c.path, &old).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(0), "{err}");
    let p = c.shown();
    let warnings: Vec<String> = RENAMES.iter().map(|(old, new)| warning(&p, old, new)).collect();
    assert_eq!(err.lines().collect::<Vec<_>>(), warnings, "stderr is the seven warnings, in order, and nothing else");
    assert!(err.ends_with('\n'), "{err}");
    // Nothing of them on stdout, which is the report, the same as ever.
    assert!(!out.contains("is now `") && !out.contains("WARNING"), "{out}");
    assert!(out.contains("config OK") && out.contains("72 long calls in all"), "{out}");
    // A key under both names is refused: nothing on stdout, and on stderr one line that names both, and no warning.
    let both = format!("{}\nmem_mb_default = 768\nmem_mib_default = 768\n", old.trim_end_matches('\n'));
    std::fs::write(&c.path, &both).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(1));
    assert!(out.is_empty(), "{out}");
    assert!(
        err.lines().all(|l| l.starts_with("hostsided: ") && !l.contains("WARNING")),
        "a refusal is no warning\n{err}"
    );
    assert_eq!(
        err,
        format!(
            "hostsided: {}: client chatbot-b: `mem_mb_default` is now `mem_mib_default`, and the config gives both: keep `mem_mib_default` alone\n",
            c.shown()
        )
    );
    let both_tables = old.replacen("[runners.host1]", "[budgets.extra]\n[runners.host1]", 1);
    std::fs::write(&c.path, both_tables).unwrap();
    let (code, _, err) = check(&c.path);
    assert_eq!(code, Some(1));
    assert!(
        err.contains(&format!("{}: `cap_groups` is now `budgets`, and the config gives both: keep `budgets` alone", c.shown())),
        "{err}"
    );
}

/// compat(HS-86): `[agents.<name>]` and `[control] share_agent_uid` are still read, and said once each;
/// the old and the new name together are refused.
#[test]
fn check_config_says_the_old_table_of_the_clients_and_the_old_share_key() {
    let c = Cfg::new("oldclients", "");
    let uid = 1000;
    let control = format!(
        "\n[control]\nlisten = {{ kind = \"unix\", path = \"{}/control.sock\", uid = {uid} }}\nshare_client_uid = true\n",
        c.dir.display()
    );
    let base = format!("{}{control}", c.base());
    let old = base.replace("[clients.", "[agents.").replace("share_client_uid", "share_agent_uid");
    assert_ne!(old, base);
    std::fs::write(&c.path, &old).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(0), "{err}");
    let p = c.shown();
    assert_eq!(
        err.lines().take(2).collect::<Vec<_>>(),
        [warning(&p, "agents", "clients"), warning(&p, "share_agent_uid", "share_client_uid")],
        "{err}"
    );
    // The third line is the start's own note about the shared uid, not a name.
    assert_eq!(err.lines().count(), 3, "{err}");
    assert!(out.contains("config OK") && out.contains("client(s)") && !out.contains("agent"), "{out}");
    // Old and new together: one line that names both.
    let both = format!("{}\n[clients.extra]\nlisten = {{ path = \"{}/extra.sock\", uid = {uid} }}\n", old.trim_end_matches('\n'), c.dir.display());
    std::fs::write(&c.path, both).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(1));
    assert!(out.is_empty(), "{out}");
    assert!(err.contains(&format!("{p}: `agents` is now `clients`, and the config gives both: keep `clients` alone")), "{err}");
}

/// compat(HS-36): an old path or user name in the config is said, once each, and the config is still valid.
#[test]
fn check_config_says_an_old_path_and_an_old_user_name() {
    let c = Cfg::new("oldpaths", "");
    let base = c.base();
    std::fs::write(&c.path, &base).unwrap();
    let (code, _, err) = check(&c.path);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let runner_sock = c.dir.join("runner.sock");
    let old = base.replace(runner_sock.to_str().unwrap(), "/run/sb-runner/api.sock");
    assert_ne!(old, base);
    std::fs::write(&c.path, &old).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(
        err,
        format!(
            "hostsided: WARNING: {}: `runners.host1.socket` is /run/sb-runner/api.sock: the name is now /run/hostside-runner/api.sock; the old one is read through 0.3.x and removed in 0.4.0\n",
            c.shown()
        )
    );
    assert!(out.contains("config OK"), "{out}");
}

#[test]
fn check_config_says_each_clients_grants_and_how_they_reach_a_sandbox() {
    let c = Cfg::new("grants", "");
    // The harness's config: no client has a grant, so no line.
    std::fs::write(&c.path, c.base()).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(0), "{err}");
    assert!(!out.contains(": grants "), "{out}");
    // Grants for two of the three; a default set for one of them (its keys go under
    // the client's own header, not under a grant's table).
    let with_grants = format!(
        "{}\n\
         [clients.assistant.grants.\"github.pr\"]\n\
         [clients.assistant.grants.\"git.push\"]\n\
         [clients.assistant.grants.\"git.fetch\"]\n\
         [clients.chatbot-a.grants.\"github.pr\"]\n\
         [clients.chatbot-a.grants.\"git.fetch\"]\n",
        c.base()
            .replacen(
                "[clients.chatbot-a]\n",
                "[clients.chatbot-a]\ngrant_sets = { readonly = [\"git.fetch\", \"git.fetch\"] }\ndefault_grant_set = \"readonly\"\n",
                1,
            )
            .trim_end_matches('\n')
    );
    std::fs::write(&c.path, &with_grants).unwrap();
    let (code, out, err) = check(&c.path);
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("client ")).collect();
    assert_eq!(
        lines,
        [
            "client assistant: grants git.fetch, git.push, github.pr; none is given unless a create names it (no default_grant_set)",
            "client chatbot-a: grants git.fetch, github.pr; none is given unless a create names it or the default_grant_set \"readonly\" gives it (git.fetch)",
        ]
    );
    // After the clients' line and before the audit's.
    let at = |word: &str| out.lines().position(|l| l.contains(word)).unwrap();
    assert!(at("long calls in all") < at("client assistant: grants") && at("client chatbot-a: grants") < at("audit: kept"), "{out}");
}

/// The broker as it is started (`--config PATH`), its stderr read until the
/// log has what is looked for (the lines so far, once all of them are read),
/// or `secs` pass: (the lines, the child).
async fn start_broker(path: &Path, until: impl Fn(&[String]) -> bool, secs: u64) -> (Vec<String>, tokio::process::Child) {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .arg("--config")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut lines = BufReader::new(stderr).lines();
    let mut seen = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    while tokio::time::Instant::now() < deadline {
        let line = match tokio::time::timeout_at(deadline, lines.next_line()).await {
            Ok(Ok(Some(l))) => l,
            _ => break,
        };
        seen.push(line);
        if until(&seen) {
            break;
        }
    }
    (seen, child)
}

/// Started with every client listening: one `listening (unix)` line per client.
fn listening(seen: &[String]) -> bool {
    seen.iter().filter(|l| l.contains("listening (unix)")).count() == 3
}

#[tokio::test]
async fn the_start_logs_each_old_key_name_once() {
    let c = Cfg::new("start", "");
    let old = old_names(&c.base());
    std::fs::write(&c.path, &old).unwrap();
    let p = c.shown();
    let (seen, mut child) = start_broker(&c.path, listening, 30).await;
    assert!(listening(&seen), "the broker did not start:\n{}", seen.join("\n"));
    let log = seen.join("\n");
    // Each old name once, as a warning, before any listener is bound.
    for (old, new) in RENAMES {
        let line = said(&p, old, new);
        let n = log.lines().filter(|l| l.contains(&line)).count();
        assert_eq!(n, 1, "{line}: said {n} times\n{log}");
        assert!(
            log.lines().any(|l| l.contains("WARN") && l.contains(&line)),
            "not a warning: {line}\n{log}"
        );
    }
    // Seven lines in all, each before the start.
    assert_eq!(log.lines().filter(|l| l.contains("is now `")).count(), RENAMES.len(), "{log}");
    let at = |word: &str| log.lines().position(|l| l.contains(word)).unwrap();
    for (old, _) in RENAMES {
        let said = format!("`{old}` is now");
        assert!(at(&said) < at("listening (unix)"), "{said} not said before the start\n{log}");
    }
    child.kill().await.unwrap();
    // Under the new names only, nothing is said, and the broker starts all the same.
    let new = c.base();
    std::fs::write(&c.path, &new).unwrap();
    let (seen, mut child) = start_broker(&c.path, listening, 30).await;
    assert!(listening(&seen), "{}", seen.join("\n"));
    assert!(!seen.iter().any(|l| l.contains("is now `")), "{}", seen.join("\n"));
    child.kill().await.unwrap();
}

#[tokio::test]
async fn the_sizes_go_by_either_name_on_v1_and_every_object_has_both() {
    let h = start().await;
    let both = |o: &Value| (o["mem_mb"].as_i64(), o["mem_mib"].as_i64(), o["disk_mb"].as_i64(), o["disk_mib"].as_i64());
    // The new names.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"mem_mib": 768, "disk_mib": 1024}))).await;
    assert_eq!(r.status, 201, "{}", r.json());
    let o = r.json();
    assert_eq!(both(&o), (Some(768), Some(768), Some(1024), Some(1024)), "{o}");
    // The runner was asked for the size once, under its own name.
    let asked = h.reqs_to("POST", "/v1/vms")[0].json();
    assert_eq!((asked["mem_mib"].as_i64(), asked["disk"]["new_mib"].as_i64()), (Some(768), Some(1024)), "{asked}");
    // The old names: the same.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"mem_mb": 640, "disk_mb": 1280}))).await;
    assert_eq!(r.status, 201, "{}", r.json());
    assert_eq!(both(&r.json()), (Some(640), Some(640), Some(1280), Some(1280)));
    // None: the default, 512 MiB of memory since 2026-12-06.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(r.status, 201);
    let plain = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(both(&r.json()), (Some(512), Some(512), Some(2048), Some(2048)));
    // Both names of one field: 400, and the message names both.
    for (body, words) in [
        (json!({"mem_mb": 512, "mem_mib": 512}), ("mem_mb", "mem_mib")),
        (json!({"disk_mb": 512, "disk_mib": 512}), ("disk_mb", "disk_mib")),
    ] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(body.clone())).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{body}: {}", r.json());
        let m = r.json()["error"]["message"].as_str().unwrap().to_string();
        assert!(m.contains(words.0) && m.contains(words.1) && m.contains("the same field"), "{m}");
    }
    async fn bad(h: &H, body: Value) -> Resp {
        h.call("assistant", "POST", "/v1/sandboxes", Some(body)).await
    }
    assert_eq!((bad(&h, json!({"mem_mib": 0})).await.status, bad(&h, json!({"disk_mib": "big"})).await.status), (400, 400));
    let r = bad(&h, json!({"mem_mib": 1025})).await;
    assert_eq!(r.code(), "broker_quota", "still refused over mem_mib_max (1024): {}", r.json());
    // Every object that carries one name carries the other with the same value: the get, the
    // list, the status, the stop.
    let get = h.call("assistant", "GET", &sb(&plain, ""), None).await.json();
    assert_eq!(both(&get), (Some(512), Some(512), Some(2048), Some(2048)));
    let list = h.call("assistant", "GET", "/v1/sandboxes", None).await.json();
    assert_eq!(list["sandboxes"].as_array().unwrap().len(), 3);
    for o in list["sandboxes"].as_array().unwrap() {
        assert_eq!(o["mem_mb"], o["mem_mib"], "{o}");
        assert_eq!(o["disk_mb"], o["disk_mib"], "{o}");
        assert!(o["mem_mib"].is_i64() && o["disk_mib"].is_i64(), "{o}");
    }
    let status = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(status["sandboxes"].as_array().unwrap().len(), 3);
    assert!(status["sandboxes"].as_array().unwrap().iter().all(|o| o["mem_mib"] == o["mem_mb"] && o["disk_mib"] == o["disk_mb"]));
    // The status's own caps carry each size under both its names, and `budget` beside `cap_group`.
    let caps = &status["caps"];
    assert_eq!(
        (caps["mem_mb_max"].as_i64(), caps["mem_mib_max"].as_i64(), caps["disk_mb_max"].as_i64(), caps["disk_mib_max"].as_i64()),
        (Some(1024), Some(1024), Some(4096), Some(4096)),
        "{caps}"
    );
    assert_eq!((status["cap_group"].as_str(), status["budget"].as_str()), (Some("assistant"), Some("assistant")));
    let stopped = h.call("assistant", "POST", &sb(&plain, "/stop"), None).await.json();
    assert_eq!(both(&stopped), (Some(512), Some(512), Some(2048), Some(2048)), "{stopped}");
    // A resume grows the disk under either name; both is 400.
    let kept = h.create("assistant", json!({"persistent": true, "disk_mib": 1024})).await;
    assert_eq!(both(&h.call("assistant", "GET", &sb(&kept, ""), None).await.json()), (Some(512), Some(512), Some(1024), Some(1024)));
    h.stop("assistant", &kept).await;
    let r = h.call("assistant", "POST", &sb(&kept, "/resume"), Some(json!({"disk_mib": 1536}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(both(&r.json()), (Some(512), Some(512), Some(1536), Some(1536)));
    h.stop("assistant", &kept).await;
    let r = h.call("assistant", "POST", &sb(&kept, "/resume"), Some(json!({"disk_mb": 2048}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(both(&r.json()), (Some(512), Some(512), Some(2048), Some(2048)));
    h.stop("assistant", &kept).await;
    for (body, words) in [
        (json!({"disk_mb": 4096, "disk_mib": 4096}), ("disk_mb", "disk_mib")),
        (json!({"disk_mib": 1024}), ("disk_mib", "grow")),
    ] {
        let r = h.call("assistant", "POST", &sb(&kept, "/resume"), Some(body.clone())).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{body}: {}", r.json());
        let m = r.json()["error"]["message"].as_str().unwrap().to_string();
        assert!(m.contains(words.0) && m.contains(words.1), "{m}");
    }
    let r = h.call("assistant", "POST", &sb(&kept, "/resume"), Some(json!({"disk_mib": 4097}))).await;
    let e = r.json();
    assert_eq!((r.status, r.code().as_str(), e["error"]["cap"].as_str()), (403, "broker_quota", Some("disk")), "{e}");
}

#[tokio::test]
async fn a_client_with_no_budget_counts_alone_and_shows_no_group() {
    // Two clients with no `budget`, the assistant and chatbot-b; chatbot-a alone in the bot's, which has room
    // for one. A budgetless client's running count and CPU ledger are its own alone, and each of those is shown
    // where a shared one would refuse or sum: `[budgets.assistant]` (max_running = 3) is still in the config and
    // must not bound the assistant; no budgetless client may be counted in `bot`; and the two share no ledger.
    let h = start_with(|s| {
        let s = s.replace("[clients.assistant]\nbudget = \"assistant\"\n", "[clients.assistant]\n");
        let s = s.replace("[clients.chatbot-b]\nbudget = \"bot\"\n", "[clients.chatbot-b]\n");
        s.replace("[budgets.bot]\nmax_running = 2", "[budgets.bot]\nmax_running = 1")
    })
    .await;
    let refused = |r: Resp| {
        let e = r.json();
        (r.status, r.code(), e["error"]["scope"].as_str().map(str::to_string), e["error"]["message"].as_str().map(str::to_string))
    };
    // The assistant first, so that `bot`'s count is taken with its guests already running: four, one more than
    // `[budgets.assistant]` allows, and nothing refuses the fourth.
    let mut a = Vec::new();
    for _ in 0..4 {
        a.push(h.create("assistant", json!({})).await);
    }
    // chatbot-b, no budget either: two of its own. Six guests of no budget are running now.
    let mut b = Vec::new();
    for _ in 0..2 {
        b.push(h.create("chatbot-b", json!({})).await);
    }
    // None of the six is counted in `bot`: chatbot-a takes its one place ...
    let c = h.create("chatbot-a", json!({})).await;
    // ... and its next is refused on a count of `bot`'s alone: one, its own.
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(
        refused(r),
        (
            403,
            "broker_quota".to_string(),
            Some("group".to_string()),
            Some("cap group bot has 1 running sandboxes; the cap is 1".to_string())
        )
    );
    // `bot`, full, does not bound the assistant: a fifth of its own.
    a.push(h.create("assistant", json!({})).await);
    // What each budgetless one sees of itself: no group to name, under either key; the caps of a budget that
    // sets nothing (its workspace ceiling is its `max_persistent` plus `protected_max` plus 8, the runner's default slots); and its
    // own sandboxes alone.
    for (client, n, workspaces_max) in [("assistant", 5, 14), ("chatbot-b", 2, 15)] {
        let s = h.call(client, "GET", "/v1/status", None).await.json();
        assert_eq!((s["cap_group"].clone(), s["budget"].clone()), (Value::Null, Value::Null), "{client}: no budget: no group to name");
        assert!(
            s["caps"]["running"].is_null() && s["caps"]["cpu_ms_month"].is_null() && s["caps"]["cpu_ms_day"].is_null(),
            "{client}: {}",
            s["caps"]
        );
        assert_eq!(
            (s["caps"]["vcpus_per_sandbox"].as_i64(), s["caps"]["workspaces_max"].as_i64()),
            (Some(2), Some(workspaces_max)),
            "{client}"
        );
        assert_eq!(s["sandboxes"].as_array().unwrap().len(), n, "{client}: its own sandboxes alone");
    }
    let bot = h.call("chatbot-a", "GET", "/v1/status", None).await.json();
    assert_eq!((bot["cap_group"].as_str(), bot["budget"].as_str()), (Some("bot"), Some("bot")));
    assert_eq!((bot["caps"]["running"].as_i64(), bot["usage"]["group_cpu_ms"].as_i64()), (Some(1), Some(0)));
    // The CPU ledger, with something in it: an ended session's CPU (the runner's report) goes to its client.
    // One ended session each ...
    h.stop("assistant", &a[0]).await;
    h.stop("chatbot-b", &b[0]).await;
    h.stop("chatbot-a", &c).await;
    // ... and each status shows its own 1433 ms as its group's: a group of one. The assistant's is not
    // chatbot-b's too (2866), nor every client's (4299, which `pool_cpu_ms` alone sums); `bot`'s is chatbot-a's.
    for client in ["assistant", "chatbot-b", "chatbot-a"] {
        let s = h.call(client, "GET", "/v1/status", None).await.json();
        let u = &s["usage"];
        assert_eq!(
            (u["cpu_ms"].as_i64(), u["group_cpu_ms"].as_i64(), u["group_cpu_ms_today"].as_i64()),
            (Some(1433), Some(1433), Some(1433)),
            "{client}: {u}"
        );
        assert_eq!(u["pool_cpu_ms"], 3 * 1433, "{client}: {u}");
    }
}
