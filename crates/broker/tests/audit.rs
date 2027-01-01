//! The private audit (ADR-0009; SPEC.md, *The audit*): a row for every kind,
//! with what was asked and never what came out; a refused call by its code
//! alone; the session's names; retention; the admin commands that read it;
//! and the metrics beside it (commands by outcome, the proxy's refusals, the
//! create's time).

mod common;
use common::*;
use hostsided::admin;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// One audit row as the table has it.
#[derive(Debug, Clone)]
struct Row {
    client: String,
    sandbox: Option<String>,
    kind: String,
    cmd: Option<String>,
    details: Value,
}

fn rows(h: &H) -> Vec<Row> {
    let db = h.db();
    let mut st = db.prepare("SELECT agent, sandbox, kind, cmd, details FROM audit ORDER BY id").unwrap();
    st.query_map([], |r| {
        let d: String = r.get(4)?;
        Ok(Row { client: r.get(0)?, sandbox: r.get(1)?, kind: r.get(2)?, cmd: r.get(3)?, details: serde_json::from_str(&d).unwrap() })
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn of_kind(h: &H, kind: &str) -> Vec<Row> {
    rows(h).into_iter().filter(|r| r.kind == kind).collect()
}

/// Every byte the database holds (its WAL too): what nothing may have
/// stored is looked for here.
fn db_bytes(h: &H) -> Vec<u8> {
    let mut all = std::fs::read(h.dir.join("broker.db")).unwrap();
    if let Ok(wal) = std::fs::read(h.dir.join("broker.db-wal")) {
        all.extend(wal);
    }
    all
}

fn holds(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

async fn wait_for(h: &H, me: &str, name: &str, id: &str) -> Value {
    let r = h.call(me, "GET", &sb(name, &format!("/commands/{id}?wait=true")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()
}

fn metric(m: &str, line: &str) -> Option<i64> {
    m.lines().find_map(|l| l.strip_prefix(line).and_then(|rest| rest.trim().parse().ok()))
}

fn long_env_names() -> Value {
    Value::Object((0..40).map(|i| (format!("ENV_{i:02}_{}", "X".repeat(1000)), json!("value"))).collect())
}

fn assert_cut_env(details: &Value) {
    assert!(details.get("details_truncated").is_none(), "the whole row was replaced: {details}");
    assert!(details.to_string().len() <= hostsided::audit::DETAILS_MAX);
    let names = details["env_names"].as_array().unwrap();
    assert!(!names.is_empty() && names.len() < 40);
    assert_eq!(details["env_names_truncated"], true);
    assert_eq!(details["env_names_count"], 40);
}

#[tokio::test]
async fn long_env_names_leave_command_details() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({
        "command": "echo", "args": ["hello"], "cwd": "/work/sandbox", "env": long_env_names()
    }))).await;
    assert_eq!(r.status, 200);
    let details = &of_kind(&h, "command")[0].details;
    assert_cut_env(details);
    assert_eq!(details["argv"], json!(["echo", "hello"]));
    assert_eq!(details["cwd"], "/work/sandbox");
    assert_eq!(details["root"], false);
    assert_eq!(details["detach"], false);
}

#[tokio::test]
async fn long_env_names_make_room_for_json_escaped_command_details() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let arg = "\u{1}".repeat(4092);
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({
        "command": "echo", "args": [arg], "env": long_env_names()
    }))).await;
    assert_eq!(r.status, 200);
    let details = &of_kind(&h, "command")[0].details;
    assert_cut_env(details);
    assert_eq!(details["argv_truncated"], true);
    assert!(details["argv"].to_string().len() <= hostsided::audit::ARGV_MAX);
    assert_eq!(details["cwd"], "/work/sandbox");
    assert!(details.get("outcome").is_some());
}

#[tokio::test]
async fn escaped_and_empty_arguments_preserve_the_command_audit() {
    let h = start_with(|c| c.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)).await;
    let name = h.create("assistant", json!({})).await;
    for args in [vec![""; 12_000], vec!["\u{1}"; 4096]] {
        let secret = a_secret();
        let mut args = args;
        args.push(&secret);
        let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({
            "command": "echo", "args": args, "cwd": "/work/sandbox", "detach": true
        }))).await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let row = of_kind(&h, "command").pop().unwrap();
        let d = &row.details;
        assert!(d.to_string().len() < hostsided::audit::DETAILS_MAX, "{d}");
        assert!(d["cmd"].is_string() && d["argv"].is_array(), "{d}");
        assert!(d["argv"].to_string().len() <= hostsided::audit::ARGV_MAX);
        assert_eq!(d["argv_truncated"], true);
        assert_eq!(d["root"], false);
        assert_eq!(d["cwd"], "/work/sandbox");
        assert_eq!(d["secret_shape"], "a GitHub token");
        assert!(!d.to_string().contains(&secret));
    }
}

#[tokio::test]
async fn long_env_names_leave_trusted_command_secret_shape() {
    let h = start_with(|c| c.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)).await;
    let name = h.create("assistant", json!({})).await;
    let secret = a_secret();
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({
        "command": "echo", "args": [secret], "env": long_env_names()
    }))).await;
    assert_eq!(r.status, 200);
    let details = &of_kind(&h, "command")[0].details;
    assert_cut_env(details);
    assert_eq!(details["secret_shape"], "a GitHub token");
    assert_eq!(details["secret_shape_in"], "args");
    assert_eq!(details["argv"], json!(["echo", "[secret]"]));
    assert!(!details.to_string().contains(&secret));
}

#[tokio::test]
async fn long_env_names_leave_create_source_and_profile() {
    let h = start().await;
    h.create("assistant", json!({"profile": "open", "env": long_env_names(),
        "source": {"git": {"url": "https://example.com/o/r", "revision": "main"}}})).await;
    let details = &of_kind(&h, "create")[0].details;
    assert_cut_env(details);
    assert_eq!(details["profile"], "open");
    assert_eq!(details["profiles"], json!(["open"]));
    assert_eq!(details["git"], json!({"url": "https://example.com/o/r", "revision": "main", "depth": 1}));
    assert!(details["from"].is_null());
}

#[tokio::test]
async fn long_env_names_leave_trusted_create_widening() {
    let h = start_with(|c| c.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)).await;
    let source = h.create("assistant", json!({"profile": "docs", "persistent": true})).await;
    h.stop("assistant", &source).await;
    h.create("assistant", json!({"profile": "open", "source": {"from": source}, "env": long_env_names()})).await;
    let details = &of_kind(&h, "create")[1].details;
    assert_cut_env(details);
    assert_eq!(details["from"], source);
    assert_eq!(details["profile"], "open");
    assert_eq!(details["widened"], true);
}

#[tokio::test]
async fn every_kind_has_its_row_and_none_holds_output_contents_or_env_values() {
    let h = start().await;
    let me = "chatbot-a";
    h.fake.lock().unwrap().programs.insert(
        "printer".into(),
        Program::Instant { stderr: vec![b"ERR-MARKER-77\n".to_vec()], stdout: vec![b"OUTPUT-MARKER-77\n".to_vec()], exit: 0 },
    );
    // A create from git, persistent; and one with env (non-persistent alone may have it).
    let name = h
        .create(me, json!({"profile": "github", "persistent": true, "task": "t1", "vcpus": 1, "mem_mb": 1024, "disk_mb": 2048,
                           "source": {"git": {"url": "https://github.com/o/r", "revision": "main"}}}))
        .await;
    let other = h.create("assistant", json!({"profile": "deny-all", "env": {"CREATE_VAR": "CREATE-VALUE-77"}})).await;

    // Commands: attached, as root, with env; detached.
    let r = h
        .call(me, "POST", &sb(&name, "/commands"),
              Some(json!({"command": "printer", "args": ["two words", "--x"], "env": {"CMD_VAR": "CMD-VALUE-77"}, "sudo": true})))
        .await;
    assert_eq!(r.status, 200);
    assert!(String::from_utf8_lossy(&r.body).contains("OUTPUT-MARKER-77"), "the client has its output");
    let r = h.call(me, "POST", &sb(&name, "/commands"), Some(json!({"command": "sleep", "args": ["1"], "detach": true}))).await;
    let detached = r.json()["id"].as_str().unwrap().to_string();
    wait_for(&h, me, &name, &detached).await;

    // Files both ways.
    let tree = targz(&[("notes.txt", &b"FILE-CONTENTS-77\n"[..])]);
    let r = h.send(me, &Req::new("PUT", &format!("{}?cwd=/work/sandbox/sub", sb(&name, "/files"))).gzip(tree.clone())).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let r = h.call(me, "GET", &format!("{}?path=notes.txt&cwd=/work/sandbox/sub", sb(&name, "/files")), None).await;
    assert_eq!((r.status, r.body.as_ref()), (200, &b"FILE-CONTENTS-77\n"[..]));

    // The network, the lifetime, a stop, a resume that grows the disk, a delete.
    assert_eq!(h.call(me, "PUT", &sb(&name, "/profile"), Some(json!({"profile": "deny-all"}))).await.status, 200);
    assert_eq!(h.call(me, "POST", &sb(&name, "/extend"), Some(json!({"ms": 90_000}))).await.status, 200);
    let stopped = h.stop(me, &name).await;
    assert!(!String::from_utf8_lossy(&stopped.body).contains("github.com"), "no name over /v1: {}", String::from_utf8_lossy(&stopped.body));
    assert_eq!(h.call(me, "POST", &sb(&name, "/resume"), Some(json!({"disk_mb": 4096}))).await.status, 200);
    assert_eq!(h.call(me, "DELETE", &sb(&name, ""), None).await.status, 204);
    // Reads keep no rows.
    let before = rows(&h).len();
    h.call(me, "GET", "/v1/sandboxes", None).await;
    h.call(me, "GET", &sb(&name, ""), None).await;
    h.call(me, "GET", &sb(&name, "/commands"), None).await;
    h.call(me, "GET", "/v1/status", None).await;
    assert_eq!(rows(&h).len(), before, "reads are not audited");

    let all = rows(&h);
    let kinds: Vec<&str> = all.iter().filter(|r| r.client == me).map(|r| r.kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["create", "command", "command", "files_put", "files_get", "profile", "extend", "session", "stop", "resume", "session", "delete"],
        "{all:#?}"
    );
    assert!(all.iter().filter(|r| r.client == me).all(|r| r.sandbox.as_deref() == Some(name.as_str())));

    let create = &of_kind(&h, "create")[0];
    assert_eq!(
        create.details,
        json!({"profile": "github", "profiles": ["github"], "persistent": true, "vcpus": 1, "mem_mb": 1024, "disk_mb": 2048, "timeout_ms": 300000, "task": "t1",
               "env_names": [], "git": {"url": "https://github.com/o/r", "revision": "main", "depth": 1}, "from": null})
    );
    let assistant = &of_kind(&h, "create")[1];
    assert_eq!((assistant.client.as_str(), assistant.sandbox.as_deref()), ("assistant", Some(other.as_str())));
    assert_eq!(assistant.details["env_names"], json!(["CREATE_VAR"]), "the names, never the values");

    let cmds = of_kind(&h, "command");
    let attached = &cmds[0];
    assert_eq!(attached.cmd.as_deref(), attached.details["cmd"].as_str());
    let d = &attached.details;
    assert_eq!(d["argv"], json!(["printer", "two words", "--x"]));
    assert_eq!((d["cwd"].as_str(), d["root"].as_bool(), d["detach"].as_bool()), (Some("/work/sandbox"), Some(true), Some(false)));
    assert_eq!(d["env_names"], json!(["CMD_VAR"]));
    assert_eq!((d["outcome"].as_str(), d["exit_code"].as_i64(), d["lost"].as_bool()), (Some("ok"), Some(0), Some(false)));
    assert!(d["ended_ms"].as_i64().is_some() && d["duration_ms"].as_i64().is_some(), "{d}");
    let d = &cmds[1].details;
    assert_eq!((cmds[1].cmd.as_deref(), d["detach"].as_bool(), d["outcome"].as_str()), (Some(detached.as_str()), Some(true), Some("ok")));

    assert_eq!(of_kind(&h, "files_put")[0].details, json!({"path": "/work/sandbox/sub", "size": tree.len()}));
    assert_eq!(of_kind(&h, "files_get")[0].details, json!({"path": "/work/sandbox/sub/notes.txt", "size": 17}));
    assert_eq!(
        of_kind(&h, "profile")[0].details,
        json!({"from": "github", "from_profiles": ["github"], "to": "deny-all", "to_profiles": ["deny-all"]})
    );
    let extend = &of_kind(&h, "extend")[0].details;
    assert_eq!((extend["asked_ms"].as_i64(), extend["ms"].as_i64()), (Some(90_000), Some(60_000)), "clamped to extend_max_ms");
    assert!(extend["expires_ms"].as_i64().is_some());
    assert_eq!(of_kind(&h, "stop")[0].details["was"], "running");
    assert_eq!(of_kind(&h, "resume")[0].details, json!({"was": "stopped", "profile": "deny-all", "profiles": ["deny-all"], "disk_mb": 4096}));
    assert_eq!(of_kind(&h, "delete")[0].details, json!({"was": "running"}));

    // Nothing of the content: not in the audit, and (output, file contents, a
    // command's env value) nowhere in the database at all.
    let text: String = all.iter().map(|r| r.details.to_string()).collect();
    for marker in ["OUTPUT-MARKER-77", "ERR-MARKER-77", "FILE-CONTENTS-77", "CMD-VALUE-77", "CREATE-VALUE-77"] {
        assert!(!text.contains(marker), "{marker} in the audit");
    }
    let bytes = db_bytes(&h);
    for marker in ["OUTPUT-MARKER-77", "ERR-MARKER-77", "FILE-CONTENTS-77", "CMD-VALUE-77"] {
        assert!(!holds(&bytes, marker), "{marker} in the database");
    }
}

#[tokio::test]
async fn a_refused_call_is_kept_by_its_code_alone() {
    // Its uploads are refused for a secret shape: off by default.
    let h = start_with(upload_check_on("chatbot-b")).await;
    let me = "chatbot-b";
    let name = h.create(me, json!({"profile": "github"})).await;
    let secret = a_secret();
    // Secret-shaped: in a command's args, in a create's env, in an upload.
    let r = h.call(me, "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": [secret]}))).await;
    assert_eq!(r.code(), "broker_secret");
    let r = h.call(me, "POST", "/v1/sandboxes", Some(json!({"profile": "deny-all", "env": {"T": secret}}))).await;
    assert_eq!(r.code(), "broker_secret");
    let tree = targz(&[("leak.txt", secret.as_bytes())]);
    let r = h.send(me, &Req::new("PUT", &sb(&name, "/files")).gzip(tree)).await;
    assert_eq!(r.code(), "broker_secret");
    // Refused by the agent's side (its guest will not open): the command's
    // row goes, and the refusal is kept by its code.
    h.fake.lock().unwrap().fail_next = Some((409, json!({"error": {"code": "conflict", "message": "not running"}})));
    let r = h.call(me, "POST", &sb(&name, "/commands"), Some(json!({"command": "touch", "args": ["REFUSED-ARG-77"]}))).await;
    assert_eq!(r.code(), "broker_not_running", "{} {}", r.status, String::from_utf8_lossy(&r.body));
    // A switch the rule does not allow, and another client's sandbox.
    let r = h.call(me, "PUT", &sb(&name, "/profile"), Some(json!({"profile": "allow-all"}))).await;
    assert_eq!(r.status, 400);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/stop"), None).await;
    assert_eq!(r.code(), "broker_not_found");

    let refused: Vec<Row> = rows(&h).into_iter().filter(|r| r.details.get("refused").is_some()).collect();
    let got: Vec<(&str, Option<&str>, &str, Value)> =
        refused.iter().map(|r| (r.client.as_str(), r.sandbox.as_deref(), r.kind.as_str(), r.details.clone())).collect();
    assert_eq!(
        got,
        [
            (me, Some(name.as_str()), "command", json!({"refused": "broker_secret"})),
            (me, None, "create", json!({"refused": "broker_secret"})),
            (me, Some(name.as_str()), "files_put", json!({"refused": "broker_secret"})),
            (me, Some(name.as_str()), "command", json!({"refused": "broker_not_running"})),
            (me, Some(name.as_str()), "profile", json!({"refused": "broker_unknown_profile"})),
            ("chatbot-a", None, "stop", json!({"refused": "broker_not_found"})),
        ]
    );
    assert!(refused.iter().all(|r| r.cmd.is_none()));
    assert_eq!(of_kind(&h, "command").len(), 2, "the refused two, and no row with their args");
    let bytes = db_bytes(&h);
    assert!(!holds(&bytes, &secret), "the secret is nowhere in the database");
    assert!(!holds(&bytes, "REFUSED-ARG-77"), "nor a refused command's args");
}

#[tokio::test]
async fn the_sweep_prunes_rows_past_their_retention() {
    let h = start_with(|c| c + "\n[audit]\nretention_days = 2\n").await;
    assert_eq!(h.app.cfg().audit.retention_days, 2);
    let name = h.create("assistant", json!({})).await;
    let now = hostsided::now_ms();
    let day = 86_400_000;
    let db = h.db();
    for (age, tag) in [(3 * day, "old"), (day, "young")] {
        db.execute(
            "INSERT INTO audit (at, agent, sandbox, kind, details) VALUES (?1, 'assistant', ?2, 'stop', ?3)",
            rusqlite::params![now - age, name, json!({"was": tag}).to_string()],
        )
        .unwrap();
    }
    drop(db);
    h.sweep(0).await;
    let left: Vec<String> = rows(&h).iter().map(|r| r.details["was"].as_str().unwrap_or(&r.kind).to_string()).collect();
    assert_eq!(left, ["create", "young"], "the row past two days is gone");
    // Two days on, the rest are past it too (the pass's own idle stop writes
    // its session's row after its prune).
    h.sweep(2 * 86_400 + 3600).await;
    let left: Vec<String> = rows(&h).iter().map(|r| r.kind.clone()).collect();
    assert_eq!(left, ["session"]);
}

#[test]
fn a_retention_of_zero_is_refused_and_check_config_says_the_days() {
    let dir = std::env::temp_dir().join(format!("sbx-audit-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    let base = base_config("/run/hostside-runner/api.sock", dir.to_str().unwrap(), 1000);
    let run = |text: &str| {
        std::fs::write(&path, text).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided")).arg("--check-config").arg(&path).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (code, out, err) = run(&base);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("audit: kept 30 days"), "the default: {out}");
    let (code, _, err) = run(&format!("{base}\n[audit]\nretention_days = 0\n"));
    assert_eq!(code, Some(1));
    assert!(err.contains("audit.retention_days must be at least 1"), "{err}");
    let (code, _, err) = run(&format!("{base}\n[audit]\nretention = 3\n"));
    assert_eq!(code, Some(1), "an unknown key: {err}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Names a guest made its proxy refuse (long ones, many) shorten the row's list of names:
/// they do not cost the row its session, its end and its usage.
#[tokio::test]
async fn a_session_s_row_keeps_its_fields_when_its_names_are_too_many_to_keep() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "github", "persistent": true})).await;
    let sid = h.sid(&name);
    let long = |i: usize| format!("{i:03}{}.{}.{}.{}", "a".repeat(60), "b".repeat(63), "c".repeat(63), "d".repeat(61));
    let mut names: serde_json::Map<String, Value> =
        (0..120).map(|i| (long(i), json!({"granted": 0, "refused": {"not_allowed": 1}}))).collect();
    names.insert("github.com".into(), json!({"granted": 2, "refused": {}}));
    h.fake.lock().unwrap().names = Value::Object(names);
    h.stop(me, &name).await;
    let s = &of_kind(&h, "session")[0];
    assert!(s.details.get("details_truncated").is_none(), "the whole row was replaced: {}", s.details);
    assert_eq!((s.details["session"].as_str(), s.details["end"].as_str()), (Some(sid.as_str()), Some("stop")));
    assert_eq!(s.details["usage"]["egress_bytes"], 7555);
    let kept = s.details["names"].as_object().unwrap();
    assert_eq!(kept["github.com"], json!({"granted": 2, "refused": {}}));
    let shown = kept.len() as u64 - 2;
    assert!(shown > 50 && shown < 120, "{shown}");
    assert_eq!(kept["(others)"], json!({"granted": 0, "refused": {"not_allowed": 120 - shown}}));
    // The metric counts every refusal, shown by name or not.
    let m = h.metrics().await;
    assert_eq!(metric(&m, "hostside_proxy_refusals_total{client=\"chatbot-a\",word=\"not_allowed\"}"), Some(120), "{m}");
}

/// HS-59: a session whose counts were lost (here a clear the gateway never acked, its proxy's
/// names read) has `counts_lost` in its row, and neither names nor caps: the record never says
/// it asked for nothing, nor gives a part of its counts as the whole.
#[tokio::test]
async fn a_session_whose_counts_were_lost_says_so_in_its_row() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "github", "persistent": true})).await;
    let sid = h.sid(&name);
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        let v = f.vms.get_mut(&vm).unwrap();
        v.next_caps = json!({"github.pr": {"granted": 2, "refused": {}}});
        v.next_counts_lost = true;
    }
    h.stop(me, &name).await;
    let s = &of_kind(&h, "session")[0];
    assert_eq!((s.details["session"].as_str(), s.details["end"].as_str()), (Some(sid.as_str()), Some("stop")));
    assert_eq!(s.details["counts_lost"], true, "{}", s.details);
    assert!(s.details.get("names").is_none() && s.details.get("caps").is_none(), "{}", s.details);
    assert_eq!(s.details["usage"]["egress_bytes"], 7555, "its usage stays: {}", s.details);
    // The usage was there: its CPU is charged, and the row does not say it was lost (HS-230).
    assert!(s.details.get("usage_lost").is_none(), "{}", s.details);
    assert_eq!(h.sql::<i64>("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage"), 1433);
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(0), "{}", h.metrics().await);
    // The next session's counts are read: its row has them, and no `counts_lost`.
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().next_counts_lost = false;
    assert_eq!(h.call(me, "POST", &sb(&name, "/resume"), None).await.status, 200);
    h.stop(me, &name).await;
    let s = &of_kind(&h, "session")[1];
    assert!(s.details.get("counts_lost").is_none(), "{}", s.details);
    assert!(s.details.get("usage_lost").is_none(), "an ordinary end says neither: {}", s.details);
    assert_eq!(s.details["names"]["github.com"]["granted"], 2, "{}", s.details);
    assert_eq!(s.details["caps"]["github.pr"]["granted"], 2, "{}", s.details);
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(0), "an end with usage counts none");
}

/// HS-59: a session whose end came with no usage (the runner reports its guest stopped with no
/// last end: a start it reconciled to stopped, an older runner) read no counts: its row says
/// `counts_lost`, with neither names nor caps, as for counts that were lost. HS-230: its CPU
/// is not known, so nothing is charged for it and the row says `usage_lost`; the metric
/// counts the session once.
#[tokio::test]
async fn a_session_whose_end_had_no_usage_says_its_counts_were_lost() {
    let h = start().await;
    let me = "chatbot-a";
    assert!(h.metrics().await.contains("hostside_usage_lost_total 0"), "at 0 from the start: {}", h.metrics().await);
    let name = h.create(me, json!({"profile": "github", "persistent": true})).await;
    {
        let mut f = h.fake.lock().unwrap();
        let vm = h.vm_id(&name);
        let v = f.vms.get_mut(&vm).unwrap();
        v.state = "stopped".into();
        v.last_end = None;
    }
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    let s = &of_kind(&h, "session")[0];
    assert_eq!(s.sandbox.as_deref(), Some(name.as_str()));
    assert_eq!(s.details["counts_lost"], true, "{}", s.details);
    assert_eq!(s.details["usage_lost"], true, "{}", s.details);
    assert!(s.details.get("names").is_none() && s.details.get("caps").is_none(), "{}", s.details);
    assert!(s.details["usage"]["egress_bytes"].is_null(), "no usage: {}", s.details);
    // Free against the ledger: nothing was charged, and no estimate stands in.
    assert_eq!(h.sql::<i64>("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage"), 0);
    // Counted once, and only now that the end's transaction committed.
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(1), "{}", h.metrics().await);
    // A second pass writes and counts nothing: the end is already there.
    h.sweep(0).await;
    assert_eq!(of_kind(&h, "session").len(), 1);
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(1));
}

/// HS-253: an end whose CPU the runner never read, the rest of its usage known: nothing is
/// charged, the row and the metric say its usage was lost, the stop's answer has a null CPU,
/// and its network counts are kept. A CPU that read 0 is a figure.
#[tokio::test]
async fn an_end_whose_cpu_was_never_read_is_a_lost_usage() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "github", "persistent": true})).await;
    h.fake.lock().unwrap().cpu_unread = true;
    let r = h.call(me, "POST", &sb(&name, "/stop"), None).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["usage"], json!({"active_cpu_ms": null, "cpu_wait_ms": null, "mem_peak_bytes": null, "duration_ms": 7498, "ingress_bytes": 12360, "egress_bytes": 7555}));
    let s = &of_kind(&h, "session")[0];
    assert_eq!(s.details["usage_lost"], true, "{}", s.details);
    assert!(s.details.get("counts_lost").is_none() && s.details["names"].is_object(), "the counts were read: {}", s.details);
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM usage"), 0, "nothing charged");
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(1));
    // A real 0.
    h.fake.lock().unwrap().cpu_unread = false;
    h.fake.lock().unwrap().cpu_usec = 0;
    assert_eq!(h.call(me, "POST", &sb(&name, "/resume"), None).await.status, 200);
    assert_eq!(h.call(me, "POST", &sb(&name, "/stop"), None).await.json()["usage"]["active_cpu_ms"], 0);
    assert!(of_kind(&h, "session").iter().filter(|s| s.details.get("usage_lost").is_some()).count() == 1);
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(1));
}

/// HS-230: an end whose write fails is not counted at all — the metric waits for the
/// transaction that ledgers the end, as the refusals do — and the end is retried (HS-111):
/// once it can be written, whole, it is counted once, never once per try.
#[tokio::test]
async fn a_usage_lost_end_that_is_retried_is_counted_once() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"persistent": true})).await;
    // The session's end, as the sweep will find it: no usage at all (HS-230's case).
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        let v = f.vms.get_mut(&vm).unwrap();
        v.state = "stopped".into();
        v.last_end = None;
    }
    h.sql_exec("CREATE TRIGGER no_session BEFORE INSERT ON audit WHEN NEW.kind = 'session' BEGIN SELECT RAISE(ABORT, 'refused'); END", []);
    let stopped = h.call(me, "POST", &sb(&name, "/stop"), None).await;
    assert_eq!((stopped.status, stopped.json()["error"]["code"].as_str()), (500, Some("broker_internal")), "not a stop that succeeded: {}", String::from_utf8_lossy(&stopped.body));
    assert_eq!(h.status_of(&name), "running", "the row runs on, the end unrecorded");
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(0), "nothing counted while nothing was written: {}", h.metrics().await);
    h.sql_exec("DROP TRIGGER no_session", []);
    // The sweep finds the runner's guest stopped and records the end whole.
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    let s = &of_kind(&h, "session")[0];
    assert_eq!(s.details["usage_lost"], true, "{}", s.details);
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(1), "{}", h.metrics().await);
    // The retried end is the one that counted: a pass that writes nothing adds nothing.
    h.sweep(0).await;
    assert_eq!(of_kind(&h, "session").len(), 1);
    assert_eq!(metric(&h.metrics().await, "hostside_usage_lost_total"), Some(1));
}

#[tokio::test]
async fn a_session_s_row_carries_its_usage_and_the_names_its_proxy_saw() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "github", "persistent": true})).await;
    let sid = h.sid(&name);
    h.stop(me, &name).await;
    let s = &of_kind(&h, "session")[0];
    assert_eq!(s.sandbox.as_deref(), Some(name.as_str()));
    assert_eq!(
        s.details,
        json!({"session": sid, "end": "stop", "runner_reason": "halt",
               "usage": {"active_cpu_ms": 1433, "cpu_wait_ms": null, "mem_peak_bytes": null, "duration_ms": 7498, "egress_bytes": 7555, "ingress_bytes": 12360},
               "names": {"github.com": {"granted": 2, "refused": {}}, "pastebin.com": {"granted": 0, "refused": {"not_allowed": 1}}},
               // HS-111: the setting the session ran with (off: the client's setting is off), and no flag.
               "connections": "off"})
    );
    // A session that ends on its own, seen by the sweep: its row too, by the
    // runner's word. What is not name-shaped, or not a proxy's word, is not kept.
    h.fake.lock().unwrap().names = json!({
        "github.com": {"granted": 5, "refused": {"policy_changed": 1}},
        "\u{1b}[31m.example.com": {"granted": 1, "refused": {}},
        "evil.example.com": {"granted": 0, "refused": {"not_allowed": 4, "made_up": 9}},
    });
    assert_eq!(h.call(me, "POST", &sb(&name, "/resume"), None).await.status, 200);
    let sid2 = h.sid(&name);
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().crash(&vm);
    h.sweep(0).await;
    let s = &of_kind(&h, "session")[1];
    assert_eq!((s.details["session"].as_str(), s.details["end"].as_str(), s.details["runner_reason"].as_str()), (Some(sid2.as_str()), Some("crash"), Some("crash")));
    assert_eq!(
        s.details["names"],
        json!({"github.com": {"granted": 5, "refused": {"policy_changed": 1}}, "evil.example.com": {"granted": 0, "refused": {"not_allowed": 4}}})
    );
    // The proxy's refusals, by client and word, from every session's names.
    let m = h.metrics().await;
    assert_eq!(metric(&m, "hostside_proxy_refusals_total{client=\"chatbot-a\",word=\"not_allowed\"}"), Some(5), "{m}");
    assert_eq!(metric(&m, "hostside_proxy_refusals_total{client=\"chatbot-a\",word=\"policy_changed\"}"), Some(1));
    assert_eq!(metric(&m, "hostside_proxy_refusals_total{client=\"chatbot-a\",word=\"address_rule\"}"), Some(0), "every word from the start");
    assert_eq!(metric(&m, "hostside_proxy_refusals_total{client=\"assistant\",word=\"not_allowed\"}"), Some(0));
    assert!(!m.contains("made_up") && !m.contains("example.com") && !m.contains("github.com"), "closed words and clients alone: {m}");
    // Nothing of it over /v1.
    let status = h.call(me, "GET", "/v1/status", None).await;
    assert!(!String::from_utf8_lossy(&status.body).contains("example.com"));
}

#[tokio::test]
async fn commands_are_counted_once_by_how_they_ended() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "github"})).await;
    let run = |body: Value| {
        let (h, name) = (&h, name.clone());
        async move {
            let r = h.call(me, "POST", &sb(&name, "/commands"), Some(body)).await;
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            r
        }
    };
    // ok, nonzero (the fake's default exits 3), spawn_failed.
    let id = run(json!({"command": "sleep", "args": ["0"], "detach": true})).await.json()["id"].as_str().unwrap().to_string();
    wait_for(&h, me, &name, &id).await;
    run(json!({"command": "make"})).await;
    h.fake.lock().unwrap().fail_spawn = true;
    run(json!({"command": "nope"})).await;
    // oom and capped, detached; a signal (a kill).
    h.fake.lock().unwrap().oom_next = true;
    let id = run(json!({"command": "sleep", "args": ["0"], "detach": true})).await.json()["id"].as_str().unwrap().to_string();
    assert_eq!(wait_for(&h, me, &name, &id).await["oom"], true);
    h.fake.lock().unwrap().capped_next = true;
    let id = run(json!({"command": "sleep", "args": ["0"], "detach": true})).await.json()["id"].as_str().unwrap().to_string();
    assert_eq!(wait_for(&h, me, &name, &id).await["capped"], true);
    let id = run(json!({"command": "yes", "detach": true})).await.json()["id"].as_str().unwrap().to_string();
    assert_eq!(h.call(me, "POST", &sb(&name, &format!("/commands/{id}/kill")), None).await.status, 204);
    assert_eq!(wait_for(&h, me, &name, &id).await["signal"], "SIGTERM");
    // Two more `yes`, still running at the stop: lost.
    for _ in 0..2 {
        run(json!({"command": "yes", "detach": true})).await;
    }
    h.stop(me, &name).await;
    // Once each, whoever saw the end first (the stream, the wait, the watcher, the stop).
    h.until("every command's end recorded", |h| h.sql::<i64>("SELECT COUNT(*) FROM commands WHERE status = 'running'") == 0).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let m = h.metrics().await;
    let count = |o: &str| metric(&m, &format!("hostside_commands_total{{client=\"{me}\",outcome=\"{o}\"}}"));
    let got: Vec<(&str, Option<i64>)> = ["ok", "nonzero", "signal", "oom", "lost", "spawn_failed"].iter().map(|o| (*o, count(o))).collect();
    assert_eq!(
        got,
        [("ok", Some(2)), ("nonzero", Some(1)), ("signal", Some(1)), ("oom", Some(1)), ("lost", Some(2)), ("spawn_failed", Some(1))],
        "{m}"
    );
    assert_eq!(metric(&m, "hostside_commands_total{client=\"assistant\",outcome=\"ok\"}"), Some(0), "every word from the start");
    assert_eq!(metric(&m, &format!("hostside_commands_capped_total{{client=\"{me}\"}}")), Some(1));
    // And each command's row says the same.
    let outcomes: Vec<String> = of_kind(&h, "command").iter().map(|r| r.details["outcome"].as_str().unwrap_or("?").to_string()).collect();
    assert_eq!(outcomes, ["ok", "nonzero", "spawn_failed", "oom", "ok", "signal", "lost", "lost"]);
}

#[tokio::test]
async fn the_create_s_time_to_running_is_a_histogram() {
    let h = start().await;
    let m = h.metrics().await;
    assert!(m.contains("# TYPE hostside_create_seconds histogram\n"), "{m}");
    assert_eq!(metric(&m, "hostside_create_seconds_count{client=\"assistant\"}"), Some(0), "every client's from the start");
    h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().boot_ms = 1200;
    h.create("assistant", json!({})).await;
    // A create that fails is not one that reached running.
    h.fake.lock().unwrap().boot_fail = true;
    assert_eq!(h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await.status, 502);
    let m = h.metrics().await;
    let bucket = |le: &str| metric(&m, &format!("hostside_create_seconds_bucket{{client=\"assistant\",le=\"{le}\"}}"));
    let got: Vec<Option<i64>> = ["1", "2", "3", "5", "10", "30", "60", "+Inf"].iter().map(|le| bucket(le)).collect();
    // The broker times a create on the real clock, so only what holds on any machine is
    // asserted: the 1.2 s boot is never under a second, each bucket holds the ones below it,
    // and both creates are counted in the end.
    let got: Vec<i64> = got.into_iter().map(|n| n.expect("every bucket is there")).collect();
    assert!(got[0] <= 1, "a 1.2 s boot is not under a second: {m}");
    assert!(got.windows(2).all(|w| w[0] <= w[1]), "cumulative: {m}");
    assert_eq!(got.last(), Some(&2), "{m}");
    assert_eq!(metric(&m, "hostside_create_seconds_count{client=\"assistant\"}"), Some(2));
    let sum: f64 = m.lines().find_map(|l| l.strip_prefix("hostside_create_seconds_sum{client=\"assistant\"} ")).unwrap().parse().unwrap();
    assert!(sum >= 1.2, "{sum}");
}

#[tokio::test]
async fn the_admin_commands_read_it_beside_the_running_broker() {
    let h = start().await;
    let (lib, assistant) = ("chatbot-a", "assistant");
    let a = h.create(lib, json!({"profile": "github", "persistent": true, "source": {"git": {"url": "https://github.com/o/r"}}})).await;
    let b = h.create(assistant, json!({})).await;
    h.call(lib, "POST", &sb(&a, "/commands"), Some(json!({"command": "cargo", "args": ["test", "--", "it's"], "env": {"RUST_LOG": "x"}}))).await;
    h.call(lib, "POST", &sb(&a, "/commands"), Some(json!({"command": "yes", "detach": true}))).await;
    h.call(assistant, "POST", &sb(&b, "/commands"), Some(json!({"command": "printf", "args": ["\u{1b}]0;pwned\u{7}"]}))).await;
    h.call(lib, "POST", &sb(&a, "/commands"), Some(json!({"command": "echo", "args": [a_secret()]}))).await;
    let now = hostsided::now_ms();
    let args = |extra: &[&str]| -> Vec<String> {
        ["--config", h.config.to_str().unwrap()].iter().chain(extra).map(|s| s.to_string()).collect()
    };

    let all = admin::audit(&args(&[]), now).unwrap();
    let lines: Vec<&str> = all.lines().collect();
    assert!(lines[0].starts_with("TIME") && lines[0].contains("CLIENT") && lines[0].ends_with("WHAT"), "{all}");
    assert_eq!(lines.len(), 1 + 6, "{all}");
    assert!(lines.last().unwrap().contains("refused: broker_secret"), "newest last: {all}");
    // No size asked for: the defaults, 512 MiB of memory since 2026-12-06.
    assert!(all.contains("profile github, persistent, 1 vcpu, 512 MiB, disk 2048 MiB, git https://github.com/o/r"), "{all}");
    assert!(all.contains("cargo test -- 'it'\\''s'  (cwd /work/sandbox; env RUST_LOG)  => nonzero exit 3 in"), "{all}");
    assert!(all.contains("[detach] yes  (cwd /work/sandbox)  running"), "{all}");
    assert!(!all.contains('\u{1b}') && !all.contains('\u{7}') && all.contains("\\u{1b}]0;pwned\\u{7}"), "control characters escaped: {all:?}");
    eprintln!("{all}");

    let only = admin::audit(&args(&["--client", assistant]), now).unwrap();
    assert_eq!(only.lines().count(), 1 + 2, "{only}");
    assert!(only.lines().skip(1).all(|l| l.contains(" assistant ")), "{only}");
    let cmds = admin::audit(&args(&["--sandbox", &a, "--kind", "command"]), now).unwrap();
    assert_eq!(cmds.lines().count(), 1 + 3, "{cmds}");
    assert_eq!(admin::audit(&args(&["--since", "1h"]), now).unwrap().lines().count(), 7);
    assert_eq!(admin::audit(&args(&["--since", "1h"]), now + 2 * 3_600_000).unwrap(), "no audit rows\n");
    assert_eq!(admin::audit(&args(&["--since", "2000-01-01"]), now).unwrap().lines().count(), 7);
    let json = admin::audit(&args(&["--json", "--kind", "create"]), now).unwrap();
    let parsed: Vec<Value> = json.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(parsed.len(), 2);
    assert_eq!((parsed[0]["client"].as_str(), parsed[0]["sandbox"].as_str()), (Some(lib), Some(a.as_str())));
    assert_eq!(parsed[0]["details"]["git"]["url"], "https://github.com/o/r");
    assert!(parsed[0]["at"].as_str().unwrap().ends_with('Z') && parsed[0]["at_ms"].as_i64().is_some());
    for bad in [&["--kind", "nonsense"][..], &["--since", "soon"], &["--client"], &["--what"]] {
        assert!(admin::audit(&args(bad), now).is_err(), "{bad:?}");
    }

    // ps: every client's sandboxes and their running commands, with the runner's own word.
    // (Its age is counted from the command's own start, not from this test's clock.)
    let started = h.sql::<i64>("SELECT started_ms FROM commands WHERE status = 'running'");
    let ps = admin::ps(&args(&[]), started + 65_000).await.unwrap();
    eprintln!("{ps}");
    let header = ps.lines().next().unwrap();
    assert!(header.starts_with("CLIENT") && header.contains("ON ITS RUNNER"), "{ps}");
    let row_a = ps.lines().find(|l| l.contains(&a)).unwrap();
    // No size asked for: the default, 512 MiB of memory since 2026-12-06.
    assert!(row_a.starts_with(lib) && row_a.contains("running") && row_a.contains("github") && row_a.contains("512") && row_a.contains("2048"), "{row_a}");
    assert!(row_a.contains("running, deadline in "), "the runner's own list: {row_a}");
    assert!(ps.contains("running 1m05s  detached  yes"), "the running command, its age and argv: {ps}");
    assert!(ps.lines().any(|l| l.starts_with(assistant) && l.contains(&b)), "{ps}");
    assert!(ps.contains("runner host1: 2 guests, 2 running"), "{ps}");
    // A runner that does not answer: the table alone, and why.
    let gone = std::fs::read_to_string(&h.config).unwrap().replace(h.socket.to_str().unwrap(), "/nonexistent/runner.sock");
    let other = h.dir.join("other.toml");
    std::fs::write(&other, gone).unwrap();
    let ps = admin::ps(&["--config".to_string(), other.to_str().unwrap().to_string()], now).await.unwrap();
    assert!(ps.lines().find(|l| l.contains(&a)).unwrap().trim_end().ends_with('?'), "{ps}");
    assert!(ps.contains("runner host1: no list ("), "{ps}");

    // The binary, as an admin runs it: read-only, beside the broker that runs.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .args(["audit", "--config", h.config.to_str().unwrap(), "--kind", "create", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8_lossy(&out.stdout).lines().count(), 2);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided")).args(["ps", "--config", h.config.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(&a), "{}", String::from_utf8_lossy(&out.stderr));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided")).args(["ps", "--json", "--config", h.config.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let of = |name: &str| v["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap_or_else(|| panic!("{name}: {v}")).clone();
    assert_eq!((of(&a)["client"].as_str(), of(&b)["client"].as_str()), (Some(lib), Some(assistant)));
    assert_eq!((&of(&a)["mem_mib"], &of(&a)["disk_mib"]), (&json!(512), &json!(2048)));
    let running: Vec<Value> = [of(&a), of(&b)].iter().flat_map(|s| s["commands"].as_array().unwrap().clone()).collect();
    assert_eq!(running.len(), 1, "{v}");
    assert_eq!((&running[0]["argv"][0], &running[0]["detached"], &running[0]["root"]), (&json!("yes"), &json!(true), &json!(false)), "{v}");
    assert!(running[0]["started"].as_str().unwrap().ends_with('Z') && running[0]["id"].is_string(), "{v}");
    // The broker goes on writing beside them.
    h.call(lib, "POST", &sb(&a, "/commands"), Some(json!({"command": "true"}))).await;
    assert_eq!(admin::audit(&args(&["--kind", "command"]), hostsided::now_ms()).unwrap().lines().count(), 1 + 5);
}

#[tokio::test]
async fn the_database_is_its_user_s_alone() {
    use std::os::unix::fs::PermissionsExt;
    let h = start().await;
    h.create("assistant", json!({})).await;
    for f in ["broker.db", "broker.db-wal", "broker.db-shm"] {
        let p = h.dir.join(f);
        if p.exists() {
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "{f}");
        }
    }
}

#[tokio::test]
async fn what_an_client_supplies_is_cut_in_the_row() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "github"})).await;
    // 200 000 bytes of a two-byte char: the cut at 4096 bytes of argv falls
    // inside one, so it is made a byte earlier.
    let big = "é".repeat(100_000);
    let long_cwd = format!("/work/sandbox/{}", "d".repeat(3000));
    let r = h.call(me, "POST", &sb(&name, "/commands"), Some(json!({"command": "e", "args": [big], "cwd": long_cwd, "detach": true}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let rows = of_kind(&h, "command");
    assert_eq!(rows.len(), 1);
    let d = &rows[0].details;
    let words: Vec<&str> = d["argv"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()).collect();
    assert_eq!(words.iter().map(|w| w.len()).sum::<usize>(), 4089);
    assert_eq!(words[1].len(), 4088);
    assert!(d["argv"].to_string().len() <= hostsided::audit::ARGV_MAX);
    assert_eq!(words[0], "e");
    assert!(words[1].chars().all(|c| c == 'é'));
    assert_eq!((d["argv_bytes"].as_u64(), d["argv_truncated"].as_bool()), (Some(200_001), Some(true)));
    assert_eq!((d["cwd"].as_str().unwrap().len(), d["cwd_bytes"].as_u64(), d["cwd_truncated"].as_bool()), (1024, Some(14 + 3000), Some(true)));
    // A short one is kept whole, with no marker.
    let r = h.call(me, "POST", &sb(&name, "/commands"), Some(json!({"command": "ls", "args": ["-l"], "detach": true}))).await;
    assert_eq!(r.status, 200);
    let d = of_kind(&h, "command")[1].details.clone();
    assert_eq!(d["argv"], json!(["ls", "-l"]));
    assert!(d.get("argv_truncated").is_none() && d.get("argv_bytes").is_none() && d.get("cwd_truncated").is_none());
    // The row, whatever else grows, is bounded.
    let row = rows_len(&h);
    assert!(row < hostsided::audit::DETAILS_MAX as i64, "{row}");
    // A file path and a git URL are cut the same way.
    let url = format!("https://github.com/o/{}", "r".repeat(3000));
    let other = h
        .call(me, "POST", "/v1/sandboxes", Some(json!({"profile": "github", "source": {"git": {"url": url}}})))
        .await;
    if other.status == 200 || other.status == 201 {
        let c = of_kind(&h, "create");
        let git = &c.last().unwrap().details["git"];
        assert_eq!((git["url"].as_str().unwrap().len(), git["url_truncated"].as_bool()), (1024, Some(true)));
    }
}

fn rows_len(h: &H) -> i64 {
    h.sql::<i64>("SELECT MAX(LENGTH(details)) FROM audit")
}

#[tokio::test]
async fn a_command_the_client_refused_or_that_may_have_run_is_recorded_with_its_outcome() {
    let h = start().await;
    let me = "chatbot-a";
    let name = h.create(me, json!({"profile": "github"})).await;
    let path = sb(&name, "/commands");
    let cmd = |body: Value| h.call(me, "POST", &path, Some(body));
    // The agent's refusal: eight detached run already. Nothing ran; the row
    // says so by the agent's word, and the command is forgotten.
    for _ in 0..8 {
        assert_eq!(cmd(json!({"command": "sleep", "args": ["infinity"], "detach": true})).await.status, 200);
    }
    let r = cmd(json!({"command": "sleep", "args": ["NINTH-ARG-77"], "detach": true})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM commands"), 8, "forgotten");
    let rows = of_kind(&h, "command");
    assert_eq!(rows.len(), 9);
    let ninth = &rows[8].details;
    assert_eq!(ninth["outcome"], "refused: too_many");
    assert_eq!(ninth["argv"], json!(["sleep", "NINTH-ARG-77"]));
    assert!(rows.iter().all(|r| r.details.get("refused").is_none()), "one row each: no second, refusal-only row");

    // A transport failure after the exec was sent: it may have run.
    h.fake.lock().unwrap().hang_up_on_exec = true;
    let r = cmd(json!({"command": "touch", "args": ["MAYBE-RAN-77"]})).await;
    assert!(r.status >= 500 || r.status == 404 || r.status == 409, "{} {}", r.status, String::from_utf8_lossy(&r.body));
    let rows = of_kind(&h, "command");
    assert_eq!(rows.len(), 10);
    let last = &rows[9].details;
    assert_eq!(last["outcome"], "unknown");
    assert_eq!(last["argv"], json!(["touch", "MAYBE-RAN-77"]), "recorded, though the broker never heard of it again");
    assert!(last.get("refused").is_none());
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM commands"), 8);

    // The guest that would not open (nothing was sent): only the refusal's
    // code is kept, never the args (a_refused_call_is_kept_by_its_code_alone).
    h.fake.lock().unwrap().fail_next = Some((409, json!({"error": {"code": "conflict", "message": "not running"}})));
    let r = cmd(json!({"command": "touch", "args": ["NEVER-SENT-77"]})).await;
    assert_eq!(r.code(), "broker_not_running");
    assert!(!holds(&db_bytes(&h), "NEVER-SENT-77"));
}

#[tokio::test]
async fn a_prune_leaves_nothing_of_the_rows_in_the_write_ahead_log() {
    let h = start_with(|c| c + "\n[audit]\nretention_days = 2\n").await;
    let name = h.create("assistant", json!({})).await;
    let now = hostsided::now_ms();
    let db = h.db();
    db.execute(
        "INSERT INTO audit (at, agent, sandbox, kind, details) VALUES (?1, 'assistant', ?2, 'stop', ?3)",
        rusqlite::params![now - 3 * 86_400_000, name, json!({"was": "WAL-MARKER-77"}).to_string()],
    )
    .unwrap();
    drop(db);
    assert!(holds(&db_bytes(&h), "WAL-MARKER-77"), "it was written");
    h.sweep(0).await;
    assert!(rows(&h).iter().all(|r| r.details["was"] != "WAL-MARKER-77"), "pruned");
    let wal = std::fs::read(h.dir.join("broker.db-wal")).unwrap_or_default();
    assert!(wal.is_empty() && !holds(&db_bytes(&h), "WAL-MARKER-77"), "nor in the file, nor in the log (wal {} bytes)", wal.len());
}

#[tokio::test]
async fn an_exempt_env_value_is_never_kept_or_echoed_and_the_row_names_it() {
    // chatbot-a lists the name; the assistant does not.
    let h = start_with(|s| {
        s.replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\nsecret_env_allow = [\"MODEL_KEY\"]\n", 1)
    })
    .await;
    // Built from pieces: no literal secret shape sits in the repo.
    let key = ["sk", "-ant-api03-", &"Zq7".repeat(12)].concat();
    let name = h.create("chatbot-a", json!({"profile": "deny-all"})).await;
    let body = |k: &str| json!({"command": "true", "env": {"MODEL_KEY": k, "PLAIN": "ordinary"}});
    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(body(&key))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "true", "env": {"OTHER": key}}))).await;
    assert_eq!(r.status, 403, "another name is still checked");
    assert!(!String::from_utf8_lossy(&r.body).contains(&key));
    // The client that does not list it is refused, and the refusal is a code alone.
    let other = h.create("assistant", json!({})).await;
    let r = h.call("assistant", "POST", &sb(&other, "/commands"), Some(body(&key))).await;
    assert_eq!(r.status, 403);
    assert!(!String::from_utf8_lossy(&r.body).contains(&key));

    let refusals = of_kind(&h, "command").into_iter().filter(|r| r.cmd.is_none()).collect::<Vec<_>>();
    assert!(refusals.iter().all(|r| r.details == json!({"refused": "broker_secret"})), "a code alone: {refusals:#?}");
    assert_eq!(refusals.len(), 2);
    let ran = || of_kind(&h, "command").into_iter().filter(|r| r.cmd.is_some()).collect::<Vec<_>>();
    let cmds = ran();
    assert_eq!(cmds.len(), 1);
    let d = &cmds[0].details;
    assert_eq!(d["env_names"], json!(["MODEL_KEY", "PLAIN"]), "names only");
    assert_eq!(d["secret_env_allowed"], json!(["MODEL_KEY"]));
    // The command's own record, its list and its logs hold and give back no value.
    let id = d["cmd"].as_str().unwrap().to_string();
    let mut seen = vec![wait_for(&h, "chatbot-a", &name, &id).await.to_string()];
    for rest in ["/commands", &format!("/commands/{id}/logs")] {
        let r = h.call("chatbot-a", "GET", &sb(&name, rest), None).await;
        seen.push(String::from_utf8_lossy(&r.body).into_owned());
    }
    seen.push(h.call("chatbot-a", "GET", &sb(&name, ""), None).await.json().to_string());
    for s in &seen {
        assert!(!s.contains(&key), "{s}");
    }
    assert!(!holds(&db_bytes(&h), &key), "the database holds no value");
    // A command without an exempt value has no such field.
    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(body("not-a-key"))).await;
    assert_eq!(r.status, 200);
    assert!(ran()[1].details.get("secret_env_allowed").is_none());
}

fn listing_bot(s: String) -> String {
    s.replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\nsecret_env_allow = [\"MODEL_KEY\"]\n", 1)
}

#[tokio::test]
async fn a_detached_command_may_carry_an_exempt_value_and_its_output_is_the_guests() {
    let h = start_with(listing_bot).await;
    let key = ["sk", "-ant-api03-", &"Zq7".repeat(12)].concat();
    // A command that prints its key: the fake's fixed output stands in for it.
    h.fake.lock().unwrap().programs.insert(
        "printer".into(),
        Program::Instant { stderr: vec![], stdout: vec![format!("{key}\n").into_bytes()], exit: 0 },
    );
    let name = h.create("chatbot-a", json!({"profile": "deny-all"})).await;
    let r = h
        .call("chatbot-a", "POST", &sb(&name, "/commands"),
              Some(json!({"command": "printer", "detach": true, "env": {"MODEL_KEY": key}})))
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let id = r.json()["id"].as_str().unwrap().to_string();
    wait_for(&h, "chatbot-a", &name, &id).await;
    // The guest got the value in the exec.
    let execs = h.frames_to("exec");
    assert!(execs.iter().any(|f| f.body["env"]["MODEL_KEY"] == key.as_str()));
    // The output is the guest's: carried and kept like any output, so a
    // command that prints the value puts it in its logs.
    let logs = h.call("chatbot-a", "GET", &sb(&name, &format!("/commands/{id}/logs")), None).await;
    assert!(String::from_utf8_lossy(&logs.body).contains(&key), "output is passed on as it is");
    // No broker-side record of the request holds it.
    assert!(!holds(&db_bytes(&h), &key));
    assert!(rows(&h).iter().all(|r| !r.details.to_string().contains(&key)));
    let obj = h.call("chatbot-a", "GET", &sb(&name, &format!("/commands/{id}")), None).await;
    assert!(!String::from_utf8_lossy(&obj.body).contains(&key));
    assert_eq!(of_kind(&h, "command")[0].details["secret_env_allowed"], json!(["MODEL_KEY"]));
    // The same refusals for the other shapes, detached or not.
    for body in [
        json!({"command": "printer", "detach": true, "args": [key]}),
        json!({"command": "printer", "detach": true, "env": {"MODEL_KEY": key, "OTHER": key}}),
    ] {
        let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(body)).await;
        assert_eq!(r.status, 403);
    }
}

#[tokio::test]
async fn the_other_env_rules_still_apply_to_a_listed_name() {
    let h = start_with(listing_bot).await;
    let key = ["sk", "-ant-api03-", &"Zq7".repeat(12)].concat();
    let name = h.create("chatbot-a", json!({"profile": "deny-all"})).await;
    let other = h.create("assistant", json!({})).await;
    let huge = "x".repeat(2 << 20);
    for env in [
        json!({"MODEL-KEY": key}),
        json!({"MODEL KEY": "x"}),
        json!({"MODEL_KEY": 7}),
        json!({"MODEL_KEY": huge}),
        json!("MODEL_KEY=x"),
    ] {
        let body = json!({"command": "true", "env": env});
        let listed = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(body.clone())).await;
        let unlisted = h.call("assistant", "POST", &sb(&other, "/commands"), Some(body.clone())).await;
        assert!(listed.status >= 400, "{}", listed.status);
        assert!(!String::from_utf8_lossy(&listed.body).contains(&key));
        // Whatever the rule refuses for an unlisted client is refused, with the
        // same status, for the listing one (the secret check aside).
        if !env.to_string().contains(&key) {
            assert_eq!(listed.status, unlisted.status, "{env:.60}");
        }
    }
}

/// chatbot-a keeps the default (`uploads_secret_check` off); chatbot-b has it on.
#[tokio::test]
async fn an_upload_with_a_shape_is_taken_by_default_and_its_row_names_it() {
    let h = start_with(upload_check_on("chatbot-b")).await;
    let off = h.create("chatbot-a", json!({"profile": "deps-npm"})).await;
    let on = h.create("chatbot-b", json!({"profile": "deps-npm"})).await;
    let secret = a_secret();
    let sent = format!("{{\"token\": \"{secret}\"}}\n");
    let tree = targz(&[("package.json", &b"{}\n"[..]), ("src/config.json", sent.as_bytes())]);
    // Taken from the client that keeps the default: as it was sent, nothing stripped, and the
    // sandbox is tainted as by any upload.
    let r = h.send("chatbot-a", &Req::new("PUT", &sb(&off, "/files")).gzip(tree.clone())).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    {
        let vm = h.vm_id(&off);
        let f = h.fake.lock().unwrap();
        assert_eq!(f.vms[&vm].ws.files["/work/sandbox/src/config.json"], sent.as_bytes(), "the guest has the file as sent");
    }
    assert!(h.sql::<bool>(&format!("SELECT tainted FROM sandboxes WHERE name = '{off}'")), "an upload taints");
    let puts = of_kind(&h, "files_put");
    let row = puts.iter().find(|r| r.client == "chatbot-a").expect("a files_put row");
    assert_eq!(row.details["secret_shape"], json!("a GitHub token"));
    assert_eq!(row.details["secret_shape_file"], json!("src/config.json"));
    assert!(row.details.get("path").is_some() && row.details["size"].is_u64(), "{}", row.details);
    assert!(!row.details.to_string().contains(&secret), "never the value");
    // The same body from the client with the check on is refused, and its row is the code alone.
    let r = h.send("chatbot-b", &Req::new("PUT", &sb(&on, "/files")).gzip(tree)).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("(a GitHub token) in src/config.json"));
    let refused = of_kind(&h, "files_put").into_iter().filter(|r| r.client == "chatbot-b").collect::<Vec<_>>();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].details, json!({"refused": "broker_secret"}));
    assert!(!h.sql::<bool>(&format!("SELECT tainted FROM sandboxes WHERE name = '{on}'")), "a refused upload does not");
    // A clean tar from the client that keeps the default: neither key.
    let r = h
        .send("chatbot-a", &Req::new("PUT", &sb(&off, "/files")).gzip(targz(&[("README.md", &b"fine\n"[..])])))
        .await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let clean = of_kind(&h, "files_put").into_iter().filter(|r| r.client == "chatbot-a").collect::<Vec<_>>();
    assert_eq!(clean.len(), 2);
    assert!(clean[1].details.get("secret_shape").is_none() && clean[1].details.get("secret_shape_file").is_none());
    // A shape with no file to name (it is an entry's own name, which would be the value):
    // the kind alone, and no file key at all.
    let named = targz(&[(secret.as_str(), &b"{}\n"[..])]);
    let r = h.send("chatbot-a", &Req::new("PUT", &sb(&off, "/files")).gzip(named)).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let rows = of_kind(&h, "files_put").into_iter().filter(|r| r.client == "chatbot-a").collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2].details["secret_shape"], json!("a GitHub token"));
    assert!(rows[2].details.get("secret_shape_file").is_none(), "{}", rows[2].details);
    assert!(!rows[2].details.to_string().contains(&secret), "never the value");
    // Not gzip: refused, whatever the check.
    let r = h.send("chatbot-a", &Req::new("PUT", &sb(&off, "/files")).gzip(b"not gzip".to_vec())).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
}

#[tokio::test]
async fn the_upload_default_does_not_lift_the_check_on_a_command() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"profile": "deps-npm"})).await;
    // The secret in a command's args is refused, though the same client's uploads are not.
    let r = h
        .call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "agent", "args": [a_secret()]})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"));
    // And so is one in the command string, and one in its env.
    for body in [json!({"command": a_secret()}), json!({"command": "agent", "env": {"TOKEN": a_secret()}})] {
        let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(body)).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"));
    }
}
