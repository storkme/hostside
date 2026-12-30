//! Trusted clients (HS-152, SPEC.md *Trusted clients*): a client with `trusted = true` whose
//! limits are the host's where it wrote none. The limits at the calls, the counts, `GET
//! /v1/status`, and `hostsided --check-config`. A client without the key is each time beside it.

mod common;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// The harness's clients, and four more beside them: `foreman`, trusted with nothing written;
/// `bounded`, trusted with a limit of each kind written; `nokeep`, trusted and
/// `persistent_allowed = false`; and `plain`, with the key `false`.
fn clients(s: String) -> String {
    let dir = {
        let line = s.lines().find(|l| l.starts_with("db_path")).unwrap();
        let path = line.split('"').nth(1).unwrap();
        std::path::Path::new(path).parent().unwrap().to_str().unwrap().to_string()
    };
    let uid = unsafe { libc::getuid() };
    let listen = |n: &str| format!("listen = {{ path = \"{dir}/{n}/api.sock\", uid = {uid} }}");
    format!(
        "{s}\n[clients.foreman]\n{}\ntrusted = true\n\
         [budgets.small]\nmax_vcpus = 1\nmax_running = 6\n\
         [clients.bounded]\n{}\ntrusted = true\nbudget = \"small\"\nmem_mib_max = 1024\ndisk_mib_max = 4096\n\
         timeout_max_ms = 600000\nextend_max_ms = 30000\nmax_persistent = 1\nprotected_max = 1\nenvironments_max = 1\nworkspaces_max = 3\n\
         widen = \"tighten-only\"\nprofiles = [\"github\"]\n\
         [clients.nokeep]\n{}\ntrusted = true\npersistent_allowed = false\n\
         [clients.plain]\n{}\ntrusted = false\n",
        listen("foreman"),
        listen("bounded"),
        listen("nokeep"),
        listen("plain"),
    )
}

async fn start_all() -> H {
    start_with(clients).await
}

fn say(r: &Resp) -> String {
    format!("{} {}", r.status, String::from_utf8_lossy(&r.body))
}

async fn create(h: &H, client: &str, body: Value) -> Resp {
    h.call(client, "POST", "/v1/sandboxes", Some(body)).await
}

async fn status(h: &H, client: &str) -> Value {
    let r = h.call(client, "GET", "/v1/status", None).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    r.json()
}

fn bad_request(r: &Resp) -> String {
    assert_eq!((r.status, r.code()), (400, "broker_bad_request".to_string()), "{}", say(r));
    r.json()["error"]["message"].as_str().unwrap().to_string()
}

fn expires(h: &H, name: &str) -> i64 {
    h.sql(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'"))
}

// ---- status ----

#[tokio::test]
async fn a_trusted_clients_status_leaves_out_what_it_has_no_limit_of_its_own_for() {
    let h = start_all().await;
    let st = status(&h, "foreman").await;
    assert_eq!(st["trusted"], json!(true));
    assert!(st.get("profile_rule").is_none(), "no widen written: no rule");
    // Every profile of the config but the allow-all one.
    let profiles: Vec<&str> = st["profiles"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    assert_eq!(profiles, ["deny-all", "deps-e2e", "deps-npm", "deps-py", "deps-rust", "docs", "github"]);
    assert_eq!(st["allow_all_profiles"], json!([]));
    let caps = st["caps"].as_object().unwrap();
    for left_out in [
        "vcpus_per_sandbox", "timeout_max_ms", "extend_max_ms", "max_persistent", "protected_max", "mem_mib_max", "mem_mb_max",
        "disk_mib_max", "disk_mb_max", "workspaces_max", "environments_max",
    ] {
        assert!(!caps.contains_key(left_out), "{left_out} is left out: {caps:?}");
    }
    // What stays: `persistent_allowed` (true unless written false), and the caps that are not the client's own.
    assert_eq!(caps["persistent_allowed"], json!(true));
    for kept in ["running", "cpu_ms_month", "cpu_ms_day", "cpu_ms_month_pool", "upload_max_bytes", "stream_byte_cap"] {
        assert!(caps.contains_key(kept), "{kept}: {caps:?}");
    }
    assert_eq!(caps["running"], Value::Null, "a budget that sets none stays null");
}

/// How busy the host is, as the sweep last read it: to a trusted client alone, always there for
/// it, and null without a reading, from an older runner, for a figure that is no percentage, and
/// once a pass had no answer.
#[tokio::test]
async fn a_trusted_clients_status_says_how_busy_the_host_is() {
    let h = start_all().await;
    let said = async || status(&h, "foreman").await.get("host_cpu_wait_percent").cloned().expect("always there");
    h.fake.lock().unwrap().host_cpu_wait_percent = Some(json!(37.5));
    assert_eq!(said().await, Value::Null, "no reading yet");
    for (sent, want) in [
        (Some(json!(37.5)), json!(37.5)),
        (Some(json!(0.0)), json!(0.0)),
        (Some(Value::Null), Value::Null),
        (Some(json!(100.0)), json!(100.0)),
        (Some(json!(100.5)), Value::Null),
        (Some(json!(-1.0)), Value::Null),
        (Some(json!(2)), json!(2.0)),
        (None, Value::Null),
    ] {
        h.fake.lock().unwrap().host_cpu_wait_percent = sent.clone();
        h.sweep(0).await;
        assert_eq!(said().await, want, "{sent:?}");
    }
    h.fake.lock().unwrap().host_cpu_wait_percent = Some(json!(37.5));
    h.sweep(0).await;
    assert_eq!(said().await, json!(37.5));
    let arch = status(&h, "foreman").await["arch"].clone();
    h.fake.lock().unwrap().fail_on = Some(("GET /v1/health".into(), 500, json!({"error": {"code": "internal"}})));
    h.sweep(0).await;
    assert_eq!(said().await, Value::Null, "a figure from an earlier pass is not shown as this one's");
    assert_eq!(status(&h, "foreman").await["arch"], arch, "the rest of the last health stands");
    h.fake.lock().unwrap().fail_on = None;
    h.sweep(0).await;
    let other = status(&h, "assistant").await;
    assert!(other.get("trusted").is_none() && other.get("host_cpu_wait_percent").is_none(), "{other}");
}

#[tokio::test]
async fn a_trusted_clients_written_limits_are_in_its_status_and_widen_shows_its_rule() {
    let h = start_all().await;
    let st = status(&h, "bounded").await;
    assert_eq!(st["trusted"], json!(true));
    assert_eq!(st["profile_rule"], json!("tighten-only"), "widen is written");
    let caps = &st["caps"];
    assert_eq!(
        (&caps["vcpus_per_sandbox"], &caps["mem_mib_max"], &caps["mem_mb_max"], &caps["disk_mib_max"], &caps["timeout_max_ms"], &caps["extend_max_ms"]),
        (&json!(1), &json!(1024), &json!(1024), &json!(4096), &json!(600_000), &json!(30_000))
    );
    assert_eq!(
        (&caps["max_persistent"], &caps["protected_max"], &caps["environments_max"], &caps["workspaces_max"]),
        (&json!(1), &json!(1), &json!(1), &json!(3))
    );
    assert_eq!(st["profiles"], json!(["deny-all", "github"]));
}

#[tokio::test]
async fn a_trusted_client_that_keeps_nothing_has_nulls_and_a_workspaces_max_only_when_written() {
    let h = start_all().await;
    let st = status(&h, "nokeep").await;
    let caps = &st["caps"];
    assert_eq!(caps["persistent_allowed"], json!(false));
    for null in ["max_persistent", "protected_max", "environments_max"] {
        assert_eq!(caps[null], Value::Null, "{null}");
    }
    assert!(caps.get("workspaces_max").is_none(), "not written: left out");
    // A kept sandbox is refused as for any client that may keep none.
    let r = create(&h, "nokeep", json!({"persistent": true})).await;
    assert_eq!((r.status, r.code()), (403, "broker_refused".to_string()), "{}", say(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("persistence is not allowed"));
}

#[tokio::test]
async fn a_client_without_the_key_has_no_trusted_key_and_every_cap() {
    let h = start_all().await;
    for client in ["chatbot-a", "plain"] {
        let st = status(&h, client).await;
        assert!(st.get("trusted").is_none(), "{client}: no key at all, not false");
        assert!(st["profile_rule"].is_string(), "{client}");
        let caps = st["caps"].as_object().unwrap();
        for key in [
            "vcpus_per_sandbox", "timeout_max_ms", "extend_max_ms", "max_persistent", "protected_max", "mem_mib_max", "mem_mb_max",
            "disk_mib_max", "disk_mb_max", "workspaces_max", "environments_max", "persistent_allowed",
        ] {
            assert!(caps.contains_key(key), "{client}: {key}");
        }
    }
    let st = status(&h, "plain").await;
    assert_eq!(
        (&st["caps"]["vcpus_per_sandbox"], &st["caps"]["mem_mib_max"], &st["caps"]["disk_mib_max"], &st["caps"]["timeout_max_ms"], &st["caps"]["extend_max_ms"]),
        (&json!(2), &json!(1024), &json!(4096), &json!(1_800_000), &json!(600_000)),
        "trusted = false is the same as the key absent"
    );
    assert_eq!((&st["caps"]["persistent_allowed"], &st["caps"]["max_persistent"], &st["caps"]["environments_max"]), (&json!(false), &Value::Null, &Value::Null));
    assert_eq!(st["profile_rule"], json!("tighten-only"));
    assert_eq!(st["profiles"], json!(["deny-all"]));
}

// ---- the limits at the calls ----

#[tokio::test]
async fn a_trusted_clients_asks_go_to_the_runner_which_refuses_over_its_maximum_naming_it() {
    let h = start_all().await;
    // The fake runner's limits: 2 vCPUs, 2048 MiB of memory, 16384 MiB of disk, a day a session.
    let r = create(&h, "foreman", json!({"vcpus": 2, "mem_mib": 2048, "disk_mib": 16384})).await;
    assert_eq!(r.status, 201, "{}", say(&r));
    let o = r.json();
    assert_eq!((o["vcpus"].as_i64(), o["mem_mib"].as_i64(), o["disk_mib"].as_i64()), (Some(2), Some(2048), Some(16384)), "{o}");

    // Over the runner's maximum: the runner's `too_big`, answered `broker_bad_request`, naming it.
    let said = bad_request(&create(&h, "foreman", json!({"mem_mib": 2049})).await);
    assert!(said.contains("2048") && said.contains("mem_mib_max"), "{said}");
    let said = bad_request(&create(&h, "foreman", json!({"vcpus": 3})).await);
    assert!(said.contains("vcpus_max") && said.contains('2'), "{said}");
    let said = bad_request(&create(&h, "foreman", json!({"disk_mib": 16385})).await);
    assert!(said.contains("16384") && said.contains("disk_mib_max"), "{said}");
    // A session past the runner's: its `too_long`.
    let said = bad_request(&create(&h, "foreman", json!({"timeout_ms": 90_000_000})).await);
    assert!(said.contains("max_lifetime_secs"), "{said}");
    // Nothing was kept of the refused ones.
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM sandboxes WHERE agent = 'foreman' AND status IN ('running', 'stopped')"), 1);

    // A client without the key is clamped or refused by its own, as ever: vcpus clamped to 2 and
    // the timeout to its 30 minutes, a size over its cap `broker_quota`.
    let r = create(&h, "plain", json!({"vcpus": 9, "timeout_ms": 90_000_000})).await;
    assert_eq!(r.status, 201, "{}", say(&r));
    assert_eq!(r.json()["vcpus"].as_i64(), Some(2));
    let r = create(&h, "plain", json!({"mem_mib": 2000})).await;
    assert_eq!((r.status, r.code()), (403, "broker_quota".to_string()), "{}", say(&r));
}

#[tokio::test]
async fn the_brokers_own_ceilings_refuse_what_no_runner_could_allow() {
    let h = start_all().await;
    for (body, said) in [
        (json!({"vcpus": 20}), "vcpus 20 is over 16, the most any host allows"),
        (json!({"mem_mib": 1_048_577}), "mem_mib 1048577 is over 1048576, the most any host allows"),
        (json!({"disk_mib": 16_777_217}), "disk_mib 16777217 is over 16777216, the most any host allows"),
        (json!({"timeout_ms": 31_536_000_001u64}), "timeout_ms 31536000001 is over 31536000000, the most any host allows"),
    ] {
        assert_eq!(bad_request(&create(&h, "foreman", body.clone()).await), said, "{body}");
    }
    // The runner was asked nothing for any of them.
    assert!(h.reqs_to("POST", "/v1/vms").is_empty(), "{:?}", h.reqs());
    // An environment's defaults, the same.
    let s = h.create("foreman", json!({"persistent": true})).await;
    h.stop("foreman", &s).await;
    let put = |d: Value| json!({"source": {"sandbox": s}, "sandbox": d});
    let r = h.call("foreman", "PUT", "/v1/environments/e", Some(put(json!({"vcpus": 20})))).await;
    assert_eq!(bad_request(&r), "vcpus 20 is over 16, the most any host allows");
    // A running sandbox's extend.
    let live = h.create("foreman", json!({})).await;
    let r = h.call("foreman", "POST", &sb(&live, "/extend"), Some(json!({"ms": 31_536_000_001u64}))).await;
    assert_eq!(bad_request(&r), "ms 31536000001 is over 31536000000, the most any host allows");
    // A resume's disk growth.
    let r = h.call("foreman", "POST", &sb(&s, "/resume"), Some(json!({"disk_mib": 16_777_217}))).await;
    assert_eq!(bad_request(&r), "disk_mib 16777217 is over 16777216, the most any host allows");
}

#[tokio::test]
async fn a_trusted_clients_extend_is_not_clamped_and_the_runner_judges_the_session_length() {
    let h = start_all().await;
    let s = h.create("foreman", json!({"timeout_ms": 60_000})).await;
    let before = expires(&h, &s);
    // Over the 10 minutes a client without the key may extend by: taken whole.
    let r = h.call("foreman", "POST", &sb(&s, "/extend"), Some(json!({"ms": 3_600_000}))).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(expires(&h, &s) - before, 3_600_000);
    // Past the runner's session length (a day): its `too_long`, nothing moved.
    let after = expires(&h, &s);
    let said = bad_request(&h.call("foreman", "POST", &sb(&s, "/extend"), Some(json!({"ms": 90_000_000}))).await);
    assert!(said.contains("max_lifetime_secs"), "{said}");
    assert_eq!(expires(&h, &s), after);
    // The same extend by a client without the key is clamped to its extend_max_ms.
    let p = h.create("plain", json!({"timeout_ms": 60_000})).await;
    let before = expires(&h, &p);
    let r = h.call("plain", "POST", &sb(&p, "/extend"), Some(json!({"ms": 3_600_000}))).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(expires(&h, &p) - before, 600_000);
}

/// HS-169: a trusted client's resume `timeout_ms` is judged as its create's: refused past the
/// broker's ceiling, and the runner's `too_long` past its session length; nothing is stored.
#[tokio::test]
async fn a_trusted_clients_resume_timeout_is_judged_as_its_creates() {
    let h = start_all().await;
    let s = h.create("foreman", json!({"timeout_ms": 60_000, "persistent": true})).await;
    h.stop("foreman", &s).await;
    let r = h.call("foreman", "POST", &sb(&s, "/resume"), Some(json!({"timeout_ms": 31_536_000_001u64}))).await;
    assert_eq!(bad_request(&r), "timeout_ms 31536000001 is over 31536000000, the most any host allows");
    let said = bad_request(&h.call("foreman", "POST", &sb(&s, "/resume"), Some(json!({"timeout_ms": 90_000_000}))).await);
    assert!(said.contains("max_lifetime_secs"), "{said}");
    assert_eq!(h.sql::<i64>(&format!("SELECT timeout_ms FROM sandboxes WHERE name = '{s}'")), 60_000);
    assert_eq!(h.status_of(&s), "stopped");
    // Taken whole where the runner allows it: no clamp.
    let r = h.call("foreman", "POST", &sb(&s, "/resume"), Some(json!({"timeout_ms": 3_600_000}))).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(r.json()["timeout_ms"], 3_600_000);
}

#[tokio::test]
async fn a_trusted_clients_written_limits_hold_as_for_any_client() {
    let h = start_all().await;
    // Memory over its cap: `broker_quota`; the budget's one vCPU clamps; the timeout clamps.
    let r = create(&h, "bounded", json!({"mem_mib": 2048})).await;
    assert_eq!((r.status, r.code()), (403, "broker_quota".to_string()), "{}", say(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("mem_mib_max (1024)"));
    let r = create(&h, "bounded", json!({"disk_mib": 8192})).await;
    assert_eq!((r.status, r.code()), (403, "broker_quota".to_string()), "{}", say(&r));
    let r = create(&h, "bounded", json!({"vcpus": 2, "timeout_ms": 90_000_000})).await;
    assert_eq!(r.status, 201, "{}", say(&r));
    assert_eq!(r.json()["vcpus"].as_i64(), Some(1), "clamped to the budget's max_vcpus");
    let big = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(h.sql::<i64>(&format!("SELECT timeout_ms FROM sandboxes WHERE name = '{big}'")), 600_000, "clamped to timeout_max_ms");
    let s = h.create("bounded", json!({"timeout_ms": 60_000})).await;
    let before = expires(&h, &s);
    // Extend: clamped to its 30 s, and to the room left of its 10 minute session.
    let r = h.call("bounded", "POST", &sb(&s, "/extend"), Some(json!({"ms": 3_600_000}))).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(expires(&h, &s) - before, 30_000);
}

#[tokio::test]
async fn a_trusted_clients_counts_are_none_unless_written() {
    let h = start_all().await;
    // Kept sandboxes beyond the 0 and the 4 a client without the key has; each protected; three
    // environments sealed, where such a client may hold none.
    let mut kept = Vec::new();
    for _ in 0..6 {
        let s = h.create("foreman", json!({"persistent": true})).await;
        h.stop("foreman", &s).await;
        kept.push(s);
    }
    for s in &kept {
        let r = h.call("foreman", "PUT", &sb(s, "/protected"), Some(json!({"protected": true}))).await;
        assert_eq!(r.status, 200, "{}", say(&r));
    }
    for s in &kept {
        let r = h.call("foreman", "PUT", &sb(s, "/protected"), Some(json!({"protected": false}))).await;
        assert_eq!(r.status, 200, "unprotect is a keep, with no count to hold it: {}", say(&r));
    }
    for (i, s) in kept.iter().take(3).enumerate() {
        let r = h.call("foreman", "PUT", &format!("/v1/environments/env-{i}"), Some(json!({"source": {"sandbox": s}}))).await;
        assert_eq!(r.status, 201, "{}", say(&r));
    }
    // A client without the key keeps nothing.
    let r = create(&h, "plain", json!({"persistent": true})).await;
    assert_eq!((r.status, r.code()), (403, "broker_refused".to_string()), "{}", say(&r));
    // Workspaces: far past the 8 a client without a budget's own count would allow (8 running + 0).
    for _ in 0..4 {
        h.create("foreman", json!({})).await;
    }
    assert!(h.sql::<i64>("SELECT COUNT(*) FROM sandboxes WHERE agent = 'foreman' AND vm_id IS NOT NULL") > 8);
}

#[tokio::test]
async fn a_trusted_clients_written_counts_hold() {
    let h = start_all().await;
    // max_persistent = 1.
    let s = h.create("bounded", json!({"persistent": true, "profile": "github"})).await;
    h.stop("bounded", &s).await;
    let r = create(&h, "bounded", json!({"persistent": true})).await;
    assert_eq!((r.status, r.code()), (403, "broker_quota".to_string()), "{}", say(&r));
    assert_eq!(r.json()["error"]["cap"], json!("persistent"), "{}", say(&r));
    // protected_max = 1, environments_max = 1.
    let r = h.call("bounded", "PUT", "/v1/environments/one", Some(json!({"source": {"sandbox": s}}))).await;
    assert_eq!(r.status, 201, "{}", say(&r));
    // The sealed sandbox is the environment's disk now: a second kept one is room under max_persistent.
    let s = h.create("bounded", json!({"persistent": true, "profile": "github"})).await;
    h.stop("bounded", &s).await;
    let r = h.call("bounded", "PUT", "/v1/environments/two", Some(json!({"source": {"sandbox": s}}))).await;
    assert_eq!((r.status, r.code()), (403, "broker_quota".to_string()), "{}", say(&r));
    assert_eq!(r.json()["error"]["cap"], json!("environments"), "{}", say(&r));
    assert_eq!(h.call("bounded", "PUT", &sb(&s, "/protected"), Some(json!({"protected": true}))).await.status, 200);
    // workspaces_max = 3: the kept one, the environment's disk, and one more; then the cap.
    h.create("bounded", json!({})).await;
    let r = create(&h, "bounded", json!({})).await;
    assert_eq!((r.status, r.code()), (403, "broker_quota".to_string()), "{}", say(&r));
    assert_eq!(r.json()["error"]["cap"], json!("workspaces"), "{}", say(&r));
}

// ---- --check-config ----

fn check(extra: &str) -> (Option<i32>, String, String) {
    let dir = std::env::temp_dir().join(format!("sbx-trusted-{}-{}", std::process::id(), extra.len()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let uid = unsafe { libc::getuid() };
    let text = format!(
        "{}\n{extra}\n",
        base_config(dir.join("runner.sock").to_str().unwrap(), dir.to_str().unwrap(), uid)
    );
    let path = dir.join("config.toml");
    std::fs::write(&path, text).unwrap();
    let out = check_config(&path);
    let _ = std::fs::remove_dir_all(&dir);
    out
}

fn client_table(name: &str, lines: &str) -> String {
    format!("[clients.{name}]\nlisten = {{ path = \"/tmp/x/{name}/api.sock\", uid = 1000 }}\n{lines}")
}

#[test]
fn check_config_says_a_trusted_clients_limits_and_where_each_comes_from() {
    let foreman = client_table("foreman", "trusted = true\n");
    let bot = client_table(
        "bot",
        "trusted = true\nbudget = \"shared\"\nmem_mib_max = 2048\ntimeout_max_ms = 3600000\nmax_persistent = 3\nwiden = \"tighten-only\"\nprofiles = [\"github\", \"deps-npm\"]\n",
    );
    let nokeep = client_table("nokeep", "trusted = true\npersistent_allowed = false\n");
    let (code, out, err) = check(&format!("[budgets.shared]\nmax_vcpus = 2\n{foreman}\n{bot}\n{nokeep}\n{}", client_table("plain", "")));
    assert_eq!(code, Some(0), "{err}");
    let lines: Vec<&str> = out.lines().filter(|l| l.starts_with("client ") && l.contains("trusted")).collect();
    assert_eq!(
        lines,
        [
            "client bot: trusted: vcpus 2 (budget shared), mem 2048 MiB (written), disk the runner's disk_mib_max, session 3600000 ms (written), extend no limit, kept sandboxes 3 (written), protected no count, environments no count, workspaces no count, profiles github, deps-npm (written), own hosts no (profiles written), widen tighten-only (written), secret shapes recorded and not refused",
            "client foreman: trusted: vcpus the runner's vcpus_max, mem the runner's mem_mib_max, disk the runner's disk_mib_max, session the runner's max_lifetime_secs, extend no limit, kept sandboxes no count, protected no count, environments no count, workspaces no count, profiles every one but allow-all (deps-e2e, deps-npm, deps-py, deps-rust, docs, github), own hosts yes, widen not judged, secret shapes recorded and not refused",
            "client nokeep: trusted: vcpus the runner's vcpus_max, mem the runner's mem_mib_max, disk the runner's disk_mib_max, session the runner's max_lifetime_secs, extend no limit, kept sandboxes none (persistent_allowed false, written), workspaces no count, profiles every one but allow-all (deps-e2e, deps-npm, deps-py, deps-rust, docs, github), own hosts yes, widen not judged, secret shapes recorded and not refused",
        ]
    );
    // The `clients:` line names a trusted client by its trust and runner, a plain one as ever.
    let clients = out.lines().find(|l| l.starts_with("clients: ")).unwrap();
    assert!(clients.contains("bot 24 (trusted, runner host1)") && clients.contains("foreman 24 (trusted, runner host1)"), "{clients}");
    assert!(clients.contains("plain 24 (1024 MiB mem, 4096 MiB disk, 8 workspaces, runner host1)"), "{clients}");
    // After the grants lines, before the audit's.
    let at = |w: &str| out.lines().position(|l| l.contains(w)).unwrap();
    assert!(at("long calls in all") < at("client bot: trusted") && at("client nokeep: trusted") < at("audit: kept"), "{out}");
    // No line for a client without the key.
    assert!(!out.contains("client plain:"), "{out}");
}

#[test]
fn check_config_refuses_secret_env_allow_on_a_trusted_client_and_the_key_wants_a_boolean() {
    let (code, out, err) = check(&client_table("foreman", "trusted = true\nsecret_env_allow = [\"TOKEN\"]\n"));
    assert_eq!((code, out.as_str()), (Some(1), ""), "{err}");
    assert!(
        err.contains("client foreman: secret_env_allow does nothing on a trusted client: its secret-shape check records and does not refuse; leave it out"),
        "{err}"
    );
    // With the key false the list is as it was.
    let (code, _, err) = check(&client_table("foreman", "trusted = false\nsecret_env_allow = [\"TOKEN\"]\n"));
    assert_eq!(code, Some(0), "{err}");
    let (code, _, err) = check(&client_table("foreman", "trusted = \"yes\"\n"));
    assert_eq!(code, Some(1));
    assert!(err.contains("trusted"), "{err}");
}

// ---- a session booted without capability support ----

/// A sandbox booted before its client had any capability can be given none while it runs. A
/// resume of it, running, is refused as a grants change is, and stores and sends nothing.
#[tokio::test]
async fn a_running_resume_refuses_grants_as_a_grants_change_does() {
    let h = start_all().await;
    let name = h.create("foreman", json!({})).await;
    let _again = restart(&h, |s| format!("{s}\n[clients.foreman.grants.\"local.kv\"]\negress = false\nscope = {{ prefix = \"tmp/\" }}\n")).await;
    // Not `last_used`: any call of the client's sets it, in seconds, a refused one too.
    let row = |h: &H| -> String {
        h.sql(&format!("SELECT quote(status) || quote(grants) || quote(grant_scopes) || quote(grant_limits) || quote(grant_until) || quote(names) FROM sandboxes WHERE name = '{name}'"))
    };
    let (before, sent) = (row(&h), h.reqs().len());
    let body = json!({"grants": ["local.kv"]});
    let put = h.call("foreman", "PUT", &sb(&name, "/grants"), Some(body.clone())).await;
    assert_eq!((put.status, put.code()), (409, "broker_conflict".to_string()), "{}", say(&put));
    let resumed = h.call("foreman", "POST", &sb(&name, "/resume"), Some(body)).await;
    assert_eq!((resumed.status, resumed.json()), (put.status, put.json()), "{}", say(&resumed));
    assert_eq!(row(&h), before);
    assert!(h.reqs().iter().skip(sent).all(|r| r.method == "GET"), "nothing but the guest's state is read");
    // A resume that names no grants, or the ones the row has, answers as ever.
    for body in [json!({}), json!({"grants": []})] {
        let r = h.call("foreman", "POST", &sb(&name, "/resume"), Some(body.clone())).await;
        assert_eq!(r.status, 200, "{body}: {}", say(&r));
    }
}

// ---- a running resume whose grants swap fails ----

fn with_kv(s: String) -> String {
    format!("{}\n[clients.foreman.grants.\"local.kv\"]\negress = false\nscope = {{ prefix = \"tmp/\" }}\n", clients(s))
}

/// A running kept sandbox with capability support and no grant yet.
async fn kept_without_grants(h: &H) -> String {
    h.create("foreman", json!({"persistent": true, "grants": []})).await
}

async fn resume_with_kv(h: &H, name: &str) -> (Resp, Vec<String>) {
    let sent = h.reqs().len();
    let r = h.call("foreman", "POST", &sb(name, "/resume"), Some(json!({"grants": ["local.kv"]}))).await;
    let paths = h.reqs().split_off(sent).into_iter().map(|q| format!("{} {}", q.method, q.path.rsplit('/').next().unwrap())).collect();
    (r, paths)
}

/// The swap fails, the guest is stopped to fail closed and the stop's reply is lost: the resume
/// answers the failure, and the guest it stopped is not booted again.
#[tokio::test]
async fn a_failed_swap_whose_stop_reply_is_lost_is_not_booted_again() {
    let h = start_with(with_kv).await;
    let name = kept_without_grants(&h).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.fail_grants = true;
        f.lose_reply = Some("/stop".into());
    }
    let (r, paths) = resume_with_kv(&h, &name).await;
    assert!(r.status >= 500, "{}", say(&r));
    assert!(paths.contains(&"POST stop".to_string()) && !paths.contains(&"POST start".to_string()), "{paths:?}");
    assert_eq!(h.on_runner(&name).0, "stopped");
}

/// The guest ends just before the swap: its end is recorded with no stop sent, and the resume
/// boots it once.
#[tokio::test]
async fn a_guest_that_ends_before_the_swap_is_resumed_and_not_stopped() {
    let h = start_with(with_kv).await;
    let name = kept_without_grants(&h).await;
    let id = h.vm_id(&name);
    h.fake.lock().unwrap().end_before = Some((format!("PUT /v1/vms/{id}/grants"), id));
    let (r, paths) = resume_with_kv(&h, &name).await;
    assert_eq!((r.status, r.json()["grants"].clone()), (200, json!(["local.kv"])), "{}", say(&r));
    assert!(!paths.contains(&"POST stop".to_string()), "{paths:?}");
    assert_eq!(paths.iter().filter(|p| *p == "POST start").count(), 1, "{paths:?}");
}

/// HS-270: the row write of a running resume that changed the grants fails: the guest is stopped
/// (fail closed), and the client is told and an unkept sandbox deleted, as at every such stop.
#[tokio::test]
async fn a_running_resume_whose_row_is_not_written_says_the_guest_was_stopped() {
    for (persistent, after) in [(true, "stopped"), (false, "deleted")] {
        let h = start_with(with_kv).await;
        let name = h.create("foreman", json!({"persistent": persistent, "grants": []})).await;
        let id = h.vm_id(&name);
        h.sql_exec("CREATE TRIGGER fail_row BEFORE UPDATE OF status ON sandboxes WHEN NEW.status = 'running' BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
        let (r, paths) = resume_with_kv(&h, &name).await;
        assert_eq!((r.status, r.code()), (500, "broker_internal".to_string()), "{}", say(&r));
        assert!(paths.contains(&"PUT grants".to_string()) && paths.contains(&"POST stop".to_string()), "{paths:?}");
        let told: Vec<Value> = h.notices("foreman").await.into_iter().filter(|n| n["type"] == "stopped").collect();
        assert_eq!(told.len(), 1, "persistent {persistent}: one stopped notice: {told:?}");
        assert_eq!((&told[0]["sandbox"], &told[0]["reason"], &told[0]["persistent"]), (&json!(name), &json!("sweep"), &json!(persistent)));
        assert_eq!(h.status_of(&name), after, "persistent {persistent}");
        assert_eq!(h.fake.lock().unwrap().vms.contains_key(&id), persistent, "an unkept guest is deleted with no sweep");
    }
}

/// A grant the host refuses is the answer: the guest is not asked for again.
#[tokio::test]
async fn a_refused_grant_of_a_running_resume_is_passed_on() {
    let h = start_with(with_kv).await;
    let name = kept_without_grants(&h).await;
    let error = json!({"error": {"code": "grant_refused", "message": "no", "grant": "local.kv", "word": "unknown_capability"}});
    h.fake.lock().unwrap().fail_on = Some(("/grants".into(), 400, error));
    let (r, paths) = resume_with_kv(&h, &name).await;
    assert_eq!((r.status, r.code()), (409, "broker_grant_refused".to_string()), "{}", say(&r));
    // The read before the resume chooses its path, and none after the refusal.
    assert_eq!(paths.len(), 3, "{paths:?}");
    assert_eq!((&paths[1], &paths[2]), (&"PUT names".to_string(), &"PUT grants".to_string()), "{paths:?}");
    assert!(paths[0].starts_with("GET "), "{paths:?}");
}

/// A row an earlier broker left naming grants on a session without capability support: naming
/// them is refused as a grants change is, and a resume that names none answers as ever.
#[tokio::test]
async fn a_resume_naming_the_grants_a_row_cannot_have_is_refused() {
    let h = start_with(with_kv).await;
    let name = h.create("foreman", json!({"grants": ["local.kv"]})).await;
    assert_eq!(h.sql_exec("UPDATE sandboxes SET cap_enabled = 0 WHERE name = ?1", [&name]), 1);
    let body = json!({"grants": ["local.kv"]});
    let put = h.call("foreman", "PUT", &sb(&name, "/grants"), Some(body.clone())).await;
    assert_eq!((put.status, put.code()), (409, "broker_conflict".to_string()), "{}", say(&put));
    let resumed = h.call("foreman", "POST", &sb(&name, "/resume"), Some(body)).await;
    assert_eq!((resumed.status, resumed.json()), (put.status, put.json()), "{}", say(&resumed));
    let bare = h.call("foreman", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(bare.status, 200, "{}", say(&bare));
}

// ---- a session with no end ----

/// The harness's clients, `foreman` (trusted, `timeout_max_ms` left out) and `plain` as in
/// [`clients`], and `endless`: trusted, with `timeout_max_ms = "none"`.
fn no_end_clients(s: String) -> String {
    let s = clients(s);
    let line = s.lines().find(|l| l.starts_with("listen = { path = ") && l.contains("/foreman/")).unwrap().replace("/foreman/", "/endless/");
    format!("{s}\n[clients.endless]\n{line}\ntrusted = true\ntimeout_max_ms = \"none\"\npersistent_allowed = true\n")
}

fn get(r: &Resp) -> Value {
    assert!(r.status == 200 || r.status == 201, "{}", say(r));
    r.json()
}

#[tokio::test]
async fn a_session_with_no_end_is_asked_shown_and_has_nothing_to_extend() {
    let h = start_with(no_end_clients).await;
    // A runner whose max_lifetime_secs is a number refuses it; the broker says so in words.
    let said = bad_request(&create(&h, "endless", json!({"timeout_ms": "none"})).await);
    assert_eq!(said, "this host allows no session without an end (the runner's max_lifetime_secs is 1440 min, not \"none\"); ask a --timeout in ms");
    h.fake.lock().unwrap().limits.no_end = true;
    // Asked of the runner as the word, and shown as it.
    let r = create(&h, "endless", json!({"timeout_ms": "none", "persistent": true})).await;
    let o = get(&r);
    assert_eq!((&o["status"], &o["expires_at"], &o["timeout_ms"]), (&json!("running"), &json!("none"), &json!("none")), "{o}");
    let name = o["name"].as_str().unwrap().to_string();
    let boot = h.reqs().into_iter().rfind(|q| q.method == "POST" && q.path == "/v1/vms").unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&boot.body).unwrap()["deadline_ms"], "none");
    assert_eq!(get(&h.call("endless", "GET", &sb(&name, ""), None).await)["expires_at"], "none");
    let listed = get(&h.call("endless", "GET", "/v1/sandboxes", None).await);
    let item = listed["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == name.as_str()).unwrap().clone();
    assert_eq!(item["expires_at"], "none", "{item}");
    // Nothing to extend: refused in words, the runner not asked.
    let asked = h.reqs().len();
    let said = bad_request(&h.call("endless", "POST", &sb(&name, "/extend"), Some(json!({"ms": 60_000}))).await);
    assert_eq!(said, format!("{name}'s session has no end: there is none to move; a stop ends it"));
    assert!(!h.reqs()[asked..].iter().any(|q| q.path.ends_with("/deadline")), "the runner was not asked");
    // A stop ends it as any other: not running, so its expires_at is null.
    let stopped = h.stop("endless", &name).await.json();
    assert_eq!((&stopped["status"], &stopped["expires_at"], &stopped["timeout_ms"]), (&json!("stopped"), &Value::Null, &json!("none")), "{stopped}");
    // A resume that asks for none reuses the stored "none".
    let o = get(&h.call("endless", "POST", &sb(&name, "/resume"), Some(json!({}))).await);
    assert_eq!((&o["expires_at"], &o["timeout_ms"]), (&json!("none"), &json!("none")), "{o}");
    let start = h.reqs().into_iter().rfind(|q| q.path.ends_with("/start")).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&start.body).unwrap()["deadline_ms"], "none");
    // A resume with a number gives it an end, and keeps the number.
    h.stop("endless", &name).await;
    let o = get(&h.call("endless", "POST", &sb(&name, "/resume"), Some(json!({"timeout_ms": 60_000}))).await);
    assert_eq!(o["timeout_ms"], 60_000);
    assert!(o["expires_at"].as_str().unwrap().ends_with('Z'), "{o}");
    // ...and a resume with "none" takes it away again.
    h.stop("endless", &name).await;
    let o = get(&h.call("endless", "POST", &sb(&name, "/resume"), Some(json!({"timeout_ms": "none"}))).await);
    assert_eq!((&o["expires_at"], &o["timeout_ms"]), (&json!("none"), &json!("none")), "{o}");
    // A copy may have none too.
    h.stop("endless", &name).await;
    let o = get(&create(&h, "endless", json!({"timeout_ms": "none", "source": {"from": name}})).await);
    assert_eq!(o["expires_at"], "none", "{o}");
}

#[tokio::test]
async fn no_end_is_refused_in_words_for_a_client_without_it_and_never_clamped() {
    let h = start_with(no_end_clients).await;
    h.fake.lock().unwrap().limits.no_end = true;
    let words = "timeout_ms \"none\" (a session with no end) needs timeout_max_ms = \"none\" for this client in the broker's config, which only a trusted client may have; ask a number of ms";
    for client in ["foreman", "plain", "bounded"] {
        assert_eq!(bad_request(&create(&h, client, json!({"timeout_ms": "none"})).await), words, "{client}");
    }
    let s = h.create("foreman", json!({"timeout_ms": 60_000, "persistent": true})).await;
    h.stop("foreman", &s).await;
    assert_eq!(bad_request(&h.call("foreman", "POST", &sb(&s, "/resume"), Some(json!({"timeout_ms": "none"}))).await), words);
    assert_eq!(h.status_of(&s), "stopped");
    // Another word is no length at all.
    let said = bad_request(&create(&h, "endless", json!({"timeout_ms": "never"})).await);
    assert_eq!(said, "timeout_ms must be a positive integer");
    // A command's timeout is not a session's: "none" is no number there.
    let e = h.create("endless", json!({"timeout_ms": 60_000})).await;
    let r = h.call("endless", "POST", &sb(&e, "/commands"), Some(json!({"command": "true", "timeout_ms": "none"}))).await;
    assert_eq!(bad_request(&r), "timeout_ms must be a positive integer");
}

/// A broker restart with such a guest running keeps it running with no end; a restart on a
/// config that takes "none" away leaves it running so, and refuses the next, and a resume of its
/// stored "none", in words.
#[tokio::test]
async fn a_broker_restart_keeps_a_session_with_no_end_and_a_config_without_it_refuses_the_next() {
    let h = start_with(no_end_clients).await;
    h.fake.lock().unwrap().limits.no_end = true;
    let o = get(&create(&h, "endless", json!({"timeout_ms": "none", "persistent": true})).await);
    let name = o["name"].as_str().unwrap().to_string();
    let again = restart(&h, |s| s).await;
    sweep_on(&again, 0).await;
    let o = get(&h.call("endless", "GET", &sb(&name, ""), None).await);
    assert_eq!((&o["status"], &o["expires_at"]), (&json!("running"), &json!("none")), "{o}");
    drop(again);
    // "none" taken away: the session that runs goes on, with no end.
    let capped = restart(&h, |s| s.replace("timeout_max_ms = \"none\"\n", "")).await;
    sweep_on(&capped, 0).await;
    let o = get(&h.call("endless", "GET", &sb(&name, ""), None).await);
    assert_eq!((&o["status"], &o["expires_at"]), (&json!("running"), &json!("none")), "{o}");
    let words = "timeout_ms \"none\" (a session with no end) needs timeout_max_ms = \"none\" for this client in the broker's config, which only a trusted client may have; ask a number of ms";
    assert_eq!(bad_request(&create(&h, "endless", json!({"timeout_ms": "none"})).await), words);
    // Its stored "none" is judged again at a resume: refused, never given another length.
    h.stop("endless", &name).await;
    let said = bad_request(&h.call("endless", "POST", &sb(&name, "/resume"), Some(json!({}))).await);
    assert_eq!(said, format!("{name}'s stored session length is \"none\" (no end), which needs timeout_max_ms = \"none\" for this client, and it no longer has it; resume it with a timeout_ms"));
    assert_eq!(h.status_of(&name), "stopped");
    let o = get(&h.call("endless", "POST", &sb(&name, "/resume"), Some(json!({"timeout_ms": 60_000}))).await);
    assert_eq!(o["timeout_ms"], 60_000);
}

#[test]
fn check_config_takes_no_end_on_a_trusted_client_alone() {
    let (code, out, err) = check(&client_table("endless", "trusted = true\ntimeout_max_ms = \"none\"\n"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.lines().any(|l| l.starts_with("client endless: trusted:") && l.contains("session the runner's max_lifetime_secs, or no end (written),")), "{out}");
    let (code, out, err) = check(&client_table("plain", "timeout_max_ms = \"none\"\n"));
    assert_eq!((code, out.as_str()), (Some(1), ""), "{err}");
    assert!(err.contains("client plain: timeout_max_ms = \"none\" (sessions with no end) is for a trusted client alone: write trusted = true, or a number of ms"), "{err}");
    let (code, _, err) = check(&client_table("endless", "trusted = true\ntimeout_max_ms = \"never\"\n"));
    assert_eq!(code, Some(1));
    assert!(err.contains("a number of ms, or \"none\" (a trusted client's sessions may have no end)"), "{err}");
}

/// What an always-on sandbox needs together: a session with no end and a network open until it is
/// withdrawn, both kept by a stop and a resume that names neither.
#[tokio::test]
async fn a_resume_keeps_no_end_and_a_grant_until_withdrawn_together() {
    let h = start_with(no_end_clients).await;
    h.fake.lock().unwrap().limits.no_end = true;
    let grant = json!({"reports": {"allow": ["x.example.com"], "until": "withdrawn"}});
    let o = get(&create(&h, "endless", json!({"timeout_ms": "none", "persistent": true, "network": grant})).await);
    let name = o["name"].as_str().unwrap().to_string();
    assert_eq!((&o["expires_at"], &o["network"]), (&json!("none"), &grant), "{o}");
    h.stop("endless", &name).await;
    let o = get(&h.call("endless", "POST", &sb(&name, "/resume"), Some(json!({}))).await);
    assert_eq!((&o["status"], &o["expires_at"], &o["network"]), (&json!("running"), &json!("none"), &grant), "{o}");
    let start = h.reqs().into_iter().rfind(|q| q.path.ends_with("/start")).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&start.body).unwrap()["names"], json!(["x.example.com"]));
}

/// An end no clock can count to is refused in words, and the runner is not asked.
#[tokio::test]
async fn an_extend_past_any_time_is_refused() {
    let h = start_all().await;
    let s = h.create("foreman", json!({"timeout_ms": 60_000})).await;
    h.db().execute(&format!("UPDATE sandboxes SET expires_ms = {} WHERE name = '{s}'", i64::MAX - 1000), []).unwrap();
    let r = h.call("foreman", "POST", &sb(&s, "/extend"), Some(json!({"ms": 60_000}))).await;
    assert_eq!(bad_request(&r), "the new end is too far away to be a time; extend less");
    assert!(h.reqs_to("POST", "/deadline").is_empty());
}
