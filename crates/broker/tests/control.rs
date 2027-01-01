//! The operator's control socket (`[control]`, SPEC.md, *Control socket*):
//! the wall H-10 (nothing of it on a client's socket), the fleet's list, the
//! live revoke and its fail-closed stop, the stopped one, the emergency
//! stop, the refusals, the config's rules, and the `hostsided control`
//! client.

mod common;
use common::*;
use serde_json::{json, Value};

fn ctl(rest: &str) -> String {
    format!("/control/v1/sandboxes{rest}")
}

fn profile_of(h: &H, name: &str) -> String {
    h.sql(&format!(
        "SELECT profile FROM sandboxes WHERE name = '{name}'"
    ))
}

/// H-10: the control API lives on the control listener alone. A client's
/// socket keeps the `/v1` router, and `/control/v1/*` there is a 404 — the
/// wall is the bind and the peer's uid, not a check in a handler.
#[tokio::test]
async fn a_clients_socket_serves_nothing_of_the_control_api() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    for (method, path) in [
        ("GET", "/control/v1/sandboxes".to_string()),
        ("POST", ctl(&format!("/{name}/revoke"))),
        ("POST", ctl(&format!("/{name}/stop"))),
    ] {
        let r = h.call("assistant", method, &path, None).await;
        assert_eq!(
            r.status,
            404,
            "{method} {path}: {}",
            String::from_utf8_lossy(&r.body)
        );
        // The client router's own word for an unknown path; the status is
        // the wall, and the sandbox is none the wiser for it.
        assert_eq!(r.code(), "broker_not_allowed", "{}", r.code());
    }
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(profile_of(&h, &name), "deps-npm");
    // No swap ever went out, and nothing on the control socket answered.
    assert!(h.reqs_to("PUT", "/names").is_empty());
    let r = h.ctl("GET", "/control/v1/sandboxes", None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

/// One list over all the clients: both sandboxes, with what the table has.
#[tokio::test]
async fn the_list_covers_every_client() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let b = h
        .create("chatbot-a", json!({"profile": "github", "persistent": true}))
        .await;
    // An upload taints the first, so `tainted` is read from the row.
    let tree = targz(&[("notes.txt", &b"notes\n"[..])]);
    let r = h
        .send("assistant", &Req::new("PUT", &format!("/v1/sandboxes/{a}/files")).gzip(tree))
        .await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    h.stop("chatbot-a", &b).await;
    let r = h.ctl("GET", "/control/v1/sandboxes", None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let boxes = r.json()["sandboxes"].as_array().unwrap().clone();
    assert_eq!(boxes.len(), 2);
    let of = |n: &str| boxes.iter().find(|s| s["name"] == n).unwrap().clone();
    let (a, b) = (of(&a), of(&b));
    // The running one: open network since its create, tainted by its upload.
    assert_eq!(a["client"], "assistant");
    assert_eq!(a["status"], "running");
    assert_eq!(a["profile"], "deps-npm");
    assert_eq!(a["persistent"], false);
    assert_eq!(a["tainted"], true);
    assert_eq!(a["runner"], "host1");
    // No size asked for at its create: the default, 512 MiB of memory since 2026-12-06.
    assert_eq!(a["mem_mb"], 512);
    assert_eq!(a["disk_mb"], 2048);
    // Each size under both its names (2026-12-06), the same value, in every row of the fleet.
    for s in [&a, &b] {
        assert_eq!(s["mem_mib"], s["mem_mb"], "{s}");
        assert_eq!(s["disk_mib"], s["disk_mb"], "{s}");
    }
    assert_eq!(b["disk_mib"], 2048);
    let since = a["net_since"].as_str().unwrap();
    assert!(since.contains('T') && since.ends_with('Z'), "{since}");
    // The stopped persistent one: closed since its stop, never tainted.
    assert_eq!(b["client"], "chatbot-a");
    assert_eq!(b["status"], "stopped");
    assert_eq!(b["profile"], "github");
    assert_eq!(b["persistent"], true);
    assert_eq!(b["tainted"], false);
    assert!(b["net_since"].is_null());
    let created = b["created"].as_str().unwrap();
    assert!(created.contains('T') && created.ends_with('Z'), "{created}");
}

/// A live revoke: the proxy's list is the policy, swapped to deny-all with
/// no readback; the table closes; the client is told; the audit keeps it by
/// `control`; and the action is counted.
#[tokio::test]
async fn a_live_revoke_swaps_the_proxy_to_deny_all() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let r = h
        .ctl("POST", &ctl(&format!("/{name}/revoke")), Some(json!({})))
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["sandbox"], name.as_str());
    assert_eq!(v["client"], "assistant");
    assert_eq!(v["status"], "running");
    assert_eq!(v["profile"], "deny-all");
    assert_eq!(v["changed"], true);
    assert_eq!(v["stopped"], false);
    // The runner took the swap: an empty list, any-name off — even though
    // the proxy had a list, it is dead now.
    let names = h.reqs_to("PUT", "/names");
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].json(), json!({"names": [], "any_name": false}));
    assert_eq!(h.on_runner(&name), ("running".into(), vec![], false));
    // The table: the profile closed, the open-network bookkeeping cleared.
    assert_eq!(profile_of(&h, &name), "deny-all");
    let (net_since, warned): (Option<i64>, i64) = h
        .db()
        .query_row(
            &format!("SELECT net_since, net_warned FROM sandboxes WHERE name = '{name}'"),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((net_since, warned), (None, 0));
    // The client heard of it, by control.
    let notices = h.notices("assistant").await;
    let done = notices.iter().find(|n| n["action"] == "cut_network").unwrap();
    assert_eq!(done["type"], "done");
    assert_eq!(done["sandbox"], name.as_str());
    assert_eq!(done["profile"], "deny-all");
    assert_eq!(done["by"], "control");
    // The audit keeps the change, by control.
    assert_eq!(
        h.sql::<i64>(&format!(
            "SELECT COUNT(*) FROM audit WHERE kind = 'profile' AND sandbox = '{name}'
             AND details LIKE '%\"by\":\"control\"%' AND details LIKE '%\"from\":\"deps-npm\"%'"
        )),
        1
    );
    // And the action is counted.
    let m = h.metrics().await;
    assert!(
        m.contains("hostside_control_actions_total{action=\"revoke\"} 1"),
        "{m}"
    );
}

/// The runner refuses the swap: the revoke fails closed and the guest comes
/// down, with the `stopped` notice and its own counter.
#[tokio::test]
async fn a_revoke_the_runner_refuses_stops_the_guest() {
    let h = start_ctl().await;
    let name = h
        .create("assistant", json!({"profile": "deps-npm", "persistent": true}))
        .await;
    h.fake.lock().unwrap().fail_on = Some((
        "\"any_name\":false".into(),
        500,
        json!({"error": {"code": "internal", "message": "no"}}),
    ));
    let r = h.ctl("POST", &ctl(&format!("/{name}/revoke")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["status"], "stopped");
    assert_eq!(v["profile"], "deny-all");
    assert_eq!(v["profiles"], json!(["deny-all"]), "the key rule (HS-87)");
    assert_eq!(v["changed"], true);
    assert_eq!(v["stopped"], true);
    // The swap went out and was refused; the guest is down all the same.
    assert_eq!(h.reqs_to("PUT", "/names").len(), 1);
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(profile_of(&h, &name), "deny-all");
    // The client heard a stop from control.
    let notices = h.notices("assistant").await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").unwrap();
    assert_eq!(stopped["reason"], "control");
    assert_eq!(stopped["sandbox"], name.as_str());
    assert_eq!(stopped["persistent"], true);
    // The audit row says why the guest came down.
    assert_eq!(
        h.sql::<i64>(&format!(
            "SELECT COUNT(*) FROM audit WHERE kind = 'stop' AND sandbox = '{name}'
             AND details LIKE '%revoke_fallback%'"
        )),
        1
    );
    let m = h.metrics().await;
    assert!(
        m.contains("hostside_control_actions_total{action=\"revoke_stop\"} 1"),
        "{m}"
    );
}

/// A stopped sandbox's revoke closes its stored profile, so the next resume
/// boots shut; one already closed is a no-op.
#[tokio::test]
async fn a_stopped_sandbox_is_revoked_in_the_table_and_boots_shut() {
    let h = start_ctl().await;
    let name = h
        .create("assistant", json!({"profile": "deps-npm", "persistent": true}))
        .await;
    h.stop("assistant", &name).await;
    assert_eq!(profile_of(&h, &name), "deps-npm");
    let r = h.ctl("POST", &ctl(&format!("/{name}/revoke")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["status"], "stopped");
    assert_eq!(v["profile"], "deny-all");
    assert_eq!(v["changed"], true);
    assert_eq!(v["stopped"], false);
    // Nothing running: no swap was asked, the table closed alone.
    assert!(h.reqs_to("PUT", "/names").is_empty());
    assert_eq!(profile_of(&h, &name), "deny-all");
    assert_eq!(
        h.sql::<i64>(&format!(
            "SELECT COUNT(*) FROM audit WHERE kind = 'profile' AND sandbox = '{name}'
             AND details LIKE '%\"by\":\"control\"%'"
        )),
        1
    );
    // Revoking it again changes nothing.
    let r = h.ctl("POST", &ctl(&format!("/{name}/revoke")), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["changed"], false);
    assert_eq!(
        h.sql::<i64>(&format!(
            "SELECT COUNT(*) FROM audit WHERE kind = 'profile' AND sandbox = '{name}'"
        )),
        1,
        "the no-op wrote no second row"
    );
    // And the next resume boots on deny-all.
    let r = h
        .call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), None)
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(profile_of(&h, &name), "deny-all");
    assert_eq!(h.on_runner(&name), ("running".into(), vec![], false));
}

/// The emergency stop: any running sandbox, from outside the client; the end
/// counted under `control`; a non-persistent one deleted by the stop, as
/// any stop's is.
#[tokio::test]
async fn a_control_stop_ends_the_guest_and_counts_control() {
    let h = start_ctl().await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    let r = h.ctl("POST", &ctl(&format!("/{kept}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["sandbox"], kept.as_str());
    assert_eq!(v["client"], "assistant");
    assert_eq!(v["status"], "stopped");
    assert_eq!(v["changed"], true);
    assert_eq!(h.status_of(&kept), "stopped");
    // The client heard a stop from control.
    let notices = h.notices("assistant").await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").unwrap();
    assert_eq!(stopped["reason"], "control");
    assert_eq!(stopped["sandbox"], kept.as_str());
    assert_eq!(stopped["persistent"], true);
    assert_eq!(
        h.sql::<i64>(&format!(
            "SELECT COUNT(*) FROM audit WHERE kind = 'stop' AND sandbox = '{kept}'
             AND details LIKE '%\"by\":\"control\"%'"
        )),
        1
    );
    let m = h.metrics().await;
    assert!(m.contains("hostside_guest_ends_total{reason=\"control\"} 1"), "{m}");
    assert!(m.contains("hostside_control_actions_total{action=\"stop\"} 1"), "{m}");
    // A non-persistent one: the stop deletes it, as any stop's does.
    let tmp = h.create("assistant", json!({})).await;
    let r = h.ctl("POST", &ctl(&format!("/{tmp}/stop")), None).await;
    assert_eq!(r.status, 200);
    h.until("the delete after the stop", |h| h.status_of(&tmp) == "deleted").await;
}

/// The refusals, and the stop that changes nothing: unknown 404, deleted
/// 409, a name that is not a sandbox's 400, a body with fields 400, and an
/// already-stopped sandbox a no-op with no second end counted.
#[tokio::test]
async fn the_refusals_and_the_idempotent_stop() {
    let h = start_ctl().await;
    let r = h.ctl("POST", "/control/v1/sandboxes/sw-assistant-999/revoke", None).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.code(), "broker_not_found");
    let r = h.ctl("POST", "/control/v1/sandboxes/sw-assistant-999/stop", None).await;
    assert_eq!(r.status, 404);
    // A name that is not a sandbox's shape.
    let r = h.ctl("POST", "/control/v1/sandboxes/badname!/stop", None).await;
    assert_eq!(r.status, 400);
    // Part A's calls take no fields: one that has them is refused, so a
    // field a later Part adds cannot pass quietly for a no-op.
    let r = h
        .ctl(
            "POST",
            "/control/v1/sandboxes/sw-assistant-999/revoke",
            Some(json!({"prose": "shut it down"})),
        )
        .await;
    assert_eq!(r.status, 400);
    // A deleted sandbox refuses both, with the 409 of a spent name.
    let name = h.create("assistant", json!({"persistent": true})).await;
    assert_eq!(
        h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await.status,
        204
    );
    assert_eq!(h.ctl("POST", &ctl(&format!("/{name}/revoke")), None).await.status, 409);
    assert_eq!(h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await.status, 409);
    // Stopping a stopped kept sandbox: 200, no status change (`changed: false`),
    // and, with `stop_holds` on, it is held as it lies.
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    let r = h.ctl("POST", &ctl(&format!("/{kept}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["status"], "stopped");
    assert_eq!(v["changed"], false);
    assert_eq!(v["held"], true);
    let m = h.metrics().await;
    assert!(
        !m.contains("hostside_guest_ends_total{reason=\"control\"} 1"),
        "the no-op counted no end: {m}"
    );
}

/// The config's rules: the control socket may not share a client's path,
/// nor a client's uid unless `share_client_uid` says so (HS-38);
/// `--check-config` shows the socket (and refuses a uid that is not a user).
#[test]
fn the_control_socket_is_its_own_listener_by_config() {
    let dir = std::env::temp_dir().join(format!("sbx-ctl-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();
    let base = base_config("/run/hostside-runner/api.sock", d, 1000);
    // Sharing the assistant's path is refused.
    let dup = format!(
        "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"{d}/assistant/api.sock\", uid = 1000 }}\n",
        base.trim_end_matches('\n')
    );
    let err = hostsided::config::Config::parse(&dup).unwrap_err();
    assert!(err.contains("control") && err.contains("listener reused"), "{err}");
    // A path of its own parses. Its uid is the clients' (1000): parsing takes
    // it, and --check-config refuses it, naming the key that would allow it.
    let control = format!(
        "[control]\nlisten = {{ kind = \"unix\", path = \"{d}/control/api.sock\", uid = 1000 }}"
    );
    let shared = format!("{}\n{control}\n", base.trim_end_matches('\n'));
    let cfg = hostsided::config::Config::parse(&shared).unwrap();
    let c = cfg.control.unwrap();
    assert_eq!(c.listen.path.display().to_string(), format!("{d}/control/api.sock"));
    assert!(!c.share_client_uid, "off unless written");
    let path = dir.join("config.toml");
    let check = |text: &str| {
        std::fs::write(&path, text).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
            .arg("--check-config")
            .arg(&path)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, _, stderr) = check(&shared);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("control: uid 1000 is also the uid of client") && stderr.contains("share_client_uid = true"),
        "{stderr}"
    );
    // A uid of its own (root) passes, and says nothing of clients.
    let (code, stdout, stderr) = check(&shared.replace(
        &format!("path = \"{d}/control/api.sock\", uid = 1000"),
        &format!("path = \"{d}/control/api.sock\", uid = 0"),
    ));
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains(&format!("control: {d}/control/api.sock")), "{stdout}");
    assert!(!stderr.contains("share_client_uid"), "{stderr}");
    // The key on a uid no client has: passes, and says the key is not needed.
    let (code, _, stderr) = check(&format!(
        "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"{d}/control/api.sock\", uid = 0 }}\nshare_client_uid = true\n",
        base.trim_end_matches('\n')
    ));
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("share_client_uid = true, but no client has uid 0: the key is not needed"), "{stderr}");
    // Allowed by the key: it passes, with a warning that names the clients.
    let own = format!("{}\n{control}\nshare_client_uid = true\n", base.trim_end_matches('\n'));
    let (code, stdout, stderr) = check(&own);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains(&format!("control: {d}/control/api.sock")), "{stdout}");
    assert!(
        stderr.contains("WARNING") && stderr.contains("uid 1000 is also the uid of client") && stderr.contains("(share_client_uid = true)"),
        "{stderr}"
    );
    // A uid that is not a user stops the check, as a client's would.
    let bad = own.replace(
        &format!("path = \"{d}/control/api.sock\", uid = 1000"),
        &format!("path = \"{d}/control/api.sock\", uid = \"no-such-account-sbx\""),
    );
    std::fs::write(&path, &bad).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .arg("--check-config")
        .arg(&path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr.contains("control: no such user"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The start refuses a control socket on a client's uid before it opens or
/// binds anything, uids compared as resolved: here the control's is this
/// process's user by name and the clients' the same uid by number (HS-38).
/// With `share_client_uid = true` the same config starts.
#[tokio::test]
async fn the_start_refuses_a_control_socket_on_an_clients_uid() {
    let uid = unsafe { libc::getuid() };
    // By name where this uid has one (a container's user may not); by number else.
    let pw = unsafe { libc::getpwuid(uid) };
    let control_uid = if pw.is_null() {
        uid.to_string()
    } else {
        format!("\"{}\"", unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }.to_str().unwrap())
    };
    let dir = std::env::temp_dir().join(format!("sbx-ctl-uid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();
    let (_fake, socket) = start_fake().await;
    let text = |extra: &str| {
        format!(
            "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"{d}/control.sock\", uid = {control_uid} }}\n{extra}\n",
            base_config(socket.to_str().unwrap(), d, uid).trim_end_matches('\n')
        )
    };
    let cfg = hostsided::config::Config::parse(&text("")).unwrap();
    let err = match hostsided::start(cfg).await {
        Ok(_) => panic!("started with the control socket on a client's uid"),
        Err(e) => e,
    };
    assert!(err.contains(&format!("control: uid {uid} is also the uid of client")), "{err}");
    assert!(err.contains("share_client_uid = true"), "{err}");
    for file in ["control.sock", "broker.db", "assistant/api.sock"] {
        assert!(!dir.join(file).exists(), "refused before anything is opened or bound: {file}");
    }
    let cfg = hostsided::config::Config::parse(&text("share_client_uid = true")).unwrap();
    let _running = hostsided::start(cfg).await.expect("allowed by share_client_uid");
    assert!(dir.join("control.sock").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The client, against the same broker: `ls` by socket and by config, the
/// table and the JSON, a revoke, a stop, and the failures.
#[tokio::test]
async fn the_control_client_round_trips() {
    let h = start_ctl().await;
    let a = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let b = h.create("assistant", json!({"persistent": true})).await;
    let sock = h.csock().display().to_string();
    // The client, as its own process, awaiting through the runtime: the
    // broker it talks to runs on this very test's runtime, so a blocking
    // wait here would starve it mid-answer. (tokio::test is one thread.)
    async fn run(args: &[&str]) -> (Option<i32>, String, String) {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
            .arg("control")
            .args(args)
            .output()
            .await
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }
    // The list, by socket and by config, as a table and as JSON.
    let (code, out, err) = run(&["ls", "--socket", &sock]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains(&a) && out.contains(&b) && out.contains("deps-npm"), "{out}");
    let (code, out, err) = run(&["ls", "--config", h.config.to_str().unwrap()]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains(&a), "{out}");
    let (code, out, err) = run(&["ls", "--socket", &sock, "--json"]).await;
    assert_eq!(code, Some(0), "{err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["sandboxes"].as_array().unwrap().len(), 2);
    // The revoke, and the table it left.
    let (code, out, err) = run(&["revoke", &a, "--socket", &sock]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("revoked"), "{out}");
    assert_eq!(profile_of(&h, &a), "deny-all");
    // The stop, and the row it left.
    let (code, out, err) = run(&["stop", &b, "--socket", &sock]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("stopped"), "{out}");
    assert_eq!(h.status_of(&b), "stopped");
    assert!(out.contains("held"), "{out}");
    let (code, out, err) = run(&["ls", "--socket", &sock]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("HELD"), "{out}");
    // The release, and a second one that changes nothing.
    let (code, out, err) = run(&["release", &b, "--socket", &sock]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("released"), "{out}");
    let (code, out, _) = run(&["release", &b, "--socket", &sock]).await;
    assert_eq!(code, Some(0));
    assert!(out.contains("was not held"), "{out}");
    // An unknown sandbox: non-zero exit, the refusal's message on stderr.
    let (code, _, err) = run(&["stop", "sw-assistant-999", "--socket", &sock]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("no such sandbox"), "{err}");
    // A config that does not read, and one without [control], are told apart.
    let (code, _, err) = run(&["ls", "--config", "/no-such-config-sbx.toml"]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("/no-such-config-sbx.toml"), "{err}");
    let plain = h.dir.join("plain.toml");
    std::fs::write(&plain, base_config("/run/hostside-runner/api.sock", h.dir.to_str().unwrap(), 1000)).unwrap();
    let (code, _, err) = run(&["ls", "--config", plain.to_str().unwrap()]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("no [control]"), "{err}");
    // A socket that is not there.
    let (code, _, err) = run(&["ls", "--socket", "/no-such-socket-sbx.sock"]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("/no-such-socket-sbx.sock"), "{err}");
}

// ------------------------------------------------------------------ the hold

fn resume_path(name: &str) -> String {
    format!("/v1/sandboxes/{name}/resume")
}

fn held_of(h: &H, name: &str) -> i64 {
    h.sql(&format!("SELECT held FROM sandboxes WHERE name = '{name}'"))
}

/// A control stop holds a kept sandbox: the answer and the notice say so, the
/// client's resume and delete are refused with `broker_held`, every other call
/// is as on any stopped sandbox, and the list shows the hold.
#[tokio::test]
async fn a_control_stop_holds_and_refuses_the_clients_resume_and_delete() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!((v["changed"].clone(), v["held"].clone()), (json!(true), json!(true)));
    assert_eq!(held_of(&h, &name), 1);
    let notices = h.notices("assistant").await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").unwrap();
    assert_eq!(stopped["reason"], "control");
    assert_eq!(stopped["held"], true);
    // The client's resume and delete.
    let r = h.call("assistant", "POST", &resume_path(&name), None).await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.code(), "broker_held");
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("holds it"));
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.code(), "broker_held");
    assert_eq!(h.status_of(&name), "stopped");
    // The client sees the hold on the object; the list shows it as it shows revoked.
    let r = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.json()["held"], true);
    let r = h.ctl("GET", "/control/v1/sandboxes", None).await;
    assert_eq!(r.json()["sandboxes"][0]["held"], true);
    let m = h.metrics().await;
    assert!(m.contains("hostside_refusals_total{client=\"assistant\",code=\"broker_held\"} 2"), "{m}");
    // A non-persistent sandbox is deleted by the stop and never held.
    let tmp = h.create("assistant", json!({})).await;
    let r = h.ctl("POST", &ctl(&format!("/{tmp}/stop")), None).await;
    assert_eq!(r.json()["held"], false);
    assert_eq!(held_of(&h, &tmp), 0);
}

/// Release clears the hold, writes its audit row, and the client's resume
/// works; releasing an unheld sandbox changes nothing and writes nothing.
#[tokio::test]
async fn release_lets_the_client_resume() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    let r = h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["sandbox"], name.as_str());
    assert_eq!(v["client"], "assistant");
    assert_eq!(v["status"], "stopped");
    assert_eq!((v["held"].clone(), v["changed"].clone()), (json!(false), json!(true)));
    assert_eq!(held_of(&h, &name), 0);
    let audit = |h: &H| {
        h.sql::<i64>(&format!(
            "SELECT COUNT(*) FROM audit WHERE kind = 'release' AND sandbox = '{name}'
             AND details = '{{\"by\":\"control\"}}'"
        ))
    };
    assert_eq!(audit(&h), 1);
    let r = h.call("assistant", "POST", &resume_path(&name), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "running");
    // Not held: a no-op.
    let r = h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    assert_eq!(r.status, 200);
    assert_eq!((r.json()["held"].clone(), r.json()["changed"].clone()), (json!(false), json!(false)));
    assert_eq!(audit(&h), 1);
    // Unknown: the other control calls' not-found.
    let r = h.ctl("POST", "/control/v1/sandboxes/sw-assistant-999/release", None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    // And the client's socket has no release.
    let r = h.call("assistant", "POST", &ctl(&format!("/{name}/release")), None).await;
    assert_eq!(r.status, 404);
}

/// A control stop of a kept sandbox that is already stopped holds it as it
/// lies: the status is unchanged, and the answer says held.
#[tokio::test]
async fn a_control_stop_of_a_stopped_sandbox_holds_it() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    let v = r.json();
    assert_eq!((v["status"].clone(), v["changed"].clone(), v["held"].clone()), (json!("stopped"), json!(false), json!(true)));
    let r = h.call("assistant", "POST", &resume_path(&name), None).await;
    assert_eq!(r.code(), "broker_held");
    // Again: still held, and no second row.
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.json()["held"], true);
    assert_eq!(
        h.sql::<i64>(&format!("SELECT COUNT(*) FROM audit WHERE kind = 'stop' AND sandbox = '{name}' AND details LIKE '%\"held\":true%'")),
        1
    );
}

/// `stop_holds = false` keeps a control stop as it was: nothing held, the
/// client resumes at once, the notice has no `held`.
#[tokio::test]
async fn with_stop_holds_off_a_control_stop_holds_nothing() {
    let h = start_ctl_extra("stop_holds = false").await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!((r.json()["changed"].clone(), r.json()["held"].clone()), (json!(true), json!(false)));
    assert_eq!(held_of(&h, &name), 0);
    let notices = h.notices("assistant").await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").unwrap();
    assert!(stopped.get("held").is_none(), "{stopped}");
    let r = h.call("assistant", "POST", &resume_path(&name), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // A stopped one is not held by a second stop either.
    h.stop("assistant", &name).await;
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.json()["held"], false);
}

/// The sweep leaves a held sandbox alone: past its idle limit (the
/// persistent pass) and under disk pressure (the reclaim pass), until the
/// operator releases it.
#[tokio::test]
async fn the_sweep_skips_a_held_sandbox() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    h.sweep(365 * 86_400).await;
    assert_eq!(h.status_of(&name), "stopped", "held: not deleted for time");
    h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    h.sweep(365 * 86_400).await;
    assert_eq!(h.status_of(&name), "deleted", "released: the limit applies again");
}

/// Disk pressure passes a held sandbox over.
#[tokio::test]
async fn disk_pressure_skips_a_held_sandbox() {
    let h = start_ctl_with(|s| {
        s.replace(
            "[runners.host1]",
            "[runners.host1]\ndisk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0",
        )
    })
    .await;
    let name = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&h.vm_id(&name)).unwrap().disk_mib = 2048;
        // 3 GiB of state for a 2 GiB disk: 1 GiB free, under the 3 GiB trigger.
        f.limits.state_free_bytes = 3 << 30;
    }
    h.sweep(60).await;
    assert_eq!(h.status_of(&name), "stopped", "held: not reclaimed");
    h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    h.sweep(60).await;
    assert_eq!(h.status_of(&name), "deleted", "released: reclaimed");
}

/// An old config table parses without `stop_holds` (held by default), and
/// the key parses as a bool. (`share_client_uid` is off unless written.)
#[test]
fn stop_holds_is_a_control_key() {
    let base = base_config("/run/hostside-runner/api.sock", "/tmp/x", 1000);
    let with = |extra: &str| {
        format!(
            "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"/tmp/x/c.sock\", uid = 1000 }}\n{extra}\n",
            base.trim_end_matches('\n')
        )
    };
    let on = hostsided::config::Config::parse(&with("")).unwrap();
    let c = on.control.unwrap();
    assert!(c.stop_holds);
    assert!(!c.share_client_uid);
    let off = hostsided::config::Config::parse(&with("stop_holds = false")).unwrap();
    assert!(!off.control.unwrap().stop_holds);
    assert!(hostsided::config::Config::parse(&with("stop_holds = 3")).is_err());
}

/// "Every other call is as on any stopped sandbox": the client's own stop, its
/// GET, its list and its commands' list all work on a held one.
#[tokio::test]
async fn a_held_sandbox_answers_the_clients_other_calls() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["held"], true);
    for path in [
        format!("/v1/sandboxes/{name}"),
        "/v1/sandboxes".to_string(),
        format!("/v1/sandboxes/{name}/commands"),
    ] {
        let r = h.call("assistant", "GET", &path, None).await;
        assert_eq!(r.status, 200, "{path}: {}", String::from_utf8_lossy(&r.body));
    }
    // A call that needs the guest says it is not running, as on any stopped one.
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/extend"), Some(json!({"ms": 1000}))).await;
    assert_eq!(r.code(), "broker_not_running");
    assert_eq!(held_of(&h, &name), 1);
}

/// A copy of a held sandbox is refused, so the hold cannot be walked around.
#[tokio::test]
async fn a_copy_of_a_held_sandbox_is_refused() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true, "source": {"from": name}})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_held"), "{}", String::from_utf8_lossy(&r.body));
    h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true, "source": {"from": name}})))
        .await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
}

/// A control stop the runner cannot make because it no longer has the guest
/// (the row goes `gone`, the operator gets the 502) still leaves the sandbox
/// held; a held `gone` row whose guest comes back is not an orphan to delete.
#[tokio::test]
async fn a_stop_that_finds_the_guest_gone_still_holds_it() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    let guest = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 502, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(held_of(&h, &name), 1, "the operator's intent is recorded");
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.code(), "broker_held");
    // The stop that failed is in the audit, as a control stop that held it.
    assert_eq!(
        h.sql::<i64>(&format!(
            "SELECT COUNT(*) FROM audit WHERE kind = 'stop' AND sandbox = '{name}'
             AND details LIKE '%\"held\":true%' AND details LIKE '%\"failed\":true%'"
        )),
        1
    );
    // The runner lists the guest again, running: the sweep stops it and does not delete it.
    assert_eq!(guest.state, "running");
    h.fake.lock().unwrap().vms.insert(vm.clone(), guest);
    h.sweep(0).await;
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm), "a held row's guest is not an orphan");
    assert_eq!(h.on_runner(&name).0, "stopped", "its guest is stopped, not deleted");
    assert_eq!((h.status_of(&name).as_str(), held_of(&h, &name)), ("stopped", 1), "back, and still the operator's (HS-320)");
    // A stop of a held row holds it as it lies; release clears it.
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!((r.json()["changed"].clone(), r.json()["held"].clone()), (json!(false), json!(true)));
    let r = h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    assert_eq!(r.json()["changed"], true);
}

/// A release gives a sandbox that is past its time limit a full warning
/// period before the sweep deletes it.
#[tokio::test]
async fn a_release_warns_before_a_due_delete() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    let warn = h.app.cfg().sweep.persistent_warn_secs;
    h.sql_exec(
        "UPDATE sandboxes SET last_used = ?1 WHERE name = ?2",
        rusqlite::params![hostsided::now() - 30 * 86_400, &name],
    );
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped", "held: kept past its limit");
    h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    let notices = h.notices("assistant").await;
    let w = notices.iter().find(|n| n["type"] == "warning").expect("a warning");
    assert_eq!((w["action"].clone(), w["sandbox"].clone()), (json!("delete"), json!(name.as_str())));
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped", "not deleted at once");
    h.sweep(warn + 120).await;
    assert_eq!(h.status_of(&name), "deleted", "deleted a warning period later");
}

/// Held rows show in `ps` and the audit's words.
#[tokio::test]
async fn the_admin_shows_holds() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    h.ctl("POST", &ctl(&format!("/{name}/release")), None).await;
    h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    let out = hostsided::admin::ps_text(
        &rusqlite::Connection::open(h.dir.join("broker.db")).unwrap(),
        &h.app.cfg(),
        &Default::default(),
        0,
    )
    .unwrap();
    assert!(out.contains("HELD"), "{out}");
    let conn = rusqlite::Connection::open(h.dir.join("broker.db")).unwrap();
    let rows = hostsided::admin::query(&conn, None, None, None, None).unwrap();
    let t = hostsided::admin::table(&rows);
    assert!(t.contains("(by control, held)") && t.contains("hold released (by control)"), "{t}");
}

/// A stop the runner fails while the guest still runs holds nothing (the
/// operator retries), and an earlier hold is not wiped; a healthy second stop holds.
#[tokio::test]
async fn a_failed_stop_of_a_running_guest_holds_nothing_and_a_retry_holds() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/stop"),
        500,
        json!({"error": {"code": "internal", "message": "no"}}),
    ));
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 502, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(held_of(&h, &name), 0);
    // A hold left by an earlier, interrupted stop is not wiped by a failed retry.
    h.sql_exec("UPDATE sandboxes SET held = 1 WHERE name = ?1", rusqlite::params![&name]);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/stop"),
        500,
        json!({"error": {"code": "internal", "message": "no"}}),
    ));
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 502);
    assert_eq!(held_of(&h, &name), 1);
    h.sql_exec("UPDATE sandboxes SET held = 0 WHERE name = ?1", rusqlite::params![&name]);
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!((r.status, r.json()["held"].clone()), (200, json!(true)));
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(held_of(&h, &name), 1);
}

/// A broken runner reference cannot leave a new hold on a running row.
#[tokio::test]
async fn a_control_stop_with_no_runner_or_vm_does_not_add_a_hold() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    let runner: String = h.sql(&format!("SELECT runner FROM sandboxes WHERE name = '{name}'"));
    h.sql_exec("UPDATE sandboxes SET runner = 'missing-runner' WHERE name = ?1", rusqlite::params![&name]);
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 502);
    assert_eq!(held_of(&h, &name), 0);
    h.sql_exec("UPDATE sandboxes SET runner = ?1, vm_id = NULL WHERE name = ?2", rusqlite::params![runner, &name]);
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!(r.status, 500);
    assert_eq!(held_of(&h, &name), 0);
    h.sql_exec("UPDATE sandboxes SET vm_id = ?1 WHERE name = ?2", rusqlite::params![vm, &name]);
}

/// A control stop rechecks a conflict: a guest that ended before the sweep is recorded and
/// held immediately, with the guest's own end reason in the notice.
#[tokio::test]
async fn a_control_stop_of_a_guest_that_ended_on_its_own_is_not_the_operators_stop() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().deadline_ms = Some(1);
        f.tick();
    }
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!((r.status, r.json()["changed"].clone(), r.json()["held"].clone()), (200, json!(true), json!(true)));
    assert_eq!((h.status_of(&name).as_str(), held_of(&h, &name)), ("stopped", 1));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM usage"), 1, "the ended session is ledgered");
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    let ns = h.notices("assistant").await;
    assert_eq!(ns.len(), 1, "{ns:?}");
    assert_eq!((ns[0]["type"].as_str(), ns[0]["reason"].as_str(), ns[0].get("held")), (Some("stopped"), Some("timeout"), None));
    let r = h.ctl("POST", &ctl(&format!("/{name}/stop")), None).await;
    assert_eq!((r.status, r.json()["changed"].clone(), r.json()["held"].clone()), (200, json!(false), json!(true)), "{}", r.json());
    assert_eq!(h.notices("assistant").await.len(), 1, "a notice for holding a sandbox that was stopped");
}

/// The operator's unprotect: any client's protected sandbox, after which the client's resume and
/// delete work; an unprotected one is a no-op; the audit row says it was the operator.
#[tokio::test]
async fn unprotect_by_the_operator_gives_the_sandbox_back_to_its_client() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "PUT", &format!("/v1/sandboxes/{name}/protected"), Some(json!({"protected": true}))).await;
    assert_eq!(r.status, 200);
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.code(), "broker_protected");
    let r = h.ctl("POST", &ctl(&format!("/{name}/unprotect")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!((v["sandbox"].clone(), v["client"].clone(), v["status"].clone()), (json!(name), json!("assistant"), json!("stopped")));
    assert_eq!((v["protected"].clone(), v["changed"].clone()), (json!(false), json!(true)));
    assert_eq!(h.sql::<i64>(&format!("SELECT protected FROM sandboxes WHERE name = '{name}'")), 0);
    let audit = |h: &H| h.sql::<i64>(&format!(
        "SELECT COUNT(*) FROM audit WHERE kind = 'protect' AND sandbox = '{name}' AND details LIKE '%\"by\":\"control\"%' AND details LIKE '%\"protected\":false%'"));
    assert_eq!(audit(&h), 1);
    assert!(h.metrics().await.contains("hostside_control_actions_total{action=\"unprotect\"} 1"));
    // A no-op writes nothing.
    let r = h.ctl("POST", &ctl(&format!("/{name}/unprotect")), None).await;
    assert_eq!((r.status, r.json()["changed"].clone()), (200, json!(false)));
    assert_eq!(audit(&h), 1);
    // Unknown, and the client's socket has no such call.
    let r = h.ctl("POST", "/control/v1/sandboxes/sw-assistant-999/unprotect", None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let r = h.call("assistant", "POST", &ctl(&format!("/{name}/unprotect")), None).await;
    assert_eq!(r.status, 404);
    // The client's own calls work again.
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 204);
    // A deleted sandbox is the other control calls' 409.
    let r = h.ctl("POST", &ctl(&format!("/{name}/unprotect")), None).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_conflict"));
}

/// An aged template, unprotected by the operator, is warned before a delete, as a released one is.
#[tokio::test]
async fn an_operator_unprotect_of_an_aged_template_warns_before_a_delete() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.call("assistant", "PUT", &format!("/v1/sandboxes/{name}/protected"), Some(json!({"protected": true}))).await;
    h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name = ?2", rusqlite::params![hostsided::now() - 8 * 86_400, name]);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped", "protected: not deleted for its unused days");
    let r = h.ctl("POST", &ctl(&format!("/{name}/unprotect")), None).await;
    assert_eq!(r.status, 200);
    h.sweep(120).await;
    assert_eq!(h.status_of(&name), "stopped", "a full warning period first, not an unwarned delete");
    let ns = h.notices("assistant").await;
    assert!(ns.iter().any(|n| n["type"] == json!("warning") && n["action"] == json!("delete") && n["sandbox"] == json!(name)), "{ns:?}");
    h.sweep(2 * 86_400).await;
    assert_eq!(h.status_of(&name), "deleted", "and then the limit applies");
}

/// The operator's override does not ask `max_persistent`: the client ends over its limit and can
/// keep no more until it is under.
#[tokio::test]
async fn an_operator_unprotect_may_leave_the_client_over_its_kept_limit() {
    let h = start_ctl().await;
    // max_persistent is 2 for the assistant: one protected, two kept.
    let mut names = vec![];
    for _ in 0..3 {
        let n = h.create("assistant", json!({"persistent": true})).await;
        h.stop("assistant", &n).await;
        names.push(n);
        if names.len() == 1 {
            let r = h.call("assistant", "PUT", &format!("/v1/sandboxes/{}/protected", names[0]), Some(json!({"protected": true}))).await;
            assert_eq!(r.status, 200);
        }
    }
    let r = h.call("assistant", "PUT", &format!("/v1/sandboxes/{}/protected", names[0]), Some(json!({"protected": false}))).await;
    assert_eq!(r.json()["error"]["cap"], json!("persistent"), "the client's own unprotect is held to the limit");
    let r = h.ctl("POST", &ctl(&format!("/{}/unprotect", names[0])), None).await;
    assert_eq!((r.status, r.json()["changed"].clone()), (200, json!(true)));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
    assert_eq!((r.status, r.json()["error"]["cap"].clone()), (403, json!("persistent")), "three kept, the limit 2");
}

/// `hostsided control unprotect`: its line, its no-op line, and an unknown name's refusal.
#[tokio::test]
async fn the_operators_client_unprotects() {
    let h = start_ctl().await;
    let sock = h.csock().to_str().unwrap().to_string();
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.call("assistant", "PUT", &format!("/v1/sandboxes/{name}/protected"), Some(json!({"protected": true}))).await;
    let run = |args: Vec<String>| async move {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostsided")).arg("control").args(args).output().await.unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let a = |n: &str| vec!["unprotect".to_string(), n.to_string(), "--socket".into(), sock.clone()];
    let (code, out, err) = run(a(&name)).await;
    assert_eq!((code, out.as_str()), (Some(0), format!("{name}: unprotected\n").as_str()), "{err}");
    let (code, out, _) = run(a(&name)).await;
    assert_eq!((code, out.as_str()), (Some(0), format!("{name}: was not protected\n").as_str()));
    let (code, _, err) = run(a("sw-assistant-999")).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("no such sandbox"), "{err}");
}

// ---------------------------------------------------------- environments (HS-88)

fn env_cap(s: String) -> String {
    s.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 2\n")
}

/// An environment of `client`'s, made through its API from a stopped kept sandbox.
async fn env_made(h: &H, client: &str, name: &str) -> Value {
    let mut body = json!({"persistent": true});
    if client != "assistant" {
        body["profile"] = json!("github");
    }
    let s = h.create(client, body).await;
    h.stop(client, &s).await;
    let r = h.call(client, "PUT", &format!("/v1/environments/{name}"), Some(json!({"source": {"sandbox": s}}))).await;
    assert!(r.status == 201 || r.status == 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()
}

fn env_ctl(rest: &str) -> String {
    format!("/control/v1/environments{rest}")
}

/// The operator's list (every client's, by client then name) and delete (its 400s before any
/// lock, its 404s, then as the client's `DELETE`, with the notice `control`, its audit row and
/// metric).
#[tokio::test]
async fn control_environments_list_and_delete() {
    let h = start_ctl_with(env_cap).await;
    assert!(h.metrics().await.contains("hostside_control_actions_total{action=\"environment_delete\"} 0"));
    let e = env_made(&h, "chatbot-a", "e").await;
    let b = env_made(&h, "assistant", "b").await;
    let a = env_made(&h, "assistant", "a").await;
    let r = h.ctl("GET", &env_ctl(""), None).await;
    assert_eq!(r.status, 200);
    let list = r.json()["environments"].as_array().unwrap().clone();
    let who: Vec<(String, String)> =
        list.iter().map(|x| (x["client"].as_str().unwrap().into(), x["name"].as_str().unwrap().into())).collect();
    assert_eq!(who, [("assistant".into(), "a".into()), ("assistant".into(), "b".into()), ("chatbot-a".into(), "e".into())]);
    let mut keys: Vec<&str> = list[2].as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["build", "built_ms", "client", "disk_mib", "disk_used_bytes", "name", "runner"]);
    assert_eq!(
        (list[2]["build"].clone(), list[2]["built_ms"].clone(), list[2]["runner"].clone(), list[2]["disk_mib"].clone()),
        (e["build"].clone(), e["built_ms"].clone(), json!("host1"), e["disk_mib"].clone())
    );
    // Refused: a body with fields, a client or a name off its rule, then none of that client's.
    for (path, body, status, code) in [
        (env_ctl("/chatbot-a/e"), Some(json!({"x": 1})), 400, "broker_bad_request"),
        (env_ctl("/chat.bot/e"), None, 400, "broker_bad_request"),
        (env_ctl("/chatbot-a/E"), None, 400, "broker_bad_request"),
        (env_ctl("/chatbot-b/e"), None, 404, "broker_not_found"),
        (env_ctl("/nobody/e"), None, 404, "broker_not_found"),
        (env_ctl("/chatbot-a/f"), None, 404, "broker_not_found"),
    ] {
        let r = h.ctl("DELETE", &path, body).await;
        assert_eq!((r.status, r.code()), (status, code.to_string()), "{path}: {}", String::from_utf8_lossy(&r.body));
    }
    let r = h.ctl("DELETE", &env_ctl("/chatbot-a/e"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json(), json!({"client": "chatbot-a", "environment": "e", "build": e["build"], "deleted": true}));
    let ns: Vec<Value> = h.notices("chatbot-a").await.into_iter().filter(|n| n["type"] == "environment_deleted").collect();
    assert_eq!(ns.len(), 1);
    assert_eq!((ns[0]["environment"].clone(), ns[0]["build"].clone(), ns[0]["reason"].clone()), (json!("e"), e["build"].clone(), json!("control")));
    assert!(ns[0].get("sandbox").is_none() && ns[0].get("logs_until").is_none() && ns[0]["at"].is_string(), "{}", ns[0]);
    let (sandbox, details): (Option<String>, String) = h
        .db()
        .query_row("SELECT sandbox, details FROM audit WHERE kind = 'environment_delete' AND agent = 'chatbot-a'", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(sandbox, None);
    assert_eq!(serde_json::from_str::<Value>(&details).unwrap(), json!({"environment": "e", "build": e["build"], "by": "control"}));
    assert!(h.metrics().await.contains("hostside_control_actions_total{action=\"environment_delete\"} 1"));
    assert_eq!(h.call("chatbot-a", "GET", "/v1/environments", None).await.json(), json!({"environments": []}));
    let r = h.ctl("GET", &env_ctl(""), None).await;
    assert_eq!(r.json()["environments"].as_array().unwrap().len(), 2);
    assert!(h.notices("assistant").await.iter().all(|n| n["type"] != "environment_deleted"));
    let _ = (a, b);
}

/// `hostsided control rm-environment <client>/<name>` and `ls` with environments, as the
/// operator's process.
#[tokio::test]
async fn the_control_client_lists_and_deletes_environments() {
    let h = start_ctl_with(env_cap).await;
    let e = env_made(&h, "chatbot-a", "rust-web").await;
    let sock = h.csock().display().to_string();
    async fn run(args: &[&str]) -> (Option<i32>, String, String) {
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostsided")).arg("control").args(args).output().await.unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }
    let (code, out, err) = run(&["ls", "--socket", &sock]).await;
    assert_eq!(code, Some(0), "{err}");
    assert!(out.starts_with("no sandboxes\n"), "{out}");
    assert!(out.contains("CLIENT     ENVIRONMENT  BUILD") && out.contains("chatbot-a  rust-web"), "{out}");
    let (code, out, err) = run(&["ls", "--socket", &sock, "--json"]).await;
    assert_eq!(code, Some(0), "{err}");
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!((v["sandboxes"].clone(), v["environments"][0]["name"].clone()), (json!([]), json!("rust-web")));
    let (code, _, err) = run(&["rm-environment", "rust-web", "--socket", &sock]).await;
    assert_eq!(code, Some(1), "a missing / is a usage error");
    assert!(err.contains("usage"), "{err}");
    let (code, out, err) = run(&["rm-environment", "chatbot-a/rust-web", "--socket", &sock]).await;
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out, format!("deleted environment chatbot-a/rust-web, build {}\n", e["build"]));
    let (code, _, err) = run(&["rm-environment", "chatbot-a/rust-web", "--socket", &sock]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("no such environment"), "{err}");
    let (code, out, _) = run(&["ls", "--socket", &sock]).await;
    assert_eq!((code, out.as_str()), (Some(0), "no sandboxes\n"));
}

/// `ps` lists environments and disks awaiting deletion under their client, after its sandboxes,
/// with what the runner's list says; `audit` words the two kinds.
#[tokio::test]
async fn the_admin_shows_environments() {
    let h = start_ctl_with(env_cap).await;
    let e = env_made(&h, "chatbot-a", "rust-web").await;
    let vm1: String = h.sql("SELECT vm_id FROM environments WHERE name = 'rust-web'");
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm1}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    let e2 = env_made(&h, "chatbot-a", "rust-web").await;
    let running = h.create("chatbot-a", json!({"profile": "github"})).await;
    let other = h.create("chatbot-b", json!({"profile": "github"})).await;
    let mut live = std::collections::BTreeMap::new();
    let guests: std::collections::BTreeMap<String, hostsided::runner::Guest> = {
        let f = h.fake.lock().unwrap();
        f.vms.iter().map(|(id, v)| (id.clone(), serde_json::from_value(v.obj(id)).unwrap())).collect()
    };
    live.insert("host1".to_string(), Ok(guests));
    let conn = rusqlite::Connection::open(h.dir.join("broker.db")).unwrap();
    let out = hostsided::admin::ps_text(&conn, &h.app.cfg(), &live, hostsided::now_ms()).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    let at = |needle: &str| lines.iter().position(|l| l.contains(needle)).unwrap_or_else(|| panic!("{needle}: {out}"));
    let env_line = lines[at("environment chatbot-a/rust-web")];
    assert!(env_line.contains(&format!("build {}", e2["build"])) && env_line.contains("sealed"), "{env_line}");
    let owed_line = lines[at("disk awaiting deletion")];
    assert!(owed_line.contains(&vm1) && owed_line.contains("host1"), "{owed_line}");
    assert!(at(&running) < at("environment chatbot-a/rust-web"), "after its client's sandboxes: {out}");
    assert!(at("disk awaiting deletion") < at(&other), "before the next client's: {out}");
    // --json: the sandboxes, with what the runner's list says of each.
    let ps = |live: &_| -> Value { serde_json::from_str(&hostsided::admin::ps_json(&conn, live).unwrap()).unwrap() };
    let v = ps(&live);
    assert_eq!(v.as_object().unwrap().len(), 1, "{v}");
    assert_eq!(v["sandboxes"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect::<Vec<_>>(), [&running, &other]);
    let one = &v["sandboxes"][0];
    assert_eq!((&one["client"], &one["status"], &one["profiles"], &one["held"], &one["commands"]), (&json!("chatbot-a"), &json!("running"), &json!(["github"]), &json!(false), &json!([])));
    assert_eq!((&one["runner"], &one["on_runner"]["state"]), (&json!("host1"), &json!("running")), "{one}");
    assert!(one["on_runner"]["deadline"].is_string() && one["on_runner"]["disk_used_bytes"].is_u64(), "{one}");
    // A session with no end, as its runner says it: "none", and `no end` in the text.
    let no_end: std::collections::BTreeMap<String, hostsided::runner::Guest> = {
        let mut f = h.fake.lock().unwrap();
        f.vms.values_mut().filter(|v| v.state == "running").for_each(|v| v.no_end = true);
        f.vms.iter().map(|(id, v)| (id.clone(), serde_json::from_value(v.obj(id)).unwrap())).collect()
    };
    let mut endless = std::collections::BTreeMap::new();
    endless.insert("host1".to_string(), Ok(no_end));
    assert_eq!(ps(&endless)["sandboxes"][0]["on_runner"]["deadline"], "none");
    let out = hostsided::admin::ps_text(&conn, &h.app.cfg(), &endless, hostsided::now_ms()).unwrap();
    assert!(out.lines().any(|l| l.contains(&running) && l.contains("running, no end, ")), "{out}");
    // A runner that did not answer: `?`; one whose list lacks the disk: `missing`.
    let mut down = std::collections::BTreeMap::new();
    down.insert("host1".to_string(), Err("down".to_string()));
    let out = hostsided::admin::ps_text(&conn, &h.app.cfg(), &down, hostsided::now_ms()).unwrap();
    assert!(out.lines().any(|l| l.contains("environment chatbot-a/rust-web") && l.ends_with('?')), "{out}");
    assert_eq!(ps(&down)["sandboxes"][0]["on_runner"], json!({"state": "unknown", "deadline": null, "disk_used_bytes": null}));
    let mut empty = std::collections::BTreeMap::new();
    empty.insert("host1".to_string(), Ok(Default::default()));
    let out = hostsided::admin::ps_text(&conn, &h.app.cfg(), &empty, hostsided::now_ms()).unwrap();
    assert!(out.lines().any(|l| l.contains("environment chatbot-a/rust-web") && l.ends_with("missing")), "{out}");
    assert_eq!(ps(&empty)["sandboxes"][0]["on_runner"]["state"], "missing");
    assert_eq!(ps(&Default::default())["sandboxes"][0]["on_runner"], Value::Null, "a runner not asked");
    // The audit's words.
    h.ctl("DELETE", &env_ctl("/chatbot-a/rust-web"), None).await;
    let rows = hostsided::admin::query(&conn, None, None, None, None).unwrap();
    let t = hostsided::admin::table(&rows);
    assert!(t.contains(&format!("environment rust-web build {}", e["build"])), "{t}");
    assert!(t.contains(&format!("environment rust-web build {}, replaced build {}", e2["build"], e["build"])), "{t}");
    assert!(t.contains(&format!("environment rust-web build {} (by control)", e2["build"])), "{t}");
}

#[tokio::test]
async fn one_spelling_two_owners() {
    let h = start_ctl().await;
    let a = "assistant";
    let b = "chatbot-a";
    for client in [a, b] {
        assert_eq!(h.create(client, json!({"name":"shared","persistent":true,"profile":"deps-npm"})).await, "shared");
    }
    for bad in [json!({"client":null}), json!({"client":"assistant","extra":true}), json!([])] {
        assert_eq!(h.ctl("POST", &ctl("/shared/stop"), Some(bad)).await.status, 400);
    }
    let path = "/v1/sandboxes/shared/commands";
    let sent = h.call(a, "POST", path, Some(json!({"command":"echo","args":["private"]}))).await;
    assert_eq!(sent.status, 200);
    assert_eq!(h.call(a, "GET", path, None).await.json()["commands"][0]["id"], "c-1");
    assert_eq!(h.call(b, "GET", path, None).await.json()["commands"], json!([]));
    assert_eq!(h.call(b, "GET", &format!("{path}/c-1"), None).await.status, 404);
    for op in ["revoke", "stop", "release", "unprotect"] {
        let uri = ctl(&format!("/shared/{op}"));
        let refused = h.ctl("POST", &uri, None).await;
        assert_eq!(refused.status, 409);
        let msg = refused.json()["error"]["message"].as_str().unwrap().to_string();
        assert!(msg.contains(a) && msg.contains(b), "{msg}");
        assert_eq!(h.ctl("POST", &uri, Some(json!({"client":"unknown"}))).await.status, 404);
        let target = h.ctl("POST", &uri, Some(json!({"client":a}))).await;
        assert_eq!(target.status, 200, "{op}: {}", target.json());
        assert_eq!(target.json()["client"], a);
    }
    let untouched = h.call(b, "GET", "/v1/sandboxes/shared", None).await.json();
    assert_eq!(untouched["status"], "running");
    assert_eq!(untouched["profile"], "deps-npm");
    let notes = h.call(a, "GET", "/v1/notices", None).await.json();
    assert!(notes["notices"].as_array().unwrap().iter().any(|n| n["sandbox"] == "shared"));
    assert_eq!(h.call(b, "GET", "/v1/notices", None).await.json()["notices"], json!([]));
    let audit = |client| hostsided::admin::query(&h.db(), client, Some("shared"), None, None).unwrap();
    assert_eq!(audit(None).len(), audit(Some(a)).len() + audit(Some(b)).len());
    assert!(audit(Some(a)).iter().any(|r| r.kind == "command"));
    assert!(!audit(Some(b)).iter().any(|r| r.kind == "command"));
    // One owner's gone: the bare name stays ambiguous, naming both, and never
    // turns to the client that still has it.
    assert_eq!(h.call(a, "DELETE", "/v1/sandboxes/shared", None).await.status, 204);
    let refused = h.ctl("POST", &ctl("/shared/stop"), None).await;
    assert_eq!(refused.status, 409);
    let msg = refused.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(msg.contains(a) && msg.contains(b), "{msg}");
    assert_eq!(h.ctl("POST", &ctl("/shared/stop"), Some(json!({"client":a}))).await.status, 409, "deleted");
    let args = ["stop", "shared", "--client", b, "--socket", h.csock().to_str().unwrap()]
        .map(String::from);
    assert!(hostsided::control::cli(&args).await.unwrap().contains("stopped"));
}

/// A kept sandbox, `stopped` in the table, whose resume booted its guest and lost the answer.
async fn lost_resume(h: &H) -> String {
    let name = h.create("assistant", json!({"profile": "deps-npm", "persistent": true})).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.status, 502);
    assert_eq!((h.status_of(&name).as_str(), h.on_runner(&name).0.as_str()), ("stopped", "running"));
    name
}

fn refuse_stop(h: &H) {
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "runner words"}})));
}

/// Its audit rows by `control`, without the times.
fn control_stops(h: &H, name: &str) -> Vec<Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE sandbox = ?1 AND kind = 'stop' AND json_extract(details, '$.by') = 'control' ORDER BY id").unwrap();
    let rows = st.query_map([name], |r| r.get::<_, String>(0)).unwrap();
    rows.map(|r| serde_json::from_str(&r.unwrap()).unwrap()).collect()
}

/// An emergency stop also stops a sandbox left running by a lost resume, before it answers.
#[tokio::test]
async fn a_control_stop_after_a_lost_resume_stops_the_guest_it_left_running() {
    let h = start_ctl().await;
    let name = lost_resume(&h).await;
    let path = format!("/control/v1/sandboxes/{name}/stop");
    let r = h.ctl("POST", &path, None).await;
    let o = r.json();
    assert_eq!((r.status, o["status"].as_str(), o["changed"].as_bool(), o["held"].as_bool()), (200, Some("stopped"), Some(true), Some(true)), "{o}");
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(control_stops(&h, &name), [json!({"by": "control", "was": "stopped", "held": true}), json!({"by": "control", "was": "stopped", "left_running": true})]);
    let stops = h.reqs_to("POST", "/stop").len();
    assert_eq!(h.ctl("POST", &path, None).await.json()["changed"], false);
    assert_eq!(h.reqs_to("POST", "/stop").len(), stops, "nothing is left to stop");
}

/// While that guest can't be stopped the call fails and says so, the sandbox held; the sweep
/// stops the guest of a held sandbox too.
#[tokio::test]
async fn a_control_stop_that_cannot_stop_a_lost_resume_s_guest_fails_held_and_the_sweep_stops_it() {
    let h = start_ctl().await;
    let name = lost_resume(&h).await;
    refuse_stop(&h);
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(h.on_runner(&name).0, "running");
    assert_eq!(h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.code(), "broker_held");
    assert_eq!(control_stops(&h, &name), [json!({"by": "control", "was": "stopped", "held": true}), json!({"by": "control", "was": "stopped", "failed": true})]);
    h.sweep(0).await;
    assert_eq!(h.on_runner(&name).0, "stopped");
}

/// The runner has no such guest: held and `gone`, and the call says that nothing was stopped.
#[tokio::test]
async fn a_control_stop_after_a_lost_resume_says_when_the_runner_has_no_such_guest() {
    let h = start_ctl().await;
    let name = lost_resume(&h).await;
    let id = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&id);
    let path = format!("/control/v1/sandboxes/{name}/stop");
    assert_eq!(h.ctl("POST", &path, None).await.status, 502);
    let r = h.ctl("POST", &path, None).await;
    let o = r.json();
    assert_eq!((r.status, o["status"].as_str(), o["changed"].as_bool(), o["held"].as_bool()), (200, Some("gone"), Some(false), Some(true)), "{o}");
}

/// A boot that never came to be has no guest to stop: `changed` stays false.
#[tokio::test]
async fn a_control_stop_after_a_resume_that_never_booted_changes_nothing() {
    let h = start_ctl().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    assert_eq!(h.sql_exec("UPDATE sandboxes SET boot_asked_ms = ?1, session_id = 'never-ran' WHERE name = ?2", [&(hostsided::now_ms() + 1000).to_string(), &name]), 1);
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!((r.status, r.json()["changed"].as_bool()), (200, Some(false)), "{}", r.json());
    assert_eq!(control_stops(&h, &name), [json!({"by": "control", "was": "stopped", "held": true})]);
}

/// A guest that had ended by itself before the call was not stopped by it: `changed` stays false.
#[tokio::test]
async fn a_control_stop_after_a_lost_resume_whose_guest_crashed_changes_nothing() {
    let h = start_ctl().await;
    let name = lost_resume(&h).await;
    let id = h.vm_id(&name);
    h.fake.lock().unwrap().crash(&id);
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!((r.status, r.json()["changed"].as_bool()), (200, Some(false)), "{}", r.json());
    assert_eq!(control_stops(&h, &name), [json!({"by": "control", "was": "stopped", "held": true})]);
}

/// A stop that ends the guest and then fails, its disk not on the drive, was this call's all the
/// same.
#[tokio::test]
async fn a_control_stop_after_a_lost_resume_whose_disk_is_not_written_says_what_it_ended() {
    let h = start_ctl().await;
    let name = lost_resume(&h).await;
    h.fake.lock().unwrap().unwritten_stops_after = Some(0);
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!((r.status, r.json()["changed"].as_bool()), (200, Some(true)), "{}", r.json());
    assert_eq!(control_stops(&h, &name)[1]["left_running"], true);
}

/// A guest that crashes as the stop comes, whose disk is then not written, ended by itself.
#[tokio::test]
async fn a_control_stop_after_a_lost_resume_whose_guest_crashes_as_it_comes_changes_nothing() {
    let h = start_ctl().await;
    let name = lost_resume(&h).await;
    h.fake.lock().unwrap().end_before = Some(("/stop".into(), h.vm_id(&name)));
    refuse_stop(&h);
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!((r.status, r.json()["changed"].as_bool()), (200, Some(false)), "{}", r.json());
    assert_eq!(control_stops(&h, &name), [json!({"by": "control", "was": "stopped", "held": true})]);
}
