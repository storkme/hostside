//! The operator's control socket (`[control]`, SPEC.md, *Control socket*):
//! the wall H-10 (nothing of it on an agent's socket), the fleet's list, the
//! live revoke and its fail-closed stop, the stopped one, the emergency
//! stop, the refusals, the config's rules, and the `sandbox-broker control`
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

/// H-10: the control API lives on the control listener alone. An agent's
/// socket keeps the `/v1` router, and `/control/v1/*` there is a 404 — the
/// wall is the bind and the peer's uid, not a check in a handler.
#[tokio::test]
async fn an_agents_socket_serves_nothing_of_the_control_api() {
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
        // The agent router's own word for an unknown path; the status is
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

/// One list over all the agents: both sandboxes, with what the table has.
#[tokio::test]
async fn the_list_covers_every_agent() {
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
    assert_eq!(a["agent"], "assistant");
    assert_eq!(a["status"], "running");
    assert_eq!(a["profile"], "deps-npm");
    assert_eq!(a["persistent"], false);
    assert_eq!(a["tainted"], true);
    assert_eq!(a["runner"], "host1");
    assert_eq!(a["mem_mb"], 1024);
    assert_eq!(a["disk_mb"], 2048);
    let since = a["net_since"].as_str().unwrap();
    assert!(since.contains('T') && since.ends_with('Z'), "{since}");
    // The stopped persistent one: closed since its stop, never tainted.
    assert_eq!(b["agent"], "chatbot-a");
    assert_eq!(b["status"], "stopped");
    assert_eq!(b["profile"], "github");
    assert_eq!(b["persistent"], true);
    assert_eq!(b["tainted"], false);
    assert!(b["net_since"].is_null());
    let created = b["created"].as_str().unwrap();
    assert!(created.contains('T') && created.ends_with('Z'), "{created}");
}

/// A live revoke: the proxy's list is the policy, swapped to deny-all with
/// no readback; the table closes; the agent is told; the audit keeps it by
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
    assert_eq!(v["agent"], "assistant");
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
    // The agent heard of it, by control.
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
        m.contains("sandbox_broker_control_actions_total{action=\"revoke\"} 1"),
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
    assert_eq!(v["changed"], true);
    assert_eq!(v["stopped"], true);
    // The swap went out and was refused; the guest is down all the same.
    assert_eq!(h.reqs_to("PUT", "/names").len(), 1);
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(profile_of(&h, &name), "deny-all");
    // The agent heard a stop from control.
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
        m.contains("sandbox_broker_control_actions_total{action=\"revoke_stop\"} 1"),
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

/// The emergency stop: any running sandbox, from outside the agent; the end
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
    assert_eq!(v["agent"], "assistant");
    assert_eq!(v["status"], "stopped");
    assert_eq!(v["changed"], true);
    assert_eq!(h.status_of(&kept), "stopped");
    // The agent heard a stop from control.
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
    assert!(m.contains("sandbox_broker_guest_ends_total{reason=\"control\"} 1"), "{m}");
    assert!(m.contains("sandbox_broker_control_actions_total{action=\"stop\"} 1"), "{m}");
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
    // Stopping a stopped sandbox: 200, and nothing changed.
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    let r = h.ctl("POST", &ctl(&format!("/{kept}/stop")), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["status"], "stopped");
    assert_eq!(v["changed"], false);
    let m = h.metrics().await;
    assert!(
        !m.contains("sandbox_broker_guest_ends_total{reason=\"control\"} 1"),
        "the no-op counted no end: {m}"
    );
}

/// The config's rules: the control socket may not share an agent's path,
/// `--check-config` shows the socket (and refuses a uid that is not a user).
#[test]
fn the_control_socket_is_its_own_listener_by_config() {
    let dir = std::env::temp_dir().join(format!("sbx-ctl-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.to_str().unwrap();
    let base = base_config("/run/sb-runner/api.sock", d, 1000);
    // Sharing the assistant's path is refused.
    let dup = format!(
        "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"{d}/assistant/api.sock\", uid = 1000 }}\n",
        base.trim_end_matches('\n')
    );
    let err = sandbox_broker::config::Config::parse(&dup).unwrap_err();
    assert!(err.contains("control") && err.contains("listener reused"), "{err}");
    // A path of its own parses, and --check-config shows the socket.
    let control = format!(
        "[control]\nlisten = {{ kind = \"unix\", path = \"{d}/control/api.sock\", uid = 1000 }}"
    );
    let own = format!("{}\n{control}\n", base.trim_end_matches('\n'));
    let cfg = sandbox_broker::config::Config::parse(&own).unwrap();
    assert_eq!(
        cfg.control.unwrap().listen.path.display().to_string(),
        format!("{d}/control/api.sock")
    );
    let path = dir.join("config.toml");
    std::fs::write(&path, &own).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sandbox-broker"))
        .arg("--check-config")
        .arg(&path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stdout.contains(&format!("control: {d}/control/api.sock")), "{stdout}");
    // A uid that is not a user stops the check, as an agent's would.
    let bad = own.replace(
        &format!("path = \"{d}/control/api.sock\", uid = 1000"),
        &format!("path = \"{d}/control/api.sock\", uid = \"no-such-account-sbx\""),
    );
    std::fs::write(&path, &bad).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sandbox-broker"))
        .arg("--check-config")
        .arg(&path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr.contains("control: no such user"), "{stderr}");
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
        let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_sandbox-broker"))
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
    // An unknown sandbox: non-zero exit, the refusal's message on stderr.
    let (code, _, err) = run(&["stop", "sw-assistant-999", "--socket", &sock]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("no such sandbox"), "{err}");
    // A config that does not read, and one without [control], are told apart.
    let (code, _, err) = run(&["ls", "--config", "/no-such-config-sbx.toml"]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("/no-such-config-sbx.toml"), "{err}");
    let plain = h.dir.join("plain.toml");
    std::fs::write(&plain, base_config("/run/sb-runner/api.sock", h.dir.to_str().unwrap(), 1000)).unwrap();
    let (code, _, err) = run(&["ls", "--config", plain.to_str().unwrap()]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("no [control]"), "{err}");
    // A socket that is not there.
    let (code, _, err) = run(&["ls", "--socket", "/no-such-socket-sbx.sock"]).await;
    assert_eq!(code, Some(1));
    assert!(err.contains("/no-such-socket-sbx.sock"), "{err}");
}
