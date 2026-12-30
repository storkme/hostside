//! The /v1 front: listeners, auth, routing, ownership, create, commands,
//! files, network, stop and resume, caps, status, and what the move onto the runner added (the
//! command list, waits, tails, timeouts, the refusal mappings).

mod common;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn lines(r: &Resp) -> Vec<Value> {
    r.lines()
}

/// The sandbox object of a running guest: the agent's `pong` fields included.
/// The sizes are there under both their names (`_mib` since 2026-12-06, `_mb`
/// the old one).
const RUNNING_KEYS: [&str; 23] = [
    "base",
    "created_at",
    "cwd",
    "disk_mb",
    "disk_mib",
    "disk_used_bytes",
    "expires_at",
    "last_used_at",
    "mem_available_bytes",
    "mem_mb",
    "mem_mib",
    "name",
    "persistent",
    "profile",
    "profiles",
    "snapshot",
    "snapshot_expiry_ms",
    "status",
    "stopped_reason",
    "task",
    "timeout_ms",
    "vcpus",
    "work_free_bytes",
];

/// The sandbox object of a stopped or gone one.
const KEYS: [&str; 21] = [
    "base",
    "created_at",
    "cwd",
    "disk_mb",
    "disk_mib",
    "disk_used_bytes",
    "expires_at",
    "last_used_at",
    "mem_mb",
    "mem_mib",
    "name",
    "persistent",
    "profile",
    "profiles",
    "snapshot",
    "snapshot_expiry_ms",
    "status",
    "stopped_reason",
    "task",
    "timeout_ms",
    "vcpus",
];

fn keys(v: &Value) -> Vec<&str> {
    v.as_object().unwrap().keys().map(String::as_str).collect()
}

#[tokio::test]
async fn create_clamps_forces_and_names_from_the_client() {
    let h = start().await;
    let body = json!({"profile": "deps-npm", "task": "web", "vcpus": 9, "timeout_ms": 99_999_999, "persistent": false});
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(r.status, 201);
    let o = r.json();
    assert_eq!(keys(&o), RUNNING_KEYS);
    assert_eq!(
        (o["name"].as_str(), o["task"].as_str(), o["status"].as_str()),
        (Some("assistant-1"), Some("web"), Some("running"))
    );
    assert_eq!(
        (o["profile"].as_str(), o["vcpus"].as_i64(), o["cwd"].as_str()),
        (Some("deps-npm"), Some(2), Some("/work/sandbox"))
    );
    // The defaults: 512 MiB of memory since 2026-12-06, under both names.
    assert_eq!((o["mem_mb"].as_i64(), o["disk_mb"].as_i64()), (Some(512), Some(2048)));
    assert_eq!((o["mem_mib"].as_i64(), o["disk_mib"].as_i64()), (Some(512), Some(2048)));
    assert_eq!(o["disk_used_bytes"], 183500800, "the runner's figure");
    assert_eq!(o["work_free_bytes"].as_i64().unwrap() + 183500800, 2048 << 20);
    assert_eq!(o["mem_available_bytes"], 812851200);
    assert!(o["expires_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(o["snapshot"], Value::Null);
    let text = String::from_utf8(r.body.to_vec()).unwrap();
    let tag = h.tag();
    let session = regex::Regex::new(r"\bs-[0-9]+").unwrap();
    assert!(
        !text.contains(&format!("v-{tag}")) && !session.is_match(&text) && !text.contains("host1"),
        "no runner ids, sessions or runner names reach a client: {text}"
    );
    // Every answer says which request it was and what it spent.
    let id = r.headers["broker-request-id"].to_str().unwrap().to_string();
    assert_eq!(id.len(), 16);
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
    let st = r.headers["server-timing"].to_str().unwrap();
    assert!(st.contains("runner;dur=") && st.contains("boot;dur=") && st.contains("exec;dur="), "{st}");

    let sent = &h.reqs_to("POST", "/v1/vms")[0];
    let b = sent.json();
    // No size asked for: the runner gets the defaults (512 MiB of memory since 2026-12-06).
    assert_eq!(
        b,
        json!({
            "id": format!("v-{tag}-1"), "vcpus": 2, "mem_mib": 512,
            "disk": {"new_mib": 2048}, "names": ["registry.npmjs.org"], "any_name": false,
            "deadline_ms": b["deadline_ms"].as_i64().unwrap(),
        })
    );
    assert!(b["deadline_ms"].as_i64().unwrap() - hostsided::now_ms() > 2_690_000, "clamped to timeout_max_ms");
    // The sandbox's directory, made over `open` as the sandbox user.
    let mkdir = h.frames_to("exec")[0].body.clone();
    assert_eq!(mkdir, json!({"argv": ["mkdir", "-p", "/work/sandbox"], "env": {}, "cwd": "/work", "uid": 1000}));
    // Refused creates never reach the runner.
    for body in [
        json!({"tags": {"owner": "bot"}}),
        json!({"networkPolicy": {"mode": "deny-all"}}),
        json!({"base_name": "x"}),
        json!({"ports": [80]}),
        json!({"runner": "elsewhere"}),
    ] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"));
    }
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), 1);
    // An empty body is a deny-all sandbox with the defaults.
    let r = h.send("assistant", &Req::new("POST", "/v1/sandboxes")).await;
    assert_eq!(
        (r.status, r.json()["profile"].as_str(), r.json()["vcpus"].as_i64()),
        (201, Some("deny-all"), Some(1))
    );
    let sent = h.reqs_to("POST", "/v1/vms")[1].json();
    assert_eq!((sent["names"].as_array().unwrap().len(), sent["any_name"].clone()), (0, json!(false)));
    // Sizes over the cap are refused by the cap's word.
    for (body, word) in [(json!({"mem_mb": 4097}), "mem"), (json!({"disk_mb": 8193}), "disk")] {
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
        assert_eq!(r.json()["error"]["cap"], word);
        assert!(r.json()["error"].get("scope").is_none());
    }
    let r = h
        .call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"mem_mb": 2048, "disk_mb": 8192})))
        .await;
    assert_eq!(r.status, 201);
    let sent = h.reqs_to("POST", "/v1/vms").pop().unwrap().json();
    assert_eq!((sent["mem_mib"].as_i64(), sent["disk"]["new_mib"].as_i64()), (Some(2048), Some(8192)));
}

#[tokio::test]
async fn create_fails_when_the_guest_cannot_boot() {
    let h = start().await;
    h.fake.lock().unwrap().boot_fail = true;
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(
        (r.json()["error"]["upstream_status"].as_i64(), r.json()["error"]["upstream_code"].as_str()),
        (Some(502), Some("boot_failed"))
    );
    assert_eq!(h.status_of("assistant-1"), "failed");
    assert!(h.fake.lock().unwrap().vms.is_empty(), "the runner removed everything");
    // A slow boot: the answer waits for the guest to run.
    h.fake.lock().unwrap().boot_ms = 300;
    let t = std::time::Instant::now();
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert!(t.elapsed() >= std::time::Duration::from_millis(300));
    assert_eq!(h.status_of("assistant-2"), "running");
}

#[tokio::test]
async fn unix_needs_no_authorization_and_ignores_one() {
    let h = start().await;
    assert_eq!(
        h.send("assistant", &Req::new("GET", "/v1/status")).await.status,
        200
    );
    let mut req = Req::new("GET", "/v1/status");
    req.headers
        .push(("authorization", "Bearer whatever".into()));
    assert_eq!(h.send("assistant", &req).await.status, 200);
}

/// A list's or a status's answer once its first guest was heard: on a busy machine one may take
/// longer to answer than these wait for it (250 ms).
async fn guests_heard(h: &H, client: &str, path: &str) -> Value {
    for _ in 0..20 {
        let v = h.call(client, "GET", path, None).await.json();
        if v["sandboxes"][0].get("work_free_bytes").is_some() {
            return v;
        }
    }
    panic!("{path}: the guest did not answer in twenty tries");
}

#[tokio::test]
async fn a_listener_never_reaches_another_clients_sandboxes_or_caps() {
    let h = start().await;
    let assistant = h.create("assistant", json!({})).await;
    let chatbot_b = h.create("chatbot-b", json!({})).await;
    let before = h.reqs().len();
    for name in [&assistant, &chatbot_b] {
        for (m, p) in [
            ("GET", sb(name, "")),
            ("DELETE", sb(name, "")),
            ("POST", sb(name, "/stop")),
            ("POST", sb(name, "/resume")),
            ("POST", sb(name, "/extend")),
            ("PUT", sb(name, "/profile")),
            ("GET", sb(name, "/files?path=x")),
            ("POST", sb(name, "/commands")),
            ("GET", sb(name, "/commands")),
            ("GET", sb(name, "/commands/c-1")),
        ] {
            let r = h.call("chatbot-a", m, &p, Some(json!({}))).await;
            assert_eq!(
                (r.status, r.code().as_str()),
                (404, "broker_not_found"),
                "{m} {p}"
            );
        }
    }
    assert_eq!(h.reqs().len(), before, "refusals must not reach the runner");
    let r = h.call("chatbot-a", "GET", "/v1/sandboxes", None).await;
    assert_eq!(r.json(), json!({"sandboxes": []}));
    let items = guests_heard(&h, "assistant", "/v1/sandboxes").await["sandboxes"].as_array().unwrap().clone();
    let names: Vec<&str> = items.iter().map(|s| s["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec![assistant.as_str()]);
    assert_eq!(keys(&items[0]), RUNNING_KEYS, "a list joins the pong fields too");
    // The assistant's sandboxes don't count against the bot group; its two clients share one.
    h.create("assistant", json!({})).await;
    h.create("chatbot-a", json!({})).await;
    let r = h
        .call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({})))
        .await;
    assert_eq!(r.code(), "broker_quota", "bot group: 2 running, one each");
    assert_eq!(
        (r.json()["error"]["cap"].as_str(), r.json()["error"]["scope"].as_str()),
        (Some("running"), Some("group"))
    );
    h.create("assistant", json!({})).await;
}

#[tokio::test]
async fn only_the_v1_routes_exist() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let before = h.reqs().len();
    for (m, p) in [
        ("POST", "/v1/vms".to_string()),
        ("GET", "/v1/vms".to_string()),
        ("GET", "/broker/v1/status".to_string()),
        ("GET", format!("/v1/vms/{}", h.vm_id(&name))),
        ("POST", sb(&name, "/snapshot")),
        ("PATCH", sb(&name, "")),
        ("POST", sb(&name, "/commands/x/y")),
        ("GET", "/v1".to_string()),
    ] {
        let r = h.call("assistant", m, &p, None).await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (404, "broker_not_allowed"),
            "{m} {p}"
        );
    }
    for p in [
        "/v1/sandboxes/a%20b",
        "/v1/sandboxes/..",
        &sb(&name, "/files?path=%zz"),
        &sb(&name, "/commands/c.1"),
    ] {
        let r = h.call("assistant", "GET", p, None).await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (400, "broker_bad_request"),
            "{p}"
        );
    }
    assert_eq!(h.reqs().len(), before);
}

#[tokio::test]
async fn runner_errors_are_wrapped_never_raw() {
    let h = start().await;
    let err = json!({"error": {"code": "internal", "message": "a disk's path, private"}});
    h.fake.lock().unwrap().fail_next = Some((500, err));
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({})))
        .await;
    assert_eq!(r.status, 502, "nothing is mirrored any more");
    assert!(r.headers.get("retry-after").is_none());
    assert!(r.headers.get("set-cookie").is_none());
    let e = &r.json()["error"];
    assert_eq!(
        (
            e["code"].as_str(),
            e["upstream_status"].as_i64(),
            e["upstream_code"].as_str()
        ),
        (Some("broker_upstream"), Some(500), Some("internal"))
    );
    assert!(
        !e["message"].as_str().unwrap().contains("private"),
        "the runner's own message stays inside"
    );
    assert_eq!(h.status_of("assistant-1"), "failed");

    // The host has no room: the runner's limit is a quota, never a 429.
    h.fake.lock().unwrap().fail_next = Some((429, json!({"error": {"code": "limit", "message": "no slot free"}})));
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert_eq!(r.json()["error"]["cap"], "capacity");

    h.fake.lock().unwrap().fail_next = Some((400, json!({"error": {"code": "too_big", "message": "vcpus over vcpus_max (2)", "limit": "vcpus_max", "max": 2}})));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
    assert_eq!(r.json()["error"]["message"], "this host allows at most 2 vCPUs (the runner's vcpus_max)");

    // More time than the host gives one session (the runner's `max_lifetime_secs`, two minutes
    // of the fake's here): the client's to shorten, said with the most. Nothing moved.
    let name = h.create("assistant", json!({})).await;
    let expires = |h: &H| h.sql::<i64>(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'"));
    let before = expires(&h);
    h.fake.lock().unwrap().limits.max_lifetime_secs = 120;
    let r = h
        .call("assistant", "POST", &sb(&name, "/extend"), Some(json!({"ms": 300_000})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert_eq!(m, "this host allows at most 2 min per session (the runner's max_lifetime_secs); ask a shorter --timeout or extend less");
    assert_eq!((h.status_of(&name), expires(&h)), ("running".to_string(), before), "the refused extend moved nothing");
    h.fake.lock().unwrap().limits.max_lifetime_secs = 86_400;

    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().fail_next = Some((502, json!({"error": {"code": "boot_failed"}})));
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/extend"),
            Some(json!({"ms": 1000})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(r.json()["error"]["upstream_status"], 502);
    // A call the runner refuses as badly built is the broker's own fault.
    h.fake.lock().unwrap().fail_next = Some((400, json!({"error": {"code": "bad_request"}})));
    let r = h
        .call(
            "assistant",
            "PUT",
            &sb(&name, "/profile"),
            Some(json!({"profile": "deny-all"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"));
    // An answer that is not the runner's shape either.
    h.fake.lock().unwrap().fail_next = Some((500, json!({"oops": true})));
    let r = h
        .call(
            "assistant",
            "PUT",
            &sb(&name, "/profile"),
            Some(json!({"profile": "deny-all"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(r.json()["error"]["upstream_code"], Value::Null);
}

#[tokio::test]
async fn commands_stream_in_the_brokers_lines() {
    let h = start().await;
    let name = h.create("assistant", json!({"env": {"CI": "1"}})).await;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "npm", "args": ["ci"], "env": {"EXTRA": "2"}})),
        )
        .await;
    assert_eq!(
        (
            r.status,
            r.headers["content-type"].to_str().unwrap(),
            r.headers["broker-command-id"].to_str().unwrap(),
        ),
        (200, "application/x-ndjson", "c-1")
    );
    assert_eq!(
        lines(&r),
        vec![
            json!({"stream": "stderr", "data": "err\n"}),
            json!({"stream": "stdout", "data": "out\n"}),
            json!({"exit_code": 3, "duration_ms": lines(&r)[2]["duration_ms"].as_i64().unwrap(), "timed_out": false}),
        ]
    );
    let ls = lines(&r);
    assert!(ls[2]["duration_ms"].as_i64().unwrap() < 2000);
    // Every command is a detached agent command, under its id, with the
    // create's env under the command's, as the sandbox user in its cwd.
    let sent = h.frames_to("exec").into_iter().find(|f| f.body["argv"][0] == "npm").unwrap().body;
    assert_eq!(
        sent,
        json!({"argv": ["npm", "ci"], "env": {"CI": "1", "EXTRA": "2"}, "cwd": "/work/sandbox", "uid": 1000, "id": "c-1", "detach": true})
    );
    // It was watched, for as long as its row said `running`: the stream wrote its end, so
    // the watcher is gone (a `wait` it had sent by then was for this command).
    h.until("its watcher to go", |h| h.app.watchers_alive() == 0).await;
    assert!(h.frames_to("wait").iter().all(|f| f.body == json!({"id": "c-1"})));
    let cmd = h.call("assistant", "GET", &sb(&name, "/commands/c-1"), None).await;
    assert_eq!(
        cmd.json(),
        json!({
            "id": "c-1", "status": "finished", "exit_code": 3, "signal": null,
            "capped": false, "log_full": false, "oom": false, "timed_out": false,
            "started_at": cmd.json()["started_at"], "ended_at": cmd.json()["ended_at"],
        })
    );
    h.until("the stream's event", |h| {
        h.sql::<i64>("SELECT COUNT(*) FROM events WHERE op = 'cmd'") == 1
    })
    .await;
    assert_eq!(
        h.sql::<i64>("SELECT exit_code FROM events WHERE op = 'cmd'"),
        3
    );

    let before = h.frames_to("exec").len();
    for body in [
        json!({"command": "curl", "args": ["-H", format!("{}{}{}", "Authorization: Bea", "rer ", "abcdefghijklmnopqrstuvwxyz0123")]}),
        json!({"command": "env", "env": {"KEY": format!("{}{}", "-----BEGIN RSA PRIV", "ATE KEY-----")}}),
        json!({"command": "echo", "args": [a_secret()]}),
        json!({"command": "echo", "args": [old_broker_token()]}),
    ] {
        let r = h
            .call("assistant", "POST", &sb(&name, "/commands"), Some(body))
            .await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"));
    }
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "x", "wait": true})),
        )
        .await;
    assert_eq!(
        r.code(),
        "broker_refused",
        "Vercel's own fields are unknown here"
    );
    assert_eq!(h.frames_to("exec").len(), before);
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "grep", "args": ["-r", "sk-", "."]})),
        )
        .await;
    assert_eq!(r.status, 200, "the words for secrets are not secrets");
    // sudo runs it as root; a cwd is taken as the guest's.
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "ls", "cwd": "/vercel/sandbox", "sudo": true})),
        )
        .await;
    assert_eq!(r.status, 200);
    let sent = h.frames_to("exec").pop().unwrap().body;
    assert_eq!((sent["uid"].as_i64(), sent["cwd"].as_str()), (Some(0), Some("/work/sandbox")));
}

#[tokio::test]
async fn the_stream_cap_cuts_output_and_command_exits() {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper_util::rt::TokioIo;
    use std::time::Duration;
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert("held".into(), Program::Held { stdout: vec![b'a'; 2000], exit: 0 });
    let io = tokio::net::UnixStream::connect(h.sock("assistant")).await.unwrap();
    let (mut client, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn);
    let request = hyper::Request::builder().method("POST").uri(sb(&name, "/commands"))
        .header("host", "broker").header("content-type", "application/json")
        .body(Full::new(Bytes::from(json!({"command":"held"}).to_string()))).unwrap();
    let response = client.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let id = response.headers()["broker-command-id"].to_str().unwrap().to_string();
    let mut body = response.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.unwrap().unwrap().unwrap().into_data().unwrap();
    let first: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(first["stream"], "stdout");
    assert_eq!(first["data"], "a".repeat(2000));
    let add = |bytes: Vec<u8>| {
        let mut fake = h.fake.lock().unwrap();
        let cmd = fake.vms.values_mut().find_map(|v| v.ws.cmds.get_mut(&id)).unwrap();
        cmd.bytes += bytes.len() as u64;
        cmd.log.push((hostside_proto::proto::ty::STDOUT, bytes));
        cmd.wake.1.notify_all();
    };
    add(vec![b'b'; 1000]);
    let second = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.unwrap().unwrap().unwrap().into_data().unwrap();
    let second: Value = serde_json::from_slice(&second).unwrap();
    assert_eq!(second["stream"], "stdout");
    assert_eq!(second["data"], "b".repeat(1000));
    add(vec![b'x'; 1500]);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if h.metrics().await.contains("hostside_stream_truncated_total{client=\"assistant\",op=\"cmd\"} 1") { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    add(vec![b'c'; 50]);
    assert!(tokio::time::timeout(Duration::from_millis(800), body.frame()).await.is_err(), "no output or exit while held");
    let object = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert_eq!(object["status"], "running");
    assert!(h.frames_to("cmd_kill").is_empty());
    assert!(h.frames_to("kill").is_empty());
    h.fake.lock().unwrap().release = true;
    let remaining = tokio::time::timeout(Duration::from_secs(5), body.collect()).await.unwrap().unwrap().to_bytes();
    let lines: Vec<Value> = String::from_utf8_lossy(&remaining).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["exit_code"], 0);
    assert_eq!(lines[0]["capped"], true);
    let object = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert_eq!((object["exit_code"].as_i64(), object["capped"].as_bool()), (Some(0), Some(false)));
}

#[tokio::test]
async fn agent_log_cap_gives_exit_on_command_stream_and_logs_read() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert("short".into(), Program::Instant { stdout: vec![b"kept".to_vec()], stderr: vec![], exit: 0 });
    h.fake.lock().unwrap().capped_next = true;
    let response = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "short"}))).await;
    let id = response.headers["broker-command-id"].to_str().unwrap();
    let end = lines(&response).last().unwrap().clone();
    assert_eq!((end["exit_code"].as_i64(), end["capped"].as_bool()), (Some(0), Some(true)));
    let read = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs")), None).await;
    let end = lines(&read).last().unwrap().clone();
    assert_eq!((end["exit_code"].as_i64(), end["capped"].as_bool()), (Some(0), Some(true)));
    assert!(h.metrics().await.contains("hostside_stream_truncated_total{client=\"assistant\",op=\"cmd\"} 1"));
    h.fake.lock().unwrap().programs.insert("large".into(), Program::Instant { stdout: vec![vec![b'x'; 10_000]], stderr: vec![], exit: 0 });
    h.fake.lock().unwrap().capped_next = true;
    let both = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "large"}))).await;
    assert_eq!(lines(&both).last().unwrap()["capped"], true);
    assert!(h.metrics().await.contains("hostside_stream_truncated_total{client=\"assistant\",op=\"cmd\"} 2"));
}

#[tokio::test]
async fn a_logs_read_at_the_stream_cap_ends_the_read_and_leaves_the_command() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // Output past the cap, then nothing until the test lets the command go: it is
    // still running when its log is read.
    h.fake
        .lock()
        .unwrap()
        .programs
        .insert("big".into(), Program::Held { stdout: vec![b'x'; 10_000], exit: 0 });
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "big", "detach": true})),
        )
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let r = h
        .call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs")), None)
        .await;
    let ls = lines(&r);
    assert_eq!(ls.last().unwrap()["error"]["code"], "broker_stream_cap");
    assert!(ls.last().unwrap()["error"]["message"].as_str().unwrap().contains("not touched"));
    assert!(ls.iter().all(|l| l.get("exit_code").is_none()));
    assert!(h.frames_to("cmd_kill").is_empty(), "the logs read killed the command");
    let r = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await;
    assert_eq!(r.json()["status"], "running", "{:?}", r.body);
    assert!(h
        .metrics()
        .await
        .contains("hostside_stream_truncated_total{client=\"assistant\",op=\"logs\"} 1"));
}

#[tokio::test]
async fn detached_commands_status_logs_kill_and_notice() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "sleep", "args": ["1"], "detach": true})),
        )
        .await;
    let o = r.json();
    assert_eq!(
        (o["status"].as_str(), keys(&o)),
        (Some("running"), vec!["id", "status"])
    );
    let id = o["id"].as_str().unwrap().to_string();
    assert_eq!(id, "c-1");
    assert_eq!(r.headers["broker-command-id"].to_str().unwrap(), id);
    let r = h.call("assistant", "GET", "/v1/notices?wait=5", None).await;
    let n = &r.json()["notices"][0];
    assert_eq!(
        (n["type"].as_str(), n["action"].as_str()),
        (Some("done"), Some("cmd_finished"))
    );
    assert_eq!(
        (
            n["sandbox"].as_str(),
            n["cmd"].as_str(),
            n["exit_code"].as_i64()
        ),
        (Some(name.as_str()), Some(id.as_str()), Some(0))
    );
    let r = h
        .call(
            "assistant",
            "GET",
            &sb(&name, &format!("/commands/{id}?wait=true")),
            None,
        )
        .await;
    let c = r.json();
    assert_eq!((c["id"].as_str(), c["status"].as_str(), c["exit_code"].as_i64()), (Some("c-1"), Some("finished"), Some(0)));
    let r = h
        .call(
            "assistant",
            "GET",
            &sb(&name, &format!("/commands/{id}/logs")),
            None,
        )
        .await;
    let ls = lines(&r);
    assert_eq!(
        ls,
        vec![
            json!({"stream": "stdout", "data": "detached\n"}),
            json!({"exit_code": 0, "duration_ms": ls[1]["duration_ms"].as_i64().unwrap(), "timed_out": false}),
        ]
    );
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, &format!("/commands/{id}/kill")),
            None,
        )
        .await;
    assert_eq!(r.status, 204);
    assert_eq!(h.frames_to("cmd_kill")[0].body, json!({"id": "c-1", "signal": "SIGTERM"}));
    // A command only exists on its own sandbox.
    let other = h.create("assistant", json!({})).await;
    let r = h
        .call("assistant", "GET", &sb(&other, &format!("/commands/{id}")), None)
        .await;
    assert_eq!(r.code(), "broker_not_found");
    let r = h
        .call("assistant", "GET", &sb(&name, "/commands/c-99"), None)
        .await;
    assert_eq!(r.code(), "broker_not_found");
}

#[tokio::test]
async fn the_command_list_waits_and_tails() {
    let h = std::sync::Arc::new(start().await);
    let name = h.create("assistant", json!({})).await;
    // Three commands: one finished, one running (a sleep), one killed.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": ["done"]}))).await;
    assert_eq!(r.status, 200);
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "sleep", "args": ["infinity"], "detach": true})),
        )
        .await;
    let running = r.json()["id"].as_str().unwrap().to_string();
    let r = h.call("assistant", "GET", &sb(&name, "/commands"), None).await;
    let list = r.json()["commands"].as_array().unwrap().clone();
    assert_eq!(
        list.iter().map(|c| c["id"].as_str().unwrap()).collect::<Vec<_>>(),
        vec![running.as_str(), "c-1"],
        "newest first"
    );
    assert_eq!(list[0]["status"], "running");
    assert_eq!(list[0]["exit_code"], Value::Null);
    assert_eq!(list[1]["status"], "finished");
    for c in &list {
        // `timed_out` is the end's: an ended command's object has it, a running one's has not.
        let ended = c["status"] != "running";
        let mut want = vec!["capped", "ended_at", "exit_code", "id", "log_full", "oom", "signal", "started_at", "status"];
        if ended {
            want.push("timed_out");
        }
        want.sort();
        assert_eq!(keys(c), want);
    }
    assert!(list[1]["started_at"].as_str().unwrap().ends_with('Z') && list[1]["started_at"].as_str().unwrap().contains('.'));
    // `?wait=<s>`: the status at the end of the wait; the command runs on.
    let r = h
        .call("assistant", "GET", &sb(&name, &format!("/commands/{running}?wait=1")), None)
        .await;
    assert_eq!(r.json()["status"], "running", "a command that runs on, waited on for 1 s");
    // The running command's watcher's and this wait's; the finished one's watcher asked only
    // if it got there before the stream wrote the end.
    let waits = h.frames_to("wait");
    assert_eq!(waits.iter().filter(|f| f.body["id"] == running.as_str()).count(), 2, "the watcher's and the wait's");
    assert!(waits.len() <= 3, "{}", waits.len());
    // A wait to the end, then the kill: a signal's exit is 128 + n.
    let (kill_path, wait_path) = (
        sb(&name, &format!("/commands/{running}/kill")),
        sb(&name, &format!("/commands/{running}?wait=true")),
    );
    let (k, w) = tokio::join!(
        h.call("assistant", "POST", &kill_path, None),
        h.call("assistant", "GET", &wait_path, None)
    );
    assert_eq!(k.status, 204);
    let c = w.json();
    assert_eq!((c["status"].as_str(), c["exit_code"].as_i64(), c["signal"].as_str()), (Some("finished"), Some(143), Some("SIGTERM")));
    // `?tail_bytes`: the last bytes of a finished command's log.
    h.fake.lock().unwrap().programs.insert("yes".into(), Program::Instant {
        stderr: vec![],
        stdout: vec![b"0123456789".to_vec(), b"abcdefghij".to_vec()],
        exit: 0,
    });
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "yes"}))).await;
    assert_eq!(r.status, 200);
    let id = h.sql::<String>("SELECT id FROM commands ORDER BY rowid DESC LIMIT 1");
    let attach = |tail: &'static str| {
        let (h, name, id) = (h.clone(), name.clone(), id.clone());
        async move { h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs{tail}")), None).await }
    };
    let r = attach("").await;
    assert_eq!(lines(&r)[0]["data"], "0123456789abcdefghij");
    let r = attach("?tail_bytes=4").await;
    assert_eq!(lines(&r)[0]["data"], "ghij");
    assert_eq!(h.frames_to("attach").pop().unwrap().body, json!({"id": id, "tail": 4}));
    // A finished command's logs are read again as they were.
    let r = attach("?tail_bytes=1000").await;
    assert_eq!(lines(&r)[0]["data"], "0123456789abcdefghij");
}

/// HS-169: `…/logs?follow=false` is what there is now. A command that still runs ends the
/// stream with `{"running": true}` without waiting for it (the command is held, not timed); one
/// that has ended ends with its exit line, as ever. No `follow` and `follow=true` are today's
/// follow; any other value is `broker_bad_request`.
#[tokio::test]
async fn logs_without_following_end_at_what_there_is() {
    use std::time::Duration;
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert("held".into(), Program::Held { stdout: b"hello\n".to_vec(), exit: 0 });
    h.fake.lock().unwrap().programs.insert("quiet".into(), Program::Held { stdout: vec![], exit: 0 });
    let (hr, nr) = (&h, &name);
    let start_one = |cmd: &'static str| async move {
        let r = hr.call("assistant", "POST", &sb(nr, "/commands"), Some(json!({"command": cmd, "detach": true}))).await;
        r.json()["id"].as_str().unwrap().to_string()
    };
    let read = |id: String, q: &'static str| async move {
        let path = sb(nr, &format!("/commands/{id}/logs{q}"));
        // A watchdog only: a read that waits for the held command fails here, it never passes by it.
        tokio::time::timeout(Duration::from_secs(20), hr.call("assistant", "GET", &path, None)).await.expect("the snapshot ended without the command")
    };
    let id = start_one("held").await;
    // The agent's own log, not the command's row: the output comes after that.
    h.until("the output is kept", |h| h.fake.lock().unwrap().vms.values().any(|v| v.ws.cmds.get(&id).is_some_and(|c| c.bytes > 0))).await;
    // Output so far, then `running`: and the command is still running after it.
    let r = read(id.clone(), "?follow=false").await;
    assert_eq!(r.status, 200);
    assert_eq!(lines(&r), vec![json!({"stream": "stdout", "data": "hello\n"}), json!({"running": true})]);
    let r = read(id.clone(), "?follow=false&tail_bytes=3").await;
    assert_eq!(lines(&r), vec![json!({"stream": "stdout", "data": "lo\n"}), json!({"running": true})]);
    assert_eq!(h.frames_to("attach").pop().unwrap().body, json!({"id": id, "tail": 3}));
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert_eq!(c["status"], "running", "a snapshot touches nothing: {c}");
    assert!(h.frames_to("cmd_kill").is_empty());
    // No output yet: the one line.
    let quiet = start_one("quiet").await;
    let r = read(quiet.clone(), "?follow=false").await;
    assert_eq!(lines(&r), vec![json!({"running": true})]);
    // A value that is neither is refused, before anything is asked of the guest.
    let attaches = h.frames_to("attach").len();
    for bad in ["?follow=maybe", "?follow=", "?follow=1", "?follow=False"] {
        let r = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs{bad}")), None).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{bad}");
    }
    assert_eq!(h.frames_to("attach").len(), attaches);
    // The end of both: a snapshot of an ended command has its exit line, `follow=true` and no key
    // are the follow as before.
    h.fake.lock().unwrap().release = true;
    for id in [&id, &quiet] {
        h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}?wait=true")), None).await;
    }
    let r = read(id.clone(), "?follow=false").await;
    let ls = lines(&r);
    assert_eq!(ls.len(), 2, "{ls:?}");
    assert_eq!(ls[0], json!({"stream": "stdout", "data": "hello\n"}));
    assert!(ls[1]["exit_code"] == 0 && ls[1]["timed_out"] == false && ls[1].get("running").is_none(), "{ls:?}");
    for q in ["", "?follow=true"] {
        let r = read(id.clone(), q).await;
        assert_eq!(lines(&r), ls, "{q}");
    }
}

#[tokio::test]
async fn a_commands_timeout_is_kept_and_armed() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300})),
        )
        .await;
    assert_eq!(r.status, 200);
    let id = r.json()["id"].as_str().unwrap().to_string();
    assert_eq!(
        h.sql::<i64>(&format!("SELECT timeout_at - started_ms FROM commands WHERE id = '{id}'")),
        300,
        "kept as timeout_at"
    );
    h.until("the kill at the timeout", |h| h.frames_to("cmd_kill").len() == 1).await;
    let r = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}?wait=true")), None).await;
    assert_eq!((r.json()["status"].as_str(), r.json()["exit_code"].as_i64(), r.json()["signal"].as_str()), (Some("finished"), Some(137), Some("SIGKILL")));
    assert!(!h.reqs().is_empty());
}

/// A command that still ran when its `timeout_ms` passed says so, `timed_out`, on its object,
/// in the list and on its stream's last line; the rest of its end is as the agent said it.
#[tokio::test]
async fn a_command_killed_at_its_timeout_says_timed_out() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let body = json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let id = r.json()["id"].as_str().unwrap().to_string();
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}?wait=true")), None).await.json();
    assert_eq!(
        (c["status"].as_str(), c["exit_code"].as_i64(), c["signal"].as_str(), &c["timed_out"]),
        (Some("finished"), Some(137), Some("SIGKILL"), &json!(true)),
        "{c}"
    );
    let list = h.call("assistant", "GET", &sb(&name, "/commands"), None).await.json();
    assert_eq!(list["commands"][0]["timed_out"], true, "{list}");
    // Its logs' last line, read after the end, says it too.
    let r = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs")), None).await;
    let last = lines(&r).pop().unwrap();
    assert_eq!((last["exit_code"].as_i64(), &last["timed_out"]), (Some(137), &json!(true)), "{last}");

    // Attached: the stream's last line.
    let body = json!({"command": "sleep", "args": ["infinity"], "timeout_ms": 300});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    assert_eq!(r.status, 200);
    let last = lines(&r).pop().unwrap();
    assert_eq!((last["exit_code"].as_i64(), &last["timed_out"]), (Some(137), &json!(true)), "{last}");
}

/// A command whose main process has ended and whose output a child of it holds open runs to
/// its timeout: the broker's kill ends it, with the main process's own exit code, and
/// `timed_out` is what tells it from a command that ended by itself.
#[tokio::test]
async fn a_command_whose_output_outlived_it_ends_at_its_timeout_with_its_own_exit_code() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().programs.insert("spawner".into(), Program::Outlived { stdout: b"started\n".to_vec(), exit: 0 });
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "spawner", "timeout_ms": 300}))).await;
    assert_eq!(r.status, 200);
    let l = lines(&r);
    assert_eq!(l[0], json!({"stream": "stdout", "data": "started\n"}));
    let last = l.last().unwrap();
    assert_eq!((last["exit_code"].as_i64(), &last["timed_out"]), (Some(0), &json!(true)), "{last}");
    assert_eq!(h.frames_to("cmd_kill").len(), 1, "ended by the timeout's kill");
    let c = h.call("assistant", "GET", &sb(&name, "/commands/c-1"), None).await.json();
    assert_eq!(
        (c["status"].as_str(), c["exit_code"].as_i64(), &c["signal"], &c["timed_out"]),
        (Some("finished"), Some(0), &Value::Null, &json!(true)),
        "{c}"
    );
}

/// `timed_out` is on every surface that gives an ended command's `exit_code`: the run
/// stream's exit line, the logs stream's, the command object and the list. A running
/// command's object (`exit_code` null) has none.
#[tokio::test]
async fn timed_out_is_always_there_for_an_ended_command() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let body = json!({"command": "sleep", "args": ["infinity"], "detach": true});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert!(c["status"] == "running" && c["exit_code"].is_null() && c.get("timed_out").is_none(), "{c}");
    let r = h.call("assistant", "POST", &sb(&name, &format!("/commands/{id}/kill")), Some(json!({"signal": 9}))).await;
    assert_eq!(r.status, 204);
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}?wait=true")), None).await.json();
    assert_eq!(c["timed_out"], false, "{c}");
    // Its `done` notice, from the row.
    h.until("its notice", |h| h.sql::<i64>(&format!("SELECT COUNT(*) FROM notices WHERE body LIKE '%\"cmd\":\"{id}\"%'")) == 1).await;
    let n: Value = serde_json::from_str(&h.sql::<String>(&format!("SELECT body FROM notices WHERE body LIKE '%\"cmd\":\"{id}\"%'"))).unwrap();
    assert_eq!(n["timed_out"], false, "{n}");
    let r = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs")), None).await;
    let last = lines(&r).pop().unwrap();
    assert!(last.get("exit_code").is_some() && last["timed_out"] == false, "{last}");
    let list = h.call("assistant", "GET", &sb(&name, "/commands"), None).await.json();
    assert_eq!(list["commands"][0]["timed_out"], false, "{list}");
}

/// A command whose end the broker had before its timeout is never marked, however it ended:
/// by itself (with a timeout of its own or none) or by its owner's kill.
#[tokio::test]
async fn a_command_that_ended_before_its_timeout_says_timed_out_false() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // Ended by itself, attached and detached, the second well inside its timeout.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true"}))).await;
    let last = lines(&r).pop().unwrap();
    assert!(last.get("exit_code").is_some() && last["timed_out"] == false, "{last}");
    let body = json!({"command": "sleep", "args": ["1"], "detach": true, "timeout_ms": 60_000});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    let own = r.json()["id"].as_str().unwrap().to_string();
    // Killed by its owner (SIGKILL, as the timeout's kill is), its timeout far off.
    let body = json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 60_000});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    let killed = r.json()["id"].as_str().unwrap().to_string();
    let r = h.call("assistant", "POST", &sb(&name, &format!("/commands/{killed}/kill")), Some(json!({"signal": 9}))).await;
    assert_eq!(r.status, 204);
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{killed}?wait=true")), None).await.json();
    assert_eq!((c["status"].as_str(), c["exit_code"].as_i64(), c["signal"].as_str()), (Some("finished"), Some(137), Some("SIGKILL")), "{c}");
    assert_eq!(c["timed_out"], false, "{c}");
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{own}?wait=true")), None).await.json();
    assert_eq!((c["status"].as_str(), c["exit_code"].as_i64()), (Some("finished"), Some(0)), "{c}");
    assert_eq!(c["timed_out"], false, "{c}");
    let list = h.call("assistant", "GET", &sb(&name, "/commands"), None).await.json();
    assert_eq!(list["commands"].as_array().unwrap().len(), 3);
    assert!(list["commands"].as_array().unwrap().iter().all(|c| c["timed_out"] == false), "{list}");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM commands WHERE timed_out IS NOT NULL"), 0);
}

/// A plain exec (a guest whose workspace is not `rw`) has its timeout on its own stream: the
/// same mark.
#[tokio::test]
async fn a_plain_exec_killed_at_its_timeout_says_timed_out() {
    let h = start().await;
    h.fake.lock().unwrap().work = "ro".into();
    let name = h.create("assistant", json!({})).await;
    let body = json!({"command": "sleep", "args": ["infinity"], "timeout_ms": 300});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    assert_eq!(r.status, 200);
    let sent = h.frames_to("exec").pop().unwrap().body;
    assert!(sent.get("detach").is_none() && sent.get("id").is_none(), "a plain exec: {sent}");
    let last = lines(&r).pop().unwrap();
    assert_eq!((last["exit_code"].as_i64(), &last["timed_out"]), (Some(137), &json!(true)), "{last}");
    let c = h.call("assistant", "GET", &sb(&name, "/commands"), None).await.json()["commands"][0].clone();
    assert_eq!((c["status"].as_str(), c["signal"].as_str(), &c["timed_out"]), (Some("finished"), Some("SIGKILL"), &json!(true)), "{c}");
    // One that ends by itself, with a timeout: `timed_out` is false.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true", "timeout_ms": 60_000}))).await;
    let last = lines(&r).pop().unwrap();
    assert!(last.get("exit_code").is_some() && last["timed_out"] == false, "{last}");
}

/// The end of a command the timeout reached, as its object has it: marked, and either the
/// SIGKILL's or `lost` with no exit code. Which of the two depends on whether the agent said
/// the end within the broker's wait for it after a kill, so on the machine's speed: a test
/// that cannot fix that takes either.
fn marked_and_killed_or_lost(c: &Value) {
    let end = (c["status"].as_str(), c["exit_code"].as_i64(), c["signal"].as_str());
    assert!(end == (Some("finished"), Some(137), Some("SIGKILL")) || end == (Some("lost"), None, None), "{c}");
    assert_eq!(c["timed_out"], true, "{c}");
}

/// The mark is in the table before the kill goes, not only in the broker that sent it: a
/// broker that starts between the kill and the end records the end with it.
#[tokio::test]
async fn the_timed_out_mark_outlives_the_broker_that_sent_the_kill() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The agent says `ok` to the kill and kills nothing: the command runs on, its kill sent.
    h.fake.lock().unwrap().kill_ignored = true;
    let body = json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    h.until("the kill at the timeout", |h| h.frames_to("cmd_kill").len() == 1).await;
    assert_eq!(h.sql::<i64>(&format!("SELECT timed_out FROM commands WHERE id = '{id}'")), 1, "in the table once the kill has gone");
    // While it runs the object does not say it: it is the end's. (The first broker writes
    // `lost` if the agent says no end in its wait after the kill: then there is an end.)
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert!(c["status"] != "running" || c.get("timed_out").is_none(), "{c}");
    // A second broker on the same database; its re-armed kill is one the agent obeys. The end
    // is that kill's, or the first broker's `lost` if it came first: marked either way.
    h.fake.lock().unwrap().kill_ignored = false;
    let uid = unsafe { libc::getuid() };
    let text = base_config(h.socket.to_str().unwrap(), h.dir.to_str().unwrap(), uid);
    let _again = hostsided::start(hostsided::config::Config::parse(&text).unwrap()).await.unwrap();
    h.until("the end", |h| h.sql::<String>(&format!("SELECT status FROM commands WHERE id = '{id}'")) != "running").await;
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    marked_and_killed_or_lost(&c);
}

/// A broker that was down across a command's deadline marks it when it starts, since the table
/// still had it running: before its watcher can write an end. So is a plain exec's row, which
/// the agent has no id for (its connection was its life, and went with the last broker): the
/// kill is refused, the row is `lost`, and it says `timed_out`.
#[tokio::test]
async fn a_broker_that_was_down_across_a_deadline_marks_the_command_when_it_starts() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "sleep", "args": ["600"], "detach": true})))
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    h.until("its watcher", |h| h.frames_to("wait").len() == 1).await;
    // What the last broker left: a deadline that passed a second ago on a command that runs, the
    // same on one the agent does not have (a plain exec's row), and one such with no deadline.
    let past = hostsided::now_ms() - 1000;
    let db = h.db();
    db.execute(&format!("UPDATE commands SET timeout_at = {past} WHERE id = '{id}'"), []).unwrap();
    for (cid, at) in [("c-98", "NULL".to_string()), ("c-99", past.to_string())] {
        db.execute(
            &format!(
                "INSERT INTO commands (id, sandbox, session, created, status, started_ms, timeout_at, kind)
                 SELECT '{cid}', id, session_id, 0, 'running', 0, {at}, 'attached' FROM sandboxes WHERE name = '{name}'"
            ),
            [],
        )
        .unwrap();
    }
    drop(db);
    let uid = unsafe { libc::getuid() };
    let text = base_config(h.socket.to_str().unwrap(), h.dir.to_str().unwrap(), uid);
    let _again = hostsided::start(hostsided::config::Config::parse(&text).unwrap()).await.unwrap();
    h.until("all three to end", |h| h.sql::<i64>("SELECT COUNT(*) FROM commands WHERE status = 'running'") == 0).await;
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert_eq!(
        (c["status"].as_str(), c["exit_code"].as_i64(), c["signal"].as_str(), &c["timed_out"]),
        (Some("finished"), Some(137), Some("SIGKILL"), &json!(true)),
        "{c}"
    );
    let c = h.call("assistant", "GET", &sb(&name, "/commands/c-99"), None).await.json();
    assert_eq!((c["status"].as_str(), &c["exit_code"], &c["timed_out"]), (Some("lost"), &Value::Null, &json!(true)), "{c}");
    let c = h.call("assistant", "GET", &sb(&name, "/commands/c-98"), None).await.json();
    assert!(c["status"] == "lost" && c["timed_out"] == false, "no deadline, no mark: {c}");
}

/// The mark says the timeout was reached, not what wrote the end: a command whose timeout's
/// kill the agent refused runs on, and its end, whatever writes it later (its owner's kill
/// here), has the key.
#[tokio::test]
async fn a_command_whose_timeouts_kill_the_agent_refused_keeps_the_mark() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The agent refuses the next `cmd_kill` and kills nothing.
    h.fake.lock().unwrap().unknown_frame = Some("cmd_kill".into());
    let body = json!({"command": "sleep", "args": ["infinity"], "detach": true, "timeout_ms": 300});
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(body)).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    h.until("the refused kill", |h| h.frames_to("cmd_kill").len() == 1 && h.fake.lock().unwrap().unknown_frame.is_none()).await;
    assert_eq!(h.sql::<i64>(&format!("SELECT timed_out FROM commands WHERE id = '{id}'")), 1);
    // Its owner's kill ends it (or the broker's wait for an end after its own kill has, `lost`).
    let _ = h.call("assistant", "POST", &sb(&name, &format!("/commands/{id}/kill")), Some(json!({"signal": 9}))).await;
    h.until("the end", |h| h.sql::<String>(&format!("SELECT status FROM commands WHERE id = '{id}'")) != "running").await;
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    marked_and_killed_or_lost(&c);
}

#[tokio::test]
async fn a_character_split_across_frames_is_joined() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().split_utf8 = true;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "echo"})),
        )
        .await;
    let ls = lines(&r);
    assert_eq!(ls[1], json!({"stream": "stdout", "data": "é\n"}), "{ls:?}");
    // And again over a logs read.
    let id = h.sql::<String>("SELECT id FROM commands ORDER BY rowid DESC LIMIT 1");
    let r = h
        .call("assistant", "GET", &sb(&name, &format!("/commands/{id}/logs")), None)
        .await;
    assert_eq!(lines(&r)[1], json!({"stream": "stdout", "data": "é\n"}));
}

#[tokio::test]
async fn tighten_only_for_assistant() {
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    let set = |p: &str| json!({"profile": p});
    let r = h
        .call("assistant", "PUT", &sb(&name, "/profile"), Some(set("deps-npm")))
        .await;
    assert_eq!(
        (r.status, r.json()["profile"].as_str()),
        (200, Some("deps-npm"))
    );
    assert_eq!(
        h.on_runner(&name).1,
        vec!["registry.npmjs.org".to_string()],
        "the proxy's list is the policy"
    );
    let put = h.reqs_to("PUT", "/names")[0].json();
    assert_eq!(put, json!({"names": ["registry.npmjs.org"], "any_name": false}));
    for p in ["docs", "open", "deps-e2e"] {
        let r = h
            .call("assistant", "PUT", &sb(&name, "/profile"), Some(set(p)))
            .await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{p}");
    }
    let r = h
        .call(
            "assistant",
            "PUT",
            &sb(&name, "/profile"),
            Some(json!({"mode": "deny-all"})),
        )
        .await;
    assert_eq!(r.code(), "broker_bad_request");
    let r = h
        .call("assistant", "PUT", &sb(&name, "/profile"), Some(set("wide")))
        .await;
    assert_eq!(r.code(), "broker_unknown_profile");
    let r = h
        .call("assistant", "PUT", &sb(&name, "/profile"), Some(set("deny-all")))
        .await;
    assert_eq!(r.json()["profile"], "deny-all");
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new());
    let r = h
        .call("assistant", "PUT", &sb(&name, "/profile"), Some(set("deps-npm")))
        .await;
    assert_eq!(r.code(), "broker_widen");
}

#[tokio::test]
async fn own_profiles_for_the_bot() {
    let h = start_with(|s| s.replace(
        "profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]",
        "profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\", \"open\"]",
    ))
    .await;
    let name = h.create("chatbot-a", json!({"profile": "github"})).await;
    for p in [
        "deny-all",
        "deps-rust",
        "github",
        "deps-py",
        "deny-all",
        "github",
    ] {
        let r = h
            .call(
                "chatbot-a",
                "PUT",
                &sb(&name, "/profile"),
                Some(json!({"profile": p})),
            )
            .await;
        assert_eq!((r.status, r.json()["profile"].as_str()), (200, Some(p)));
    }
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&name, "/profile"),
            Some(json!({"profile": "open"})),
        )
        .await;
    assert_eq!(r.code(), "broker_widen", "never allow-all");
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&name, "/profile"),
            Some(json!({"profile": "docs"})),
        )
        .await;
    assert_eq!(r.code(), "broker_unknown_profile");
}

#[tokio::test]
async fn files_round_trip_and_rules() {
    // The secret-shape rule is on for this client's uploads: it is off by default.
    let h = start_with(upload_check_on("assistant")).await;
    let open = h.create("assistant", json!({"profile": "open"})).await;
    let up = targz(&[("package.json", &b"{}\n"[..])]);
    let put = |name: &str, q: &str| sb(name, &format!("/files{q}"));
    let r = h
        .send("assistant", &Req::new("PUT", &put(&open, "")).gzip(up.clone()))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"));

    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let aws = format!("{}{}", "aws=AK", "IAIOSFODNN7EXAMPLE\n");
    let r = h
        .send(
            "assistant",
            &Req::new("PUT", &put(&name, "")).gzip(targz(&[("x", aws.as_bytes())])),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"));
    let r = h
        .send(
            "assistant",
            &Req::new("PUT", &put(&name, "")).gzip(vec![7u8; 70_000]),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (413, "broker_too_large"));
    assert!(h.frames_to("files_put").is_empty());

    // The sandbox's own cwd by default; a percent-encoded one when given
    // (the old `/vercel` paths are the guest's `/work`).
    let r = h
        .send("assistant", &Req::new("PUT", &put(&name, "")).gzip(up.clone()))
        .await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let sent = h.frames_to("files_put")[0].body.clone();
    assert_eq!(sent, json!({"path": "/work/sandbox", "format": "tar.gz", "size": up.len()}));
    assert_eq!(h.frames_to("data").len(), 1, "the tar, in data frames");
    let r = h
        .send(
            "assistant",
            &Req::new("PUT", &put(&name, "?cwd=%2Fvercel%2Fweb")).gzip(up.clone()),
        )
        .await;
    assert_eq!(r.status, 204);
    assert_eq!(h.frames_to("files_put")[1].body["path"], "/work/web");

    let r = h
        .call("assistant", "GET", &put(&name, "?path=package.json"), None)
        .await;
    assert_eq!(
        (
            r.status,
            r.headers["content-type"].to_str().unwrap(),
            &r.body[..]
        ),
        (200, "application/octet-stream", &b"{}\n"[..])
    );
    assert_eq!(h.frames_to("files_get").pop().unwrap().body, json!({"path": "/work/sandbox/package.json"}));
    let r = h
        .call(
            "assistant",
            "GET",
            &put(&name, "?path=web%2Fpackage.json&cwd=%2Fvercel"),
            None,
        )
        .await;
    assert_eq!(&r.body[..], b"{}\n");
    assert_eq!(h.frames_to("files_get").pop().unwrap().body, json!({"path": "/work/web/package.json"}));
    let r = h
        .call("assistant", "GET", &put(&name, "?path=missing.txt"), None)
        .await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_no_such_file"));
    let r = h.call("assistant", "GET", &put(&name, ""), None).await;
    assert_eq!(r.code(), "broker_bad_request", "path is required");
    // Past the byte cap a read is refused before its file bytes.
    {
        let mut f = h.fake.lock().unwrap();
        let id = h.vm_id(&name);
        f.vms.get_mut(&id).unwrap().ws.files.insert("/work/sandbox/big".into(), vec![b'f'; 10_000]);
    }
    let big_path = put(&name, "?path=big");
    let big = Req::new("GET", &big_path);
    let r = h.send("assistant", &big).await;
    assert_eq!((r.status, r.code().as_str()), (413, "broker_too_large"));

    let h2 = start_with(|s| {
        s.replace(
            "upload_max_bytes = 65536",
            "upload_max_bytes = 65536\nupload_unpacked_max_bytes = 100000",
        )
    })
    .await;
    let n2 = h2.create("assistant", json!({})).await;
    let bomb = targz(&[("zeros", &vec![0u8; 600_000][..])]);
    let r = h2
        .send("assistant", &Req::new("PUT", &sb(&n2, "/files")).gzip(bomb))
        .await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (413, "broker_too_large"),
        "decompressed cap"
    );
}

#[tokio::test]
async fn upload_refuses_agent_directory() {
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    for cwd in ["%2Fwork%2F.sb%2Fstage", "%2Fwork%2F.sb", "%2Fwork%2F.%2F.sb%2Fstage", "%2Fvercel%2F.sb%2Fstage"] {
        let url = sb(&name, &format!("/files?cwd={cwd}"));
        let r = h.send("assistant", &Req::new("PUT", &url).gzip(targz(&[("x", &b"x"[..])]))).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{cwd}");
    }
    assert!(h.frames_to("files_put").is_empty());
}

#[tokio::test]
async fn the_clients_refusals_of_files() {
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let vm = h.vm_id(&name);
    let path = |p: &str| sb(&name, &format!("/files?path={p}"));
    // A directory is not a file; nor is a symlink (the agent's words).
    {
        let mut f = h.fake.lock().unwrap();
        let ws = &mut f.vms.get_mut(&vm).unwrap().ws;
        ws.dirs.insert("/work/sandbox/dir".into());
        ws.symlinks.insert("/work/sandbox/link".into());
    }
    let r = h.call("assistant", "GET", &path("dir"), None).await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["reason"].as_str()), (409, "broker_not_a_file", Some("not_a_file")));
    let r = h.call("assistant", "GET", &path("link"), None).await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["reason"].as_str()), (409, "broker_not_a_file", Some("symlink")));
    // A full disk.
    h.fake.lock().unwrap().disk_full = true;
    let r = h
        .send("assistant", &Req::new("PUT", &sb(&name, "/files")).gzip(targz(&[("x", &b"x"[..])])))
        .await;
    assert_eq!((r.status, r.code().as_str()), (507, "broker_disk_full"));
    // An upload the agent refuses whole.
    // (The tar crate will not write `..` itself: the name goes in raw.)
    let mut ar = tar::Builder::new(Vec::new());
    let mut hdr = tar::Header::new_gnu();
    hdr.as_old_mut().name[..9].copy_from_slice(b"../escape");
    hdr.set_size(0);
    hdr.set_mode(0o644);
    hdr.set_cksum();
    ar.append(&hdr, &b""[..]).unwrap();
    let bytes = ar.into_inner().unwrap();
    let gz = flate2::read::GzEncoder::new(&bytes[..], flate2::Compression::fast());
    let mut gz = gz;
    use std::io::Read;
    let mut body = vec![];
    gz.read_to_end(&mut body).unwrap();
    let r = h.send("assistant", &Req::new("PUT", &sb(&name, "/files")).gzip(body)).await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["reason"].as_str()), (403, "broker_refused", Some("escape")));
}

#[tokio::test]
async fn a_git_archive_upload_is_taken() {
    // HS-55: `git archive`'s own tar, its pax global header first, as a client that uploads its
    // HEAD sends it. The agent passes the header over; the tree is written, and nothing else.
    let h = start().await;
    let text = |r: &Resp| String::from_utf8_lossy(&r.body).into_owned();
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let tar = include_bytes!("../../agent/testdata/git-archive.tar");
    let mut gz = flate2::read::GzEncoder::new(&tar[..], flate2::Compression::fast());
    use std::io::Read;
    let mut body = vec![];
    gz.read_to_end(&mut body).unwrap();
    let r = h.send("assistant", &Req::new("PUT", &sb(&name, "/files")).gzip(body)).await;
    assert_eq!(r.status, 204, "{}", text(&r));
    let r = h.call("assistant", "GET", &sb(&name, "/files?path=README"), None).await;
    assert_eq!((r.status, text(&r)), (200, "hello\n".to_string()));
    let r = h.call("assistant", "GET", &sb(&name, "/files?path=pax_global_header"), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_no_such_file"), "the header is not a file: {}", text(&r));
}

#[tokio::test]
async fn an_upload_with_a_secret_names_the_file_and_the_shape() {
    let h = start_with(upload_check_on("assistant")).await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let put = sb(&name, "/files");
    // A secret in a nested file: the refusal says which file and which kind of
    // secret, and never the value. The status, the code and the fields are as
    // for any `broker_secret`.
    let secret = a_secret();
    let r = h
        .send(
            "assistant",
            &Req::new("PUT", &put).gzip(targz(&[
                ("package.json", &b"{}\n"[..]),
                ("src/config.json", secret.as_bytes()),
            ])),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_secret"));
    assert_eq!(
        r.json(),
        json!({"error": {"code": "broker_secret",
                          "message": "upload contains a known secret shape (a GitHub token) in src/config.json; refused (nothing was stripped)"}})
    );
    assert!(h.frames_to("files_put").is_empty(), "refused before the guest was asked");
    // The same tree without the secret is taken, and the guest has the file.
    let r = h
        .send(
            "assistant",
            &Req::new("PUT", &put).gzip(targz(&[
                ("package.json", &b"{}\n"[..]),
                ("src/config.json", &b"{}\n"[..]),
            ])),
        )
        .await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    let vm = h.vm_id(&name);
    let f = h.fake.lock().unwrap();
    assert!(f.vms[&vm].ws.files.contains_key("/work/sandbox/src/config.json"));
}

/// The refusal's words say only what is true: "resume it first" only for a stopped sandbox that
/// was kept. Each case is the message of a command on a sandbox that is not running.
#[tokio::test]
async fn not_running_says_resume_only_where_a_resume_can_work() {
    let h = start().await;
    let ask = |name: String| {
        let h = &h;
        async move {
            let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "ls"}))).await;
            assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"));
            r.json()["error"]["message"].as_str().unwrap().to_string()
        }
    };
    // Stopped and kept: a resume works.
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    assert_eq!(ask(kept.clone()).await, format!("{kept} is stopped; resume it first"));
    // Stopped and not kept (the row as it is between the stop and the delete): no resume.
    let loose = h.create("assistant", json!({})).await;
    h.sql_exec("UPDATE sandboxes SET status = 'stopped' WHERE name = ?1", rusqlite::params![loose]);
    let m = ask(loose.clone()).await;
    assert_eq!(m, format!("{loose} is stopped and was not kept: it cannot be resumed"));
    assert!(!m.contains("resume it first"));
    // Gone, and starting: said as they are.
    let gone = h.create("assistant", json!({"persistent": true})).await;
    h.sql_exec("UPDATE sandboxes SET status = 'gone' WHERE name = ?1", rusqlite::params![gone]);
    assert_eq!(ask(gone.clone()).await, format!("{gone} is gone"));
    let starting = h.create("assistant", json!({})).await;
    h.sql_exec("UPDATE sandboxes SET status = 'starting' WHERE name = ?1", rusqlite::params![starting]);
    assert_eq!(ask(starting.clone()).await, format!("{starting} is starting"));
    // A row with no guest id (one from before the runner) is gone, whatever its status says:
    // a kept stopped one is not told to resume, a running one is not told its session ended.
    let old = h.create("assistant", json!({})).await;
    h.sql_exec("UPDATE sandboxes SET status = 'stopped', persistent = 1, vm_id = NULL WHERE name = ?1", rusqlite::params![old]);
    assert_eq!(ask(old.clone()).await, format!("{old} is gone"), "stopped, kept, no guest id");
    h.sql_exec("UPDATE sandboxes SET status = 'running', session_id = NULL WHERE name = ?1", rusqlite::params![old]);
    assert_eq!(ask(old.clone()).await, format!("{old} is gone"), "running, no guest id");
    // A guest id but no runner: the same.
    h.sql_exec("UPDATE sandboxes SET status = 'stopped', vm_id = 'vm-1', runner = NULL WHERE name = ?1", rusqlite::params![old]);
    assert_eq!(ask(old.clone()).await, format!("{old} is gone"), "stopped, kept, a guest id and no runner");
    // A resume that asks for a bigger disk on a running sandbox: it says what the disk needs.
    let live = h.create("assistant", json!({})).await;
    let r = h.call("assistant", "POST", &sb(&live, "/resume"), Some(json!({"disk_mib": 4096}))).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        r.json()["error"]["message"].as_str().unwrap(),
        format!("{live}: a disk can grow only at a resume from stopped; stop it first")
    );
}

/// The runner says the guest has ended and the row still says `running` (the sweep has not
/// recorded it): the refusal says only that the session has ended, for a kept sandbox and for one
/// that is not, never "stopped" and never an advice to resume.
#[tokio::test]
async fn a_row_not_yet_stopped_whose_guest_has_ended_says_the_session_ended() {
    let h = start().await;
    for persistent in [true, false] {
        let name = h.create("assistant", json!({"persistent": persistent})).await;
        let vm = h.vm_id(&name);
        h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopping".into();
        let r = h.call("assistant", "POST", &sb(&name, "/extend"), Some(json!({"ms": 1000}))).await;
        assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.json()["error"]["message"].as_str().unwrap(), format!("{name}'s session has ended"), "persistent {persistent}");
    }
}

#[tokio::test]
async fn stop_then_not_running_and_non_persistent_deleted() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h.stop("assistant", &name).await;
    assert_eq!(
        (r.json()["status"].as_str(), r.json()["expires_at"].clone()),
        (Some("stopped"), Value::Null)
    );
    let usage = json!({"active_cpu_ms": 1433, "cpu_wait_ms": null, "mem_peak_bytes": null, "duration_ms": 7498, "ingress_bytes": 12360, "egress_bytes": 7555});
    assert_eq!(
        r.json()["usage"],
        usage,
        "the stopped session's usage, from the runner's stop answer"
    );
    assert_eq!(
        h.sql::<i64>("SELECT cpu_ms FROM usage WHERE agent = 'assistant'"),
        1433
    );
    h.until("the delete after stop", |h| h.status_of(&name) == "deleted")
        .await;
    assert!(!h.fake.lock().unwrap().vms.contains_key(&h.vm_id(&name)));
    let r = h.call("assistant", "GET", &sb(&name, ""), None).await;
    assert_eq!(r.code(), "broker_not_found");

    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    for (m, p, b) in [
        (
            "POST",
            sb(&kept, "/commands"),
            Some(json!({"command": "ls"})),
        ),
        (
            "PUT",
            sb(&kept, "/profile"),
            Some(json!({"profile": "deny-all"})),
        ),
        ("POST", sb(&kept, "/extend"), Some(json!({"ms": 1000}))),
        ("GET", sb(&kept, "/files?path=x"), None),
        ("GET", sb(&kept, "/files?path=x"), None),
    ] {
        let r = h.call("assistant", m, &p, b).await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (409, "broker_not_running"),
            "{m} {p}"
        );
    }
    // Its commands can still be listed and read from the table.
    let r = h.call("assistant", "GET", &sb(&kept, "/commands"), None).await;
    assert_eq!((r.status, r.json()), (200, json!({"commands": []})));
    let r = h.call("assistant", "GET", &sb(&kept, "/commands/c-1"), None).await;
    assert_eq!(r.code(), "broker_not_found");
    let r = h.stop("assistant", &kept).await;
    assert_eq!(r.json()["status"], "stopped", "stopping twice is a no-op");
    let none = json!({"active_cpu_ms": null, "cpu_wait_ms": null, "mem_peak_bytes": null, "duration_ms": null, "ingress_bytes": null, "egress_bytes": null});
    assert_eq!(
        r.json()["usage"],
        none,
        "null fields when nothing was stopped"
    );
}

/// The peak memory a guest says is on the running object and in the stop's usage; more than the
/// guest has is not shown while it runs.
#[tokio::test]
async fn a_sandbox_tells_its_peak_memory() {
    let h = start().await;
    let name = h.create("assistant", json!({"mem_mib": 512})).await;
    let peak = |n: Option<u64>| h.fake.lock().unwrap().mem_peak_bytes = n;
    let read = || async { h.call("assistant", "GET", &sb(&name, ""), None).await.json() };
    assert!(read().await.get("mem_peak_bytes").is_none(), "an agent from before it");
    for said in [(512 << 20) + 1, u64::MAX] {
        peak(Some(said));
        assert!(read().await.get("mem_peak_bytes").is_none(), "{said}");
    }
    peak(Some(300 << 20));
    assert_eq!(read().await["mem_peak_bytes"], 300 << 20);
    let r = h.stop("assistant", &name).await;
    assert_eq!(r.json()["usage"]["mem_peak_bytes"], 300 << 20);
    assert!(r.json().get("mem_peak_bytes").is_none(), "a stopped one's is its usage's");
}

/// A session's wait for a core is in the stop's usage and in its audit row; a runner that does not
/// say (an older one, or a host without the figure) loses nothing by it: the CPU is charged and
/// nothing is called lost.
#[tokio::test]
async fn a_stop_tells_the_wait_for_a_core() {
    let h = start().await;
    for (said, want) in [(Some(12_345_678), json!(12_345)), (Some(0), json!(0)), (None, Value::Null)] {
        let before = h.sql::<i64>("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = 'assistant'");
        h.fake.lock().unwrap().cpu_wait_usec = said;
        let name = h.create("assistant", json!({})).await;
        let r = h.stop("assistant", &name).await;
        assert_eq!(r.json()["usage"].get("cpu_wait_ms"), Some(&want), "{said:?}");
        assert_eq!(r.json()["usage"]["active_cpu_ms"], 1433);
        assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage WHERE agent = 'assistant'"), before + 1433, "the CPU alone is charged");
        let row: String = h.sql(&format!("SELECT details FROM audit WHERE kind = 'session' AND sandbox = '{name}'"));
        let row: Value = serde_json::from_str(&row).unwrap();
        assert_eq!(row["usage"].get("cpu_wait_ms"), Some(&want), "{row}");
        assert!(row.get("usage_lost").is_none(), "{row}");
    }
}

#[tokio::test]
async fn a_stopped_persistent_sandbox_shows_its_kept_workspace() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"persistent": true, "profile": "github", "task": "repo-x", "snapshot_expiry_ms": 999_999_999_999u64})).await;
    assert_eq!(
        h.sql::<i64>("SELECT snapshot_expiry_ms FROM sandboxes"),
        604_800_000,
        "clamped to 7 days"
    );
    let r = h.stop("chatbot-a", &name).await;
    let o = r.json();
    assert_eq!(
        (
            o["status"].as_str(),
            o["task"].as_str(),
            o["profile"].as_str()
        ),
        (Some("stopped"), Some("repo-x"), Some("github"))
    );
    let mut with_usage = KEYS.to_vec();
    with_usage.push("usage");
    with_usage.sort();
    assert_eq!(keys(&o), with_usage, "the sandbox object, plus the stopped session's usage");
    assert_eq!(keys(&o["snapshot"]), ["expires_at", "size_bytes"]);
    assert_eq!(o["snapshot"]["size_bytes"], 183500800, "the runner's disk_used_bytes");
    assert_eq!(o["disk_used_bytes"], 183500800);
    let expires = h.sql::<i64>("SELECT snapshot_expires FROM sandboxes");
    assert!(expires - hostsided::now_ms() > 604_700_000, "the stop's time plus the expiry");
    assert_eq!(h.status_of(&name), "stopped", "persistent: kept");
    let vm = h.vm_id(&name);
    assert_eq!(h.fake.lock().unwrap().vms[&vm].state, "stopped", "its workspace stays on the runner");
    // The guest's disk is grown at a resume with `disk_mb`; its memory is the create's (512 MiB,
    // the default since 2026-12-06).
    let r = h
        .call(
            "chatbot-a",
            "POST",
            &sb(&name, "/resume"),
            Some(json!({"disk_mb": 4096})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let disk = h.reqs_to("POST", "/disk")[0].json();
    assert_eq!(disk, json!({"new_mib": 4096}));
    let start = h.reqs_to("POST", "/start")[0].json();
    assert_eq!((start["vcpus"].as_i64(), start["mem_mib"].as_i64(), start["names"].clone()), (Some(1), Some(512), json!(["github.com"])));
    assert_eq!(r.json()["disk_mb"], 4096);
    assert_eq!(r.json()["disk_used_bytes"], 183500800);
    // Grow only; over the cap is a quota.
    h.stop("chatbot-a", &name).await;
    let r = h
        .call(
            "chatbot-a",
            "POST",
            &sb(&name, "/resume"),
            Some(json!({"disk_mb": 1024})),
        )
        .await;
    assert_eq!(r.code(), "broker_bad_request");
    let r = h
        .call(
            "chatbot-a",
            "POST",
            &sb(&name, "/resume"),
            Some(json!({"disk_mb": 99999})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["cap"].as_str()), (403, "broker_quota", Some("disk")));
    assert!(h.reqs_to("POST", "/disk").len() == 1);
}

#[tokio::test]
async fn resume_applies_the_profile_with_the_new_session() {
    let h = start().await;
    let name = h
        .create(
            "chatbot-a",
            json!({"profile": "github", "persistent": true}),
        )
        .await;
    let old = h.sid(&name);
    h.stop("chatbot-a", &name).await;
    let r = h
        .call("chatbot-a", "POST", &sb(&name, "/resume"), None)
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        (r.json()["status"].as_str(), r.json()["snapshot"].clone()),
        (Some("running"), Value::Null)
    );
    assert_eq!(keys(&r.json()), RUNNING_KEYS);
    let new = h.sid(&name);
    assert_ne!(new, old);
    assert_eq!(h.on_runner(&name).1, vec!["github.com".to_string()]);
    assert_eq!(h.reqs_to("POST", "/start").len(), 1, "booted once, with the names");

    let plain = h.create("chatbot-b", json!({})).await;
    let r = h
        .call("chatbot-b", "POST", &sb(&plain, "/stop"), None)
        .await;
    assert_eq!(r.status, 200);
    let r = h
        .call("chatbot-b", "POST", &sb(&plain, "/resume"), None)
        .await;
    assert!(
        r.code() == "broker_refused" || r.code() == "broker_not_found",
        "{}",
        r.code()
    );
}

#[tokio::test]
async fn extend_is_clamped_and_moves_expiry() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let before = h
        .call("chatbot-a", "GET", &sb(&name, ""), None)
        .await
        .json()["expires_at"]
        .clone();
    let was = h.sql::<i64>("SELECT expires_ms FROM sandboxes");
    let r = h
        .call(
            "chatbot-a",
            "POST",
            &sb(&name, "/extend"),
            Some(json!({"ms": 999_999})),
        )
        .await;
    assert_eq!(r.status, 200);
    let sent = h.reqs_to("POST", "/deadline")[0].json()["deadline_ms"].as_i64().unwrap();
    assert_eq!(sent - was, 60_000, "clamped to extend_max_ms");
    assert_eq!(h.sql::<i64>("SELECT expires_ms FROM sandboxes"), sent, "the runner's deadline is the table's");
    assert_ne!(r.json()["expires_at"], before);
    let r = h
        .call(
            "chatbot-a",
            "POST",
            &sb(&name, "/extend"),
            Some(json!({"ms": 0})),
        )
        .await;
    assert_eq!(r.code(), "broker_bad_request");
}

/// HS-169: a resume's `timeout_ms` is judged as a create's, becomes the sandbox's stored
/// `timeout_ms` (so a later resume with none keeps it), is shown on the object, and is refused
/// for a sandbox that is already running. A resume with none is as it was.
#[tokio::test]
async fn a_resume_takes_a_session_length_that_is_then_the_sandboxs_own() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000, "persistent": true})).await;
    let left = |h: &H| {
        let d = h.reqs_to("POST", "/start").pop().unwrap().json()["deadline_ms"].as_i64().unwrap();
        d - hostsided::now_ms()
    };
    let near = |got: i64, want: i64| got <= want && got > want - 20_000;
    // None named: the create's, as ever.
    h.stop("chatbot-a", &name).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["timeout_ms"], 60_000);
    assert!(near(left(&h), 60_000), "{}", left(&h));
    // Named: this session has it, the object shows it, and it is stored.
    h.stop("chatbot-a", &name).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({"timeout_ms": 120_000}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["timeout_ms"], 120_000);
    assert!(near(left(&h), 120_000), "{}", left(&h));
    assert_eq!(h.sql::<i64>(&format!("SELECT timeout_ms FROM sandboxes WHERE name = '{name}'")), 120_000);
    // A later resume that names none keeps it.
    h.stop("chatbot-a", &name).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["timeout_ms"], 120_000);
    assert!(near(left(&h), 120_000), "{}", left(&h));
    // Already running: refused, nothing stored.
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({"timeout_ms": 30_000}))).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.sql::<i64>(&format!("SELECT timeout_ms FROM sandboxes WHERE name = '{name}'")), 120_000);
    // As a create's: clamped to the client's timeout_max_ms (600000), a bad type refused.
    h.stop("chatbot-a", &name).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({"timeout_ms": 99_999_999}))).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["timeout_ms"], 600_000);
    h.stop("chatbot-a", &name).await;
    let starts = h.reqs_to("POST", "/start").len();
    for bad in [json!("soon"), json!(0), json!(-5), json!(1.5)] {
        let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({"timeout_ms": bad}))).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{bad}");
    }
    assert_eq!(h.reqs_to("POST", "/start").len(), starts, "refused before the runner");
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(h.sql::<i64>(&format!("SELECT timeout_ms FROM sandboxes WHERE name = '{name}'")), 600_000);
}

/// HS-275: a resume's `task` is judged as a create's and becomes the sandbox's label, of a stopped
/// sandbox and of a running one; one that names none, is refused or fails leaves the old label.
#[tokio::test]
async fn a_resume_takes_a_task_that_is_then_the_sandboxs_own() {
    let h = start().await;
    let c = "chatbot-a";
    let name = h.create(c, json!({"persistent": true, "task": "one"})).await;
    let path = sb(&name, "/resume");
    let label = |h: &H| h.sql::<Option<String>>(&format!("SELECT task FROM sandboxes WHERE name = '{name}'"));
    let last_audit = |h: &H| -> Value {
        serde_json::from_str(&h.sql::<String>("SELECT details FROM audit WHERE kind = 'resume' ORDER BY rowid DESC LIMIT 1")).unwrap()
    };
    // None named: as it was, and the audit row says nothing of one.
    h.stop(c, &name).await;
    let r = h.call(c, "POST", &path, Some(json!({}))).await;
    assert_eq!((r.status, &r.json()["task"]), (200, &json!("one")));
    assert_eq!(last_audit(&h).get("task"), None);
    // Named, from stopped.
    h.stop(c, &name).await;
    let r = h.call(c, "POST", &path, Some(json!({"task": "two"}))).await;
    assert_eq!((r.status, &r.json()["task"]), (200, &json!("two")));
    assert_eq!((label(&h).as_deref(), &last_audit(&h)["task"]), (Some("two"), &json!("two")));
    // Named, already running: set there too, and nothing boots.
    let starts = h.reqs_to("POST", "/start").len();
    let r = h.call(c, "POST", &path, Some(json!({"task": "three"}))).await;
    assert_eq!((r.status, &r.json()["task"]), (200, &json!("three")));
    assert_eq!(h.reqs_to("POST", "/start").len(), starts);
    h.stop(c, &name).await;
    // Refused with the create's own code and words, before the runner.
    for bad in [json!(""), json!("Not OK"), json!("import (unfinished)"), json!("x".repeat(65)), json!(5), Value::Null] {
        let made = h.call(c, "POST", "/v1/sandboxes", Some(json!({"task": bad}))).await;
        let r = h.call(c, "POST", &path, Some(json!({"task": bad}))).await;
        assert!(r.status == 400 || r.status == 403, "{bad}: {}", r.status);
        assert_eq!((r.status, &r.json()["error"]), (made.status, &made.json()["error"]), "{bad}");
    }
    assert_eq!((h.reqs_to("POST", "/start").len(), label(&h).as_deref()), (starts, Some("three")));
    // A boot the runner fails, and a row the database does not take: the old label stays.
    h.fake.lock().unwrap().fail_on = Some(("/start".into(), 500, json!({"error": {"code": "internal", "message": "x"}})));
    assert_eq!(h.call(c, "POST", &path, Some(json!({"task": "four"}))).await.status, 502);
    assert_eq!(label(&h).as_deref(), Some("three"));
    h.sql_exec("CREATE TRIGGER no_row BEFORE UPDATE OF task ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    assert_eq!(h.call(c, "POST", &path, Some(json!({"task": "four"}))).await.status, 500);
    h.sql_exec("DROP TRIGGER no_row", []);
    assert_eq!((h.status_of(&name).as_str(), label(&h).as_deref()), ("stopped", Some("three")));
}

#[tokio::test]
async fn extends_never_take_a_session_past_its_maximum_lifetime() {
    // The bot here: timeout_max_ms 600000, extend_max_ms 60000.
    let h = start().await;
    let name = h
        .create(
            "chatbot-a",
            json!({"timeout_ms": 60_000, "persistent": true}),
        )
        .await;
    async fn extend(h: &H, name: &str, ms: u64) -> Resp {
        let client = name.rsplit_once('-').unwrap().0;
        let path = sb(name, "/extend");
        h.call(client, "POST", &path, Some(json!({"ms": ms}))).await
    }
    // 60 s at create and nine extends of 60 s: the 10 minutes allowed.
    for _ in 0..9 {
        assert_eq!(extend(&h, &name, 60_000).await.status, 200);
    }
    let r = extend(&h, &name, 60_000).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"));
    assert_eq!(r.json()["error"]["cap"], "lifetime");
    let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(
        msg.contains("maximum lifetime") && msg.contains("resume"),
        "{msg}"
    );
    assert_eq!(
        h.reqs_to("POST", "/deadline").len(),
        9,
        "refused before the runner"
    );

    // An extend is clamped to the room left.
    let other = h.create("chatbot-b", json!({"timeout_ms": 590_000})).await;
    assert_eq!(extend(&h, &other, 60_000).await.status, 200);
    assert_eq!(
        h.reqs_to("POST", "/deadline").pop().unwrap().json()["deadline_ms"].as_i64().unwrap()
            - h.sql::<i64>(&format!("SELECT started_ms FROM sandboxes WHERE name = '{other}'")),
        600_000,
        "to the session's maximum"
    );
    assert_eq!(extend(&h, &other, 1).await.code(), "broker_quota");

    // A resume starts a new session, and with it a new lifetime.
    h.stop("chatbot-a", &name).await;
    let r = h
        .call("chatbot-a", "POST", &sb(&name, "/resume"), None)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(extend(&h, &name, 60_000).await.status, 200);

    // A session from before the broker recorded its start is read first: one
    // GET of its guest more than an extend makes (its answer reads one).
    let vm = h.vm_id(&name);
    let gets = |h: &H| h.reqs_with(&format!("GET /v1/vms/{vm}? ")).len();
    let before = gets(&h);
    assert_eq!(extend(&h, &name, 60_000).await.status, 200);
    let each = gets(&h) - before;
    h.db()
        .execute("UPDATE sandboxes SET started_ms = NULL", [])
        .unwrap();
    let before = gets(&h);
    assert_eq!(extend(&h, &name, 60_000).await.status, 200);
    assert_eq!(gets(&h), before + each + 1);
    assert!(h
        .sql::<Option<i64>>(&format!(
            "SELECT started_ms FROM sandboxes WHERE name = '{name}'"
        ))
        .is_some());
}

/// A sandbox from before the broker kept its start and expiry: an extend builds its deadline
/// from the guest's own expiry, read first, not from the missing one (which was 0).
#[tokio::test]
async fn an_extend_of_a_row_with_no_start_or_expiry_counts_from_the_guests_expiry() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"timeout_ms": 60_000})).await;
    let vm = h.vm_id(&name);
    let guest = h.fake.lock().unwrap().vms[&vm].deadline_ms.expect("a running guest has a deadline");
    h.db()
        .execute("UPDATE sandboxes SET started_ms = NULL, expires_ms = NULL", [])
        .unwrap();
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 30_000}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let sent = h.reqs_to("POST", "/deadline").pop().unwrap().json()["deadline_ms"].as_i64().unwrap();
    assert_eq!(sent, guest + 30_000);
    assert_eq!(h.sql::<i64>(&format!("SELECT expires_ms FROM sandboxes WHERE name = '{name}'")), guest + 30_000);
}

#[tokio::test]
async fn a_widen_finishes_after_the_client_hangs_up() {
    let h = start_with(|s| s.replace("idle_secs = 600", "idle_secs = 99999")).await;
    let name = h.create("chatbot-a", json!({})).await;
    // The runner changes at once but answers 500 ms later; the client hangs
    // up as soon as the change has reached it.
    h.fake.lock().unwrap().delay = vec![("/names".into(), 500)];
    h.hang_up(
        "chatbot-a",
        "PUT",
        &sb(&name, "/profile"),
        Some(json!({"profile": "github"})),
        |h| !h.reqs_to("PUT", "/names").is_empty(),
    )
    .await;
    assert_eq!(h.on_runner(&name).1, vec!["github.com".to_string()], "the runner has already changed");
    h.until("the table to catch up", |h| {
        h.sql::<String>("SELECT profile FROM sandboxes") == "github"
    })
    .await;
    assert!(
        h.sql::<Option<i64>>("SELECT net_since FROM sandboxes")
            .is_some(),
        "the network clock runs"
    );
    h.sweep(15 * 60 + 30).await; // past the limit, not on it: the sweep's clock is read a moment after the stamps
    let ns = h.notices("chatbot-a").await;
    assert_eq!(
        (ns.len(), ns[0]["action"].as_str()),
        (1, Some("cut_network"))
    );
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new());
}

#[tokio::test]
async fn a_create_whose_client_hung_up_is_deleted() {
    let h = start().await;
    // The runner makes the guest at once but answers 500 ms later; the
    // client hangs up in between, so it never hears the name.
    h.fake.lock().unwrap().delay = vec![("POST /v1/vms".into(), 500)];
    h.hang_up(
        "chatbot-a",
        "POST",
        "/v1/sandboxes",
        Some(json!({"persistent": true})),
        |h| !h.reqs_to("POST", "/v1/vms").is_empty(),
    )
    .await;
    let vm = format!("v-{}-1", h.tag());
    assert!(
        h.fake.lock().unwrap().vms.contains_key(&vm),
        "the runner has already made it"
    );
    h.until("the create to be undone", |h| {
        h.status_of("chatbot-a-1") == "deleted"
    })
    .await;
    assert!(
        !h.fake.lock().unwrap().vms.contains_key(&vm),
        "gone from the runner, its usage ledgered first"
    );
    assert_eq!(h.reqs_to("POST", "/stop").len(), 1);
    // The audit row says the create was undone (SPEC: `undone` when its client hung up and the
    // broker deleted it).
    let d: Value = serde_json::from_str(
        &h.sql::<String>("SELECT details FROM audit WHERE kind = 'create' AND sandbox = 'chatbot-a-1'"),
    )
    .unwrap();
    assert_eq!(d["undone"], json!(true), "{d}");
    let undone = "hostside_creates_undone_total{client=\"chatbot-a\"} 1";
    let m = h.metrics().await;
    assert!(m.contains(undone));
    assert!(m.contains("hostside_guest_ends_total{reason=\"create_undone\"} 1"), "{m}");
    assert_eq!(
        h.sql::<i64>("SELECT COUNT(*) FROM events WHERE op = 'create_undone'"),
        1
    );
    // It holds no slot, and a client that waits gets its sandbox as before.
    h.fake.lock().unwrap().delay.clear();
    let r = h.call("chatbot-a", "GET", "/v1/sandboxes", None).await;
    assert_eq!(r.json()["sandboxes"], json!([]));
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(
        h.sql::<i64>("SELECT COUNT(*) FROM events WHERE op = 'create_undone'"),
        1
    );
}

/// A client that hangs up during the create's pong round-trip (HS-230): the flag is read again
/// after the pong, so the sandbox is deleted as one hung up on earlier, not left running and
/// budget-counted until the idle sweep. The agent holds the pong, and the client hangs up once
/// the ping has reached it — after the broker's first read of the flag, so only the second read
/// can see this hang-up.
#[tokio::test]
async fn a_create_whose_client_hangs_up_during_the_pong_is_deleted_too() {
    let h = start().await;
    h.fake.lock().unwrap().pong_ms = 1500;
    h.hang_up(
        "chatbot-a",
        "POST",
        "/v1/sandboxes",
        Some(json!({"persistent": true})),
        |h| !h.frames_to("ping").is_empty(),
    )
    .await;
    let vm = format!("v-{}-1", h.tag());
    assert!(
        h.fake.lock().unwrap().vms.contains_key(&vm),
        "the runner has already made it"
    );
    h.until("the create to be undone", |h| {
        h.status_of("chatbot-a-1") == "deleted"
    })
    .await;
    assert!(
        !h.fake.lock().unwrap().vms.contains_key(&vm),
        "gone from the runner, its usage ledgered first"
    );
    assert_eq!(h.reqs_to("POST", "/stop").len(), 1);
    // The audit row says the create was undone, though the hang-up landed after the row's
    // details were built (SPEC: `undone` when its client hung up and the broker deleted it).
    let d: Value = serde_json::from_str(
        &h.sql::<String>("SELECT details FROM audit WHERE kind = 'create' AND sandbox = 'chatbot-a-1'"),
    )
    .unwrap();
    assert_eq!(d["undone"], json!(true), "{d}");
    let m = h.metrics().await;
    assert!(m.contains("hostside_creates_undone_total{client=\"chatbot-a\"} 1"), "{m}");
    assert!(m.contains("hostside_guest_ends_total{reason=\"create_undone\"} 1"), "{m}");
    assert_eq!(
        h.sql::<i64>("SELECT COUNT(*) FROM events WHERE op = 'create_undone'"),
        1
    );
    // A client that stays connected still gets its sandbox as before.
    h.fake.lock().unwrap().pong_ms = 0;
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    assert_eq!(h.status_of(&name), "running");
}

#[tokio::test]
async fn profile_changes_on_one_sandbox_take_turns() {
    let h = std::sync::Arc::new(start().await);
    let name = h.create("chatbot-a", json!({})).await;
    // The github change is slow to answer; the second change starts meanwhile.
    h.fake.lock().unwrap().delay = vec![("github.com".into(), 500)];
    let (h2, n2) = (h.clone(), name.clone());
    let slow = tokio::spawn(async move {
        let p = sb(&n2, "/profile");
        h2.call("chatbot-a", "PUT", &p, Some(json!({"profile": "github"})))
            .await
    });
    h.until("the slow change to reach the runner", |h| {
        !h.reqs_to("PUT", "/names").is_empty()
    })
    .await;
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&name, "/profile"),
            Some(json!({"profile": "deps-rust"})),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(slow.await.unwrap().status, 200);
    assert_eq!(
        h.on_runner(&name).1,
        vec!["index.crates.io".to_string(), "static.crates.io".to_string()]
    );
    assert_eq!(
        h.sql::<String>("SELECT profile FROM sandboxes"),
        "deps-rust",
        "the table says what the runner has"
    );
}

#[tokio::test]
async fn a_resume_finishes_after_the_client_hangs_up() {
    let h = start().await;
    let name = h
        .create(
            "chatbot-a",
            json!({"persistent": true, "profile": "github"}),
        )
        .await;
    h.stop("chatbot-a", &name).await;
    h.fake.lock().unwrap().delay = vec![("/start".into(), 500)];
    h.hang_up("chatbot-a", "POST", &sb(&name, "/resume"), None, |h| {
        !h.reqs_to("POST", "/start").is_empty()
    })
    .await;
    assert_eq!(
        h.on_runner(&name).0,
        "running",
        "the runner has already booted it"
    );
    h.until("the table to catch up", |h| h.status_of(&name) == "running")
        .await;
    let (state, _names, _) = h.on_runner(&name);
    assert_eq!(state, "running");
    let r = h.stop("chatbot-a", &name).await;
    assert_eq!(r.json()["usage"]["active_cpu_ms"], 1433, "ledgered");
    // No resume slot was left behind: the bot group's two places are free.
    h.create("chatbot-a", json!({})).await;
    h.create("chatbot-b", json!({})).await;
}

#[tokio::test]
async fn caps_are_checked_at_create_resume_and_cmd() {
    let h = start_with(|s| s.replace("cpu_ms_day = 1800000", "cpu_ms_day = 1000")).await;
    let kept = h.create("chatbot-a", json!({"persistent": true})).await;
    let running = h.create("chatbot-b", json!({})).await;
    h.stop("chatbot-a", &kept).await;
    for (client, m, p, b) in [
        (
            "chatbot-b",
            "POST",
            "/v1/sandboxes".to_string(),
            Some(json!({})),
        ),
        ("chatbot-a", "POST", sb(&kept, "/resume"), None),
        (
            "chatbot-b",
            "POST",
            sb(&running, "/commands"),
            Some(json!({"command": "ls"})),
        ),
    ] {
        let r = h.call(client, m, &p, b).await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (403, "broker_quota"),
            "{m} {p}"
        );
        assert_eq!((r.json()["error"]["cap"].as_str(), r.json()["error"]["scope"].as_str()), (Some("cpu_day"), Some("group")));
    }
    h.sweep(0).await;
    assert!(h.notices("chatbot-b").await.is_empty(), "no mid-run stop");
    assert_eq!(h.status_of(&running), "running");
    h.create("assistant", json!({})).await;

    // The host's room is the runner's: its limit is `capacity`.
    let h = start().await;
    h.fake.lock().unwrap().limits.slots = 1;
    h.create("assistant", json!({})).await;
    let r = h
        .call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({})))
        .await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["cap"].as_str()), (403, "broker_quota", Some("capacity")));

    // A create asking for more vCPUs than the runner's limits.vcpus_max is the runner's `too_big`: a bad request naming the maximum (HS-129).
    let h = start().await;
    h.fake.lock().unwrap().limits.vcpus_max = 1;
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"vcpus": 2})))
        .await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["cap"].as_str()), (400, "broker_bad_request", None));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("vcpus_max"));

    // The client's workspaces: running or kept, `workspaces_max` (2 here,
    // under the assistant's running cap of 3): a kept one counts as a running one does.
    let h = start_with(|s| s.replace("max_persistent = 2\n", "max_persistent = 2\nworkspaces_max = 2\n")).await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    h.create("assistant", json!({})).await;
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({})))
        .await;
    assert_eq!((r.code().as_str(), r.json()["error"]["cap"].as_str(), r.json()["error"]["scope"].as_str()), ("broker_quota", Some("workspaces"), Some("client")));
    // A deleted one frees its place.
    assert_eq!(h.call("assistant", "DELETE", &sb(&kept, ""), None).await.status, 204);
    h.create("assistant", json!({})).await;
}

#[tokio::test]
async fn persistence_allowance() {
    let h = start().await;
    for _ in 0..2 {
        h.create("assistant", json!({"persistent": true})).await;
    }
    let r = h
        .call(
            "assistant",
            "POST",
            "/v1/sandboxes",
            Some(json!({"persistent": true})),
        )
        .await;
    assert_eq!(r.code(), "broker_quota", "assistant's max_persistent is 2 here");
    assert_eq!((r.json()["error"]["cap"].as_str(), r.json()["error"]["scope"].as_str()), (Some("persistent"), Some("client")));
    let r = h
        .call(
            "assistant",
            "POST",
            "/v1/sandboxes",
            Some(json!({"persistent": true, "env": {"A": "b"}})),
        )
        .await;
    assert_eq!(r.code(), "broker_refused");
}

#[tokio::test]
async fn delete_stops_first() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    h.stop("chatbot-a", &name).await;
    h.call("chatbot-a", "POST", &sb(&name, "/resume"), None)
        .await;
    let vm = h.vm_id(&name);
    let mark = h.reqs().len();
    let r = h.call("chatbot-a", "DELETE", &sb(&name, ""), None).await;
    assert_eq!((r.status, r.body.len()), (204, 0));
    let calls: Vec<String> = h
        .reqs()
        .iter()
        .skip(mark)
        .map(|r| format!("{} {}", r.method, r.path))
        .collect();
    assert_eq!(
        calls,
        vec![
            format!("POST /v1/vms/{vm}/stop"),
            format!("DELETE /v1/vms/{vm}"),
        ],
        "stopped and ledgered, then deleted"
    );
    assert_eq!(
        h.sql::<i64>("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = 'chatbot-a'"),
        2 * 1433
    );
    assert_eq!(h.status_of(&name), "deleted");
    let r = h.call("chatbot-a", "GET", &sb(&name, ""), None).await;
    assert_eq!(r.code(), "broker_not_found");
}

#[tokio::test]
async fn create_from_another_sandbox_is_owned_and_no_wider() {
    let h = start().await;
    let src = h
        .create(
            "chatbot-a",
            json!({"profile": "github", "persistent": true, "disk_mb": 4096}),
        )
        .await;
    // A running source has a workspace in use: stopped first.
    let from = |p: &str, n: &str| json!({"profile": p, "source": {"from": n}});
    let r = h
        .call(
            "chatbot-a",
            "POST",
            "/v1/sandboxes",
            Some(from("deps-rust", &src)),
        )
        .await;
    assert_eq!(r.code(), "broker_refused");
    h.stop("chatbot-a", &src).await;
    let src_vm = h.vm_id(&src);
    let r = h
        .call(
            "chatbot-b",
            "POST",
            "/v1/sandboxes",
            Some(from("github", &src)),
        )
        .await;
    assert_eq!(r.code(), "broker_not_owner", "another client's sandbox");
    let r = h
        .call(
            "chatbot-a",
            "POST",
            "/v1/sandboxes",
            Some(from("github", "sw-chatbot-a-99")),
        )
        .await;
    assert_eq!(r.code(), "broker_not_owner", "no such sandbox");
    let copy = h.create("chatbot-a", from("deps-rust", &src)).await;
    let sent = h.reqs_to("POST", "/v1/vms").pop().unwrap().json();
    assert_eq!(sent["disk"], json!({"copy_of": src_vm}), "a copy of its workspace");
    let r = h.call("chatbot-a", "GET", &sb(&copy, ""), None).await;
    assert_eq!(r.json()["disk_mb"], 4096, "the source's size, not the default");

    let csrc = h
        .create("assistant", json!({"profile": "deps-npm", "persistent": true}))
        .await;
    h.stop("assistant", &csrc).await;
    let r = h
        .call(
            "assistant",
            "POST",
            "/v1/sandboxes",
            Some(from("deps-e2e", &csrc)),
        )
        .await;
    assert_eq!(
        r.code(),
        "broker_widen",
        "tighten-only: no wider than the source"
    );
    h.create("assistant", from("deny-all", &csrc)).await;
}

#[tokio::test]
async fn a_git_source_is_cloned_in_the_guest() {
    let h = start().await;
    let git = |p: &str, url: &str| json!({"profile": p, "source": {"git": {"url": url}}});
    for (client, body) in [
        ("assistant", git("deny-all", "https://github.com/o/r")),
        ("assistant", git("deps-npm", "https://example.net/o/r")),
        ("chatbot-a", git("github", "https://gist.github.com/o/r")),
        ("chatbot-a", git("github", "https://github.com:8443/o/r")),
    ] {
        let r = h
            .call(client, "POST", "/v1/sandboxes", Some(body.clone()))
            .await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (403, "broker_refused"),
            "{body}"
        );
    }
    assert!(h.reqs_to("POST", "/v1/vms").is_empty());
    h.create("chatbot-a", git("github", "https://GitHub.com/o/r"))
        .await;
    h.create("assistant", git("open", "https://example.net/o/r"))
        .await;
    let execs = h.frames_to("exec");
    let clone = |i: usize| execs.iter().filter(|f| f.body["argv"][0] == "git").collect::<Vec<_>>()[i].body.clone();
    assert_eq!(
        clone(0),
        json!({"argv": ["git", "clone", "--depth", "1", "--no-recurse-submodules", "--", "https://GitHub.com/o/r", "/work/sandbox"],
               "env": {}, "cwd": "/work", "uid": 1000})
    );
    // A clone that fails: git's own words back to the caller, the sandbox
    // stopped and deleted.
    h.fake.lock().unwrap().programs.insert(
        "git".into(),
        Program::Instant { stderr: vec![b"fatal: repository not found\n".to_vec()], stdout: vec![], exit: 128 },
    );
    let r = h
        .call(
            "chatbot-a",
            "POST",
            "/v1/sandboxes",
            Some(git("github", "https://github.com/o/missing")),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (422, "broker_clone_failed"));
    assert_eq!(
        (r.json()["error"]["exit_code"].as_i64(), r.json()["error"]["stderr_tail"].as_str()),
        (Some(128), Some("fatal: repository not found\n"))
    );
    // The other client does not advance this counter.
    assert_eq!(h.status_of("chatbot-a-2"), "deleted");
    assert!(h.reqs_to("POST", "/stop").len() == 1, "ledgered before the delete");
    let m = h.metrics().await;
    assert!(m.contains("hostside_guest_ends_total{reason=\"create_failed\"} 1"), "{m}");
}

/// A clone ended by a signal (a plain exec, as the create's own are) has the exit code every
/// command's end has: 128 + the signal's number, never null.
#[tokio::test]
async fn a_clone_ended_by_a_signal_has_the_signals_exit_code() {
    let h = start().await;
    h.fake.lock().unwrap().programs.insert("git".into(), Program::Signalled { stderr: b"Killed\n".to_vec(), signal: "SIGKILL" });
    let body = json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/big"}}});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!((r.status, r.code().as_str()), (422, "broker_clone_failed"), "{}", r.json());
    assert_eq!(
        (r.json()["error"]["exit_code"].as_i64(), r.json()["error"]["stderr_tail"].as_str()),
        (Some(137), Some("Killed\n"))
    );
}

/// The git execs the broker sent one guest, in order.
fn git_execs(h: &H, name: &str) -> Vec<Value> {
    let vm = h.vm_id(name);
    h.frames_to("exec").into_iter().filter(|f| f.vm == vm && f.body["argv"][0] == "git").map(|f| f.body).collect()
}

const SHA1: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// HS-125: a `revision` that is a full commit id (40 hex digits, 64 in a sha256 repository) is
/// never given to `clone --branch`, which takes none. The guest makes the repository in four
/// steps, each the clone's own exec (the sandbox user, in `/work`, no env of the client's):
/// `init` (`--object-format=sha256` for 64 digits), the remote `origin` as a clone sets it,
/// one fetch of that commit at the depth, and `switch --detach` to it, with nothing of the
/// client's where git reads an option. (`tests/git_commit.rs` runs them with a real git.)
#[tokio::test]
async fn a_commit_id_is_fetched_and_checked_out_in_the_guest() {
    let h = start().await;
    for (n, (id, depth, init)) in [(SHA1, "3", vec!["init"]), (SHA256, "1", vec!["init", "--object-format", "sha256"])].into_iter().enumerate() {
        let body = json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r", "revision": id, "depth": depth.parse::<u64>().unwrap()}}});
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!(r.status, 201, "{}", r.json());
        let name = format!("chatbot-a-{}", n + 1);
        assert_eq!((r.json()["name"].as_str(), h.status_of(&name).as_str()), (Some(name.as_str()), "running"));
        assert!(r.headers.get("server-timing").is_some_and(|v| v.to_str().unwrap().contains("clone;dur=")), "{:?}", r.headers.get("server-timing"));
        let exec = |step: &[&str]| json!({"argv": step, "env": {}, "cwd": "/work", "uid": 1000});
        let mut first = vec!["git", "-C", "/work/sandbox"];
        first.extend(init);
        assert_eq!(
            git_execs(&h, &name),
            vec![
                exec(&first),
                exec(&["git", "-C", "/work/sandbox", "remote", "add", "--", "origin", "https://github.com/o/r"]),
                exec(&["git", "-C", "/work/sandbox", "fetch", "--depth", depth, "--no-recurse-submodules", "--", "origin", id]),
                exec(&["git", "-C", "/work/sandbox", "switch", "--detach", "--", id]),
            ],
            "{id}"
        );
        if n == 0 {
            // The client's running cap is two: room for the third create.
            h.stop("chatbot-a", &name).await;
        }
    }
    // A name is cloned as before: one step, `--branch` and all.
    h.create("chatbot-a", json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r", "revision": "v1.0"}}})).await;
    assert_eq!(git_execs(&h, "chatbot-a-3")[0]["argv"], json!(["git", "clone", "--depth", "1", "--no-recurse-submodules", "--branch", "v1.0", "--", "https://github.com/o/r", "/work/sandbox"]));
}

/// HS-125: a commit the server does not give (it has no such commit, or will not fetch by id)
/// is `broker_clone_failed` with git's own words, as a clone's failure: the steps before it
/// ran, the one after never does, and the sandbox is stopped, deleted and ledgered, keeping
/// nothing. A step that runs out of `clone_secs` (one budget for the four) is the same answer
/// with no exit code.
#[tokio::test]
async fn a_commit_id_that_is_not_fetched_is_a_clone_failed_with_nothing_left() {
    let h = start_with(|c| c.replacen("[limits]\n", "[limits]\nclone_secs = 1\n", 1)).await;
    let not_ours = || {
        Program::Instant {
            stderr: vec![b"fatal: remote error: upload-pack: not our ref 0123456789abcdef0123456789abcdef01234567\n".to_vec()],
            stdout: vec![],
            exit: 128,
        }
    };
    h.fake.lock().unwrap().programs.insert("git -C /work/sandbox fetch".into(), not_ours());
    for (n, program) in ["not ours", "out of time"].into_iter().enumerate() {
        if program == "out of time" {
            // The fetch never ends: the one budget of the four steps runs out on it.
            let mut f = h.fake.lock().unwrap();
            f.programs.insert("git -C /work/sandbox fetch".into(), Program::Held { stdout: vec![], exit: 0 });
        }
        let body = json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r", "revision": SHA1, "depth": 2}}});
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!((r.status, r.code().as_str()), (422, "broker_clone_failed"), "{program}: {}", r.json());
        assert_eq!(r.json()["error"]["message"], "git clone failed in the sandbox");
        let e = &r.json()["error"];
        if program == "not ours" {
            assert_eq!((e["exit_code"].as_i64(), e["stderr_tail"].as_str()), (Some(128), Some("fatal: remote error: upload-pack: not our ref 0123456789abcdef0123456789abcdef01234567\n")));
        } else {
            assert_eq!((e["exit_code"].as_i64(), e["stderr_tail"].as_str()), (None, Some("")), "a step out of time");
        }
        let name = format!("chatbot-a-{}", n + 1);
        let steps = git_execs(&h, &name);
        assert_eq!(steps.len(), 3, "{program}: init, the remote and the fetch; no switch");
        assert_eq!(steps[2]["argv"], json!(["git", "-C", "/work/sandbox", "fetch", "--depth", "2", "--no-recurse-submodules", "--", "origin", SHA1]));
        // Stopped (ledgered) and deleted, as a failed clone is: its console kept nothing.
        assert_eq!(h.status_of(&name), "deleted");
        assert_eq!(h.reqs_to("POST", "/stop").len(), n + 1, "ledgered before the delete");
        assert!(h.fake.lock().unwrap().kept.is_empty(), "no console of it is kept");
    }
    let m = h.metrics().await;
    assert!(m.contains("hostside_guest_ends_total{reason=\"create_failed\"} 2"), "{m}");
}

/// HS-125: an abbreviated commit id cannot be told from a branch or a tag's name by its shape
/// (`20261214` is a tag's name as much as a commit's), so it is cloned as a name. A name that
/// is there is cloned; one that is not is git's own refusal, and the message then says a commit
/// is taken by its full id. Any other missing name keeps the message it had.
#[tokio::test]
async fn an_abbreviated_commit_id_is_cloned_as_a_name_and_the_refusal_names_the_way_out() {
    let h = start().await;
    h.create("chatbot-a", json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r", "revision": "20261214"}}})).await;
    assert_eq!(git_execs(&h, "chatbot-a-1")[0]["argv"][6], "20261214", "a name that is there: cloned");
    h.fake.lock().unwrap().programs.insert(
        "git clone".into(),
        Program::Instant {
            stderr: vec![b"fatal: Remote branch 55b4163 not found in upstream origin\n".to_vec()],
            stdout: vec![],
            exit: 128,
        },
    );
    for (i, (rev, message)) in [
        ("55b4163", "git clone failed in the sandbox; source.git.revision looks like an abbreviated commit id, which git cannot fetch: give the commit's full id (40 hex digits, or 64 in a sha256 repository), or a branch or a tag by its name"),
        ("20261214", "git clone failed in the sandbox; source.git.revision looks like an abbreviated commit id, which git cannot fetch: give the commit's full id (40 hex digits, or 64 in a sha256 repository), or a branch or a tag by its name"),
        ("main", "git clone failed in the sandbox"),
        ("v1.2", "git clone failed in the sandbox"),
        ("deadbeef-dead-beef", "git clone failed in the sandbox"),
        ("abc", "git clone failed in the sandbox"),
    ]
    .into_iter().enumerate() {
        let body = json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/r", "revision": rev}}});
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
        assert_eq!((r.status, r.code().as_str()), (422, "broker_clone_failed"), "{rev}: {}", r.json());
        assert_eq!(r.json()["error"]["message"], message, "{rev}");
        assert_eq!(r.json()["error"]["exit_code"], 128);
        assert_eq!(h.status_of(&format!("chatbot-a-{}", i + 2)), "deleted");
    }
}

#[tokio::test]
async fn wrong_uid_is_refused() {
    let uid = unsafe { libc::getuid() };
    let h =
        start_with(|s| s.replacen(&format!("uid = {uid}"), &format!("uid = {}", uid + 1), 1)).await;
    let status = Req::new("GET", "/v1/status");
    assert!(h.try_send("assistant", &status).await.is_err());
    assert_eq!(h.send("chatbot-a", &status).await.status, 200);
}

/// `allow_all_profiles` is the client's own profiles that allow every host: sorted, scoped to
/// the client, and a wildcard allowlist is not one.
#[tokio::test]
async fn status_lists_each_clients_allow_all_profiles_sorted() {
    let h = start_with(|c| {
        c.replacen("[clients.assistant]\n", "[profiles.anywhere]\nmode = \"allow-all\"\n[profiles.wild]\nallow = [\"*.example.org\"]\n[clients.assistant]\n", 1)
            .replace("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]", "profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\", \"anywhere\", \"wild\"]")
    })
    .await;
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(s["allow_all_profiles"], json!(["anywhere", "open"]));
    assert_eq!(s["profiles"], json!(["deny-all", "anywhere", "deps-e2e", "deps-npm", "docs", "open", "wild"]));
    let other = h.call("chatbot-b", "GET", "/v1/status", None).await.json();
    assert_eq!(other["allow_all_profiles"], json!([]));
}

/// The broker's own version and commit are in every client's answer: `version` always, `commit`
/// null for a build that was not stamped (the build every test runs in) and a short hex id when
/// it was.
#[tokio::test]
async fn status_says_which_version_and_commit_the_host_runs() {
    let h = start().await;
    for client in ["assistant", "chatbot-b"] {
        let s = h.call(client, "GET", "/v1/status", None).await.json();
        let o = s.as_object().unwrap();
        assert_eq!(o["version"], json!(env!("CARGO_PKG_VERSION")), "{client}");
        assert!(o.contains_key("commit"), "{client}: both keys are always there");
        match option_env!("HOSTSIDE_BUILD_COMMIT").filter(|c| (7..=40).contains(&c.len()) && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))) {
            None => assert_eq!(o["commit"], Value::Null, "{client}"),
            Some(c) => assert_eq!(o["commit"], json!(c), "{client}"),
        }
    }
}

/// With the sweep off (`[sweep] interval_secs = 0`, as the test config has it) nothing cuts a
/// network, so no entry has `open_secs`.
#[tokio::test]
async fn status_has_no_open_secs_when_the_sweep_does_not_run() {
    let h = start().await;
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    let nets = s["profile_networks"].as_object().unwrap();
    assert!(nets.contains_key("deps-npm") && nets.contains_key("open"), "{nets:?}");
    assert!(nets.values().all(|e| e.get("open_secs").is_none()), "{nets:?}");
    assert_eq!(nets["open"], json!({"mode": "allow-all"}));
}

/// `profile_networks`: one entry for each profile the client may name, in the config's words, with
/// the limit a sandbox on it is held to; a client sees its own profiles and no one else's.
#[tokio::test]
async fn status_says_what_each_profile_allows() {
    let h = start_with(|c| {
        c.replacen("[clients.assistant]\n", "[profiles.slow]\nallow = [\"b.example.com\", \"a.example.com\", \"*.example.org\"]\nopen_secs = 600\n[profiles.anywhere]\nmode = \"allow-all\"\n[clients.assistant]\n", 1)
            .replace("profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]", "profiles = [\"deps-npm\", \"slow\", \"open\", \"anywhere\", \"none\"]")
            .replace("interval_secs = 0", "interval_secs = 3600")
            .replace("[profiles.anywhere]", "[profiles.none]\nmode = \"deny-all\"\n[profiles.anywhere]")
    })
    .await;
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(
        s["profile_networks"],
        json!({
            "deny-all": {"mode": "deny-all"},
            "deps-npm": {"allow": ["registry.npmjs.org"], "open_secs": 900},
            "slow": {"allow": ["*.example.org", "a.example.com", "b.example.com"], "open_secs": 600},
            "open": {"mode": "allow-all", "open_secs": 900},
            "anywhere": {"mode": "allow-all", "open_secs": 900},
            // A profile configured with `mode = "deny-all"` has no network to close, whatever it is named.
            "none": {"mode": "deny-all"},
        })
    );
    let names: Vec<&str> = s["profiles"].as_array().unwrap().iter().map(|n| n.as_str().unwrap()).collect();
    let mut keys: Vec<&str> = s["profile_networks"].as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "one entry for each name in `profiles`, and no other");
    let other = h.call("chatbot-b", "GET", "/v1/status", None).await.json();
    assert_eq!(
        other["profile_networks"],
        json!({
            "deny-all": {"mode": "deny-all"},
            "github": {"allow": ["github.com"], "open_secs": 900},
            "deps-npm": {"allow": ["registry.npmjs.org"], "open_secs": 900},
            "deps-rust": {"allow": ["index.crates.io", "static.crates.io"], "open_secs": 900},
            "deps-py": {"allow": ["files.pythonhosted.org", "pypi.org"], "open_secs": 900},
        })
    );
}

#[tokio::test]
async fn status_has_the_stable_keys() {
    let h = start().await;
    h.create("assistant", json!({"profile": "deps-npm", "task": "web"}))
        .await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    h.call(
        "assistant",
        "POST",
        "/v1/sandboxes",
        Some(json!({"ports": [80]})),
    )
    .await;
    let s = guests_heard(&h, "assistant", "/v1/status").await;
    assert_eq!(
        keys(&s),
        [
            "allow_all_profiles",
            "arch",
            "base",
            "base_without",
            "budget",
            "cap_group",
            "caps",
            "client",
            "commit",
            "default_grant_set",
            "draining",
            "grant_sets",
            "grants",
            "profile_networks",
            "profile_rule",
            "profiles",
            "sandboxes",
            "usage",
            "version",
            "waiting"
        ]
    );
    // The test config's assistant has one profile that allows every host: `open`.
    assert_eq!(s["allow_all_profiles"], json!(["open"]));
    assert_eq!(
        keys(&s["usage"]),
        [
            "cpu_ms",
            "disk_bytes",
            "environments",
            "group_cpu_ms",
            "group_cpu_ms_today",
            "pool_cpu_ms",
            "protected",
            "workspaces"
        ]
    );
    assert_eq!(
        keys(&s["caps"]),
        [
            "cpu_ms_day",
            "cpu_ms_month",
            "cpu_ms_month_pool",
            "disk_mb_max",
            "disk_mib_max",
            "environments_max",
            "extend_max_ms",
            "max_persistent",
            "mem_mb_max",
            "mem_mib_max",
            "persistent_allowed",
            "protected_max",
            "running",
            "stream_byte_cap",
            "timeout_max_ms",
            "upload_max_bytes",
            "vcpus_per_sandbox",
            "workspaces_max"
        ]
    );
    assert_eq!(
        (
            s["profile_rule"].as_str(),
            s["caps"]["cpu_ms_month"].clone(),
            s["caps"]["cpu_ms_month_pool"].clone(),
            s["caps"]["mem_mb_max"].as_i64(),
            s["caps"]["disk_mb_max"].as_i64(),
            s["caps"]["workspaces_max"].as_i64()
        ),
        (Some("tighten-only"), Value::Null, Value::Null, Some(1024), Some(4096), Some(9))
    );
    // `budget` is `cap_group` beside (2026-12-06), and each cap size is under both its names.
    assert_eq!(s["budget"], s["cap_group"], "{}", s["cap_group"]);
    assert_eq!(s["cap_group"], "assistant");
    for (old, new) in [("mem_mb_max", "mem_mib_max"), ("disk_mb_max", "disk_mib_max")] {
        assert_eq!(s["caps"][new], s["caps"][old], "{new}");
    }
    let b = h.call("chatbot-b", "GET", "/v1/status", None).await.json();
    assert_eq!((b["cap_group"].as_str(), b["budget"].as_str()), (Some("bot"), Some("bot")));
    assert_eq!(
        (s["usage"]["disk_bytes"].as_i64(), s["usage"]["workspaces"].as_i64()),
        (Some((2 * 2048) << 20), Some(2)),
        "its sandboxes' workspaces, running and kept, summed"
    );
    assert_eq!(
        s["profiles"],
        json!(["deny-all", "deps-e2e", "deps-npm", "docs", "open"])
    );
    assert_eq!(keys(&s["sandboxes"][0]), RUNNING_KEYS);
    let b = h.call("chatbot-b", "GET", "/v1/status", None).await.json();
    assert_eq!(
        (
            b["caps"]["cpu_ms_day"].as_i64(),
            b["caps"]["running"].as_i64(),
            b["profile_rule"].as_str(),
            b["caps"]["workspaces_max"].as_i64()
        ),
        (Some(1_800_000), Some(2), Some("own-profiles"), Some(9))
    );
    let m = h.metrics().await;
    for line in [
        "hostside_requests_total{client=\"assistant\",op=\"create\",status=\"201\"} 2",
        "hostside_refusals_total{client=\"assistant\",code=\"broker_refused\"} 1",
        "hostside_orphans_total 0",
    ] {
        assert!(m.contains(line), "missing {line}\n{m}");
    }
}

#[tokio::test]
async fn a_guest_without_a_writable_workspace() {
    let h = start().await;
    h.fake.lock().unwrap().work = "ro".into();
    let name = h.create("assistant", json!({})).await;
    assert_eq!(h.sql::<String>("SELECT work FROM sandboxes"), "ro");
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "sleep", "detach": true})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_workspace_unavailable"));
    // Attached, it runs as a plain exec: the connection is its life.
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "ls"})),
        )
        .await;
    assert_eq!(r.status, 200);
    let sent = h.frames_to("exec").pop().unwrap().body;
    assert!(sent.get("detach").is_none() && sent.get("id").is_none(), "{sent}");
    assert!(h.frames_to("wait").is_empty(), "nothing to watch: no log is kept");
    let r = h
        .send("assistant", &Req::new("PUT", &sb(&name, "/files")).gzip(targz(&[("x", &b"x"[..])])))
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_workspace_unavailable"));

    // A row with no workspace recorded (an older row) is not `rw` either: a detach is refused,
    // never run as a plain exec that answers a stream where `{"id","status":"running"}` was due.
    h.fake.lock().unwrap().work = "rw".into();
    let other = h.create("assistant", json!({})).await;
    h.db().execute("UPDATE sandboxes SET work = NULL WHERE name = ?1", [&other]).unwrap();
    let execs = h.frames_to("exec").len();
    let r = h
        .call("assistant", "POST", &sb(&other, "/commands"), Some(json!({"command": "sleep", "detach": true})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_workspace_unavailable"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.frames_to("exec").len(), execs, "nothing was run");
}

#[tokio::test]
async fn the_clients_own_limits_and_faults() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // Eight detached commands run; a ninth is `too_many`.
    for _ in 0..8 {
        let r = h
            .call(
                "assistant",
                "POST",
                &sb(&name, "/commands"),
                Some(json!({"command": "sleep", "args": ["infinity"], "detach": true})),
            )
            .await;
        assert_eq!(r.status, 200);
    }
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "sleep", "args": ["infinity"], "detach": true})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["cap"].as_str()), (403, "broker_quota", Some("detached")));
    // While eight detached commands run, an attached one still runs: it falls
    // back to a plain exec (its connection is its life). Only a `/v1` detach
    // meets `cap: "detached"`. Killed, the eight end.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "ls"}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let last = String::from_utf8_lossy(&r.body).lines().last().unwrap_or_default().to_string();
    assert!(last.contains("\"exit_code\""), "an attached command at the limit runs to its exit: {last}");
    for i in 1..=8 {
        let r = h.call("assistant", "POST", &sb(&name, &format!("/commands/c-{i}/kill")), None).await;
        assert_eq!(r.status, 204);
        let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/c-{i}?wait=true")), None).await.json();
        assert_eq!((c["status"].as_str(), c["signal"].as_str()), (Some("finished"), Some("SIGTERM")));
    }
    // A command that cannot be spawned ends with a null code, not a refusal.
    h.fake.lock().unwrap().fail_spawn = true;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "ls"})),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(lines(&r), vec![json!({"exit_code": null, "duration_ms": 0, "timed_out": false})]);
    let id = h.sql::<String>("SELECT id FROM commands ORDER BY rowid DESC LIMIT 1");
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert_eq!((c["status"].as_str(), c["exit_code"].clone()), (Some("finished"), Value::Null));
    // Eight detached, the attached `ls` at the limit, and this one: the ninth
    // detach, refused, left no record.
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM commands"), 10, "the ninth detach, refused, left no record");
    // OOM-killed: said on the command.
    h.fake.lock().unwrap().oom_next = true;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "echo", "detach": true})),
        )
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let c = h
        .call("assistant", "GET", &sb(&name, &format!("/commands/{id}?wait=true")), None)
        .await
        .json();
    assert_eq!(c["oom"], true);
    // Logs of a command the agent pruned are gone (410); its status stays.
    // The agent keeps one finished command here: two more, and the oom one goes.
    h.fake.lock().unwrap().keep_cmds = 1;
    h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo"}))).await;
    h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo"}))).await;
    let pruned = id;
    let r = h
        .call("assistant", "GET", &sb(&name, &format!("/commands/{pruned}/logs")), None)
        .await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{pruned}")), None).await.json();
    assert_eq!(c["status"], "finished", "the broker's record outlives the client's");
}

/// A broker that starts again finds its running commands in the table: each
/// `timeout_at` is armed again, each command is watched again, and one the
/// agent no longer has is `lost` (with its `done` notice, being detached).
#[tokio::test]
async fn a_broker_that_starts_rearms_timeouts_and_watchers() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "sleep", "args": ["600"], "detach": true})))
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    h.until("its watcher", |h| h.frames_to("wait").len() == 1).await;
    // What the last broker left: a timeout it had armed (due in 300 ms), and
    // a command the guest no longer has.
    let soon = hostsided::now_ms() + 300;
    let db = h.db();
    db.execute(&format!("UPDATE commands SET timeout_at = {soon} WHERE id = '{id}'"), []).unwrap();
    db.execute(
        &format!(
            "INSERT INTO commands (id, sandbox, session, created, status, started_ms, kind)
             SELECT 'c-99', id, session_id, 0, 'running', 0, 'detached' FROM sandboxes WHERE name = '{name}'"
        ),
        [],
    )
    .unwrap();
    drop(db);
    // A second broker on the same database (it takes over the sockets).
    let uid = unsafe { libc::getuid() };
    let text = base_config(h.socket.to_str().unwrap(), h.dir.to_str().unwrap(), uid);
    let _again = hostsided::start(hostsided::config::Config::parse(&text).unwrap()).await.unwrap();
    h.until("the re-armed timeout's kill", |h| h.frames_to("cmd_kill").len() == 1).await;
    assert_eq!(h.frames_to("cmd_kill")[0].body, json!({"id": id, "signal": "SIGKILL"}));
    h.until("both to end", |h| h.sql::<i64>("SELECT COUNT(*) FROM commands WHERE status = 'running'") == 0).await;
    let c = h.call("assistant", "GET", &sb(&name, &format!("/commands/{id}")), None).await.json();
    assert_eq!((c["status"].as_str(), c["exit_code"].as_i64(), c["signal"].as_str()), (Some("finished"), Some(137), Some("SIGKILL")));
    assert_eq!(c["timed_out"], true, "{c}");
    let c = h.call("assistant", "GET", &sb(&name, "/commands/c-99"), None).await.json();
    assert_eq!((c["status"].as_str(), c["exit_code"].clone()), (Some("lost"), Value::Null));
    assert_eq!(c["timed_out"], false, "it had no timeout: {c}");
    h.until("the lost one's notice", |h| {
        h.sql::<i64>("SELECT COUNT(*) FROM notices WHERE body LIKE '%\"cmd\":\"c-99\"%'") == 1
    })
    .await;
    let ns = h.notices("assistant").await;
    let lost = ns.iter().find(|n| n["cmd"] == "c-99").unwrap();
    assert_eq!((lost["action"].as_str(), lost["exit_code"].clone()), (Some("cmd_finished"), Value::Null));
}

/// A guest the runner no longer has: the call that finds it out makes the row
/// `gone`, as the sweep would (with its notice), and is `broker_not_found`.
#[tokio::test]
async fn a_guest_the_runner_no_longer_has_is_gone() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({})).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/extend"), Some(json!({"ms": 1000}))).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    assert_eq!(h.status_of(&name), "gone");
    let ns = h.notices("chatbot-a").await;
    assert_eq!((ns.len(), ns[0]["type"].as_str(), ns[0]["reason"].as_str()), (1, Some("stopped"), Some("sweep")));
    let r = h.call("chatbot-a", "GET", &sb(&name, ""), None).await;
    assert_eq!(r.json()["status"], "gone", "it stays visible as gone");
    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "ls"}))).await;
    assert_eq!(r.code(), "broker_not_running");
    // The same when the agent's connection is refused for it.
    let other = h.create("chatbot-a", json!({})).await;
    let vm = h.vm_id(&other);
    h.fake.lock().unwrap().vms.remove(&vm);
    let r = h.call("chatbot-a", "POST", &sb(&other, "/commands"), Some(json!({"command": "ls"}))).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    assert_eq!(h.status_of(&other), "gone");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM commands"), 0, "a command that never ran is not kept");
}

/// A caller's copy of the row can be stale: a stop that finished meanwhile
/// has counted the session's end, so the same session is not counted again as
/// `gone`; the end is counted by the one transition that makes it. HS-230: the
/// same transition counts its CPU as lost, once — a session whose guest its
/// runner no longer has gets no `session` audit row and no ledger entry, so the metric is what
/// says so, beside `hostside_guest_ends_total{reason="gone"}`.
#[tokio::test]
async fn a_stale_row_is_not_counted_gone_twice() {
    let h = start().await;
    let ends = |m: &str| -> (i64, i64) {
        let n = |w: &str| -> i64 {
            m.lines()
                .find_map(|l| l.strip_prefix(&format!("hostside_guest_ends_total{{reason=\"{w}\"}} ")))
                .map_or(0, |v| v.parse().unwrap())
        };
        (n("stop"), n("gone"))
    };
    let lost = |m: &str| -> i64 {
        m.lines()
            .find_map(|l| l.strip_prefix("hostside_usage_lost_total "))
            .map_or(0, |v| v.parse().unwrap())
    };
    let m = h.metrics().await;
    assert!(m.contains("hostside_usage_lost_total 0"), "at 0 from the start: {m}");
    let kept = h.create("chatbot-a", json!({"persistent": true})).await;
    h.stop("chatbot-a", &kept).await;
    assert_eq!(ends(&h.metrics().await), (1, 0));
    assert_eq!(lost(&h.metrics().await), 0, "an end with usage counts none");
    // A caller that read the row while it ran finds the runner without the guest.
    h.app.guest_missing_as_seen("chatbot-a", &kept, "running");
    assert_eq!(h.status_of(&kept), "gone");
    assert_eq!(ends(&h.metrics().await), (1, 0), "the stop was counted; the stale status does not count it again");
    assert_eq!(lost(&h.metrics().await), 0, "no transition, nothing counted");
    // A row that really is running counts once, and a second finding of it not at all.
    let live = h.create("chatbot-a", json!({})).await;
    let charged = h.sql::<i64>("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage");
    let session_rows = h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'session'");
    h.app.guest_missing_as_seen("chatbot-a", &live, "running");
    h.app.guest_missing_as_seen("chatbot-a", &live, "running");
    assert_eq!(ends(&h.metrics().await), (1, 1));
    assert_eq!(lost(&h.metrics().await), 1, "once at the transition that made it: {}", h.metrics().await);
    // And no end is recorded for it: no new `session` audit row, no ledger entry (HS-230).
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'session'"), session_rows);
    assert_eq!(h.sql::<i64>("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage"), charged, "a guest gone with its CPU charges nothing");
}

/// HS-230: a client's call may find the guest missing while the sweep asks the runner about it:
/// the row's one move to `gone` is counted, and said, once.
#[tokio::test]
async fn a_guest_found_gone_by_a_call_during_the_sweep_is_counted_once() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({})).await;
    let vm = h.vm_id(&name);
    let held = common::fake_runner::Hold::new(format!("GET /v1/vms/{vm}"));
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.remove(&vm);
        f.holds.push(held.clone());
    }
    let meanwhile = async {
        held.reached.notified().await;
        h.app.guest_missing_as_seen("chatbot-a", &name, "running");
        held.open.notify_one();
    };
    tokio::join!(h.sweep(0), meanwhile);
    assert_eq!(h.status_of(&name), "gone");
    let m = h.metrics().await;
    for line in ["hostside_usage_lost_total 1", "hostside_guest_ends_total{reason=\"gone\"} 1"] {
        assert!(m.lines().any(|l| l == line), "{line}: {m}");
    }
    assert_eq!(h.notices("chatbot-a").await.iter().filter(|n| n["sandbox"] == json!(name)).count(), 1, "one notice");
}

#[tokio::test]
async fn a_list_asks_every_runner_its_rows_are_on() {
    // One client's sandboxes on two runners (one made before its runner changed: a sandbox
    // stays where its disk is). The list and the status ask each runner for its own guests,
    // once: none of them is shown `gone` for being on the other.
    let (second, sock2) = start_fake().await;
    let sock2 = sock2.to_str().unwrap().to_string();
    let h = start_with(move |s| {
        s.replace("\n[limits]\n", &format!("\n[runners.second]\nsocket = \"{sock2}\"\n\n[limits]\n"))
            .replace("[clients.assistant]\nbudget = \"assistant\"\n", "[clients.assistant]\nbudget = \"assistant\"\nrunner = \"host1\"\n")
    })
    .await;
    let here = h.create("assistant", json!({})).await;
    let there = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&there);
    let moved = h.fake.lock().unwrap().vms.remove(&vm).unwrap();
    second.lock().unwrap().vms.insert(vm, moved);
    h.db().execute("UPDATE sandboxes SET runner = 'second' WHERE name = ?1", [&there]).unwrap();
    let lists = |f: &FakeRef| f.lock().unwrap().requests.iter().filter(|q| q.method == "GET" && q.path == "/v1/vms").count();
    let (before_here, before_there) = (lists(&h.fake), lists(&second));
    let r = h.call("assistant", "GET", "/v1/sandboxes", None).await;
    assert_eq!(r.status, 200);
    let shown: std::collections::BTreeMap<String, String> = r.json()["sandboxes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["name"].as_str().unwrap().to_string(), s["status"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(shown.get(&here).map(String::as_str), Some("running"), "{shown:?}");
    assert_eq!(shown.get(&there).map(String::as_str), Some("running"), "the other runner's sandbox is there: {shown:?}");
    assert_eq!((lists(&h.fake) - before_here, lists(&second) - before_there), (1, 1), "one list of each runner");
    // A runner that does not answer its list: its rows are unknown, not gone.
    second.lock().unwrap().fail_on = Some(("GET /v1/vms ".into(), 500, json!({"error": {"code": "internal", "message": "down"}})));
    let r = h.call("assistant", "GET", "/v1/sandboxes", None).await;
    let there_now = r.json()["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == there.as_str()).unwrap()["status"].clone();
    assert_eq!(there_now, "running", "{}", r.json());
}

/// `--check-config`: the config as the service would take it, with nothing
/// started. The harness's own config (a numeric uid, so it holds on any
/// machine; deploy/config.toml is parsed below, uid names and all).
#[test]
fn check_config_validates_without_starting() {
    let dir = std::env::temp_dir().join(format!("sbx-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    let run = |text: &str| {
        std::fs::write(&path, text).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
            .arg("--check-config")
            .arg(&path)
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (out.status.code(), text(&out.stdout), text(&out.stderr))
    };
    let base = base_config("/run/hostside-runner/api.sock", dir.to_str().unwrap(), 1000);
    let (code, out, err) = run(&base);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        out.contains("config OK") && out.contains("runner host1: /run/hostside-runner/api.sock") && out.contains("72 long calls in all"),
        "{out}"
    );
    assert!(!dir.join("broker.db").exists(), "no database opened: nothing started");
    // A user name that does not resolve stops it, as it would stop the start.
    let (code, _, err) = run(&base.replacen("uid = 1000", "uid = \"no-such-account-sbx\"", 1));
    assert_eq!(code, Some(1));
    assert!(err.contains("no such user \"no-such-account-sbx\""), "{err}");
    // A listener of the TCP days: unix is the only kind, and it says so.
    let tcp = base.replacen(
        &format!("{{ kind = \"unix\", path = \"{}/chatbot-a/api.sock\", uid = 1000 }}", dir.display()),
        &format!("{{ kind = \"tcp\", addr = \"127.0.0.1:7701\", token_sha256 = \"{}\" }}", "0".repeat(64)),
        1,
    );
    assert_ne!(tcp, base);
    let (code, _, err) = run(&tcp);
    assert_eq!(code, Some(1));
    assert!(err.contains("listen kind \"tcp\" is gone: unix is the only kind"), "{err}");
    // An old config (the Vercel days) fails loudly, by the key it no longer knows.
    for key in ["vercel_api = \"https://api.vercel.com\"", "token_file = \"/etc/hostside/token\"", "egress_proxy = \"http://127.0.0.1:3130\""] {
        let (code, _, err) = run(&format!("{key}\n{base}"));
        assert_eq!(code, Some(1), "{key}");
        assert!(err.contains(key.split(' ').next().unwrap()), "{key}: {err}");
    }
    let (code, _, err) = run(&base.replace("[runners.host1]", "[runners.host1]\nproject_id = \"prj_x\""));
    assert_eq!(code, Some(1));
    assert!(err.contains("project_id"), "{err}");
    // The disk-pressure thresholds are validated loudly too.
    let runner_key = |keys: &str| base.replace("[runners.host1]", &format!("[runners.host1]\n{keys}"));
    for (keys, word) in [
        ("disk_reclaim_below_bytes = 100\ndisk_reclaim_target_bytes = 50\n", "disk_reclaim_target_bytes"),
        ("disks_reclaim_above_bytes = 100\ndisks_reclaim_target_bytes = 200\n", "disks_reclaim_target_bytes"),
        ("disk_reclaim_min_age_secs = -5\n", "disk_reclaim_min_age_secs"),
        ("disk_reclaim_max_per_sweep = 0\n", "disk_reclaim_max_per_sweep"),
        ("disk_reclaim_below_bytes = -1\n", "disk-reclaim"),
    ] {
        let (code, _, err) = run(&runner_key(keys));
        assert_eq!(code, Some(1), "{keys}");
        assert!(err.contains(word), "{keys}: {err}");
    }
    let (code, _, err) = run(&base.replacen(
        "persistent_unused_secs = 604800",
        "persistent_unused_secs = -1",
        1,
    ));
    assert_eq!(code, Some(1));
    assert!(err.contains("persistent_unused_secs"), "{err}");
    let (code, _, err) = run(&base.replacen(
        "max_persistent = 3",
        "max_persistent = 3\npersistent_unused_secs = -1",
        1,
    ));
    assert_eq!(code, Some(1));
    assert!(err.contains("persistent_unused_secs"), "{err}");
    // And a valid disk-pressure config is taken.
    let (code, out, err) = run(&runner_key("disk_reclaim_below_bytes = 100\ndisk_reclaim_max_per_sweep = 2\n"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("config OK"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// HS-88: `environments_max` above 0 for a client that may not keep sandboxes fails
/// `--check-config` (making one needs a kept sandbox); with persistence it is taken.
#[test]
fn check_config_refuses_environments_without_persistence() {
    let dir = std::env::temp_dir().join(format!("sbx-check-env-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    let run = |text: &str| {
        std::fs::write(&path, text).unwrap();
        check_config(&path)
    };
    let base = base_config("/run/hostside-runner/api.sock", dir.to_str().unwrap(), 1000);
    let without = base.replacen(
        "persistent_allowed = true\nmax_persistent = 3",
        "persistent_allowed = false\nmax_persistent = 0\nenvironments_max = 1",
        1,
    );
    assert_ne!(without, base);
    let (code, _, err) = run(&without);
    assert_eq!(code, Some(1));
    assert!(err.contains("client chatbot-a: environments_max above 0 needs persistent_allowed"), "{err}");
    let zero = without.replacen("environments_max = 1", "environments_max = 0", 1);
    let (code, _, err) = run(&zero);
    assert_eq!(code, Some(0), "0 is none, and needs nothing: {err}");
    let with = base.replacen("persistent_allowed = true\nmax_persistent = 3", "persistent_allowed = true\nmax_persistent = 3\nenvironments_max = 2", 1);
    let (code, out, err) = run(&with);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("config OK"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_deploy_example_config_parses() {
    let cfg = hostsided::config::Config::parse(include_str!("../../../deploy/config.toml")).unwrap();
    assert_eq!(
        cfg.clients.keys().collect::<Vec<_>>(),
        ["assistant", "chatbot-a", "chatbot-b"]
    );
    assert!(cfg.clients.values().all(|a| a.persistent_allowed));
    assert_eq!(cfg.runners.keys().collect::<Vec<_>>(), ["main"]);
    assert!(cfg.clients.keys().all(|a| cfg.runner(a) == "main"));
    assert_eq!(
        cfg.clients["assistant"].profiles.keys().collect::<Vec<_>>(),
        ["deps-e2e", "deps-npm"]
    );
    let chatbot_a = cfg.clients["chatbot-a"].profiles.keys().collect::<Vec<_>>();
    assert_eq!(chatbot_a, ["deps-npm", "deps-py", "deps-rust", "github"]);
    // Every client on a socket of its own under /run/hostside; the two
    // processes of one client share a uid, and the socket alone tells them apart.
    let listeners: Vec<(String, String)> = cfg
        .clients
        .values()
        .map(|a| (a.listen.path.display().to_string(), format!("{:?}", a.listen.uid)))
        .collect();
    assert_eq!(
        listeners,
        [
            ("/run/hostside/assistant/api.sock".into(), "Name(\"assistant-watch\")".into()),
            ("/run/hostside/chatbot-a/api.sock".into(), "Name(\"chatbot\")".into()),
            ("/run/hostside/chatbot-b/api.sock".into(), "Name(\"chatbot\")".into()),
        ]
    );
    let taint: Vec<bool> = cfg.clients.values().map(|a| a.uploads_taint).collect();
    assert_eq!(
        taint,
        [true, false, false],
        "the assistant on the default; the shared-uid pair off"
    );
}

/// An image whose agent is not of the broker's build. The runner's probe ends such a
/// guest at its boot (docs/runner.md), so the broker meets one only where it and the
/// runner are of different builds: then every agent call is refused by the versions,
/// said once, before a frame is sent, in words that say what to rebuild. And an agent
/// that does not know a frame the broker sent (`unknown_frame`) is the same fault by
/// another road (a frame added without the version bumped), never the broker's own logic.
#[tokio::test]
async fn an_agent_of_another_build_is_named_as_such() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    // The agent's `ready` says protocol v(VERSION - 1); the broker's is VERSION.
    let old_v = hostside_proto::proto::VERSION - 1;
    h.fake.lock().unwrap().ready_v = Some(old_v);
    let execs = h.frames_to("exec").len();
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true"})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"));
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(m.contains(&format!("protocol v{old_v}, the broker v{}", hostside_proto::proto::VERSION)) && m.contains("image/build.sh"), "{m}");
    assert_eq!(h.frames_to("exec").len(), execs, "nothing was sent to a guest of another version");
    h.fake.lock().unwrap().ready_v = None;

    // An agent that does not know `cmd_kill`, as one older than the frame does not.
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "sleep", "args": ["infinity"], "detach": true})),
        )
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    h.fake.lock().unwrap().unknown_frame = Some("cmd_kill".into());
    let r = h.call("assistant", "POST", &sb(&name, &format!("/commands/{id}/kill")), None).await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"));
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(m.contains("unknown_frame") && m.contains("image/build.sh"), "{m}");
    // The refusal was the agent's word alone; the next kill is served as ever.
    assert_eq!(h.call("assistant", "POST", &sb(&name, &format!("/commands/{id}/kill")), None).await.status, 204);
}

/// A second broker on the first one's database and sockets, as a restart.
async fn start_again(h: &H) -> hostsided::Running {
    let uid = unsafe { libc::getuid() };
    let text = base_config(h.socket.to_str().unwrap(), h.dir.to_str().unwrap(), uid);
    hostsided::start(hostsided::config::Config::parse(&text).unwrap()).await.unwrap()
}

/// A detached command that runs and runs, by id, once its watcher is on its `wait`.
async fn detached_sleep(h: &H, name: &str) -> String {
    let waits = h.frames_to("wait").len();
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(name, "/commands"),
            Some(json!({"command": "sleep", "args": ["600"], "detach": true})),
        )
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    h.until("its watcher", |h| h.frames_to("wait").len() > waits).await;
    id
}

async fn lost_with_its_notice(h: &H, name: &str, id: &str) {
    // The retry path would never say `lost` while the guest runs: this `until` is the proof
    // that the watcher did not ask again.
    h.until("lost, not asked again", |h| h.sql::<i64>("SELECT COUNT(*) FROM commands WHERE status = 'lost'") == 1).await;
    let c = h.call("assistant", "GET", &sb(name, &format!("/commands/{id}")), None).await.json();
    assert_eq!((c["status"].as_str(), c["exit_code"].clone()), (Some("lost"), Value::Null));
    h.until("its notice", |h| h.sql::<i64>(&format!("SELECT COUNT(*) FROM notices WHERE body LIKE '%\"cmd\":\"{id}\"%'")) == 1).await;
}

/// A watcher whose wait the agent does not know (an image older than the host) is the
/// command's loss at once, with its notice: asked again every two seconds, the answer
/// would be the same, and the end is not to be heard from that guest.
#[tokio::test]
async fn a_watcher_whose_wait_the_agent_does_not_know_ends_the_command_as_lost() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let id = detached_sleep(&h, &name).await;
    h.fake.lock().unwrap().unknown_frame = Some("wait".into());
    let _again = start_again(&h).await;
    lost_with_its_notice(&h, &name, &id).await;
    assert_eq!(h.frames_to("wait").len(), 2, "the first watcher's, and the one refused: no third");
}

/// A watcher whose agent is of another protocol version: refused at `ready`, before any
/// `wait`, and the command is lost just the same.
#[tokio::test]
async fn a_watcher_whose_agent_is_of_another_protocol_version_ends_the_command_as_lost() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let id = detached_sleep(&h, &name).await;
    h.fake.lock().unwrap().ready_v = Some(1);
    let _again = start_again(&h).await;
    lost_with_its_notice(&h, &name, &id).await;
    assert_eq!(h.frames_to("wait").len(), 1, "the first watcher's alone: no wait was sent to the other version");
}

#[tokio::test]
async fn sudo_picks_the_uid_and_there_is_no_user_field() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({})).await;

    // The in-guest user split was withdrawn (proposal 0004, H-14): a command runs as the
    // sandbox user (uid 1000), or as root with "sudo": true, and nothing else.
    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "whoami"}))).await;
    assert_eq!(r.status, 200);
    let exec = h.frames_to("exec").into_iter().rfind(|f| f.body["argv"] == json!(["whoami"])).unwrap();
    assert_eq!(exec.body["uid"], 1000);

    let r = h.call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "env", "sudo": true}))).await;
    assert_eq!(r.status, 200);
    let exec = h.frames_to("exec").into_iter().rfind(|f| f.body["argv"] == json!(["env"])).unwrap();
    assert_eq!(exec.body["uid"], 0);

    for user in ["daemon", "sandbox"] {
        let r = h
            .call("chatbot-a", "POST", &sb(&name, "/commands"), Some(json!({"command": "id", "user": user})))
            .await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "user {user}");
    }
}

#[tokio::test]
async fn daemon_entrypoint_and_bundle_forwarded_on_create_and_resume() {
    let h = start_with(|cfg| {
        cfg.replace(
            "[clients.chatbot-a]\n",
            "[clients.chatbot-a]\ndaemon_entrypoint = \"/opt/bundle/bot-daemon\"\nbundle = \"bot-runtime\"\n",
        )
    })
    .await;

    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    let vm_id = h.vm_id(&name);
    let create_req = h.reqs_to("POST", "/v1/vms").pop().unwrap().json();
    assert!(create_req.get("daemon_isolation").is_none());
    assert_eq!(create_req["daemon_entrypoint"], "/opt/bundle/bot-daemon");
    assert_eq!(create_req["bundle"], "bot-runtime");

    assert_eq!(h.call("chatbot-a", "POST", &sb(&name, "/stop"), None).await.status, 200);
    assert_eq!(h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await.status, 200);

    let start_req = h.reqs_to("POST", &format!("/v1/vms/{vm_id}/start")).pop().unwrap().json();
    assert!(start_req.get("daemon_isolation").is_none());
    assert_eq!(start_req["daemon_entrypoint"], "/opt/bundle/bot-daemon");
    assert_eq!(start_req["bundle"], "bot-runtime");

    let g = h.fake.lock().unwrap();
    let vm = &g.vms[&vm_id];
    assert_eq!(vm.daemon_entrypoint.as_deref(), Some("/opt/bundle/bot-daemon"));
    assert_eq!(vm.bundle.as_deref(), Some("bot-runtime"));
}

/// The running cap is checked and claimed in one step at a resume: of two resumes at once in a
/// group with one place, one gets it. Each resume here stops for half a second between its
/// check and its claim (the test hook): were they two steps, the second would pass its check
/// in that time and both would run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resumes_at_once_never_pass_the_running_cap() {
    let h = start_with(|s| {
        s.replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]\nmax_running = 1")
    })
    .await;
    let mut names = vec![];
    for _ in 0..2 {
        let name = h.create("assistant", json!({"persistent": true})).await;
        h.stop("assistant", &name).await;
        names.push(name);
    }
    h.app.pause_resumes_before_their_claim(std::time::Duration::from_millis(500));
    let paths: Vec<String> = names.iter().map(|n| sb(n, "/resume")).collect();
    let answers = futures_util::future::join_all(paths.iter().map(|p| h.call("assistant", "POST", p, None))).await;
    let codes: Vec<(u16, String)> = answers.iter().map(|r| (r.status, if r.status == 200 { String::new() } else { r.code() })).collect();
    assert_eq!(answers.iter().filter(|r| r.status == 200).count(), 1, "{codes:?}");
    assert!(answers.iter().any(|r| r.code() == "broker_quota"), "{codes:?}");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM sandboxes WHERE status = 'running'"), 1);
}

/// The list asks every running guest's agent at once: guests whose agents say nothing cost it
/// one wait for a pong (250 ms), not one each. A read of one of them waits longer (2 s).
#[tokio::test]
async fn a_list_waits_for_silent_guests_all_at_once() {
    let h = start().await;
    for _ in 0..3 {
        h.create("assistant", json!({})).await;
    }
    h.fake.lock().unwrap().deaf_after_ready = true;
    // The quickest of three: a busy machine may hold one up for seconds, and a list that waited
    // for each guest in turn, or as long as one read does, is slow every time.
    let mut quickest = std::time::Duration::MAX;
    let mut list = vec![];
    for _ in 0..3 {
        let began = std::time::Instant::now();
        let r = h.call("assistant", "GET", "/v1/sandboxes", None).await;
        let took = began.elapsed();
        assert_eq!(r.status, 200, "{}", r.json());
        list = r.json()["sandboxes"].as_array().unwrap().clone();
        assert_eq!(list.len(), 3);
        assert!(list.iter().all(|s| s.get("work_free_bytes").is_none()), "a guest answered: {list:?}");
        assert!(took >= std::time::Duration::from_millis(240), "the guests answered: {took:?}");
        quickest = quickest.min(took);
        if quickest < std::time::Duration::from_millis(700) {
            break;
        }
    }
    // Three waits in turn are 750 ms, and one read of one sandbox is 2 s.
    assert!(quickest < std::time::Duration::from_millis(700), "silent guests held the list up: {quickest:?}");
    let began = std::time::Instant::now();
    let r = h.call("assistant", "GET", &sb(list[0]["name"].as_str().unwrap(), ""), None).await;
    let took = began.elapsed();
    h.fake.lock().unwrap().deaf_after_ready = false;
    assert_eq!(r.status, 200, "{}", r.json());
    assert!(took >= std::time::Duration::from_millis(1900), "one sandbox's read gave up early: {took:?}");
}

/// A profile change the runner fails may have reached the proxy (its `ok` came late): the guest
/// is stopped, so the proxy never runs on with a list the row does not record. A change the
/// runner refuses (it made none) leaves the sandbox as it was.
#[tokio::test]
async fn a_profile_change_the_runner_fails_stops_the_guest() {
    let h = start().await;
    let name = h.create("chatbot-a", json!({"profile": "deny-all", "persistent": true})).await;
    let path = sb(&name, "/profile");
    let put = |p: &'static str| h.call("chatbot-a", "PUT", &path, Some(json!({"profile": p})));
    // Refused by the runner before anything was done: as ever, the call's error alone.
    h.fake.lock().unwrap().fail_next = Some((400, json!({"error": {"code": "bad_request", "message": "a name"}})));
    let r = put("github").await;
    assert_eq!(r.code(), "broker_internal", "{}", r.json());
    assert_eq!(h.status_of(&name), "running");
    // Failed by the runner: the swap may be in force.
    h.fake.lock().unwrap().fail_next = Some((500, json!({"error": {"code": "internal", "message": "the proxy: timed out"}})));
    let r = put("github").await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    assert_eq!(h.status_of(&name), "stopped", "the guest ran on with a list the row may not record");
    assert_eq!(h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")), "deny-all");
    let n = h.notices("chatbot-a").await;
    assert!(n.iter().any(|n| n["type"] == "stopped" && n["sandbox"] == name.as_str()), "{n:?}");
}

/// Every successful `POST …/commands` answer carries `Broker-Command-Id` matching the id in
/// `GET …/commands` (attached, detached, spawn failure, and plain exec); refusals and other
/// endpoints do not.
#[tokio::test]
async fn command_responses_carry_broker_command_id() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;

    // Attached command: header equals the id in GET …/commands (and GET …/commands/{id} / logs).
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": ["hi"]})))
        .await;
    assert_eq!(r.status, 200);
    let attached_id = r.headers["broker-command-id"].to_str().unwrap().to_string();
    assert!(attached_id.starts_with("c-"), "{attached_id}");

    // Detached command: header equals the body id and the list id.
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "sleep", "args": ["1"], "detach": true})),
        )
        .await;
    assert_eq!(r.status, 200);
    let detached_id = r.headers["broker-command-id"].to_str().unwrap().to_string();
    assert_eq!(r.json()["id"].as_str(), Some(detached_id.as_str()));

    // Spawn failures (attached and detached): still 200 and recorded in the table under their id.
    h.fake.lock().unwrap().fail_spawn = true;
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "missing"})))
        .await;
    assert_eq!(r.status, 200);
    let spawn_att = r.headers["broker-command-id"].to_str().unwrap().to_string();
    h.fake.lock().unwrap().fail_spawn = true;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "missing", "detach": true})),
        )
        .await;
    assert_eq!(r.status, 200);
    let spawn_det = r.headers["broker-command-id"].to_str().unwrap().to_string();
    // HS-169: the detach answer and the `done` notice of a spawn failure say `timed_out` false too.
    assert_eq!(r.json(), json!({"id": spawn_det, "status": "finished", "exit_code": null, "timed_out": false}));
    let n = h.sql::<String>(&format!("SELECT body FROM notices WHERE body LIKE '%\"cmd\":\"{spawn_det}\"%'"));
    let n: Value = serde_json::from_str(&n).unwrap();
    assert_eq!((n["exit_code"].clone(), n["timed_out"].clone()), (Value::Null, json!(false)), "{n}");
    assert_eq!(r.json()["id"].as_str(), Some(spawn_det.as_str()));

    // Refused POST …/commands: no Broker-Command-Id header.
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "x", "wait": true})))
        .await;
    assert_eq!(r.code(), "broker_refused");
    assert!(!r.headers.contains_key("broker-command-id"), "{:?}", r.headers);

    // GET …/commands lists the exact ids (newest first) and does not itself carry the header.
    let list = h.call("assistant", "GET", &sb(&name, "/commands"), None).await;
    assert_eq!(list.status, 200);
    assert!(!list.headers.contains_key("broker-command-id"), "{:?}", list.headers);
    let ids: Vec<String> = list.json()["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, vec![spawn_det, spawn_att, detached_id.clone(), attached_id.clone()]);

    // The attached id works on GET …/commands/{id}, logs, and kill.
    let one = h.call("assistant", "GET", &sb(&name, &format!("/commands/{attached_id}")), None).await;
    assert_eq!((one.status, one.json()["id"].as_str()), (200, Some(attached_id.as_str())));
    let log = h.call("assistant", "GET", &sb(&name, &format!("/commands/{attached_id}/logs")), None).await;
    assert_eq!(log.status, 200);
    assert!(!log.headers.contains_key("broker-command-id"), "{:?}", log.headers);
    let kill = h.call("assistant", "POST", &sb(&name, &format!("/commands/{detached_id}/kill")), None).await;
    assert_eq!(kill.status, 204);

    // Plain exec (guest workspace not `rw`): header still names the command in the table.
    h.fake.lock().unwrap().work = "ro".into();
    let ro = h.create("assistant", json!({})).await;
    let r = h
        .call("assistant", "POST", &sb(&ro, "/commands"), Some(json!({"command": "true"})))
        .await;
    assert_eq!(r.status, 200);
    let plain_id = r.headers["broker-command-id"].to_str().unwrap().to_string();
    let ro_list = h.call("assistant", "GET", &sb(&ro, "/commands"), None).await.json();
    assert_eq!(ro_list["commands"][0]["id"].as_str(), Some(plain_id.as_str()));
}

/// A kept sandbox whose session ended by itself still says `running` until a sweep pass. A
/// resume then records the end and boots it, as it does a stopped one.
#[tokio::test]
async fn a_resume_of_a_guest_that_ended_boots_it_without_waiting_for_the_sweep() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let session = |h: &H| -> String { h.sql(&format!("SELECT session_id FROM sandboxes WHERE name = '{name}'")) };
    for end in ["crash", "deadline"] {
        let before = session(&h);
        {
            let mut f = h.fake.lock().unwrap();
            let id = h.vm_id(&name);
            if end == "crash" {
                f.crash(&id);
            } else {
                f.vms.get_mut(&id).unwrap().deadline_ms = Some(1);
                f.tick();
            }
        }
        assert_eq!(h.status_of(&name), "running");
        let sent = h.reqs().len();
        let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
        assert_eq!((r.status, r.json()["status"].clone()), (200, json!("running")), "{end}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(h.on_runner(&name).0, "running", "{end}");
        assert_ne!(session(&h), before, "{end}: a new session");
        let paths: Vec<String> = h.reqs().split_off(sent).into_iter().map(|q| q.path).collect();
        assert!(paths.iter().any(|p| p.ends_with("/start")) && !paths.iter().any(|p| p.ends_with("/names")), "{end}: {paths:?}");
        assert_eq!(h.sql::<i64>(&format!("SELECT COUNT(*) FROM audit WHERE sandbox = '{name}' AND kind = 'session' AND json_extract(details, '$.session') = '{before}'")), 1, "{end}: the ended session is recorded once");
    }
    // A sweep pass after it has nothing left to end.
    let session_now = session(&h);
    h.sweep(0).await;
    assert_eq!((h.status_of(&name), session(&h)), ("running".to_string(), session_now));
}

/// A copy reconciles an ended source under its turn, just as a resume does.
#[tokio::test]
async fn a_copy_of_an_ended_guest_does_not_wait_for_the_sweep() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    let copy = || h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": name}})));
    let running = copy().await;
    assert_eq!((running.status, running.code().as_str()), (403, "broker_refused"));
    assert_eq!(running.json()["error"]["message"], "source.from must name a stopped sandbox: stop it first");
    h.fake.lock().unwrap().crash(&vm);
    h.fake.lock().unwrap().get_fails.insert(vm.clone(), (500, "internal"));
    let unavailable = copy().await;
    assert_eq!((unavailable.status, unavailable.code().as_str()), (403, "broker_refused"));
    assert_eq!(h.status_of(&name), "running");
    h.fake.lock().unwrap().get_fails.clear();
    let hidden = h.socket.with_extension("hidden");
    std::fs::rename(&h.socket, &hidden).unwrap();
    let unanswered = copy().await;
    std::fs::rename(&hidden, &h.socket).unwrap();
    assert_eq!((unanswered.status, unanswered.code().as_str()), (403, "broker_refused"));
    assert_eq!(h.status_of(&name), "running");
    let before = h.reqs().len();
    let other = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"source": {"from": name}}))).await;
    assert_eq!((other.status, other.code().as_str()), (403, "broker_not_owner"));
    assert_eq!(h.reqs().len(), before);
    assert_eq!(copy().await.status, 201);
    assert_eq!(h.status_of(&name), "stopped");
    h.sweep(0).await;
    assert_eq!(h.sql::<i64>(&format!("SELECT COUNT(*) FROM audit WHERE sandbox = '{name}' AND kind = 'session'")), 1);
    assert_eq!(h.sql::<String>(&format!("SELECT json_extract(details, '$.runner_reason') FROM audit WHERE sandbox = '{name}' AND kind = 'session'")), "crash");
    let gets = h.reqs_to("GET", &format!("/v1/vms/{vm}")).len();
    assert_eq!(copy().await.status, 201);
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{vm}")).len(), gets);
}

#[tokio::test]
async fn a_copy_of_an_ended_throwaway_is_refused_without_recording_its_end() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    let row = || {
        let db = h.db();
        let mut stmt = db.prepare("SELECT * FROM sandboxes WHERE name = ?1").unwrap();
        let count = stmt.column_count();
        stmt.query_row([&name], |r| Ok((0..count).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>())).unwrap()
    };
    let before = row();
    let sent = h.reqs().len();
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": name}}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_not_owner"));
    assert_eq!(h.reqs().len(), sent);
    assert_eq!(row(), before);
    assert_eq!(h.status_of(&name), "running");
}

/// The guest ends after the resume found it running and before the runner is told its names:
/// the resume is made again, of a stopped sandbox.
#[tokio::test]
async fn a_resume_whose_guest_ends_under_it_boots_it() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let id = h.vm_id(&name);
    h.fake.lock().unwrap().end_before = Some((format!("PUT /v1/vms/{id}/names"), id));
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!((r.status, r.json()["status"].clone()), (200, json!("running")), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.reqs_to("PUT", "/names").len(), 1);
    assert_eq!(h.reqs_to("POST", "/start").len(), 1);
    assert_eq!(h.on_runner(&name).0, "running");
}

/// A sandbox that is not kept, its guest ended: the answer of a stopped one, and it is deleted
/// as the sweep deletes it.
#[tokio::test]
async fn a_resume_of_an_ended_throwaway_guest_says_there_is_nothing_to_resume() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!((r.status, r.code()), (403, "broker_refused".to_string()), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "deleted");
}

/// Two resumes and a sweep pass at once on an ended guest: the end is recorded once and the
/// guest is booted once.
#[tokio::test]
async fn resumes_and_a_sweep_at_once_end_the_session_once_and_boot_once() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let before: String = h.sql(&format!("SELECT session_id FROM sandboxes WHERE name = '{name}'"));
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    let path = format!("/v1/sandboxes/{name}/resume");
    let (a, b, ()) = tokio::join!(
        h.call("assistant", "POST", &path, Some(json!({}))),
        h.call("assistant", "POST", &path, Some(json!({}))),
        h.sweep(0),
    );
    assert_eq!((a.status, b.status), (200, 200), "{} {}", String::from_utf8_lossy(&a.body), String::from_utf8_lossy(&b.body));
    assert_eq!(h.reqs_to("POST", "/start").len(), 1);
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(h.sql::<i64>(&format!("SELECT COUNT(*) FROM audit WHERE sandbox = '{name}' AND kind = 'session' AND json_extract(details, '$.session') = '{before}'")), 1);
}

#[tokio::test]
async fn names_are_exact_atomic_and_spent_forever() {
    let h = start().await;
    let create = |name: Value| h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"name":name})));
    for bad in [json!(null), json!(3), json!(""), json!("-x"), json!("A"), json!("a_b"), json!("x".repeat(41))] {
        let r = create(bad).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
    }
    let name = "0-".repeat(20);
    let (a, b) = tokio::join!(create(json!(name)), create(json!(name)));
    let (ok, duplicate) = if a.status == 201 { (a,b) } else { (b,a) };
    assert_eq!(ok.json()["name"], name);
    assert_eq!(duplicate.status, 409);
    assert_eq!(duplicate.code(), "broker_conflict");
    assert!(duplicate.json()["error"]["message"].as_str().unwrap().contains("already"));
    h.stop("assistant", &name).await;
    assert_eq!(create(json!(name)).await.status, 409);
    h.sql_exec("DELETE FROM sandboxes WHERE name = ?1", [&name]);
    assert_eq!(create(json!(name)).await.status, 409);
    let (a, b) = tokio::join!(h.create("assistant", json!({})), h.create("assistant", json!({})));
    let mut names = [a,b];
    names.sort();
    assert_eq!(names, ["assistant-1", "assistant-2"]);
}

#[tokio::test]
async fn upgrade_keeps_a_running_guest_its_commands_and_spent_names() {
    let h = start().await;
    let client = "assistant";
    let legacy = "sw-assistant-1";
    h.create(client, json!({"name":legacy})).await;
    let sid = h.sid(legacy);
    let vm = h.vm_id(legacy);
    let cmd = sb(legacy, "/commands");
    assert_eq!(h.call(client, "POST", &cmd, Some(json!({"command":"echo"}))).await.status, 200);
    let spent = h.create(client, json!({"name":"sw-assistant-2"})).await;
    h.stop(client, &spent).await;

    // Give the next broker the previous schema, with a real running guest
    // still on the fake runner and its command pointing to the original id.
    let ddl: String = h.sql("SELECT sql FROM sqlite_master WHERE name = 'sandboxes'");
    let old = ddl.replace("UNIQUE(agent, name)", "UNIQUE(name)");
    assert_ne!(ddl, old);
    h.db().execute_batch(&format!("
        ALTER TABLE sandboxes RENAME TO before;
        {old};
        INSERT INTO sandboxes SELECT * FROM before;
        DROP TABLE before;
        CREATE INDEX sandboxes_session ON sandboxes(session_id);
        DROP TABLE sandbox_names;
        DROP TABLE sandbox_counters;
    ")).unwrap();
    let _running = restart(&h, |s| s).await;
    assert_eq!(h.sid(legacy), sid);
    assert_eq!(h.vm_id(legacy), vm);
    assert_eq!(h.call(client, "GET", &cmd, None).await.json()["commands"][0]["id"], "c-1");
    assert_eq!(h.call(client, "POST", &cmd, Some(json!({"command":"echo"}))).await.status, 200);
    for name in [legacy, &spent] {
        assert_eq!(h.call(client, "POST", "/v1/sandboxes", Some(json!({"name":name}))).await.status, 409);
    }
    assert_eq!(h.create("chatbot-a", json!({"name":legacy})).await, legacy);
    let _again = restart(&h, |s| s).await;
    assert_eq!(h.create(client, json!({})).await, "assistant-1");
    assert_eq!(h.call(client, "GET", &cmd, None).await.json()["commands"].as_array().unwrap().len(), 2);
}
