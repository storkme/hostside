//! Time-limited grants: validation and lifecycle.
mod common;
use common::*;
use serde_json::{json, Value};

fn caps(base: String) -> String {
    format!("{base}\n[clients.assistant.grants.\"a.read\"]\negress = false\n[clients.assistant.grants.\"b.read\"]\negress = false\n[clients.assistant.grant_sets]\nboth = [\"a.read\", \"b.read\"]\n")
}
fn path(name: &str) -> String { format!("/v1/sandboxes/{name}/grants") }

#[tokio::test]
async fn put_validation_and_replacement() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent": true, "grants":["a.read","b.read"]})).await;
    let url = path(&name);
    let before = h.reqs_to("PUT", "/grants").len();
    for (body, message) in [
        (json!({"grant_set":"both", "for_ms":{}}), "for_ms limits names of a grants list, and this request has none"),
        (json!({"for_ms":{}}), "for_ms limits names of a grants list, and this request has none"),
        (json!({"grants":["a.read"], "for_ms":[]}), "for_ms must map each name to whole milliseconds above 0"),
        (json!({"grants":["a.read"], "for_ms":{"a.read":0}}), "for_ms must map each name to whole milliseconds above 0"),
        (json!({"grants":["a.read"], "for_ms":{"a.read":1.5}}), "for_ms must map each name to whole milliseconds above 0"),
        (json!({"grants":["a.read"], "for_ms":{"b.read":1}}), "for_ms names a capability that grants does not"),
        (json!({"grant_set":"both", "until":{}}), "until limits names of a grants list, and this request has none"),
        (json!({"grants":["a.read"], "until":{"a.read":"2100-01-01T00:00:00Z"}}), "until is over 31536000000 ms from now, the most any host allows"),
    ] {
        let r = h.call("assistant", "PUT", &url, Some(body)).await;
        assert_eq!(r.status, 400, "{}", r.json());
        assert_eq!(r.json()["error"]["message"], message);
        assert_eq!(h.reqs_to("PUT", "/grants").len(), before);
    }
    let r = h.call("assistant", "PUT", &url, Some(json!({"grants":["a.read","b.read"],"for_ms":{"a.read":10000}}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert!(r.json()["until"]["a.read"].is_string());
    assert!(r.json()["until"].get("b.read").is_none());
    let details: String = h.sql(&format!("SELECT details FROM audit WHERE sandbox = '{name}' AND kind = 'grants' ORDER BY id DESC LIMIT 1"));
    let details: Value = serde_json::from_str(&details).unwrap();
    assert!(details["until"]["a.read"].is_i64());
    let sent = h.reqs_to("PUT", "/grants");
    assert_eq!(sent.len(), before + 1);
    assert!(sent.last().unwrap().json()["grants"]["a.read"].is_object());
    assert!(sent.last().unwrap().json()["grants"]["b.read"].is_object());
    let r = h.call("assistant", "PUT", &url, Some(json!({"grants":["a.read","b.read"]}))).await;
    assert_eq!(r.status, 200);
    assert!(r.json().get("until").is_none());
    let r = h.call("assistant", "PUT", &url, Some(json!({"grants":["a.read","b.read"],"for_ms":{"a.read":10000}}))).await;
    assert!(r.json()["until"]["a.read"].is_string());
    let r = h.call("assistant", "PUT", &url, Some(json!({"grant_set":"both"}))).await;
    assert_eq!(r.status, 200);
    assert!(r.json().get("until").is_none());
}

#[tokio::test]
async fn create_and_resume_write_until() {
    let h = start_with(caps).await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent":true,"grants":["a.read","b.read"],"for_ms":{"a.read":10000}}))).await;
    assert_eq!(r.status, 201, "{}", r.json());
    let name = r.json()["name"].as_str().unwrap().to_owned();
    assert!(r.json()["until"]["a.read"].is_string());
    let details: String = h.sql(&format!("SELECT details FROM audit WHERE sandbox = '{name}' AND kind = 'create'"));
    assert!(serde_json::from_str::<Value>(&details).unwrap()["until"]["a.read"].is_i64());
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({"grants":["b.read"],"for_ms":{"b.read":10000}}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert!(r.json()["until"]["b.read"].is_string());
    assert!(r.json()["until"].get("a.read").is_none());
    let details: String = h.sql(&format!("SELECT details FROM audit WHERE sandbox = '{name}' AND kind = 'resume' ORDER BY id DESC LIMIT 1"));
    assert!(serde_json::from_str::<Value>(&details).unwrap()["until"]["b.read"].is_i64());
}

async fn await_object(h: &H, name: &str, predicate: impl Fn(&Value) -> bool) -> Value {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let object = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await.json();
        if predicate(&object) { return object; }
        assert!(tokio::time::Instant::now() < deadline, "timed out: {object}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

async fn expired_audit(h: &H, name: &str) -> Value {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let details: Option<String> = h.db().query_row(
            "SELECT details FROM audit WHERE sandbox = ?1 AND kind = 'grants' AND details LIKE '%time_limit%' ORDER BY id DESC LIMIT 1",
            [name], |r| r.get(0),
        ).ok();
        if let Some(details) = details { return serde_json::from_str(&details).unwrap(); }
        assert!(tokio::time::Instant::now() < deadline, "missing expiry audit for {name}");
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
}

#[tokio::test]
async fn running_expiry_removes_one_and_sends_runner_change() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read","b.read"],"for_ms":{"a.read":300}})).await;
    let before = h.reqs_to("PUT", "/grants").len();
    let o = await_object(&h, &name, |o| o["grants"] == json!(["b.read"])).await;
    assert!(o.get("until").is_none());
    let reqs = h.reqs_to("PUT", "/grants");
    assert_eq!(reqs.len(), before + 1);
    assert!(reqs.last().unwrap().json()["grants"].get("a.read").is_none());
    let audit = expired_audit(&h, &name).await;
    assert_eq!(audit["from"], json!(["a.read","b.read"]));
    assert_eq!(audit["to"], json!(["b.read"]));
    assert_eq!(audit["by"], "time_limit");
}

#[tokio::test]
async fn stopped_expiry_never_calls_runner() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read"],"for_ms":{"a.read":350}})).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    let before = h.reqs_to("PUT", "/grants").len();
    await_object(&h, &name, |o| o["grants"] == json!([])).await;
    assert_eq!(h.reqs_to("PUT", "/grants").len(), before);
    assert_eq!(expired_audit(&h, &name).await["by"], "time_limit");
}

#[tokio::test]
async fn expiry_failure_stops_the_guest() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read"],"for_ms":{"a.read":300}})).await;
    h.fake.lock().unwrap().fail_grants = true;
    let o = await_object(&h, &name, |o| o["status"] == "stopped" && o["grants"] == json!([])).await;
    assert_eq!(o["grants"], json!([]));
    assert_eq!(expired_audit(&h, &name).await["by"], "time_limit");
}

#[tokio::test]
async fn expiry_failure_and_failed_stop_preserves_grant_without_hot_loop() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read"],"for_ms":{"a.read":250}})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.fail_grants = true;
        f.fail_on = Some(("/stop".into(), 500, json!({"error":{"code":"internal","message":"stop failed"}})));
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while h.reqs_to("POST", "/stop").is_empty() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let count = h.reqs_to("PUT", "/grants").len();
    let until = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
    while tokio::time::Instant::now() < until {
        let o = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await.json();
        assert_eq!(o["grants"], json!(["a.read"]));
        assert!(o["until"]["a.read"].is_string());
        assert_eq!(h.reqs_to("PUT", "/grants").len(), count);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A failed removal's five-second wait belongs to the end it failed at: a grants change that
/// writes a new, shorter limit is acted on at its own time.
#[tokio::test]
async fn a_new_limit_after_a_failed_removal_is_kept_to_its_own_time() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read","b.read"],"for_ms":{"a.read":250}})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.fail_grants = true;
        f.fail_on = Some(("/stop".into(), 500, json!({"error":{"code":"internal","message":"stop failed"}})));
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while h.reqs_to("POST", "/stop").is_empty() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    {
        let mut f = h.fake.lock().unwrap();
        f.fail_grants = false;
        f.fail_on = None;
    }
    let r = h.call("assistant", "PUT", &path(&name), Some(json!({"grants":["b.read"],"for_ms":{"b.read":200}}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let set = tokio::time::Instant::now();
    let o = await_object(&h, &name, |o| o["grants"] == json!([])).await;
    assert!(o.get("until").is_none(), "{o}");
    assert!(set.elapsed() < std::time::Duration::from_millis(2500), "removed after {:?}, not at its own time", set.elapsed());
}

#[tokio::test]
async fn own_expiry_returns_capability_to_held() {
    let h = start_with(|s| s.replacen("widen = \"own-profiles\"\n", "trusted = true\n", 1)
        .replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)).await;
    let own = json!({
        "upstreams": {"up": {"kind":"http", "base":"https://api.heldsandbox.example/v1", "auth":{"kind":"bearer"}}},
        "capabilities": {"search.items":{"kind":"http_route", "upstream":"up", "methods":["GET"], "path_template":"/x"}},
        "keys": {"up":"t_held-K9e2F6a1B4c7D8e3F5a0"}
    });
    let name = h.create("chatbot-a", json!({"own":own,"grants":["search.items"],"for_ms":{"search.items":300}})).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let o = h.call("chatbot-a", "GET", &format!("/v1/sandboxes/{name}"), None).await.json();
        if o.get("grants").is_none_or(|g| *g == json!([])) {
            assert_eq!(o["own"], json!(["search.items"]));
            assert_eq!(expired_audit(&h, &name).await["own"], json!(["search.items"]));
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{o}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn resume_boot_drops_an_overdue_stored_grant_before_start() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read","b.read"],"for_ms":{"a.read":30000}})).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    // Model a deadline passing while the timer is asleep: resume must perform its own pass.
    let due = hostsided::now_ms() - 1;
    h.sql_exec("UPDATE sandboxes SET grant_until = ?1 WHERE name = ?2", rusqlite::params![json!({"a.read":due}).to_string(), name]);
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["grants"], json!(["b.read"]));
    let boot = h.reqs_to("POST", "/start").last().unwrap().json();
    assert!(boot["grants"].get("a.read").is_none(), "{boot}");
    assert_eq!(expired_audit(&h, &name).await["by"], "time_limit");
}

#[tokio::test]
async fn create_and_resume_refusals_precede_runner_calls() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read"]})).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    let cases = [
        (json!({"for_ms":{}}), "for_ms limits names of a grants list, and this request has none"),
        (json!({"grants":["a.read"],"for_ms":{"a.read":-1}}), "for_ms must map each name to whole milliseconds above 0"),
        (json!({"grants":["a.read"],"for_ms":{"a.read":"1"}}), "for_ms must map each name to whole milliseconds above 0"),
        (json!({"grants":["a.read"],"for_ms":{"b.read":1}}), "for_ms names a capability that grants does not"),
        (json!({"grants":["a.read"],"for_ms":{"a.read":31_536_000_001_u64}}), "for_ms 31536000001 is over 31536000000, the most any host allows"),
        (json!({"until":{}}), "until limits names of a grants list, and this request has none"),
        (json!({"grants":["a.read"],"until":{"a.read":"tomorrow"}}), "until must map each name to a time as the sandbox object shows it"),
        (json!({"grants":["a.read"],"until":{"a.read":"2100-01-01T00:00:00+01:00"}}), "until must map each name to a time as the sandbox object shows it"),
        (json!({"grants":["a.read"],"until":{"a.read":"2027-02-29T00:00:00Z"}}), "until must map each name to a time as the sandbox object shows it"),
        (json!({"grants":["a.read"],"until":{"a.read":"2027-04-31T00:00:00.000Z"}}), "until must map each name to a time as the sandbox object shows it"),
        (json!({"grants":["a.read"],"until":{"b.read":"2100-01-01T00:00:00Z"}}), "until names a capability that grants does not"),
        (json!({"grants":["a.read"],"until":{"a.read":"2020-01-01T00:00:00.000Z"}}), "until names a time already passed"),
        (json!({"grants":["a.read"],"for_ms":{"a.read":1000},"until":{"a.read":"2100-01-01T00:00:00Z"}}), "for_ms and until both limit one name"),
    ];
    for (body, message) in cases {
        for url in ["/v1/sandboxes".to_owned(), format!("/v1/sandboxes/{name}/resume")] {
            let before = h.reqs().len();
            let r = h.call("assistant", "POST", &url, Some(body.clone())).await;
            assert_eq!(r.status, 400, "{}", r.json());
            assert_eq!(r.json()["error"]["message"], message);
            assert_eq!(h.reqs().len(), before);
        }
    }
}

#[tokio::test]
async fn restart_applies_overdue_limit_before_first_answer() {
    use std::process::Stdio;
    let h = start().await;
    let dir = h.dir.join("restarted-broker");
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("config.toml");
    // The test's own uid: the owner of the directory it just made.
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir).unwrap());
    let text = caps(base_config(h.socket.to_str().unwrap(), dir.to_str().unwrap(), uid));
    std::fs::write(&config, text).unwrap();
    let sock = dir.join("assistant/api.sock");
    let launch = || tokio::process::Command::new(env!("CARGO_BIN_EXE_hostsided"))
        .arg("--config").arg(&config).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().unwrap();
    async fn connect(path: &std::path::Path) -> tokio::net::UnixStream {
        // Only ends a test whose broker never comes: a busy machine may take seconds to start one.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            if let Ok(stream) = tokio::net::UnixStream::connect(path).await { return stream; }
            assert!(tokio::time::Instant::now() < deadline, "broker did not listen");
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
    }
    let mut first = launch();
    let stream = connect(&sock).await;
    let request = Req::new("POST", "/v1/sandboxes").json(&json!({"persistent":true,"grants":["a.read"],"for_ms":{"a.read":1500}}));
    let created = send(stream, &request).await.unwrap();
    assert_eq!(created.status, 201, "{}", created.json());
    let name = created.json()["name"].as_str().unwrap().to_owned();
    let db = rusqlite::Connection::open(dir.join("broker.db")).unwrap();
    let stored: String = db.query_row("SELECT grant_until FROM sandboxes WHERE name = ?1", [&name], |r| r.get(0)).unwrap();
    let end = serde_json::from_str::<Value>(&stored).unwrap()["a.read"].as_i64().unwrap();
    assert!(hostsided::now_ms() < end, "grant expired before the broker stopped");
    let audits: i64 = db.query_row("SELECT count(*) FROM audit WHERE sandbox = ?1 AND kind = 'grants' AND details LIKE '%time_limit%'", [&name], |r| r.get(0)).unwrap();
    assert_eq!(audits, 0);
    first.kill().await.unwrap();
    first.wait().await.unwrap();
    while hostsided::now_ms() <= end {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    let mut second = launch();
    let stream = connect(&sock).await;
    let response = send(stream, &Req::new("GET", &format!("/v1/sandboxes/{name}"))).await.unwrap();
    assert_eq!(response.status, 200, "{}", response.json());
    assert_eq!(response.json()["grants"], json!([]));
    assert!(response.json().get("until").is_none());
    let details: String = db.query_row("SELECT details FROM audit WHERE sandbox = ?1 AND kind = 'grants' AND details LIKE '%time_limit%'", [&name], |r| r.get(0)).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&details).unwrap()["by"], "time_limit");
    second.kill().await.unwrap();
    second.wait().await.unwrap();
}

#[tokio::test]
async fn running_resume_without_list_drops_overdue_and_keeps_later_deadline() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read","b.read"],"for_ms":{"a.read":30000,"b.read":40000}})).await;
    let due = hostsided::now_ms() - 1;
    let later = hostsided::now_ms() + 40000;
    h.sql_exec("UPDATE sandboxes SET grant_until = ?1 WHERE name = ?2", rusqlite::params![json!({"a.read":due,"b.read":later}).to_string(), name]);
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["grants"], json!(["b.read"]));
    assert!(r.json()["until"]["b.read"].is_string());
    assert!(r.json()["until"].get("a.read").is_none());
    assert_eq!(expired_audit(&h, &name).await["to"], json!(["b.read"]));
    let details: String = h.sql(&format!("SELECT details FROM audit WHERE sandbox = '{name}' AND kind = 'resume' ORDER BY id DESC LIMIT 1"));
    assert!(serde_json::from_str::<Value>(&details).unwrap().get("until").is_none());
}

#[tokio::test]
async fn control_revoke_clears_time_limits() {
    let h = start_ctl_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read"],"for_ms":{"a.read":30000}})).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", r.json());
    let until: Option<String> = h.sql(&format!("SELECT grant_until FROM sandboxes WHERE name = '{name}'"));
    assert!(until.is_none());
}

#[tokio::test]
async fn expiry_removes_only_expired_scopes_and_resource_limits() {
    let h = start_with(|s| format!("{s}\n[clients.assistant.grants.\"a.read\"]\nscope = {{ repos = [\"org/*\"] }}\nlimits = {{ per_minute = 10 }}\n[clients.assistant.grants.\"b.read\"]\nscope = {{ repos = [\"org/*\"] }}\nlimits = {{ per_minute = 10 }}\n")).await;
    let name = h.create("assistant", json!({
        "persistent":true, "grants":["a.read","b.read"], "for_ms":{"a.read":300,"b.read":30000},
        "narrow":{"a.read":{"repos":["org/a"]},"b.read":{"repos":["org/b"]}},
        "limits":{"a.read":{"per_minute":2},"b.read":{"per_minute":3}}
    })).await;
    let o = await_object(&h, &name, |o| o["grants"] == json!(["b.read"])).await;
    assert!(o["until"]["b.read"].is_string());
    for col in ["grant_scopes", "grant_limits", "grant_until"] {
        let value: String = h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'"));
        let value: Value = serde_json::from_str(&value).unwrap();
        assert!(value.get("a.read").is_none(), "{col}: {value}");
        assert!(value.get("b.read").is_some(), "{col}: {value}");
    }
}

#[tokio::test]
async fn a_duration_equal_to_a_boot_timeout_is_accepted() {
    let h = start_with(caps).await;
    // The pair is large enough that a loaded host's boot (the full suite's) cannot spend it
    // before the runner is asked: what the name checks is that equal is accepted (HS-248).
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent":true,"timeout_ms":10000,"grants":["a.read"],"for_ms":{"a.read":10000}}))).await;
    assert_eq!(r.status, 201, "{}", r.json());
    assert!(r.json()["until"]["a.read"].is_string());
}

#[tokio::test]
async fn overdue_running_row_with_removed_client_is_stopped_and_cleaned_at_restart() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read"],"for_ms":{"a.read":30000}})).await;
    h.sql_exec("UPDATE sandboxes SET grant_until = ?1 WHERE name = ?2", rusqlite::params![json!({"a.read":hostsided::now_ms() - 1}).to_string(), name]);
    let _again = restart(&h, |s| {
        let start = s.find("[clients.assistant]\n").unwrap();
        let end = s.find("[clients.chatbot-a]\n").unwrap();
        let without_client = format!("{}{}", &s[..start], &s[end..]);
        let caps = without_client.find("[clients.assistant.grants.").unwrap();
        without_client[..caps].to_string()
    }).await;
    assert_eq!(h.status_of(&name), "stopped");
    let grants: String = h.sql(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'"));
    assert_eq!(serde_json::from_str::<Value>(&grants).unwrap(), json!([]));
    assert_eq!(expired_audit(&h, &name).await["by"], "time_limit");
}

/// A limit may outlast the session: it keeps its time while the sandbox is stopped, and a resume
/// that keeps it never changes the session's length (`timeout_ms` is the stored one).
#[tokio::test]
async fn a_limit_may_outlast_the_session_and_leaves_its_length_alone() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"timeout_ms":3000,"grants":["a.read"],"for_ms":{"a.read":60000}})).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["timeout_ms"], 3000);
    assert!(r.json()["until"]["a.read"].is_string(), "{}", r.json());
}

/// The object's `until`, to the millisecond, sent back as it was read keeps the end unchanged:
/// the stored end and the audit row's are the same number.
#[tokio::test]
async fn an_until_sent_back_as_read_keeps_the_end_unchanged() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read","b.read"],"for_ms":{"a.read":60000}})).await;
    let o = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await.json();
    let shown = o["until"]["a.read"].as_str().unwrap().to_owned();
    assert_eq!(shown.len(), "2026-12-19T19:51:41.963Z".len(), "to the millisecond: {shown}");
    let stored = || -> Value { serde_json::from_str(&h.sql::<String>(&format!("SELECT grant_until FROM sandboxes WHERE name = '{name}'"))).unwrap() };
    let before = stored()["a.read"].clone();
    let r = h.call("assistant", "PUT", &path(&name), Some(json!({"grants":["a.read","b.read"],"until":{"a.read":shown},"for_ms":{"b.read":30000}}))).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!(r.json()["until"]["a.read"], json!(shown));
    assert!(r.json()["until"]["b.read"].is_string());
    assert_eq!(stored()["a.read"], before);
    let details: String = h.sql(&format!("SELECT details FROM audit WHERE sandbox = '{name}' AND kind = 'grants' ORDER BY id DESC LIMIT 1"));
    assert_eq!(serde_json::from_str::<Value>(&details).unwrap()["until"]["a.read"], before);
    // Whole seconds are taken too.
    let whole = hostsided::rfc3339(hostsided::now_ms() / 1000 + 864_000);
    let r = h.call("assistant", "PUT", &path(&name), Some(json!({"grants":["a.read"],"until":{"a.read":whole}}))).await;
    assert_eq!((r.status, r.json()["until"]["a.read"].as_str()), (200, Some(whole.replace('Z', ".000Z").as_str())), "{}", r.json());
}

/// A resume whose answer was lost leaves a guest running under a `stopped` row: a capability's end
/// stops that guest before the row alone is changed. While the runner can't, the row keeps the
/// grant and the end is tried again.
#[tokio::test]
async fn a_limit_that_ends_after_a_lost_boot_stops_its_guest_first() {
    let h = start_with(caps).await;
    let name = h.create("assistant", json!({"persistent":true,"grants":["a.read","b.read"],"for_ms":{"a.read":600_000}})).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.status, 502);
    assert_eq!((h.status_of(&name).as_str(), h.on_runner(&name).0.as_str()), ("stopped", "running"));
    // The first stop fails before it is applied.
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "no"}})));
    // The end comes now, however long the steps above took: another sandbox's limit wakes the timer,
    // which reads every row's.
    let past = json!({"a.read": hostsided::now_ms() - 1}).to_string();
    assert_eq!(h.sql_exec("UPDATE sandboxes SET grant_until = ?1 WHERE name = ?2", [&past, &name]), 1);
    h.create("assistant", json!({"grants":["a.read"],"for_ms":{"a.read":600_000}})).await;
    h.until("the stop is asked for and refused", |h| h.fake.lock().unwrap().fail_on.is_none()).await;
    let o = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await.json();
    assert_eq!((o["grants"].clone(), h.on_runner(&name).0.as_str()), (json!(["a.read", "b.read"]), "running"), "{o}");
    // Tried again five seconds later.
    h.until("the guest is stopped", |h| h.on_runner(&name).0 == "stopped").await;
    h.until("the row is changed", |h| !h.sql::<String>("SELECT grants FROM sandboxes ORDER BY id LIMIT 1").contains("a.read")).await;
    assert_eq!(expired_audit(&h, &name).await["by"], "time_limit");
}
