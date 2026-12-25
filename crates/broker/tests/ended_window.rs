//! HS-97: calls on a sandbox whose guest ended on its own (its deadline, a crash) while its row
//! still says `running`, before the sweep has recorded the end. Each answers what SPEC.md says
//! of a sandbox that is not running, and none of it is logged as the broker's fault.

mod common;
use common::*;
use common::fake_runner::Program;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};

const ME: &str = "assistant";

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn ctl(name: &str, rest: &str) -> String {
    format!("/control/v1/sandboxes/{name}{rest}")
}

/// The broker's log of this whole binary: a test looks for lines that name its own sandbox, or
/// for ones no test here may make.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logs() -> &'static Logs {
    static INIT: OnceLock<Logs> = OnceLock::new();
    INIT.get_or_init(|| {
        let l = Logs::default();
        let w = l.clone();
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter(tracing_subscriber::EnvFilter::new("hostsided=info"))
            .with_writer(move || w.clone())
            .init();
        l
    })
}

/// No line of the log is an ERROR: nothing in this file is anyone's fault.
fn no_errors() {
    let text = String::from_utf8_lossy(&logs().0.lock().unwrap()).to_string();
    let errors: Vec<&str> = text.lines().filter(|l| l.contains("ERROR")).collect();
    assert!(errors.is_empty(), "{errors:?}");
}

async fn started() -> H {
    logs();
    let h = start_ctl_with(|b| {
        format!(
            "{b}\n[clients.assistant.grants.\"gh.read\"]\nscope = {{ repos = [\"org/repo\"] }}\n\
             [clients.assistant.grants.\"local.kv\"]\negress = false\n"
        )
    })
    .await;
    h.fake.lock().unwrap().programs.insert("bg".into(), Program::detached());
    h
}

async fn kept(h: &H) -> String {
    h.create(ME, json!({"persistent": true, "profile": "deps-npm", "grants": ["gh.read", "local.kv"]})).await
}

fn crash(h: &H, name: &str) {
    let vm = h.vm_id(name);
    h.fake.lock().unwrap().crash(&vm);
    assert_eq!(h.status_of(name), "running", "the sweep has not seen it");
}

fn audits(h: &H, kind: &str, name: &str) -> Vec<Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = ?1 AND sandbox = ?2 ORDER BY id").unwrap();
    st.query_map([kind, name], |r| Ok(serde_json::from_str(&r.get::<_, String>(0)?).unwrap()))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The `stopped` notices of a sandbox: each one's reason.
async fn stopped_reasons(h: &H, name: &str) -> Vec<String> {
    h.notices(ME)
        .await
        .iter()
        .filter(|n| n["type"] == "stopped" && n["sandbox"] == name)
        .map(|n| n["reason"].as_str().unwrap().to_string())
        .collect()
}

/// Every call that needs the guest is `broker_not_running`, says that the session has ended, and
/// leaves the end to the sweep, which records it once, under the guest's own reason.
#[tokio::test]
async fn a_call_that_needs_the_guest_says_the_session_has_ended() {
    let h = started().await;
    let name = kept(&h).await;
    let r = h.call(ME, "POST", &sb(&name, "/commands"), Some(json!({"command": "bg", "detach": true}))).await;
    let c = r.json()["id"].as_str().unwrap().to_string();
    crash(&h, &name);
    let calls = [
        ("POST", "/extend".to_string(), Some(json!({"ms": 1000}))),
        ("PUT", "/profile".into(), Some(json!({"profile": "deny-all"}))),
        ("PUT", "/grants".into(), Some(json!({"grants": ["local.kv"]}))),
        ("PUT", "/grants".into(), Some(json!({"grants": []}))),
        ("POST", "/commands".into(), Some(json!({"command": "true"}))),
        ("POST", "/commands".into(), Some(json!({"command": "bg", "detach": true}))),
        ("GET", format!("/commands/{c}/logs"), None),
        ("GET", format!("/commands/{c}/logs?follow=false"), None),
        ("GET", "/commands/daemon/logs".into(), None),
        ("POST", format!("/commands/{c}/kill"), None),
        ("GET", "/files?path=x".into(), None),
    ];
    let mut answers = vec![];
    for (method, path, body) in calls {
        answers.push((format!("{method} {path}"), h.call(ME, method, &sb(&name, &path), body).await));
    }
    let path = sb(&name, "/files");
    answers.push(("PUT /files".into(), h.send(ME, &Req::new("PUT", &path).gzip(targz(&[("a", b"b")]))).await));
    let path = sb(&name, "/stream?port=8080");
    let mut stream = Req::new("POST", &path);
    stream.headers.push(("connection", "upgrade".into()));
    stream.headers.push(("upgrade", "hostside-stream".into()));
    answers.push(("POST /stream".into(), h.send(ME, &stream).await));
    for (call, r) in &answers {
        assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{call}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.json()["error"]["message"], format!("{name}'s session has ended"), "{call}");
    }
    assert_eq!(h.status_of(&name), "running", "the end is the sweep's to record");
    assert!(h.reqs_to("POST", "/stop").is_empty(), "no refused change tried to stop a guest that is down");
    // What the row held is as it was: neither refused change was written.
    let v = h.call(ME, "GET", &sb(&name, ""), None).await.json();
    assert_eq!((v["profile"].clone(), v["grants"].clone()), (json!("deps-npm"), json!(["gh.read", "local.kv"])), "{v}");
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(stopped_reasons(&h, &name).await, ["crash"]);
    assert_eq!(audits(&h, "session", &name).len(), 1);
    no_errors();
}

/// The operator's revoke: 200, as a stopped sandbox's; the end is recorded at once, as the
/// guest's own, and what the sandbox held is gone at its next resume.
#[tokio::test]
async fn a_control_revoke_records_the_end_and_answers_as_for_a_stopped_sandbox() {
    let h = started().await;
    let name = kept(&h).await;
    crash(&h, &name);
    let r = h.ctl("POST", &ctl(&name, "/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(
        (v["status"].clone(), v["changed"].clone(), v["stopped"].clone(), v["grants"].clone(), v["profile"].clone()),
        (json!("stopped"), json!(true), json!(false), json!([]), json!("deny-all")),
        "{v}"
    );
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(stopped_reasons(&h, &name).await, ["crash"], "the guest's own end, not the operator's stop");
    let sessions = audits(&h, "session", &name);
    assert_eq!((sessions.len(), sessions[0]["end"].clone()), (1, json!("crash")), "{sessions:?}");
    assert!(audits(&h, "stop", &name).is_empty(), "nothing was stopped by the revoke");
    let (profile, grants) = (audits(&h, "profile", &name), audits(&h, "grants", &name));
    assert_eq!((profile.len(), profile[0]["by"].clone()), (1, json!("control")), "{profile:?}");
    assert_eq!((grants.len(), grants[0]["from"].clone(), grants[0]["to"].clone()), (1, json!(["gh.read", "local.kv"]), json!([])), "{grants:?}");
    let m = h.metrics().await;
    assert!(m.contains("hostside_control_actions_total{action=\"revoke\"} 1"), "{m}");
    assert!(m.contains("hostside_control_actions_total{action=\"revoke_stop\"} 0"), "{m}");
    // Again, now a stopped sandbox's: nothing left to change.
    let again = h.ctl("POST", &ctl(&name, "/revoke"), None).await;
    assert_eq!((again.status, again.json()["changed"].clone()), (200, json!(false)));
    let r = h.call(ME, "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", r.json());
    assert_eq!((r.json()["profile"].clone(), r.json()["grants"].clone()), (json!("deny-all"), json!([])), "it resumes shut");
    no_errors();
}

/// One that is not kept is deleted with its end, as any end of it is.
#[tokio::test]
async fn a_control_revoke_of_a_throwaway_whose_guest_ended_is_answered_too() {
    let h = started().await;
    let name = h.create(ME, json!({"grants": ["gh.read"]})).await;
    crash(&h, &name);
    let r = h.ctl("POST", &ctl(&name, "/revoke"), None).await;
    assert_eq!((r.status, r.json()["status"].clone()), (200, json!("stopped")), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "deleted");
    assert_eq!(audits(&h, "session", &name).len(), 1);
    no_errors();
}

/// A grant whose time ran out on a guest that has ended: its end is recorded as its own, and the
/// grant is gone from the row.
#[tokio::test]
async fn an_expired_grant_of_an_ended_guest_is_removed_and_the_end_recorded() {
    let h = started().await;
    let name = kept(&h).await;
    let r = h
        .call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["gh.read", "local.kv"], "for_ms": {"gh.read": 1500}})))
        .await;
    assert_eq!(r.status, 200, "{}", r.json());
    crash(&h, &name);
    h.until("the grant's time runs out", |h| h.status_of(&name) == "stopped" && audits(h, "grants", &name).len() == 2).await;
    assert_eq!(audits(&h, "grants", &name)[1]["by"], "time_limit");
    assert_eq!(h.call(ME, "GET", &sb(&name, ""), None).await.json()["grants"], json!(["local.kv"]));
    assert_eq!(stopped_reasons(&h, &name).await, ["crash"]);
    no_errors();
}

/// The same of a client the config no longer has: with no policy to send, the guest is to be
/// stopped, and the stop finds one that has ended (HS-254).
#[tokio::test]
async fn an_expired_grant_of_a_removed_client_s_ended_guest_records_the_end() {
    let h = started().await;
    let name = h.create(ME, json!({"persistent": true, "grants": ["local.kv"]})).await;
    crash(&h, &name);
    // Written past the first broker, whose timer sleeps on: the second one's acts, at its start.
    h.sql_exec("UPDATE sandboxes SET grant_until = ?1 WHERE name = ?2", rusqlite::params![json!({"local.kv": hostsided::now_ms() - 1}).to_string(), name]);
    let _again = restart(&h, |s| {
        let (start, end) = (s.find("[clients.assistant]\n").unwrap(), s.find("[clients.chatbot-a]\n").unwrap());
        let rest = format!("{}{}", &s[..start], &s[end..]);
        let grants = rest.find("[clients.assistant.grants.").unwrap();
        rest[..grants].to_string()
    })
    .await;
    h.until("the grant's time runs out", |h| !audits(h, "grants", &name).is_empty()).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(audits(&h, "grants", &name)[0]["by"], "time_limit");
    let sessions = audits(&h, "session", &name);
    assert_eq!((sessions.len(), sessions[0]["end"].clone()), (1, json!("crash")), "{sessions:?}");
    assert_eq!(h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'")), "[]");
    no_errors();
}

/// The sweep's own stop of an idle sandbox, and its own cut of a network, meet a guest that ended
/// after the pass read the runners' lists: neither is the broker's stop, and neither is an error.
#[tokio::test]
async fn a_guest_that_ends_under_the_sweeps_own_stop_or_cut_ends_as_itself() {
    for (call, offset) in [("POST /v1/vms/{vm}/stop", 630), ("PUT /v1/vms/{vm}/names", 930)] {
        let h = started().await;
        let name = kept(&h).await;
        if offset == 930 {
            // Used just now, as that pass counts it: the idle rule is not the one that acts.
            h.sql_exec("UPDATE sandboxes SET last_used = last_used + 930 WHERE name = ?1", rusqlite::params![name]);
        }
        let vm = h.vm_id(&name);
        let call = call.replace("{vm}", &vm);
        h.fake.lock().unwrap().end_before = Some((call.clone(), vm));
        h.sweep(offset).await;
        assert!(h.fake.lock().unwrap().end_before.is_none(), "the sweep never made its call: {call}");
        h.sweep(0).await;
        assert_eq!(h.status_of(&name), "stopped", "{call}");
        assert_eq!(stopped_reasons(&h, &name).await, ["crash"], "{call}");
        assert_eq!(audits(&h, "session", &name).len(), 1, "{call}");
    }
    no_errors();
}
