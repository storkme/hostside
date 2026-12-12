//! A sandbox's console (HS-57, SPEC.md *The console*): served to its own client while it runs,
//! while it is stopped, and for `[logs] retention_secs` after it is deleted; `logs_until` on
//! the notices of a sandbox that has ended for good; the runner told to keep the console at
//! every delete a client could ask after.

mod common;
use common::*;
use serde_json::{json, Value};

const DAY: i64 = 86_400;
const SLACK: i64 = 30;

fn console_path(name: &str) -> String {
    format!("/v1/sandboxes/{name}/console")
}

/// The console's lines: the data joined, and the last line (which a whole stream ends with).
fn read_lines(r: &Resp) -> (String, Value) {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.headers.get("content-type").and_then(|v| v.to_str().ok()), Some("application/x-ndjson"));
    let lines = r.lines();
    let (last, data) = lines.split_last().expect("at least the cut line");
    let mut text = String::new();
    for l in data {
        assert_eq!(l["stream"], "console", "{l}");
        assert_eq!(l.as_object().unwrap().len(), 2, "{l}");
        text.push_str(l["data"].as_str().unwrap());
    }
    assert_eq!(last.as_object().unwrap().len(), 1, "the last line is the cut alone: {last}");
    (text, last.clone())
}

fn set_console(h: &H, name: &str, bytes: &[u8], cut: bool) {
    let vm = h.vm_id(name);
    let mut f = h.fake.lock().unwrap();
    let vm = f.vms.get_mut(&vm).unwrap();
    vm.console = bytes.to_vec();
    vm.console_cut = cut;
}

fn logs_until(h: &H, name: &str) -> Option<i64> {
    h.db()
        .query_row("SELECT logs_until FROM sandboxes WHERE name = ?1", [name], |r| r.get(0))
        .unwrap()
}

/// The unix ms a delete of `vm` asked the runner to keep its console until (`None`: kept nothing).
fn kept_until(h: &H, vm: &str) -> Option<i64> {
    let dels = h.reqs_to("DELETE", &format!("/v1/vms/{vm}"));
    assert_eq!(dels.len(), 1, "one delete of {vm}");
    match dels[0].query.as_str() {
        "" => None,
        q => Some(q.strip_prefix("keep_until_ms=").expect(q).parse().unwrap()),
    }
}

#[tokio::test]
async fn the_console_of_a_running_and_of_a_stopped_sandbox() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    // Nothing yet: no data line, the cut line alone.
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!(read_lines(&r), (String::new(), json!({"cut": false})));
    // Characters split across the runner's pieces are carried whole to the next line; a byte
    // that is no UTF-8 is U+FFFD; an incomplete character at the very end is too.
    let mut bytes = "boot: é € 🦀\n".as_bytes().to_vec();
    bytes.push(0xFF);
    bytes.extend_from_slice(b"\npanic\n");
    bytes.extend_from_slice(&[0xE2, 0x82]);
    set_console(&h, &name, &bytes, false);
    h.fake.lock().unwrap().console_piece = 3;
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    let (text, last) = read_lines(&r);
    assert_eq!(text, "boot: é € 🦀\n\u{FFFD}\npanic\n\u{FFFD}");
    assert_eq!(last, json!({"cut": false}));
    for l in &r.lines()[..r.lines().len() - 1] {
        assert!(!l["data"].as_str().unwrap().is_empty(), "no empty line for a piece that held part of a character");
    }
    assert!(r.lines().len() > 5, "a line per piece: {}", r.lines().len());
    h.fake.lock().unwrap().console_piece = 0;
    // `tail_bytes` goes to the runner; a tail shorter than the console leaves the start out.
    let r = h.call("assistant", "GET", &format!("{}?tail_bytes=8", console_path(&name)), None).await;
    assert_eq!(read_lines(&r), ("panic\n\u{FFFD}".to_string(), json!({"cut": true})));
    let vm = h.vm_id(&name);
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{vm}/console")).last().unwrap().query, "tail_bytes=8");
    // A console the runner cut to its tail says so.
    set_console(&h, &name, b"the tail", true);
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!(read_lines(&r), ("the tail".to_string(), json!({"cut": true})));
    // Stopped (persistent: kept), it is served as it was.
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!(read_lines(&r).0, "the tail");
    // The query.
    for q in ["tail_bytes=x", "tail_bytes=-1"] {
        let r = h.call("assistant", "GET", &format!("{}?{q}", console_path(&name)), None).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{q}");
    }
    let m = h.metrics().await;
    assert!(m.contains("hostside_requests_total{client=\"assistant\",op=\"console\",status=\"200\"}"), "{m}");
}

/// A deleted sandbox is gone everywhere but here, until its `logs_until`; then it is none.
#[tokio::test]
async fn a_deleted_sandbox_s_console_is_served_until_its_logs_until() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    set_console(&h, &name, b"[ 1.0] Kernel panic - not syncing\n", false);
    let before = hostsided::now();
    let r = h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 204);
    // A client's own delete sends no notice; the console is kept all the same, for a day.
    assert!(h.notices("assistant").await.is_empty());
    let until = logs_until(&h, &name).expect("logs_until set at the delete");
    assert!((before + DAY..=hostsided::now() + DAY).contains(&until), "{until}");
    assert_eq!(kept_until(&h, &vm), Some(until * 1000), "the runner keeps it as long");
    // Gone everywhere else.
    let r = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let r = h.call("assistant", "GET", "/v1/sandboxes", None).await;
    assert!(r.json()["sandboxes"].as_array().unwrap().is_empty());
    let r = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}/commands"), None).await;
    assert_eq!(r.code(), "broker_not_found");
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!(read_lines(&r), ("[ 1.0] Kernel panic - not syncing\n".to_string(), json!({"cut": false})));
    // Another client's looks like none, deleted or not.
    let r = h.call("chatbot-a", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let theirs = h.create("chatbot-a", json!({})).await;
    let r = h.call("assistant", "GET", &console_path(&theirs), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    let r = h.call("assistant", "GET", &console_path("sw-assistant-999"), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    // The runner's pool dropped it early: gone, not none.
    h.fake.lock().unwrap().kept.remove(&vm);
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    // Past its logs_until: none, and the runner is not asked.
    let asked = h.reqs_to("GET", "/console").len();
    h.sql_exec("UPDATE sandboxes SET logs_until = ?1 WHERE name = ?2", rusqlite::params![hostsided::now() - 1, name]);
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    assert_eq!(h.reqs_to("GET", "/console").len(), asked);
}

/// `logs_until` goes on a non-persistent sandbox's `stopped` notice and on a `done` of a
/// delete, never on a persistent one's `stopped`; the delete that follows keeps the console
/// exactly that long.
#[tokio::test]
async fn logs_until_is_on_the_notices_of_a_sandbox_that_ended_for_good() {
    let h = start().await;
    let plain = h.create("assistant", json!({})).await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    let (plain_vm, kept_vm) = (h.vm_id(&plain), h.vm_id(&kept));
    set_console(&h, &plain, b"Kernel panic - not syncing: sysrq triggered crash\n", false);
    {
        let mut f = h.fake.lock().unwrap();
        f.crash(&plain_vm);
        f.crash(&kept_vm);
    }
    h.sweep(0).await;
    let ns = h.notices("assistant").await;
    let by = |n: &str| ns.iter().find(|x| x["sandbox"] == n).unwrap().clone();
    let (p, k) = (by(&plain), by(&kept));
    assert_eq!((p["type"].as_str(), p["reason"].as_str()), (Some("stopped"), Some("crash")));
    let until = logs_until(&h, &plain).unwrap();
    assert_eq!(p["logs_until"], hostsided::rfc3339(until), "{p}");
    assert!(p["logs_until"].as_str().unwrap().ends_with('Z') && p["logs_until"].as_str().unwrap().len() == p["at"].as_str().unwrap().len());
    assert!(k.get("logs_until").is_none(), "a persistent one's console lives as long as it does: {k}");
    assert_eq!(logs_until(&h, &kept), None);
    // The non-persistent one is deleted after its stop, its console kept as the notice said.
    h.until("the delete after the stop", |h| h.status_of(&plain) == "deleted").await;
    assert_eq!(kept_until(&h, &plain_vm), Some(until * 1000));
    let r = h.call("assistant", "GET", &console_path(&plain), None).await;
    assert_eq!(read_lines(&r).0, "Kernel panic - not syncing: sysrq triggered crash\n");
    // The persistent one, stopped, is served from the guest the runner still has.
    let r = h.call("assistant", "GET", &console_path(&kept), None).await;
    assert_eq!(read_lines(&r).1, json!({"cut": false}));
    for n in ns {
        h.call("assistant", "POST", &format!("/v1/notices/{}/ack", n["id"]), None).await;
    }

    // A client's own stop of a non-persistent sandbox: no notice, kept all the same.
    let quiet = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&quiet);
    h.stop("assistant", &quiet).await;
    h.until("the delete after the stop", |h| h.status_of(&quiet) == "deleted").await;
    assert!(h.notices("assistant").await.is_empty());
    assert_eq!(kept_until(&h, &vm), Some(logs_until(&h, &quiet).unwrap() * 1000));

    // The sweep's delete of an unused persistent sandbox: `done` with action delete carries it.
    let name = h.create("chatbot-b", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    h.stop("chatbot-b", &name).await;
    h.sweep(7 * DAY + SLACK).await;
    assert_eq!(h.status_of(&name), "deleted");
    let ns = h.notices("chatbot-b").await;
    let done = ns.iter().find(|n| n["type"] == "done").expect("done/delete");
    assert_eq!(done["action"], "delete");
    let until = logs_until(&h, &name).unwrap();
    assert_eq!(done["logs_until"], hostsided::rfc3339(until));
    assert_eq!(kept_until(&h, &vm), Some(until * 1000));
    for n in ns.iter().filter(|n| n["type"] != "done") {
        assert!(n.get("logs_until").is_none(), "{n}");
    }
}

/// A runner from before the console call answers it with its fallback's 404 `not_found`
/// ("no such call"), for every guest. A read changes nothing: the running sandbox stays
/// running, no notice is sent, and the sweep after it leaves the guest alone.
#[tokio::test]
async fn a_runner_without_the_console_call_ends_no_sandbox() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    let old_runner = || Some(("/console".to_string(), 404, json!({"error": {"code": "not_found", "message": "no such call"}})));
    h.fake.lock().unwrap().fail_on = old_runner();
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    assert_eq!(
        (r.json()["error"]["upstream_status"].as_u64(), r.json()["error"]["upstream_code"].as_str()),
        (Some(404), Some("not_found"))
    );
    assert_eq!(h.status_of(&name), "running");
    assert!(h.notices("assistant").await.is_empty(), "no notice for a read");
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "running");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm), "the sweep left the guest alone");
    assert!(h.reqs_to("DELETE", &format!("/v1/vms/{vm}")).is_empty());
    assert!(h.notices("assistant").await.is_empty());
    // Stopped (persistent), the same.
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    h.fake.lock().unwrap().fail_on = old_runner();
    let r = h.call("assistant", "GET", &console_path(&kept), None).await;
    assert_eq!(r.code(), "broker_upstream");
    assert_eq!(h.status_of(&kept), "stopped");
    h.sweep(0).await;
    assert_eq!(h.status_of(&kept), "stopped");
    // Any other failure of the runner's is a 502 as well, and changes nothing either.
    h.fake.lock().unwrap().fail_on = Some(("/console".to_string(), 500, json!({"error": {"code": "internal", "message": "down"}})));
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(h.status_of(&name), "running");
}

/// A sandbox whose guest the runner lost is `gone`; its stopped notice (not persistent) set
/// its `logs_until`, though nothing was kept. Within that time its console is gone (410);
/// past it, it is none (404), as for a deleted one.
#[tokio::test]
async fn a_gone_sandbox_s_console_is_gone_then_none() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    let ns = h.notices("assistant").await;
    assert_eq!((ns[0]["type"].as_str(), ns[0]["reason"].as_str()), (Some("stopped"), Some("sweep")));
    assert_eq!(ns[0]["logs_until"], hostsided::rfc3339(logs_until(&h, &name).unwrap()));
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (410, "broker_logs_gone"));
    h.sql_exec("UPDATE sandboxes SET logs_until = ?1 WHERE name = ?2", rusqlite::params![hostsided::now() - 1, name]);
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    assert_eq!(h.status_of(&name), "gone");
    // A persistent one that is gone has no logs_until: none at once.
    let kept = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&kept);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!((h.status_of(&kept), logs_until(&h, &kept)), ("gone".to_string(), None));
    let r = h.call("assistant", "GET", &console_path(&kept), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
}

/// A create whose client never had the name keeps nothing of it.
#[tokio::test]
async fn a_failed_create_keeps_no_console() {
    let h = start().await;
    h.fake.lock().unwrap().programs.insert(
        "git".into(),
        Program::Instant { stderr: vec![b"fatal: repository not found\n".to_vec()], stdout: vec![], exit: 128 },
    );
    let body = json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/missing"}}});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(r.code(), "broker_clone_failed");
    let vm: String = h.sql("SELECT vm_id FROM sandboxes WHERE name = 'sw-chatbot-a-1'");
    assert_eq!(kept_until(&h, &vm), None);
    assert!(h.fake.lock().unwrap().kept.is_empty());
    let r = h.call("chatbot-a", "GET", &console_path("sw-chatbot-a-1"), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
}

/// A console whose body breaks off at the runner ends without its last line.
#[tokio::test]
async fn a_console_that_breaks_off_has_no_cut_line() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    set_console(&h, &name, b"first piece, then the runner breaks off", false);
    {
        let mut f = h.fake.lock().unwrap();
        f.console_piece = 6;
        f.console_break = true;
    }
    // The broker's answer had begun (200, the first piece): it can only break off too, and a
    // client reading it sees a body that never ended.
    let r = h.try_send("assistant", &Req::new("GET", &console_path(&name))).await;
    assert!(r.is_err(), "a broken stream has no end: {:?}", r.map(|r| String::from_utf8_lossy(&r.body).to_string()));
    let m = h.metrics().await;
    assert!(m.contains("hostside_requests_total{client=\"assistant\",op=\"console\",status=\"200\"}"), "{m}");
}

/// `[logs] retention_secs`: how long after its end a console is served; 0 serves none after
/// the delete.
#[tokio::test]
async fn the_retention_is_the_config_s() {
    let h = start_with(|c| c + "\n[logs]\nretention_secs = 120\n").await;
    let name = h.create("assistant", json!({})).await;
    let before = hostsided::now();
    assert_eq!(h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await.status, 204);
    let until = logs_until(&h, &name).unwrap();
    assert!((before + 120..=hostsided::now() + 120).contains(&until), "{until}");
    assert_eq!(h.call("assistant", "GET", &console_path(&name), None).await.status, 200);

    let h = start_with(|c| c + "\n[logs]\nretention_secs = 0\n").await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    assert_eq!(h.call("assistant", "DELETE", &format!("/v1/sandboxes/{name}"), None).await.status, 204);
    let r = h.call("assistant", "GET", &console_path(&name), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"));
    // The runner is told a time already past: it keeps nothing.
    assert!(kept_until(&h, &vm).unwrap() <= hostsided::now() * 1000);
    assert!(h.fake.lock().unwrap().kept.is_empty());

    let path = h.dir.join("bad.toml");
    let text = std::fs::read_to_string(&h.config).unwrap().replace("retention_secs = 0", "retention_days = 1");
    std::fs::write(&path, text).unwrap();
    let (code, _, err) = check_config(&path);
    assert_ne!(code, Some(0), "an unknown key of [logs] is refused: {err}");
}
