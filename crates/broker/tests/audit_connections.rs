//! The connection audit (HS-111; SPEC.md, *The audit*; ADR-0011): a client's
//! `audit_connections` sends the field to a runner whose health said it keeps
//! records and to no other; at a session's end, however the broker comes to
//! record it, the records are read from the runner once and written as one
//! `connection` row each, at the attempt's time, with one for the session's
//! total; a set that is not whole says `lost`; nothing of them is logged,
//! counted, or answered over `/v1`.

mod common;
use common::*;
use hostsided::admin;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn on(c: String) -> String {
    c.replace("[clients.chatbot-a]\n", "[clients.chatbot-a]\naudit_connections = true\n")
}

#[derive(Debug, Clone)]
struct Row {
    at: i64,
    kind: String,
    details: Value,
}

fn rows(h: &H) -> Vec<Row> {
    let db = h.db();
    let mut st = db.prepare("SELECT at, kind, details FROM audit ORDER BY id").unwrap();
    st.query_map([], |r| {
        let d: String = r.get(2)?;
        Ok(Row { at: r.get(0)?, kind: r.get(1)?, details: serde_json::from_str(&d).unwrap() })
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// The `connection` rows: the records.
fn connections(h: &H) -> Vec<Row> {
    rows(h).into_iter().filter(|r| r.kind == "connection").collect()
}

/// The `connection` rows and the `connection_total` ones, in the table's order.
fn connection_rows(h: &H) -> Vec<Row> {
    rows(h).into_iter().filter(|r| r.kind.starts_with("connection")).collect()
}

fn set_connections(h: &H, name: &str, v: Value) {
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(name)).unwrap().connections = v;
}

/// The attempt times are moments ago, as the proxy's clock (the host's) gives them: the
/// audit's retention prunes by a row's `at`, and a record's row is at its attempt.
///
/// Read once for the whole test binary: the clock is in whole seconds, so two reads on either
/// side of a second's turn would differ by 1000, and a test compares a row's time with one.
fn base_ms() -> i64 {
    static BASE: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| hostsided::now() * 1000 - 10_000)
}

fn records() -> Value {
    let b = base_ms();
    json!([
        {"at_ms": b + 1, "host": "records.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 10, "ingress_bytes": 20, "duration_ms": 30},
        {"at_ms": b + 2, "host": "other-records.example.net", "port": 8443, "outcome": "not_allowed", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 2},
    ])
}

fn total() -> Value {
    json!({"count": 2, "at_ms": base_ms() + 5, "egress_bytes": 7, "ingress_bytes": 9, "duration_ms": 11})
}

/// A whole set: every attempt has its row, so there is no total (`null`, as the runner
/// answers a session without omitted attempts).
fn whole(session: u64) -> Value {
    json!({"session": session, "connections": records(), "total": null, "lost": false})
}

/// A whole set with two attempts left without rows: the total counts them.
fn capped(session: u64) -> Value {
    json!({"session": session, "connections": records(), "total": total(), "lost": false})
}

/// The session row of the named sandbox's last session.
fn session_row(h: &H, name: &str) -> Row {
    let sid = h.sid(name);
    rows(h).into_iter().rfind(|r| r.kind == "session" && r.details["session"] == sid).expect("the session row")
}

/// The setting on, a runner that keeps records: the create's body carries the field, the
/// guest object says the session keeps them, and at the stop the broker reads them from the
/// runner once and writes one row per record, at the attempt's time, and one for the total,
/// with the session's row as it was.
#[tokio::test]
async fn a_session_that_kept_records_has_a_row_per_record_and_one_for_its_total() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await; // the broker's first read of its runner's health
    let name = h.create(me, json!({"profile": "github", "persistent": true})).await;
    let body = h.reqs_to("POST", "/v1/vms").into_iter().find(|r| r.body.first() == Some(&b'{')).expect("the create");
    let body: Value = serde_json::from_slice(&body.body).unwrap();
    assert_eq!(body["audit_connections"], true, "the field, to a runner whose health said it keeps records");
    let vm = h.vm_id(&name);
    assert!(h.fake.lock().unwrap().vms[&vm].audit_connections);
    assert_eq!(h.fake.lock().unwrap().vms[&vm].obj(&vm)["audit_connections"], true, "the guest object says so");
    set_connections(&h, &name, whole(1));
    let stopped = h.stop(me, &name).await;
    assert_eq!(stopped.status, 200, "{}", String::from_utf8_lossy(&stopped.body));
    let sid = h.sid(&name);
    assert!(h.reqs_to("GET", "/connections").iter().any(|r| r.path == format!("/v1/vms/{vm}/connections")), "read once, before the end is recorded");

    let all = rows(&h);
    let kinds: Vec<&str> = all.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(kinds, ["create", "session", "connection", "connection", "stop"], "{all:#?}");
    let c = connections(&h);
    let b = base_ms();
    assert_eq!(c[0].at, b + 1, "a record's row is at its attempt's time");
    assert_eq!(c[0].details, json!({"session": sid, "host": "records.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 10, "ingress_bytes": 20, "duration_ms": 30}), "the contract's fields, and no other");
    assert_eq!(c[1].at, b + 2);
    assert_eq!(c[1].details["outcome"], "not_allowed");
    let session = &all[1];
    assert_eq!(session.details["connections"], "on", "the session's row says the setting the session ran with");
    assert!(session.details.get("connections_lost").is_none() && session.details.get("connections_capped").is_none(), "whole, none omitted: no flag: {}", session.details);
    assert!(session.details["usage"]["egress_bytes"].is_number(), "the session's row is as it was");

    // Attempts omitted: one row for the total, at the earliest start among them, and the
    // session's row says so.
    set_connections(&h, &name, capped(2));
    assert_eq!(h.call(me, "POST", &sb(&name, "/resume"), Some(json!({}))).await.status, 200);
    let start = h.reqs_to("POST", "/start").into_iter().last().expect("the start");
    assert_eq!(serde_json::from_slice::<Value>(&start.body).unwrap()["audit_connections"], true, "a resume is asked too");
    h.stop(me, &name).await;
    let c = connection_rows(&h);
    assert_eq!(c.len(), 5, "two sessions' records, and the total");
    assert_eq!(c[4].kind, "connection_total", "only the second session's: the first omitted none");
    assert_eq!(c[4].at, b + 5, "the total's row is at the earliest start among its attempts");
    assert_eq!(c[4].details, json!({"session": h.sid(&name), "count": 2, "egress_bytes": 7, "ingress_bytes": 9, "duration_ms": 11}));
    let session = session_row(&h, &name);
    assert_eq!((session.details["connections"].as_str(), session.details["connections_capped"].as_bool(), session.details.get("connections_lost")), (Some("on"), Some(true), None), "{}", session.details);
    assert!(c[..2].iter().all(|r| r.details["session"] != h.sid(&name)), "the earlier session's rows are its own");

    // The admin's `--kind connection` reads the records alone, `--kind connection_total`
    // the total, and the session's row shows as the others do.
    let read = admin::query(&h.db(), Some(me), Some(&name), Some("connection"), None).unwrap();
    assert_eq!(read.len(), 4, "{read:#?}");
    let read = admin::query(&h.db(), Some(me), Some(&name), Some("connection_total"), None).unwrap();
    assert_eq!(read.len(), 1, "{read:#?}");
    assert_eq!(read[0].kind, "connection_total");
}

/// The setting off, or a runner from before the records: the field is never sent, the guest
/// object says nothing, no records are read, and no row is written.
#[tokio::test]
async fn the_setting_off_or_a_runner_from_before_sends_no_field_and_writes_no_row() {
    let h = start().await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({})).await;
    let body = h.reqs_to("POST", "/v1/vms").into_iter().find(|r| r.body.first() == Some(&b'{')).unwrap();
    assert!(serde_json::from_slice::<Value>(&body.body).unwrap().get("audit_connections").is_none(), "off: no field");
    set_connections(&h, &name, whole(1));
    h.stop(me, &name).await;
    assert!(connections(&h).is_empty(), "no rows");
    assert!(!h.reqs_to("GET", "/connections").iter().any(|r| r.path.contains("connections")), "not read");
    let session = session_row(&h, &name);
    assert_eq!(session.details["connections"], "off", "the session's row says off, and no flag: {}", session.details);
    assert!(session.details.get("connections_lost").is_none() && session.details.get("connections_capped").is_none(), "{}", session.details);

    // A runner from before: its health says nothing of `connection_audit`, so the field is
    // never sent (it would be refused), and the session runs without records.
    let h = start_with(on).await;
    h.fake.lock().unwrap().connection_audit = None;
    h.sweep(0).await;
    let name = h.create(me, json!({})).await;
    let body = h.reqs_to("POST", "/v1/vms").into_iter().find(|r| r.body.first() == Some(&b'{')).unwrap();
    assert!(serde_json::from_slice::<Value>(&body.body).unwrap().get("audit_connections").is_none(), "never to a runner from before");
    let vm = h.vm_id(&name);
    assert!(h.fake.lock().unwrap().vms[&vm].obj(&vm).get("audit_connections").is_none());
    set_connections(&h, &name, whole(1));
    h.stop(me, &name).await;
    assert!(connections(&h).is_empty());
    let session = session_row(&h, &name);
    // Asked of the operator, not honored under the skew: off and lost, never a complete empty
    // record nor an intentionally off session (SPEC.md, *Connection audit*).
    assert_eq!((session.details["connections"].as_str(), session.details["connections_lost"].as_bool()), (Some("off"), Some(true)), "asked, and ran without it: off and lost: {}", session.details);
    let asked: i64 = h.db().query_row("SELECT audit_asked FROM sandboxes WHERE name = ?1", [name.as_str()], |r| r.get(0)).unwrap();
    assert_eq!(asked, 1, "the row remembers the ask, apart from whether the field was sent");
}

/// Asked, and not honored: a runner that keeps records boots the session with a proxy from
/// before, which cannot, and reports the session off. The broker asked, so the session's row
/// says off and lost, and reads nothing: not a complete empty record.
#[tokio::test]
async fn a_session_asked_the_setting_that_ran_without_it_is_off_and_lost() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({})).await;
    let vm = h.vm_id(&name);
    assert!(h.fake.lock().unwrap().vms[&vm].audit_connections, "asked");
    // The runner's guest object, as a proxy from before makes it: the session off.
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().audit_connections = false;
    set_connections(&h, &name, whole(1));
    h.stop(me, &name).await;
    let session = session_row(&h, &name);
    assert_eq!((session.details["connections"].as_str(), session.details["connections_lost"].as_bool()), (Some("off"), Some(true)), "{}", session.details);
    assert!(connections(&h).is_empty() && !h.reqs_to("GET", "/connections").iter().any(|r| r.path.contains("connections")), "nothing read, nothing written");
    let asked: i64 = h.db().query_row("SELECT audit_asked FROM sandboxes WHERE name = ?1", [name.as_str()], |r| r.get(0)).unwrap();
    assert_eq!(asked, 1, "the row remembers the ask");
}

/// A resume's ask is the row's before its boot (HS-111): the setting was off for an earlier
/// session and is on since; a resume against a runner from before, which is never sent the
/// field, boots but its answer is lost, so the row stays `stopped` under the pending session
/// and the sweep stops that guest as a stray. Its session row says off and lost (asked, and it
/// ran without the records), never the earlier session's intentionally off one.
#[tokio::test]
async fn a_stray_resume_ends_under_the_setting_its_boot_was_asked() {
    let h = start().await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({"persistent": true})).await;
    h.stop(me, &name).await;
    let first = session_row(&h, &name);
    assert_eq!((first.details["connections"].as_str(), first.details.get("connections_lost")), (Some("off"), None), "the earlier session: never asked, off and not lost: {}", first.details);
    // The setting on since; a runner from before, whose health says nothing of records.
    let r = restart(&h, on).await;
    h.fake.lock().unwrap().connection_audit = None;
    sweep_on(&r, 0).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_start_after_boot = true;
    let resumed = h.call(me, "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!((resumed.status, resumed.json()["error"]["code"].as_str()), (502, Some("broker_upstream")), "the boot's answer was lost: {}", String::from_utf8_lossy(&resumed.body));
    assert!(h.reqs_to("POST", "/start").iter().all(|s| serde_json::from_slice::<Value>(&s.body).unwrap().get("audit_connections").is_none()), "never the field, to a runner from before");
    assert_eq!((h.status_of(&name), h.on_runner(&name).0), ("stopped".to_string(), "running".to_string()), "the row stays stopped under the pending session; its guest runs");
    let asked = || -> i64 { h.db().query_row("SELECT audit_asked FROM sandboxes WHERE name = ?1", [name.as_str()], |s| s.get(0)).unwrap() };
    assert_eq!(asked(), 1, "the row remembers the ask before the boot, not the earlier session's");
    sweep_on(&r, 0).await;
    assert_eq!((h.status_of(&name), h.on_runner(&name).0), ("stopped".to_string(), "stopped".to_string()), "stopped as a stray; the row as it was");
    let session = session_row(&h, &name);
    assert_eq!((session.details["connections"].as_str(), session.details["connections_lost"].as_bool()), (Some("off"), Some(true)), "asked, and ran without it: off and lost: {}", session.details);
    assert!(connections(&h).is_empty() && !h.reqs_to("GET", "/connections").iter().any(|c| c.path == format!("/v1/vms/{vm}/connections")), "nothing read, nothing written: a session that ran without records has none to read");
}

/// However the broker comes to record the end, the rows are written: by a delete of a running
/// sandbox, by a crash on the runner the sweep finds, and by the deadline.
#[tokio::test]
async fn the_rows_are_written_however_the_end_is_recorded() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    // A delete of a running sandbox: stopped first, its records read, then deleted.
    let del = h.create(me, json!({})).await;
    set_connections(&h, &del, whole(1));
    assert_eq!(h.call(me, "DELETE", &sb(&del, ""), None).await.status, 204);
    assert_eq!(connections(&h).len(), 2, "a delete's end writes them");
    assert_eq!(session_row(&h, &del).details["connections"], "on", "its session row too");
    // A crash on the runner: the sweep records the end.
    let crashed = h.create(me, json!({"persistent": true})).await;
    set_connections(&h, &crashed, whole(1));
    h.fake.lock().unwrap().crash(&h.vm_id(&crashed));
    h.sweep(0).await;
    assert_eq!(h.status_of(&crashed), "stopped");
    assert_eq!(connections(&h).len(), 4, "the sweep's end writes them");
    assert_eq!(connections(&h)[2..].iter().map(|r| r.details["session"].clone()).collect::<Vec<_>>(), vec![json!(h.sid(&crashed)); 2]);
    assert_eq!(session_row(&h, &crashed).details["connections"], "on");
    // The deadline: ended by the runner, found by the sweep. The session's length is an
    // ordinary one — a short one could run out inside the create itself, under load, before
    // the test has set the records — and the moment of the end is the test's: the fake ends
    // the guest as its deadline would (`deadline`, the same word and shape `tick` ends a
    // past-deadline guest with), so what is left to the sweep is the deadline end itself.
    let timed = h.create(me, json!({"timeout_ms": 60_000})).await;
    set_connections(&h, &timed, whole(1));
    h.fake.lock().unwrap().deadline(&h.vm_id(&timed));
    h.sweep(0).await;
    assert!(matches!(h.status_of(&timed).as_str(), "stopped" | "deleted"), "ended by its deadline (not persistent: deleted at once)");
    assert_eq!(connections(&h).len(), 6, "the deadline's end writes them before the delete");
}

/// A set the runner says is lost, one with a record that is not the proxy's, and one the
/// runner did not answer at all: the total's row says `lost`, and nothing of what was dropped
/// is kept, logged or answered.
#[tokio::test]
async fn a_lost_set_says_so_and_a_record_that_is_not_the_proxy_s_is_not_kept() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    // Lost, as the runner says: the session's row alone, with its flag.
    let lost = h.create(me, json!({})).await;
    set_connections(&h, &lost, json!({"session": 1, "connections": [], "total": null, "lost": true}));
    h.stop(me, &lost).await;
    assert!(connections(&h).is_empty(), "no record, no total");
    let session = session_row(&h, &lost);
    assert_eq!((session.details["connections"].as_str(), session.details["connections_lost"].as_bool()), (Some("on"), Some(true)), "{}", session.details);
    // Not the proxy's: an address for a host, a made-up outcome, a port that is not one; a
    // negative count is clamped, not dropped. The valid ones are kept, in acceptance order
    // whatever the order they came in, and the set is lost; the total's row counts the rest.
    let mixed = h.create(me, json!({})).await;
    set_connections(
        &h,
        &mixed,
        json!({"session": 1, "connections": [
            {"at_ms": base_ms() + 4, "host": "late.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3},
            {"at_ms": base_ms() + 3, "host": "192.0.2.1", "port": 443, "outcome": "both_fin", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3},
            {"at_ms": base_ms() + 2, "host": "early.example.net", "port": 443, "outcome": "made_up", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3},
            {"at_ms": base_ms() + 1, "host": "early.example.net", "port": 70000, "outcome": "guest_rst", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3},
            {"at_ms": base_ms(), "host": "negative.example.net", "port": 443, "outcome": "guest_rst", "egress_bytes": -1, "ingress_bytes": 2, "duration_ms": 3},
        ], "total": total(), "lost": false}),
    );
    h.stop(me, &mixed).await;
    let c = connection_rows(&h);
    let kept = &c[..];
    assert_eq!(kept.len(), 3, "two records, and the total");
    assert_eq!(kept[0].details["host"], "negative.example.net", "in acceptance order");
    assert_eq!(kept[0].details["egress_bytes"], 0, "a negative count, clamped");
    assert_eq!(kept[1].details["host"], "late.example.net");
    assert_eq!(kept[2].kind, "connection_total");
    assert_eq!(kept[2].details, json!({"session": h.sid(&mixed), "count": 2, "egress_bytes": 7, "ingress_bytes": 9, "duration_ms": 11}), "the total as the runner gave it");
    let session = session_row(&h, &mixed);
    assert_eq!((session.details["connections_lost"].as_bool(), session.details["connections_capped"].as_bool()), (Some(true), Some(true)), "{}", session.details);
    let db = {
        let mut all = std::fs::read(h.dir.join("broker.db")).unwrap();
        all.extend(std::fs::read(h.dir.join("broker.db-wal")).unwrap_or_default());
        all
    };
    for needle in ["192.0.2.1", "made_up", "70000"] {
        assert!(!db.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle}: nowhere in the database");
    }
    let kept_host = "negative.example.net";
    assert!(db.windows(kept_host.len()).any(|w| w == kept_host.as_bytes()), "a kept record's host is in the database");
    // The runner does not answer: the stop goes on, and the session's row says lost.
    let deaf = h.create(me, json!({})).await;
    set_connections(&h, &deaf, whole(1));
    let vm = h.vm_id(&deaf);
    h.fake.lock().unwrap().fail_on = Some((format!("GET /v1/vms/{vm}/connections"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    let stopped = h.stop(me, &deaf).await;
    assert_eq!(stopped.status, 200, "the end goes on");
    assert_eq!(connection_rows(&h).len(), 3, "no row of the deaf session's records: the earlier two records and the total alone");
    let session = session_row(&h, &deaf);
    assert_eq!(session.details["connections_lost"], true, "{}", session.details);
    assert_eq!(h.status_of(&deaf), "stopped");
}

/// An end the runner recorded while the broker was gone (its guest ended on its own) is
/// found by the restarted broker's sweep and written once: a second pass adds nothing.
#[tokio::test]
async fn an_end_found_after_a_restart_is_written_once() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({"persistent": true})).await;
    set_connections(&h, &name, whole(1));
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    let r = restart(&h, |c| c).await;
    assert_eq!(connections(&h).len(), 0, "nothing before the sweep");
    sweep_on(&r, 0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(connections(&h).len(), 2, "the sweep's end reads them and writes them");
    sweep_on(&r, 0).await;
    h.sweep(0).await;
    assert_eq!(connections(&h).len(), 2, "once per session: a second pass adds nothing");
    let reads = h.reqs_to("GET", "/connections").len();
    sweep_on(&r, 0).await;
    assert_eq!(h.reqs_to("GET", "/connections").len(), reads, "and asks the runner no more");
}

/// A write that fails leaves the end unrecorded, never half-recorded, and it is retried
/// (HS-111): with the audit refusing a `connection` row (a trigger, as a full disk would), the
/// runner's guest is stopped, but the row runs on, no session row is written either, and the
/// stop does not answer as one that succeeded (a delete or a start would follow that by
/// letting the guest and its records go): `internal`. Once the row can be written, the sweep
/// finds the guest stopped and writes the end whole, once: a second pass adds nothing.
#[tokio::test]
async fn a_failed_write_leaves_the_end_unrecorded_until_it_can_be_written_whole() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({"persistent": true})).await;
    set_connections(&h, &name, whole(1));
    h.sql_exec("CREATE TRIGGER no_connection BEFORE INSERT ON audit WHEN NEW.kind = 'connection' BEGIN SELECT RAISE(ABORT, 'refused'); END", []);
    let stopped = h.call(me, "POST", &sb(&name, "/stop"), None).await;
    assert_eq!((stopped.status, stopped.json()["error"]["code"].as_str()), (500, Some("broker_internal")), "not a stop that succeeded: {}", String::from_utf8_lossy(&stopped.body));
    let vm = h.vm_id(&name);
    assert_eq!(h.fake.lock().unwrap().vms[&vm].state, "stopped", "the guest is stopped on the runner");
    assert_eq!(h.status_of(&name), "running", "the row runs on: the transition is not committed without its rows");
    // (The stop's own row, `{"was": "running"}`, is written as ever: the call was made.)
    assert!(rows(&h).iter().all(|r| !matches!(r.kind.as_str(), "session" | "connection" | "connection_total")), "no session row and no record: {:#?}", rows(&h));
    h.sql_exec("DROP TRIGGER no_connection", []);
    // The sweep finds the runner's guest stopped, and records the end as a crash's: whole.
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped", "recorded at last");
    let all = rows(&h);
    let session = all.iter().position(|r| r.kind == "session").expect("the session row");
    let c = connection_rows(&h);
    assert_eq!(c.len(), 2, "both records: {c:#?}");
    assert!(all[session + 1].kind.starts_with("connection"), "written after the session's row, in its transaction");
    assert_eq!(all[session].details["connections"], "on");
    assert!(all[session].details.get("connections_lost").is_none(), "{}", all[session].details);
    let reads = h.reqs_to("GET", "/connections").len();
    h.sweep(0).await;
    assert_eq!(connection_rows(&h).len(), 2, "once: a second pass adds nothing");
    assert_eq!(h.reqs_to("GET", "/connections").len(), reads, "and reads them no more");
    assert_eq!(rows(&h).iter().filter(|r| r.kind == "session").count(), 1, "one session row");
}

/// A failed end is never a stop that lets the guest and its records go (HS-111): a delete of
/// a running sandbox whose `connection` rows the audit refuses answers `internal`, sends the
/// runner no delete (the guest, with its records file, stays), and the row runs on; the sweep
/// records the end once the rows can be written, and only then is the guest (not persistent)
/// deleted after its end, as any stop's is.
#[tokio::test]
async fn a_failed_end_does_not_let_the_guest_and_its_records_be_deleted() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({})).await;
    let vm = h.vm_id(&name);
    set_connections(&h, &name, whole(1));
    h.sql_exec("CREATE TRIGGER no_connection BEFORE INSERT ON audit WHEN NEW.kind = 'connection' BEGIN SELECT RAISE(ABORT, 'refused'); END", []);
    let del = h.call(me, "DELETE", &sb(&name, ""), None).await;
    assert_eq!((del.status, del.json()["error"]["code"].as_str()), (500, Some("broker_internal")), "the delete does not go on past a stop that did not record: {}", String::from_utf8_lossy(&del.body));
    assert!(h.reqs_to("DELETE", "").is_empty(), "the runner's guest, with its records, is kept");
    assert_eq!(h.reqs_to("GET", "/connections").len(), 1, "read once, before the end was tried");
    assert_eq!((h.status_of(&name).as_str(), h.fake.lock().unwrap().vms[&vm].state.as_str()), ("running", "stopped"), "the row runs on, the guest stopped");
    assert!(rows(&h).iter().all(|r| !matches!(r.kind.as_str(), "session" | "connection" | "connection_total")), "nothing half-recorded: {:#?}", rows(&h));
    // The next pass finds the row running and the guest stopped: recorded whole (still refused: left running).
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "running", "still refused: the row runs on until its rows can be written");
    assert!(h.reqs_to("DELETE", "").is_empty(), "and still no delete");
    h.sql_exec("DROP TRIGGER no_connection", []);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "deleted", "recorded, then deleted after its stop as a non-persistent sandbox's is");
    let c = connection_rows(&h);
    assert_eq!(c.len(), 2, "both records, read from the runner before the delete: {c:#?}");
    assert_eq!(session_row(&h, &name).details["connections"], "on");
    assert!(session_row(&h, &name).details.get("connections_lost").is_none());
    assert_eq!(h.reqs_to("DELETE", "").len(), 1, "deleted once, after the end was written");
}

/// Nothing of the records is logged, counted or answered over `/v1`: the stop's answer, the
/// sandbox object, the list and the metrics hold none of their hosts.
#[tokio::test]
async fn nothing_of_the_records_is_answered_or_counted() {
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await;
    let name = h.create(me, json!({"persistent": true})).await;
    set_connections(&h, &name, whole(1));
    let stopped = h.stop(me, &name).await;
    let text = |r: Resp| String::from_utf8_lossy(&r.body).into_owned();
    let answers = [
        text(stopped),
        text(h.call(me, "GET", &sb(&name, ""), None).await),
        text(h.call(me, "GET", "/v1/sandboxes", None).await),
        text(h.call(me, "GET", "/v1/status", None).await),
        h.metrics().await,
    ];
    for a in &answers {
        assert!(!a.contains("records.example.net") && !a.contains("other-records") && !a.contains("both_fin"), "never over /v1 or the metrics (G-9): {a}");
    }
    assert_eq!(connections(&h).len(), 2, "in the table alone");
}
