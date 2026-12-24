//! HS-294: a revoke whose runner takes neither the cut nor the stop. The audit says that it
//! failed and what the guest may still hold, says once that a later try was applied, and the
//! broker tries again while it runs.

mod common;

use common::*;
use serde_json::{json, Value};

async fn started() -> H {
    start_ctl_with(|s| format!("{s}\n[clients.assistant.grants.\"gh.read\"]\nscope = {{ repos = [\"org/repo\"] }}\n")).await
}

/// A running sandbox with an open network and a grant, persistent so that a stop leaves its row.
async fn granted(h: &H) -> String {
    h.create("assistant", json!({"profile": "deps-npm", "grants": ["gh.read"], "persistent": true})).await
}

/// The runner refuses the grants call and the stop of the next try.
fn refuse_all(h: &H) {
    let mut f = h.fake.lock().unwrap();
    f.fail_grants = true;
    f.fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "runner words"}})));
}

async fn revoke(h: &H, name: &str) -> Resp {
    h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await
}

/// Every audit row by `control` of one sandbox, in order: its kind and details.
fn by_control(h: &H, name: &str) -> Vec<(String, Value)> {
    let db = h.db();
    let mut st = db.prepare("SELECT kind, details FROM audit WHERE sandbox = ?1 AND json_extract(details, '$.by') = 'control' ORDER BY id").unwrap();
    let rows = st.query_map([name], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap();
    rows.map(|r| r.unwrap()).map(|(k, d)| (k, serde_json::from_str(&d).unwrap())).collect()
}

fn session(h: &H, name: &str) -> String {
    h.sql(&format!("SELECT session_id FROM sandboxes WHERE name = '{name}'"))
}

fn holds_grants(h: &H, name: &str) -> bool {
    h.fake.lock().unwrap().vms[&h.vm_id(name)].grants.as_ref().and_then(Value::as_object).is_some_and(|g| !g.is_empty())
}

fn failed(sid: &str) -> (String, Value) {
    ("profile".into(), json!({"by": "control", "reason": "revoke_failed", "session": sid, "from_profiles": ["deps-npm"], "from": "deps-npm", "grants": ["gh.read"]}))
}

fn applied(sid: &str) -> (String, Value) {
    ("profile".into(), json!({"by": "control", "reason": "revoke_applied", "session": sid, "to_profiles": ["deny-all"], "to": "deny-all"}))
}

/// Failed, tried again by the sweeps, applied: one row for each end of it, none for the tries.
#[tokio::test]
async fn a_failed_revoke_is_recorded_once_tried_again_by_the_sweep_and_recorded_when_applied() {
    let h = started().await;
    let name = granted(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    let r = revoke(&h, &name).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert!(holds_grants(&h, &name), "the guest still holds them");
    assert_eq!(by_control(&h, &name), [failed(&sid)]);
    let stops = h.reqs_to("POST", "/stop").len();
    for _ in 0..2 {
        refuse_all(&h);
        h.sweep(0).await;
    }
    assert_eq!(h.reqs_to("POST", "/stop").len(), stops + 2, "each sweep tries again");
    assert_eq!(by_control(&h, &name), [failed(&sid)], "a try that fails adds no row");
    h.sweep(0).await;
    assert!(!holds_grants(&h, &name));
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(by_control(&h, &name), [failed(&sid), applied(&sid)]);
    let calls = h.reqs_to("PUT", "/grants").len();
    h.sweep(0).await;
    assert_eq!(h.reqs_to("PUT", "/grants").len(), calls, "nothing is owed any more");
    assert_eq!(revoke(&h, &name).await.status, 200);
    assert_eq!(by_control(&h, &name).len(), 2, "a revoke of what is revoked records nothing");
}

/// The operator's own second revoke: one that fails is recorded, without a before it cannot know;
/// one that works is recorded once, and the sweep then owes nothing.
#[tokio::test]
async fn an_operator_s_second_revoke_is_recorded_whether_it_fails_or_works() {
    let h = started().await;
    let name = granted(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    let again = ("profile".to_string(), json!({"by": "control", "reason": "revoke_failed", "session": sid, "already_revoked": true}));
    assert_eq!(by_control(&h, &name), [failed(&sid), again.clone()]);
    assert_eq!(revoke(&h, &name).await.status, 200);
    assert_eq!(by_control(&h, &name), [failed(&sid), again, applied(&sid)]);
    let calls = h.reqs_to("PUT", "/grants").len();
    h.sweep(0).await;
    assert_eq!(h.reqs_to("PUT", "/grants").len(), calls, "the sweep does not revoke it once more");
}

/// A later try that ends in the fallback stop is that stop's row, as any revoke's is.
#[tokio::test]
async fn a_failed_revoke_whose_later_try_stops_the_guest_ends_with_the_stop_s_row() {
    let h = started().await;
    let name = granted(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    h.fake.lock().unwrap().fail_grants = true;
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(by_control(&h, &name), [failed(&sid), ("stop".into(), json!({"by": "control", "reason": "revoke_fallback"}))]);
}

/// The broker restarts between: the next one's tries know of the row the first one wrote.
#[tokio::test]
async fn a_restart_between_adds_no_second_failure_and_records_the_revoke_applied() {
    let h = started().await;
    let name = granted(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    refuse_all(&h);
    let again = restart(&h, |s| s.split("\n[control]").next().unwrap().to_string()).await;
    assert_eq!(by_control(&h, &name), [failed(&sid)], "the start's try failed, and adds none");
    sweep_on(&again, 0).await;
    assert_eq!(by_control(&h, &name), [failed(&sid), applied(&sid)]);
}

/// The runner no longer has the guest: nothing holds the access, so the record is a revoke's of a
/// sandbox with no guest, not a failure's. The call's answer is as it was.
#[tokio::test]
async fn a_revoke_of_a_guest_the_runner_lost_is_not_recorded_as_failed() {
    let h = started().await;
    let name = granted(&h).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    assert_eq!(revoke(&h, &name).await.status, 502);
    assert_eq!(h.status_of(&name), "gone");
    let rows = by_control(&h, &name);
    assert_eq!(rows.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["profile", "grants"], "{rows:?}");
    assert_eq!((rows[0].1["from"].clone(), rows[0].1["to"].clone()), (json!("deps-npm"), json!("deny-all")));
}

/// A row the database does not take changes nothing of the answer; the sweep still tries, and
/// the revoke it applies is recorded.
#[tokio::test]
async fn an_audit_row_that_is_not_stored_does_not_hide_the_runner_s_error() {
    let h = started().await;
    let name = granted(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    h.sql_exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let r = revoke(&h, &name).await;
    h.sql_exec("DROP TRIGGER fail_audit", []);
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert!(by_control(&h, &name).is_empty());
    h.sweep(0).await;
    assert!(!holds_grants(&h, &name));
    assert_eq!(by_control(&h, &name), [applied(&sid)]);
}
