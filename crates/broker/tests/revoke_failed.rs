//! HS-294: a revoke whose runner takes neither the cut nor the stop. The audit says that it
//! failed and what the guest may still hold, says once that a later try was applied, and the
//! broker tries again while it runs. HS-300: the client is told of the cut when a later try makes
//! it, as it is of a first try's, and of the failure never.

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

/// The actions of the client's `done` notices for one sandbox, in order; each is by control and
/// names deny-all.
async fn told(h: &H, name: &str) -> Vec<String> {
    let all = h.notices("assistant").await;
    let done: Vec<_> = all.iter().filter(|n| n["sandbox"] == name && n["type"] == "done").collect();
    assert!(done.iter().all(|n| n["by"] == "control" && n["profile"] == "deny-all"), "{done:?}");
    done.iter().map(|n| n["action"].as_str().unwrap().to_string()).collect()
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
    assert!(h.notices("assistant").await.is_empty(), "the client is told of no failure");
    h.sweep(0).await;
    assert_eq!(told(&h, &name).await, ["cut_network"]);
    assert!(!holds_grants(&h, &name));
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(by_control(&h, &name), [failed(&sid), applied(&sid)]);
    let calls = h.reqs_to("PUT", "/grants").len();
    h.sweep(0).await;
    assert_eq!(h.reqs_to("PUT", "/grants").len(), calls, "nothing is owed any more");
    assert_eq!(revoke(&h, &name).await.status, 200);
    assert_eq!(by_control(&h, &name).len(), 2, "a revoke of what is revoked records nothing");
    assert_eq!(told(&h, &name).await, ["cut_network"], "one cut, told once");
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
    assert!(h.notices("assistant").await.is_empty());
    assert_eq!(revoke(&h, &name).await.status, 200);
    assert_eq!(by_control(&h, &name), [failed(&sid), again.clone(), applied(&sid)]);
    assert_eq!(told(&h, &name).await, ["cut_network"], "the first failure's row still says what it was on");
    let calls = h.reqs_to("PUT", "/grants").len();
    h.sweep(0).await;
    assert_eq!(h.reqs_to("PUT", "/grants").len(), calls, "the sweep does not revoke it once more");
    // Failed once more, from deny-all this time, and applied: there was no network left to cut.
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    h.sweep(0).await;
    assert_eq!(by_control(&h, &name)[3..], [again, applied(&sid)]);
    assert_eq!(told(&h, &name).await, ["cut_network"]);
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
    let all = h.notices("assistant").await;
    assert_eq!(all.iter().map(|n| (n["type"].as_str().unwrap(), n["reason"].as_str())).collect::<Vec<_>>(), [("stopped", Some("control"))], "{all:?}");
}

/// What the client is told goes by what the sandbox was on before the revoke that failed: a
/// network, or its own hosts on deny-all, is `cut_network` alone, own capabilities or not; no
/// network is `cut_grants` where it held grants, the menu's or its own (HS-302), and else nothing.
#[tokio::test]
async fn the_later_cut_is_told_by_what_the_sandbox_was_on_before_the_failure() {
    let h = started().await;
    for (profile, menu, hosts, own, want) in [
        ("deps-npm", true, false, true, vec!["cut_network"]),
        ("deny-all", true, true, false, vec!["cut_network"]),
        ("deny-all", true, false, true, vec!["cut_grants"]),
        ("deny-all", false, false, true, vec!["cut_grants"]),
        ("deny-all", true, false, false, vec!["cut_grants"]),
        ("deny-all", false, false, false, vec![]),
    ] {
        let grants = if menu { json!(["gh.read"]) } else { json!([]) };
        let name = h.create("assistant", json!({"profile": profile, "grants": grants})).await;
        if hosts {
            h.sql_exec("UPDATE sandboxes SET names = '[\"x.example.com\"]' WHERE name = ?1", [&name]);
        }
        if own {
            h.sql_exec("UPDATE sandboxes SET own = '[\"search.items\"]' WHERE name = ?1", [&name]);
        }
        refuse_all(&h);
        assert_eq!(revoke(&h, &name).await.status, 502);
        assert!(told(&h, &name).await.is_empty());
        h.sweep(0).await;
        assert_eq!(by_control(&h, &name)[1], applied(&session(&h, &name)));
        assert_eq!(told(&h, &name).await, want, "{profile}, menu {menu}, hosts {hosts}, own {own}");
        // Asked once more, failed from the closed row and applied: nothing was left to cut.
        refuse_all(&h);
        assert_eq!(revoke(&h, &name).await.status, 502);
        h.sweep(0).await;
        assert_eq!(told(&h, &name).await, want, "{profile}, menu {menu}, hosts {hosts}, own {own}: told once");
        assert_eq!(h.stop("assistant", &name).await.status, 200);
    }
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
    assert!(h.notices("assistant").await.is_empty());
    sweep_on(&again, 0).await;
    assert_eq!(by_control(&h, &name), [failed(&sid), applied(&sid)]);
    assert_eq!(told(&h, &name).await, ["cut_network"], "the row says what it was on, to the next broker too");
}

/// Menu grants alone, with a restart between and an operator's second failure, whose row says only
/// `already_revoked`: the first failure's row still has them, and the client is told once (HS-302).
#[tokio::test]
async fn grants_alone_are_told_as_cut_after_a_restart_and_a_second_failure() {
    let h = started().await;
    let name = h.create("assistant", json!({"profile": "deny-all", "grants": ["gh.read"], "persistent": true})).await;
    for _ in 0..2 {
        refuse_all(&h);
        assert_eq!(revoke(&h, &name).await.status, 502);
    }
    assert_eq!(by_control(&h, &name)[1].1["already_revoked"], true);
    refuse_all(&h);
    let again = restart(&h, |s| s.split("\n[control]").next().unwrap().to_string()).await;
    assert!(h.notices("assistant").await.is_empty());
    for _ in 0..2 {
        sweep_on(&again, 0).await;
        assert_eq!(told(&h, &name).await, ["cut_grants"]);
    }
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
/// the revoke it applies is recorded. The client is not told of that cut: what the sandbox was on
/// was in the lost row alone.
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
    assert!(h.notices("assistant").await.is_empty());
}

/// A revoke owed of a session that ended is owed of no other: a stop and a resume before the next
/// sweep leave the resumed session, which began closed, with no revoke applied to it, and no row
/// that says one was.
#[tokio::test]
async fn a_failed_revoke_is_not_applied_to_the_session_after_a_stop_and_a_resume() {
    let h = started().await;
    let name = granted(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    {
        let mut f = h.fake.lock().unwrap();
        f.fail_grants = false;
        f.fail_on = None;
    }
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_ne!(session(&h, &name), sid);
    let rows = by_control(&h, &name);
    let calls = h.reqs_to("PUT", "/grants").len();
    h.sweep(0).await;
    assert_eq!(by_control(&h, &name), rows, "a revoke recorded as the resumed session's");
    assert_eq!(h.reqs_to("PUT", "/grants").len(), calls, "a revoke applied to the resumed session");
}

/// A stopped sandbox whose resume booted its guest and lost the answer.
async fn lost_resume(h: &H) -> String {
    let name = granted(h).await;
    assert_eq!(h.stop("assistant", &name).await.status, 200);
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.status, 502);
    assert_eq!((h.status_of(&name).as_str(), h.on_runner(&name).0.as_str()), ("stopped", "running"));
    name
}

fn closed(h: &H, name: &str) -> bool {
    h.sql::<bool>(&format!("SELECT revoked = 1 AND profile = 'deny-all' AND grants = '[]' FROM sandboxes WHERE name = '{name}'"))
}

/// A revoke also stops a sandbox left running by a lost resume, before it answers.
#[tokio::test]
async fn a_revoke_after_a_lost_resume_stops_the_guest_it_left_running() {
    let h = started().await;
    let name = lost_resume(&h).await;
    let r = revoke(&h, &name).await;
    assert_eq!((r.status, r.json()["changed"].as_bool()), (200, Some(true)), "{}", r.json());
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert!(closed(&h, &name));
    let kinds: Vec<_> = by_control(&h, &name).into_iter().map(|(k, _)| k).collect();
    assert_eq!(kinds, ["profile", "grants"]);
    let stops = h.reqs_to("POST", "/stop").len();
    assert_eq!(revoke(&h, &name).await.json()["changed"], false);
    assert_eq!(h.reqs_to("POST", "/stop").len(), stops, "nothing is left to stop");
}

/// While that guest can't be stopped the revoke fails and says so, with the row closed. Asked
/// again it is applied, and recorded once.
#[tokio::test]
async fn a_revoke_that_cannot_stop_a_lost_resume_s_guest_fails_and_is_applied_when_asked_again() {
    let h = started().await;
    let name = lost_resume(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    let r = revoke(&h, &name).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(h.on_runner(&name).0, "running");
    assert!(closed(&h, &name));
    assert_eq!(by_control(&h, &name), [failed(&sid)]);
    assert_eq!(revoke(&h, &name).await.status, 200);
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(by_control(&h, &name), [failed(&sid), applied(&sid)]);
}

/// Not asked again, the sweep stops it.
#[tokio::test]
async fn the_sweep_stops_a_lost_resume_s_guest_a_revoke_could_not() {
    let h = started().await;
    let name = lost_resume(&h).await;
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    h.sweep(0).await;
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert!(closed(&h, &name));
}

/// The runner has no such guest: the row is closed and `gone`, and the call says that nothing was
/// stopped, as a running sandbox's does. Asked again, the answer says `gone`.
#[tokio::test]
async fn a_revoke_after_a_lost_resume_says_when_the_runner_has_no_such_guest() {
    let h = started().await;
    let name = lost_resume(&h).await;
    let id = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&id);
    let r = revoke(&h, &name).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(h.status_of(&name), "gone");
    assert!(closed(&h, &name));
    let kinds: Vec<_> = by_control(&h, &name).into_iter().map(|(k, d)| (k, d["reason"].clone())).collect();
    assert_eq!(kinds, [("profile".into(), Value::Null), ("grants".into(), Value::Null)], "closed, not failed");
    let r = revoke(&h, &name).await;
    assert_eq!((r.status, r.json()["status"].as_str(), r.json()["changed"].as_bool()), (200, Some("gone"), Some(false)));
}

/// A failed revoke whose guest the runner then no longer has is never recorded as applied: no stop
/// was made.
#[tokio::test]
async fn a_failed_revoke_after_a_lost_resume_is_not_recorded_as_applied_when_the_guest_is_gone() {
    let h = started().await;
    let name = lost_resume(&h).await;
    let sid = session(&h, &name);
    refuse_all(&h);
    assert_eq!(revoke(&h, &name).await.status, 502);
    let id = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&id);
    assert_eq!(revoke(&h, &name).await.status, 502);
    assert_eq!((revoke(&h, &name).await.status, h.status_of(&name).as_str()), (200, "gone"));
    assert_eq!(by_control(&h, &name), [failed(&sid)]);
}
