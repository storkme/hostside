//! What a create and a resume refuse first when two refusals apply, what each leaves behind when
//! it fails part way, and what it holds, and until when (HS-291). Each case of a chain breaks two
//! neighbouring rules at once and is answered by the earlier; none of them asks the runner to
//! change anything or changes a row.

mod common;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// Trusted, with neither `profiles` nor `widen` written: may send its own capabilities.
const TRUSTED: &str = "chatbot-a";
/// `tighten-only`, with two running places.
const TIGHT: &str = "assistant";

fn config(s: String) -> String {
    let s = s
        .replace("max_running = 2\n", "max_running = 40\n")
        .replace("max_running = 3\n", "max_running = 2\n")
        .replace("max_persistent = 2\n", "max_persistent = 20\n")
        .replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 4\n")
        .replacen("widen = \"own-profiles\"\n", "trusted = true\n", 1)
        .replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1);
    let grants: String = [TRUSTED, TIGHT]
        .iter()
        .flat_map(|c| ["git.push", "git.fetch"].map(|g| format!("[clients.{c}.grants.\"{g}\"]\nscope = {{ repos = [\"org/*\"] }}\n")))
        .collect();
    format!("{s}\n{grants}")
}

fn part(names: &[&str]) -> Value {
    let caps: serde_json::Map<String, Value> =
        names.iter().map(|n| (n.to_string(), json!({"kind": "http_route", "upstream": "up", "methods": ["GET"], "path_template": "/x"}))).collect();
    json!({
        "upstreams": {"up": {"kind": "http", "base": "https://api.order.example/v1", "auth": {"kind": "bearer"}}},
        "capabilities": caps,
        "keys": {"up": format!("{}{}", "t_", "order-K9e2F6a1B4c7D8e3")},
    })
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn set(h: &H, name: &str, what: &str) {
    assert_eq!(h.sql_exec(&format!("UPDATE sandboxes SET {what} WHERE name = ?1"), [name]), 1);
}

fn col<T: rusqlite::types::FromSql>(h: &H, name: &str, column: &str) -> T {
    h.sql(&format!("SELECT {column} FROM sandboxes WHERE name = '{name}'"))
}

/// Every sandbox's row, but `last_used`, which any call on a sandbox moves.
fn rows(h: &H) -> Vec<String> {
    let db = h.db();
    let mut st = db.prepare("SELECT * FROM sandboxes ORDER BY id").unwrap();
    let cols: Vec<String> = st.column_names().iter().map(|c| c.to_string()).collect();
    st.query_map([], |r| Ok(cols.iter().enumerate().filter(|(_, c)| *c != "last_used").map(|(i, c)| format!("{c}={:?} ", r.get_ref(i).unwrap())).collect()))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// The runner's requests since the first `n` that change something, as `METHOD what`: `what` is
/// the last word of the path (`vms` for a create, the guest's own id left out).
fn asked(h: &H, n: usize) -> Vec<String> {
    let of = |r: &Recorded| format!("{} {}", r.method, r.path.rsplit('/').next().unwrap());
    h.reqs().iter().skip(n).filter(|r| r.method != "GET" && !r.path.ends_with("/open")).map(of).collect()
}

/// The call is refused so, and nothing was asked of the runner or written.
async fn refused(h: &H, client: &str, path: &str, body: Value, status: u16, code: &str, says: &str) {
    let (before, sent) = (rows(h), h.reqs().len());
    let r = h.call(client, "POST", path, Some(body.clone())).await;
    assert_eq!((r.status, r.code().as_str()), (status, code), "{body}: {}", text(&r));
    assert!(text(&r).contains(says), "{body}: wanted {says:?}: {}", text(&r));
    assert_eq!(asked(h, sent), Vec::<String>::new(), "{body}: nothing changed on the runner");
    assert_eq!(rows(h), before, "{body}: no row changed");
}

const BAD: (u16, &str) = (400, "broker_bad_request");
const WIDEN: (u16, &str) = (403, "broker_widen");
const NO: (u16, &str) = (403, "broker_refused");
const DOWN: (u16, &str) = (409, "broker_not_running");

async fn kept(h: &H, client: &str, body: Value) -> String {
    let mut b = json!({"persistent": true});
    b.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
    let name = h.create(client, b).await;
    h.stop(client, &name).await;
    name
}

async fn environment(h: &H, client: &str, name: &str, body: Value) -> String {
    let s = kept(h, client, body).await;
    let r = h.call(client, "PUT", &format!("/v1/environments/{name}"), Some(json!({"source": {"sandbox": s}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    s
}

/// Both running places of `TIGHT` taken.
async fn fill(h: &H) {
    for _ in 0..2 {
        h.create(TIGHT, json!({})).await;
    }
}

// ------------------------------------------------------------------ the order of a create

#[tokio::test]
async fn a_creates_own_checks_come_in_order() {
    let h = start_with(config).await;
    for (body, (status, code), says) in [
        (json!({"for_ms": {}, "source": {"environment": 42}}), BAD, "for_ms limits names of a grants list"),
        (json!({"wants": 5, "x": 1}), BAD, "wants must be an array"),
        (json!({"x": 1, "grants": ["git.push"], "for_ms": {"git.push": 0}}), NO, "x"),
        (json!({"grants": ["git.push"], "limits": {"nope": {}}, "for_ms": {"git.push": 0}}), BAD, "limits.\\\"nope\\\""),
        (json!({"grants": ["git.push"], "for_ms": {"git.push": 0}, "source": {"from": "sw-none-1"}}), BAD, "for_ms must map"),
    ] {
        refused(&h, TIGHT, "/v1/sandboxes", body, status, code, says).await;
    }
}

#[tokio::test]
async fn a_create_from_an_environment_is_judged_in_order() {
    let h = start_with(config).await;
    environment(&h, TIGHT, "e", json!({"grants": ["git.fetch"], "disk_mib": 2048})).await;
    fill(&h).await;
    let from = |more: Value| {
        let mut b = json!({"source": {"environment": "e"}, "grants": []});
        b.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        b
    };
    for (body, (status, code), says) in [
        (json!({"grants": ["git.fetch"], "for_ms": {"git.fetch": 0}, "disk_mib": 1024}), BAD, "for_ms must map"),
        (json!({"disk_mib": 1024, "profile": "docs"}), BAD, "is below the environment's disk"),
        // Both places are taken: a rule on what is asked is answered before the count.
        (json!({"grants": ["git.push"]}), WIDEN, "may not widen capability grants"),
        (json!({}), (403, "broker_quota"), "running"),
    ] {
        refused(&h, TIGHT, "/v1/sandboxes", from(body), status, code, says).await;
    }
    h.sql_exec("UPDATE environments SET grant_scopes = 'x'", []);
    for (body, (status, code), says) in [
        (json!({"profile": "docs", "grants": ["git.push"]}), WIDEN, "may not move from profile"),
        (json!({"grants": ["git.push"]}), (500, "broker_internal"), "internal error"),
    ] {
        refused(&h, TIGHT, "/v1/sandboxes", from(body), status, code, says).await;
    }
}

#[tokio::test]
async fn a_copy_is_judged_in_order() {
    let h = start_with(config).await;
    let s = kept(&h, TIGHT, json!({"grants": ["git.fetch"]})).await;
    fill(&h).await;
    let from = |more: Value| {
        let mut b = json!({"source": {"from": s}, "grants": []});
        b.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        b
    };
    refused(&h, TIGHT, "/v1/sandboxes", json!({"source": {"from": "sw-none-1"}}), 403, "broker_not_owner", "source.from").await;
    set(&h, &s, "held = 1, status = 'running'");
    refused(&h, TIGHT, "/v1/sandboxes", from(json!({})), 409, "broker_held", "stopped by an operator").await;
    set(&h, &s, "held = 0");
    // The row says running while the fixture's guest is stopped. Keep the runner
    // unavailable here to check the row's refusal without reconciling the guest.
    h.fake.lock().unwrap().get_fails.insert(h.vm_id(&s), (500, "internal"));
    refused(&h, TIGHT, "/v1/sandboxes", from(json!({"profile": "docs"})), 403, "broker_refused", "stop it first").await;
    h.fake.lock().unwrap().get_fails.clear();
    set(&h, &s, "status = 'stopped'");
    refused(&h, TIGHT, "/v1/sandboxes", from(json!({"grants": ["git.push"]})), 403, "broker_widen", "may not widen capability grants").await;
    refused(&h, TIGHT, "/v1/sandboxes", from(json!({})), 403, "broker_quota", "running").await;
    set(&h, &s, "grant_scopes = 'x'");
    refused(&h, TIGHT, "/v1/sandboxes", from(json!({"profile": "docs"})), 403, "broker_widen", "may not move from profile").await;
    refused(&h, TIGHT, "/v1/sandboxes", from(json!({"grants": ["git.push"]})), 500, "broker_internal", "scopes").await;
}

#[tokio::test]
async fn a_copy_of_a_revoked_sandbox_is_judged_for_its_grants_then_for_its_own() {
    let h = start_with(|s| config(s).replace("max_running = 40\n", "max_running = 1\n")).await;
    let s = kept(&h, TRUSTED, json!({"grants": []})).await;
    h.create(TRUSTED, json!({"grants": []})).await;
    set(&h, &s, "revoked = 1");
    let body = |grants: Value| json!({"source": {"from": s}, "grants": grants, "own": part(&["search.items"])});
    refused(&h, TRUSTED, "/v1/sandboxes", body(json!(["git.push"])), 403, "broker_widen", "may not widen capability grants").await;
    refused(&h, TRUSTED, "/v1/sandboxes", body(json!([])), 403, "broker_widen", "a copy of it may not carry").await;
}

// ------------------------------------------------------------------ the order of a resume

#[tokio::test]
async fn a_resume_reads_the_sandboxs_state_before_the_body() {
    let h = start_with(config).await;
    let s = kept(&h, TRUSTED, json!({"grants": []})).await;
    let path = sb(&s, "/resume");
    let bad = || json!({"x": 1});
    for (state, (status, code), says) in [
        ("held = 1, protected = 1", (409, "broker_held"), "holds it"),
        ("held = 0, status = 'starting'", (409, "broker_protected"), "is protected"),
        ("protected = 0, persistent = 0", DOWN, &s),
        ("status = 'stopped'", NO, "nothing to resume"),
    ] {
        set(&h, &s, state);
        refused(&h, TRUSTED, &path, bad(), status, code, says).await;
    }
    // A boot whose answer was lost and that cannot be settled now: before the body too.
    set(&h, &s, "persistent = 1, boot_asked_ms = 1");
    h.fake.lock().unwrap().get_fails.insert(h.vm_id(&s), (500, "internal"));
    let r = h.call(TRUSTED, "POST", &path, Some(bad())).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!(col::<i64>(&h, &s, "boot_asked_ms"), 1, "the mark stays");
    h.fake.lock().unwrap().get_fails.clear();
    set(&h, &s, "boot_asked_ms = NULL");
    refused(&h, TRUSTED, &path, bad(), 400, "broker_bad_request", "body may only contain").await;
}

/// A guest that ended by itself, before a sweep pass has said so: a resume of a held or a
/// protected sandbox is refused with its row still `running`; once neither, one records the end.
#[tokio::test]
async fn a_resume_of_a_held_or_protected_sandbox_does_not_record_its_guests_end() {
    let h = start_with(config).await;
    let s = h.create(TRUSTED, json!({"persistent": true, "grants": []})).await;
    let path = sb(&s, "/resume");
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopped".into();
    for (state, code, says) in [("held = 1", "broker_held", "holds it"), ("held = 0, protected = 1", "broker_protected", "is protected")] {
        set(&h, &s, state);
        refused(&h, TRUSTED, &path, json!({}), 409, code, says).await;
        assert_eq!(h.status_of(&s), "running", "{code}: the end is not recorded");
    }
    set(&h, &s, "protected = 0");
    // Refused for its body, after the end is recorded.
    let r = h.call(TRUSTED, "POST", &path, Some(json!({"x": 1}))).await;
    assert_eq!((r.status, r.code().as_str()), BAD, "{}", text(&r));
    assert_eq!(h.status_of(&s), "stopped", "the end is recorded before the body is judged");
}

#[tokio::test]
async fn a_resume_of_a_running_sandbox_is_judged_in_order() {
    let h = start_with(config).await;
    let s = h.create(TRUSTED, json!({"persistent": true, "grants": [], "disk_mib": 2048})).await;
    let path = sb(&s, "/resume");
    let own = || part(&["search.items"]);
    set(&h, &s, "revoked = 1");
    for (body, (status, code), says) in [
        (json!({"x": 1, "own": own()}), BAD, "body may only contain"),
        (json!({"own": own(), "timeout_ms": "x"}), DOWN, "boots nothing"),
        (json!({"timeout_ms": "x", "for_ms": {}}), BAD, "timeout_ms"),
        (json!({"timeout_ms": 60_000, "for_ms": {}}), DOWN, "a session's length"),
    ] {
        refused(&h, TRUSTED, &path, body, status, code, says).await;
    }
    set(&h, &s, "revoked = 0, cap_enabled = 0");
    for (body, (status, code), says) in [
        (json!({"grants": ["git.push"], "disk_mib": 0}), (409, "broker_conflict"), "capabilities are not enabled"),
        (json!({"disk_mib": 1024}), BAD, "can only grow"),
        (json!({"disk_mib": 4096}), DOWN, "a disk can grow only"),
    ] {
        refused(&h, TRUSTED, &path, body, status, code, says).await;
    }
}

#[tokio::test]
async fn a_resume_with_the_clients_own_is_judged_in_order() {
    let h = start_with(config).await;
    let s = kept(&h, TRUSTED, json!({"own": part(&["search.items"]), "grants": ["git.push", "search.items"]})).await;
    let path = sb(&s, "/resume");
    // Its own has the menu's name, and lacks the one it granted.
    set(&h, &s, "grant_scopes = 'x'");
    refused(&h, TRUSTED, &path, json!({"own": part(&["git.push"])}), 403, "broker_refused", "was granted git.push from the host's menu").await;
    refused(&h, TRUSTED, &path, json!({}), 403, "broker_refused", "was granted search.items from its client").await;
    set(&h, &s, "revoked = 1");
    refused(&h, TRUSTED, &path, json!({"own": part(&["git.push"]), "timeout_ms": "x"}), 403, "broker_widen", "was revoked by an operator").await;
}

#[tokio::test]
async fn a_resumes_own_checks_come_in_order() {
    let h = start_with(config).await;
    let s = kept(&h, TIGHT, json!({"grants": ["git.fetch"], "narrow": {"git.fetch": {"repos": ["org/a"]}}, "disk_mib": 2048})).await;
    let path = sb(&s, "/resume");
    fill(&h).await;
    let wider = || json!({"git.fetch": {"repos": ["org/b"]}});
    for (body, (status, code), says) in [
        (json!({"for_ms": {}, "disk_mb": 1, "disk_mib": 1}), BAD, "for_ms limits names"),
        (json!({"disk_mb": 1, "disk_mib": 1, "grants": ["nope"]}), BAD, "are the same field"),
        (json!({"grants": ["nope"], "narrow": 5}), WIDEN, "is not configured"),
        (json!({"grants": ["git.push"], "narrow": 5}), WIDEN, "resume may not widen capability grants"),
        (json!({"narrow": {"nope": {}}, "limits": {"nope": {}}}), BAD, "narrow.\\\"nope\\\""),
        (json!({"narrow": wider(), "limits": {"nope": {}}}), BAD, "limits.\\\"nope\\\""),
        (json!({"narrow": wider(), "disk_mib": 0}), WIDEN, "resume may not widen a grant's scope"),
        (json!({"disk_mib": 0}), BAD, "disk_mib must be a positive integer"),
        (json!({"disk_mib": 1024}), BAD, "disk_mib can only grow"),
        // Both places are taken: the count is asked last, and before the disk is grown.
        (json!({"disk_mib": 4096}), (403, "broker_quota"), "running"),
    ] {
        refused(&h, TIGHT, &path, body, status, code, says).await;
    }
    set(&h, &s, "grant_scopes = 'x', grant_limits = 'x'");
    refused(&h, TIGHT, &path, json!({"grants": ["git.push"]}), 403, "broker_widen", "resume may not widen capability grants").await;
    refused(&h, TIGHT, &path, json!({"narrow": {"nope": {}}}), 500, "broker_internal", "scopes").await;
}

/// An overdue grant is taken off after the time limits of the request are judged, and before the
/// rest of it is: a resume refused for the rest has taken it off all the same.
#[tokio::test]
async fn an_overdue_grant_goes_between_a_resumes_time_limits_and_its_other_checks() {
    let h = start_with(config).await;
    let s = kept(&h, TIGHT, json!({"grants": ["git.fetch"], "for_ms": {"git.fetch": 60_000}})).await;
    let path = sb(&s, "/resume");
    h.sql_exec("UPDATE sandboxes SET grant_until = '{\"git.fetch\":1}' WHERE name = ?1", [&s]);
    refused(&h, TIGHT, &path, json!({"for_ms": {}}), 400, "broker_bad_request", "for_ms limits names").await;
    let r = h.call(TIGHT, "POST", &path, Some(json!({"disk_mb": 1, "disk_mib": 1}))).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{}", text(&r));
    assert_eq!(col::<String>(&h, &s, "grants"), "[]");
}

// ------------------------------------------------------------------ what the runner is asked, in order

#[tokio::test]
async fn the_runner_is_asked_in_order() {
    let h = start_with(config).await;
    let r = |h: &H, n| asked(h, n);
    let n = h.reqs().len();
    let s = kept(&h, TRUSTED, json!({"grants": ["git.fetch"], "disk_mib": 2048, "source": {"git": {"url": "https://github.com/org/x"}}, "profile": "github"})).await;
    assert_eq!(r(&h, n), ["POST vms", "POST stop"]);
    let ran: Vec<Value> = h.frames_to("exec").iter().map(|f| f.body["argv"][0].clone()).collect();
    assert_eq!(ran, ["mkdir", "git"]);
    let n = h.reqs().len();
    assert_eq!(h.call(TRUSTED, "POST", &sb(&s, "/resume"), Some(json!({"disk_mib": 4096}))).await.status, 200);
    assert_eq!(r(&h, n), ["POST disk", "POST start"]);
    let n = h.reqs().len();
    assert_eq!(h.call(TRUSTED, "POST", &sb(&s, "/resume"), Some(json!({"grants": []}))).await.status, 200);
    assert_eq!(r(&h, n), ["PUT names", "PUT grants"]);
    let n = h.reqs().len();
    assert_eq!(h.call(TRUSTED, "POST", &sb(&s, "/resume"), None).await.status, 200);
    assert_eq!(r(&h, n), ["PUT names"]);
}

// ------------------------------------------------------------------ what a failure leaves behind

/// A create that failed holds nothing: not a running place, not its registration, not a guest.
async fn left_nothing(h: &H, name: &str, status: &str, what: &str) {
    assert_eq!(h.status_of(name), status, "{what}");
    assert!(h.fake.lock().unwrap().vms.is_empty(), "{what}: no guest");
    assert!(!h.app.is_creating(col(h, name, "id")), "{what}");
    fill(h).await;
}

#[tokio::test]
async fn a_guest_that_is_not_running_after_its_create_is_deleted() {
    let h = start_with(config).await;
    let guest = Vm::made(1, 1024, 1024, 0, Default::default()).obj("v-x-1");
    h.fake.lock().unwrap().fail_on = Some(("POST /v1/vms".into(), 201, guest));
    let r = h.call(TIGHT, "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert!(text(&r).contains("it is not running"), "{}", text(&r));
    left_nothing(&h, "assistant-1", "deleted", "not running").await;
}

#[tokio::test]
async fn a_create_whose_directory_cannot_be_made_is_deleted() {
    for (unanswered, says) in [(false, "could not be prepared"), (true, "broker_")] {
        let h = start_with(config).await;
        h.fake.lock().unwrap().hang_up_on_exec = unanswered;
        h.fake.lock().unwrap().programs.insert("mkdir".into(), Program::Instant { stderr: vec![], stdout: vec![], exit: 1 });
        let r = h.call(TIGHT, "POST", "/v1/sandboxes", Some(json!({}))).await;
        assert_eq!(r.code(), "broker_upstream", "{}", text(&r));
        assert!(text(&r).contains(says), "{}", text(&r));
        assert_eq!(asked(&h, 0), ["POST vms", "POST stop", &format!("DELETE v-{}-1", h.tag())]);
        h.fake.lock().unwrap().programs.clear();
        left_nothing(&h, "assistant-1", "deleted", says).await;
    }
}

/// A row that left `starting` by another hand while the runner made the guest (HS-224): the guest
/// goes, and the row is not made `running`.
#[tokio::test]
async fn a_create_whose_row_was_failed_meanwhile_lets_its_guest_go() {
    for (meanwhile, answer) in [("failed", (409, "broker_conflict")), ("deleted", (409, "broker_conflict"))] {
        let h = Arc::new(start_with(config).await);
        let hold = Hold::new("POST /v1/vms {");
        h.fake.lock().unwrap().holds.push(hold.clone());
        let c = tokio::spawn({
            let h = h.clone();
            async move { h.call(TIGHT, "POST", "/v1/sandboxes", Some(json!({}))).await }
        });
        hold.reached.notified().await;
        set(&h, "assistant-1", &format!("status = '{meanwhile}'"));
        hold.open.notify_one();
        let r = c.await.unwrap();
        assert_eq!((r.status, r.code().as_str()), answer, "{meanwhile}: {}", text(&r));
        left_nothing(&h, "assistant-1", "deleted", meanwhile).await;
    }
}

/// The database does not take a resume's session: the disk grown before it stays grown, nothing is
/// booted, and the resume's running place is free again.
#[tokio::test]
async fn a_resume_whose_session_is_not_written_boots_nothing_and_frees_its_place() {
    let h = start_with(config).await;
    let s = kept(&h, TIGHT, json!({"disk_mib": 2048})).await;
    h.sql_exec("CREATE TRIGGER fail_write BEFORE UPDATE OF boot_asked_ms ON sandboxes WHEN NEW.boot_asked_ms IS NOT NULL BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let n = h.reqs().len();
    let r = h.call(TIGHT, "POST", &sb(&s, "/resume"), Some(json!({"disk_mib": 4096}))).await;
    h.sql_exec("DROP TRIGGER fail_write", []);
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{}", text(&r));
    assert_eq!(asked(&h, n), ["POST disk"]);
    assert_eq!((h.status_of(&s).as_str(), col::<i64>(&h, &s, "disk_mb")), ("stopped", 4096));
    fill(&h).await;
}

/// A growth the runner refused: no session, no mark, the size as it was, the place free.
#[tokio::test]
async fn a_resume_whose_growth_is_refused_leaves_the_row_as_it_was() {
    let h = start_with(config).await;
    let s = kept(&h, TIGHT, json!({"disk_mib": 2048})).await;
    h.fake.lock().unwrap().fail_on = Some(("/disk".into(), 500, json!({"error": {"code": "internal", "message": "x"}})));
    let (before, n) = (rows(&h), h.reqs().len());
    let r = h.call(TIGHT, "POST", &sb(&s, "/resume"), Some(json!({"disk_mib": 4096}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!(asked(&h, n), ["POST disk"]);
    assert_eq!(rows(&h), before);
    fill(&h).await;
}

// ------------------------------------------------------------------ what is held, and until when

async fn waits(t: &tokio::task::JoinHandle<Resp>, what: &str) {
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!t.is_finished(), "{what}");
}

fn spawn(h: &Arc<H>, client: &'static str, method: &'static str, path: String, body: Option<Value>) -> tokio::task::JoinHandle<Resp> {
    let h = h.clone();
    tokio::spawn(async move { h.call(client, method, &path, body).await })
}

async fn done(t: tokio::task::JoinHandle<Resp>, what: &str) -> Resp {
    tokio::time::timeout(Duration::from_secs(10), t).await.unwrap_or_else(|_| panic!("{what}")).unwrap()
}

/// The source's turn, and an environment's shared hold, are the create's until the runner has
/// answered the copy, and no longer; the new sandbox's own turn is its until its answer.
#[tokio::test]
async fn a_create_holds_its_source_until_the_copy_and_its_sandbox_until_the_answer() {
    let h = Arc::new(start_with(config).await);
    let s = kept(&h, TRUSTED, json!({"grants": []})).await;
    environment(&h, TRUSTED, "e", json!({"grants": []})).await;
    for (source, method, path, ok) in [
        (json!({"from": s}), "POST", sb(&s, "/resume"), 200),
        (json!({"environment": "e"}), "DELETE", "/v1/environments/e".to_string(), 204),
    ] {
        h.fake.lock().unwrap().programs.insert("mkdir".into(), Program::Held { stdout: vec![], exit: 0 });
        h.fake.lock().unwrap().release = false;
        let hold = Hold::new("POST /v1/vms {");
        h.fake.lock().unwrap().holds.push(hold.clone());
        let execs = h.frames_to("exec").len();
        let create = spawn(&h, TRUSTED, "POST", "/v1/sandboxes".into(), Some(json!({"source": source, "grants": []})));
        hold.reached.notified().await;
        let other = spawn(&h, TRUSTED, method, path, None);
        waits(&other, "the source is the create's while the runner copies it").await;
        let new: String = h.sql("SELECT name FROM sandboxes ORDER BY id DESC LIMIT 1");
        let id: i64 = col(&h, &new, "id");
        assert_eq!((h.status_of(&new).as_str(), h.app.is_creating(id)), ("starting", true));
        let delete = spawn(&h, TRUSTED, "DELETE", sb(&new, ""), None);
        hold.open.notify_one();
        h.until("the create's mkdir", |h| h.frames_to("exec").len() > execs).await;
        let r = done(other, "the source is free once the copy is made").await;
        assert_eq!(r.status, ok, "{}", text(&r));
        waits(&delete, "the new sandbox is the create's until it answers").await;
        assert_eq!((h.status_of(&new).as_str(), h.app.is_creating(id)), ("running", true));
        assert!(!create.is_finished());
        h.fake.lock().unwrap().release = true;
        assert_eq!(done(create, "the create").await.status, 201);
        assert!(!h.app.is_creating(id));
        assert_eq!(done(delete, "the delete").await.status, 204);
    }
}

/// A resume's running place is its own from its count to its row, and one place throughout.
#[tokio::test]
async fn a_resume_in_flight_takes_one_running_place() {
    let h = Arc::new(start_with(config).await);
    let s = kept(&h, TIGHT, json!({"disk_mib": 2048})).await;
    h.create(TIGHT, json!({})).await;
    let (disk, start) = (Hold::new("/disk"), Hold::new("/start"));
    h.fake.lock().unwrap().holds.extend([disk.clone(), start.clone()]);
    let resume = spawn(&h, TIGHT, "POST", sb(&s, "/resume"), Some(json!({"disk_mib": 4096})));
    for step in [&disk, &start] {
        step.reached.notified().await;
        refused(&h, TIGHT, "/v1/sandboxes", json!({}), 403, "broker_quota", "running").await;
        step.open.notify_one();
    }
    assert_eq!(done(resume, "the resume").await.status, 200);
    refused(&h, TIGHT, "/v1/sandboxes", json!({}), 403, "broker_quota", "running").await;
    h.stop(TIGHT, &s).await;
    h.create(TIGHT, json!({})).await;
}
