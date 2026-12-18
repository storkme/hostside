//! A running session's own capabilities, kept by name (proposal 0013, stage 2, the broker's
//! part; SPEC.md, *A client's own capabilities*): the sandbox object and the control socket's
//! fleet list say the names while the session runs, and nothing else of the part is kept anywhere
//! (H-56; `own_log.rs` reads the log and the files); the names go with the session when it ends,
//! by a stop, a deadline, a crash the sweep sees, a guest the runner no longer lists or a delete;
//! a create or a resume the runner refuses for the part keeps none; an operator's revoke asks the
//! runner to take them back (`"revoke": true`), names what it removed, and from then on the field
//! is refused for that sandbox and for a copy of it; a grant may not be named `own.…`, wherever
//! a request or the config names one.
//!
//! In this config `chatbot-a` is trusted with neither `profiles` nor `widen` written, so it may
//! send its own (H-62).

mod common;
use common::*;
use serde_json::{json, Value};

const ME: &str = "chatbot-a";
const HOST: &str = "api.ownsandbox.example";
const PATH: &str = "/items/{id}";
const REVOKED_RESUME: &str = "this sandbox was revoked by an operator: a resume may not give it the client's own capabilities";
const REVOKED_COPY: &str = "source.from is a sandbox an operator revoked: a copy of it may not carry the client's own capabilities";
/// SPEC.md, *A client's own capabilities*: the one sentence, wherever a grant is named `own.…`.
const OWN_GRANT: &str = "a grant may not be named own.<name>: that prefix is a client's own capabilities, sent as own with a sandbox and never granted";

// ------------------------------------------------------------------ the config

/// `chatbot-a` trusted with neither `profiles` nor `widen` written; room for many sandboxes.
fn may(s: String) -> String {
    let s = s.replace("max_running = 2\n", "max_running = 40\n").replace("max_persistent = 3\n", "max_persistent = 20\n");
    s.replacen("widen = \"own-profiles\"\n", "trusted = true\n", 1)
        .replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)
}

/// [`may`], and `git.push` as a grant of `chatbot-a`'s.
fn with_git_push(s: String) -> String {
    format!("{}\n[clients.{ME}.grants.\"git.push\"]\nscope = {{ repos = [\"org/repo\"] }}\n", may(s))
}

// ------------------------------------------------------------------ the part

fn key() -> String {
    format!("{}{}", "t_", "0wn-K9e2F6a1B4c7D8e3F5a0")
}

/// A part with two capabilities: the names are kept sorted, `own.search` before `own.weather`.
fn own() -> Value {
    json!({
        "upstreams": {"search": {"kind": "http", "base": format!("https://{HOST}/v1"), "auth": {"kind": "bearer"}}},
        "capabilities": {
            "own.weather": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/weather"},
            "own.search": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": PATH},
        },
        "keys": {"search": key()},
    })
}

fn names() -> Value {
    json!(["own.search", "own.weather"])
}

fn needles() -> [String; 3] {
    [key(), HOST.to_string(), PATH.to_string()]
}

fn holds(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Every byte the database holds, its WAL too.
fn db_bytes(h: &H) -> Vec<u8> {
    let mut all = std::fs::read(h.dir.join("broker.db")).unwrap();
    if let Ok(wal) = std::fs::read(h.dir.join("broker.db-wal")) {
        all.extend(wal);
    }
    all
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// The row's kept names (`own`, the column): `None` for NULL.
fn kept(h: &H, name: &str) -> Option<String> {
    h.db().query_row(&format!("SELECT own FROM sandboxes WHERE name = '{name}'"), [], |r| r.get(0)).unwrap()
}

async fn get(h: &H, name: &str) -> Value {
    let r = h.call(ME, "GET", &sb(name, ""), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    r.json()
}

/// The sandbox's entry in the client's list.
async fn listed(h: &H, name: &str) -> Value {
    let r = h.call(ME, "GET", "/v1/sandboxes", None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let all = r.json()["sandboxes"].as_array().unwrap().clone();
    all.iter().find(|s| s["name"] == name).cloned().unwrap_or(Value::Null)
}

/// The sandbox's entry in the control socket's fleet list.
async fn controlled(h: &H, name: &str) -> Value {
    let r = h.ctl("GET", "/control/v1/sandboxes", None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let all = r.json()["sandboxes"].as_array().unwrap().clone();
    all.iter().find(|s| s["name"] == name).cloned().unwrap_or(Value::Null)
}

/// The last audit row of a `kind` for the sandbox, as its details.
fn last_audit(h: &H, kind: &str, name: &str) -> Value {
    let d: String = h
        .db()
        .query_row("SELECT details FROM audit WHERE kind = ?1 AND sandbox = ?2 ORDER BY id DESC LIMIT 1", [kind, name], |r| r.get(0))
        .unwrap();
    serde_json::from_str(&d).unwrap()
}

/// What the fake runner was asked on `PUT …/grants`, as it read the bodies.
fn grants_calls(h: &H) -> Vec<Value> {
    h.reqs_to("PUT", "/grants").iter().map(|r| r.json()).collect()
}

async fn revoke(h: &H, name: &str) -> Resp {
    h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await
}

async fn resume(h: &H, name: &str, body: Value) -> Resp {
    h.call(ME, "POST", &sb(name, "/resume"), Some(body)).await
}

/// The admin's line for the last audit row of a `kind`.
fn admin_line(h: &H, kind: &str) -> String {
    let args = ["--config".to_string(), h.config.to_str().unwrap().to_string(), "--kind".into(), kind.into()];
    hostsided::admin::audit(&args, hostsided::now_ms()).unwrap()
}

// ------------------------------------------------------------------ kept, shown, gone with the session

/// The object (the create's answer, `GET`, the list), the control socket's fleet list and the
/// row keep the names, sorted, while the session runs, and no key at all when it has none; a
/// stop, and a resume without the field, leave none; a resume with it keeps its own.
#[tokio::test]
async fn the_object_the_fleet_list_and_the_row_say_the_names_while_the_session_runs() {
    let h = start_ctl_with(may).await;
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": own(), "persistent": true}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let with = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(r.json()["own"], names(), "the create's answer: {}", text(&r));
    assert_eq!(kept(&h, &with).as_deref(), Some(r#"["own.search","own.weather"]"#), "the row: the names alone, sorted");
    assert_eq!(get(&h, &with).await["own"], names());
    assert_eq!(listed(&h, &with).await["own"], names());
    assert_eq!(controlled(&h, &with).await["own"], names(), "the control socket's view says the same names");
    // A sandbox made without the field has no key anywhere, and NULL in the row.
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let bare = r.json()["name"].as_str().unwrap().to_string();
    assert!(r.json().get("own").is_none(), "no key at all: {}", text(&r));
    assert!(get(&h, &bare).await.get("own").is_none());
    assert!(listed(&h, &bare).await.get("own").is_none());
    assert!(controlled(&h, &bare).await.get("own").is_none());
    assert_eq!(kept(&h, &bare), None);
    // The log and the files: the names are the row's and the audit rows' alone (the log holds
    // none), and nothing else of the part is anywhere.
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
    // A stop ends the session: the names go with it, from the row and from every view.
    h.stop(ME, &with).await;
    assert_eq!(kept(&h, &with), None, "cleared at the stop");
    assert!(get(&h, &with).await.get("own").is_none(), "a stopped sandbox has none");
    assert!(listed(&h, &with).await.get("own").is_none());
    assert!(controlled(&h, &with).await.get("own").is_none());
    // A resume without the field boots without them: nothing is restored.
    let r = resume(&h, &with, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("own").is_none(), "{}", text(&r));
    assert_eq!(kept(&h, &with), None);
    // A resume with the field boots with its own, and the row keeps those.
    h.stop(ME, &with).await;
    let r = resume(&h, &with, json!({"own": {"capabilities": {"own.copy": {"upstream": "search"}}}})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["own"], json!(["own.copy"]));
    assert_eq!(kept(&h, &with).as_deref(), Some(r#"["own.copy"]"#));
    assert_eq!(get(&h, &with).await["own"], json!(["own.copy"]));
    assert_eq!(controlled(&h, &with).await["own"], json!(["own.copy"]));
    // A resume of the running sandbox boots nothing, and the session's names stand.
    let r = resume(&h, &with, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(kept(&h, &with).as_deref(), Some(r#"["own.copy"]"#), "an already-running resume keeps them");
    assert_eq!(r.json()["own"], json!(["own.copy"]));
    // A delete ends the session too.
    let r = h.call(ME, "DELETE", &sb(&with, ""), None).await;
    assert_eq!(r.status, 204, "{}", text(&r));
    assert_eq!(h.status_of(&with), "deleted");
    assert_eq!(kept(&h, &with), None, "cleared at the delete");
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
}

/// A session that ends without the client (its deadline, a crash the sweep sees, a guest the
/// runner no longer lists) takes its names with it.
#[tokio::test]
async fn a_deadline_a_crash_and_a_guest_gone_take_the_names_with_the_session() {
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    let vm = h.vm_id(&name);
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["own.search","own.weather"]"#));
    // The deadline: the runner ended the guest; the sweep records the end.
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().deadline_ms = Some(1);
        f.tick();
    }
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(kept(&h, &name), None, "cleared at the deadline");
    assert!(get(&h, &name).await.get("own").is_none());
    // A crash: the same.
    resume(&h, &name, json!({"own": own()})).await;
    assert!(kept(&h, &name).is_some());
    h.fake.lock().unwrap().crash(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(kept(&h, &name), None, "cleared at the crash");
    // A guest the runner no longer lists: the row is `gone`, and keeps none.
    resume(&h, &name, json!({"own": own()})).await;
    assert!(kept(&h, &name).is_some());
    h.fake.lock().unwrap().unlisted.insert(vm.clone());
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(kept(&h, &name), None, "cleared when the row went gone");
    let o = get(&h, &name).await;
    assert_eq!(o["status"], "gone");
    assert!(o.get("own").is_none(), "{o}");
}

/// A create or a resume the runner refuses for the part (the gateway's `own_refused`, or a runner
/// from before the field) keeps no name ever: the row never reached `running`, and the database
/// holds no capability name at all.
#[tokio::test]
async fn a_call_the_runner_refuses_for_the_part_writes_no_names_ever() {
    use common::fake_runner::Own;
    let h = start_with(may).await;
    h.fake.lock().unwrap().own = Own::Refused { r#where: "capability own.search".into(), word: "per_day".into() };
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": own(), "persistent": true}))).await;
    assert_eq!((r.status, r.code().as_str()), (422, "broker_own_refused"), "{}", text(&r));
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE own IS NOT NULL"), 0);
    assert!(!holds(&db_bytes(&h), "own.search") && !holds(&db_bytes(&h), "own.weather"), "no name anywhere, the audit rows included");
    // The same from a runner from before the field, for a create and for a resume.
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    h.fake.lock().unwrap().own = Own::Older;
    let r = resume(&h, &name, json!({"own": own()})).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE own IS NOT NULL"), 0);
    assert!(!holds(&db_bytes(&h), "own.search"), "no name anywhere");
}

// ------------------------------------------------------------------ the revoke

/// A revoke of a running session with own capabilities asks the runner to take them back with the
/// grants (`"revoke": true` beside empty grants, whatever names the row kept), clears the row's
/// names with its grants, and the answer, the audit row, the admin's line and the client's line
/// name what was removed; the object and the fleet list say none; from then on the field is
/// refused for a resume of that sandbox and for a create copying it, in the widening's code,
/// and a resume or a copy without it is any revoked sandbox's.
#[tokio::test]
async fn a_revoke_of_a_running_session_with_own_capabilities_sends_revoke_and_names_what_it_removed() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["own.search","own.weather"]"#));
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let v = r.json();
    assert_eq!((v["status"].clone(), v["changed"].clone(), v["stopped"].clone()), (json!("running"), json!(true), json!(false)), "{v}");
    assert_eq!(v["own_removed"], names(), "the answer names what was removed: {v}");
    assert_eq!(v["grants"], json!([]));
    // The runner was asked once, with `revoke: true` beside empty grants: the names go with the grants.
    let asked = grants_calls(&h);
    assert_eq!(asked.len(), 1, "one grants call: {asked:?}");
    assert_eq!(asked[0], json!({"grants": {}, "revoke": true}), "exactly this, and no name in it");
    // The row: the names cleared with the grants, the mark set.
    assert_eq!(kept(&h, &name), None);
    assert_eq!(h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{name}'")), 1);
    assert!(get(&h, &name).await.get("own").is_none(), "the object says none now");
    assert!(controlled(&h, &name).await.get("own").is_none());
    assert_eq!(h.status_of(&name), "running", "and the session runs on");
    // The audit row of the grants names what was removed; the admin's line says it.
    assert_eq!(last_audit(&h, "grants", &name), json!({"from": [], "to": [], "by": "control", "own": ["own.search", "own.weather"]}));
    let line = admin_line(&h, "grants");
    assert!(line.contains(&name) && line.contains("[] -> [] (by control), own capabilities own.search,own.weather removed"), "{line}");
    // A second revoke changes nothing and removed nothing, but asks the runner again, with
    // `revoke`: capabilities remain enabled for this session.
    let again = revoke(&h, &name).await;
    assert_eq!((again.status, again.json()["changed"].clone()), (200, json!(false)), "{}", text(&again));
    assert!(again.json().get("own_removed").is_none(), "{}", text(&again));
    assert_eq!(grants_calls(&h).len(), 2, "{:?}", grants_calls(&h));
    assert_eq!(grants_calls(&h)[1], json!({"grants": {}, "revoke": true}));
    let renewal = h.call(ME, "PUT", &sb(&name, "/own/keys"), Some(json!({"keys": {"search": "OWN-RENEW-KEY-a1"}}))).await;
    assert_eq!((renewal.status, renewal.code().as_str()), (403, "broker_refused"));
    // From then on: the field is refused for a resume of it and for a copy of it, by the code a
    // widening of a revoked sandbox gets, in the fixed sentences.
    let before = h.reqs().len();
    let r = resume(&h, &name, json!({"own": own()})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "running still: as any resume with the field of a running one: {}", text(&r));
    assert_eq!(h.reqs().len(), before);
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({"own": own()})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], REVOKED_RESUME);
    assert_eq!(r.json()["error"].as_object().unwrap().len(), 2, "{}", text(&r));
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"from": name}, "persistent": true, "own": own()}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], REVOKED_COPY);
    // Without the field, each is the revoked sandbox's: no own, capabilities off, deny-all.
    let r = resume(&h, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("own").is_none());
    assert_eq!(h.sql::<i64>(&format!("SELECT cap_enabled FROM sandboxes WHERE name = '{name}'")), 0);
    h.stop(ME, &name).await;
    let copy = h.create(ME, json!({"source": {"from": name}, "persistent": true})).await;
    assert_eq!(kept(&h, &copy), None);
    assert!(get(&h, &copy).await.get("own").is_none());
    // The client's line (`hostsided control revoke`) says it too, for another such session.
    let cli = h.create(ME, json!({"own": own()})).await;
    let line = hostsided::control::cli(&["revoke".into(), cli.clone(), "--socket".into(), h.csock().display().to_string()]).await.unwrap();
    assert!(line.contains("revoked, profile deny-all; own capabilities removed: own.search,own.weather"), "{line}");
    assert_eq!(grants_calls(&h).last().unwrap().clone(), json!({"grants": {}, "revoke": true}));
    assert_eq!(kept(&h, &cli), None);
    // `hostsided control ls --json` says none for any of them now.
    let ls = hostsided::control::cli(&["ls".into(), "--json".into(), "--socket".into(), h.csock().display().to_string()]).await.unwrap();
    let v: Value = serde_json::from_str(&ls).unwrap();
    assert!(v["sandboxes"].as_array().unwrap().iter().all(|e| e.get("own").is_none()), "{ls}");
    // Nothing of the part is anywhere but names.
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
}

/// Both sessions here have capabilities enabled (the client has a configured grant), so both are
/// asked. A session made without capabilities is sent nothing: `grants.rs` asserts that.
#[tokio::test]
async fn a_revoke_without_own_capabilities_sends_revoke_too() {
    let h = start_ctl_with(with_git_push).await;
    let granted = h.create(ME, json!({"grants": ["git.push"], "persistent": true})).await;
    let r = revoke(&h, &granted).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("own_removed").is_none(), "nothing of its own to remove: {}", text(&r));
    assert_eq!(grants_calls(&h), [json!({"grants": {}, "revoke": true})], "a capability-enabled session's revoke call carries revoke");
    assert_eq!(last_audit(&h, "grants", &granted), json!({"from": ["git.push"], "to": [], "by": "control"}), "no own key on the row");
    assert!(!admin_line(&h, "grants").contains("own capabilities"), "nor on the line");
    // This client has configured grants, so even an empty grant selection enables capabilities.
    let plain = h.create(ME, json!({"persistent": true})).await;
    let r = revoke(&h, &plain).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("own_removed").is_none(), "{}", text(&r));
    assert_eq!(grants_calls(&h).len(), 2, "asked again: {:?}", grants_calls(&h));
    assert_eq!(grants_calls(&h)[1], json!({"grants": {}, "revoke": true}));
}

/// The runner does not confirm the revoke (it fails, or is from before the field and refuses
/// `revoke` as unknown): the revoke fails closed as it does for a refused swap (the guest is
/// stopped, the `revoke_fallback` row, its own counter), the names go with the guest, and the
/// answer and the row say which there were.
#[tokio::test]
async fn a_revoke_the_runner_does_not_confirm_fails_closed_and_the_names_go_with_the_guest() {
    let h = start_ctl_with(may).await;
    // The runner fails the call.
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    h.fake.lock().unwrap().fail_grants = true;
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let v = r.json();
    assert_eq!((v["status"].clone(), v["changed"].clone(), v["stopped"].clone()), (json!("stopped"), json!(true), json!(true)), "{v}");
    assert_eq!(v["own_removed"], names(), "the answer names what went with the guest: {v}");
    assert_eq!(grants_calls(&h), [json!({"grants": {}, "revoke": true})], "the call went out, with revoke");
    assert_eq!(h.reqs_to("PUT", "/names").len(), 1);
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(kept(&h, &name), None, "the row keeps none");
    assert!(get(&h, &name).await.get("own").is_none());
    let notices = h.notices(ME).await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").unwrap();
    assert_eq!((stopped["reason"].as_str(), stopped["sandbox"].as_str()), (Some("control"), Some(name.as_str())));
    let row = last_audit(&h, "stop", &name);
    assert_eq!(row, json!({"by": "control", "reason": "revoke_fallback", "own": ["own.search", "own.weather"]}), "{row}");
    let line = admin_line(&h, "stop");
    assert!(line.trim_end().ends_with(", own capabilities own.search,own.weather removed"), "{line}");
    assert!(line.contains(&name), "{line}");
    let m = h.metrics().await;
    assert!(m.contains("hostside_control_actions_total{action=\"revoke_stop\"} 1"), "{m}");
    // From then on the field is refused for a resume of it, and a resume without it is served.
    let r = resume(&h, &name, json!({"own": own()})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], REVOKED_RESUME);
    assert_eq!(resume(&h, &name, json!({})).await.status, 200);
    h.stop(ME, &name).await;
    // A runner from before the field: it refuses `revoke` as unknown (`bad_request`), and the
    // revoke fails closed the same way.
    let older = h.create(ME, json!({"own": own(), "persistent": true})).await;
    h.fake.lock().unwrap().older_grants = true;
    let r = revoke(&h, &older).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let v = r.json();
    assert_eq!((v["status"].clone(), v["stopped"].clone()), (json!("stopped"), json!(true)), "{v}");
    assert_eq!(v["own_removed"], names());
    assert_eq!(grants_calls(&h).last().unwrap().clone(), json!({"grants": {}, "revoke": true}), "the call carried revoke, and the older runner refused it");
    assert_eq!(h.on_runner(&older).0, "stopped");
    assert_eq!(kept(&h, &older), None);
    assert_eq!(last_audit(&h, "stop", &older)["reason"], "revoke_fallback");
    let m = h.metrics().await;
    assert!(m.contains("hostside_control_actions_total{action=\"revoke_stop\"} 2"), "{m}");
}

/// A failed swap and failed stop retain names until a later confirmed revoke.
#[tokio::test]
async fn failed_stop_keeps_own_names_until_revoke_succeeds() {
    let h = start_ctl_with(with_git_push).await;
    let name = h.create(ME, json!({"own": own(), "grants": ["git.push"], "profile": "github", "persistent": true})).await;
    h.fake.lock().unwrap().fail_grants = true;
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "stop failed"}})));
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 502, "{}", text(&r));
    assert!(r.json().get("own_removed").is_none());
    assert_eq!(h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{name}'")), 1);
    assert_eq!(h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")), "deny-all");
    assert_eq!(get(&h, &name).await["grants"], json!([]));
    assert_eq!(get(&h, &name).await["own"], names());
    assert_eq!(controlled(&h, &name).await["own"], names());
    assert!(kept(&h, &name).is_some());
    let count: i64 = h.db().query_row("SELECT count(*) FROM audit WHERE sandbox = ?1 AND kind IN ('grants', 'stop') AND json_extract(details, '$.own') IS NOT NULL", [&name], |r| r.get(0)).unwrap();
    assert_eq!(count, 0);
    h.fake.lock().unwrap().fail_on = None;
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["own_removed"], names());
    assert_eq!(last_audit(&h, "grants", &name)["own"], names());
    assert_eq!(kept(&h, &name), None);
}

/// Own names alone require a revoke call even if the row says capabilities are disabled.
#[tokio::test]
async fn own_names_alone_trigger_revoke_call() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    h.sql_exec("UPDATE sandboxes SET cap_enabled = 0 WHERE name = ?1", rusqlite::params![&name]);
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(grants_calls(&h), [json!({"grants": {}, "revoke": true})]);
    assert_eq!(r.json()["own_removed"], names());
}

/// A revoke of a stopped sandbox sends the runner nothing: the mark alone makes the field
/// refused from then on, and the row keeps no name.
#[tokio::test]
async fn a_revoke_of_a_stopped_sandbox_sends_nothing_and_the_field_is_refused_from_then_on() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    h.stop(ME, &name).await;
    let before = h.reqs().len();
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!((r.json()["status"].clone(), r.json()["changed"].clone(), r.json()["stopped"].clone()), (json!("stopped"), json!(true), json!(false)));
    assert_eq!(h.reqs().len(), before, "nothing was sent");
    assert!(r.json().get("own_removed").is_none(), "the stop had taken them already: {}", text(&r));
    let sent: Vec<String> = h.reqs()[before..].iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    assert_eq!(h.reqs().len(), before, "nothing was sent: {sent:?}");
    assert_eq!(kept(&h, &name), None);
    assert!(get(&h, &name).await.get("own").is_none());
    let before = h.reqs().len();
    let r = resume(&h, &name, json!({"own": own()})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], REVOKED_RESUME);
    assert_eq!(h.reqs().len(), before, "and nothing was sent for the refused resume either");
}

// ------------------------------------------------------------------ a grant may not be named own.…

/// One refusal, `broker_refused` (403) with the code and the sentence alone, naming nothing of
/// the request, wherever a request names a grant `own.…`: a create's, a resume's and a grants
/// change's `grants`, a `narrow`'s key and a `limits`' key. Nothing reaches the runner.
#[tokio::test]
async fn a_grant_named_own_dot_is_refused_in_one_sentence_everywhere_a_request_names_a_grant() {
    let h = start_with(with_git_push).await;
    let refused = |r: &Resp, what: &str| {
        assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "{what}: {}", text(r));
        assert_eq!(r.json()["error"], json!({"code": "broker_refused", "message": OWN_GRANT}), "{what}: {}", text(r));
    };
    let before = h.reqs().len();
    // A create's grants, narrow and limits.
    for body in [
        json!({"grants": ["own.x"]}),
        json!({"grants": ["git.push", "own.x"]}),
        json!({"grants": ["git.push"], "narrow": {"own.x": {"repos": ["org/repo"]}}}),
        json!({"grants": ["git.push"], "limits": {"own.x": {"per_minute": 1}}}),
        json!({"narrow": {"own.x": {}}}),
    ] {
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(body.clone())).await;
        refused(&r, &format!("a create with {body}"));
    }
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes"), 0, "nothing was made");
    assert_eq!(h.reqs().len(), before, "and the runner was asked for none of them");
    // A resume's, and a grants change's.
    let name = h.create(ME, json!({"grants": ["git.push"], "persistent": true})).await;
    h.stop(ME, &name).await;
    for body in [
        json!({"grants": ["own.x"]}),
        json!({"grants": ["git.push"], "narrow": {"own.x": {}}}),
        json!({"grants": ["git.push"], "limits": {"own.x": {"per_minute": 1}}}),
    ] {
        let r = resume(&h, &name, body.clone()).await;
        refused(&r, &format!("a resume with {body}"));
    }
    assert_eq!(h.status_of(&name), "stopped");
    let r = resume(&h, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    for body in [
        json!({"grants": ["own.x"]}),
        json!({"grants": [], "narrow": {"own.x": {}}}),
        json!({"grants": ["git.push"], "limits": {"own.x": {"per_minute": 1}}}),
    ] {
        let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(body.clone())).await;
        refused(&r, &format!("a grants change with {body}"));
    }
    assert_eq!(h.reqs_to("PUT", "/grants").len(), 0, "the runner was asked for none of them");
    assert_eq!(h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'")), r#"["git.push"]"#, "and the row's grants stand");
    // The same name in the config (a client's grant, a grant set's entry): refused at load and by
    // `--check-config`, as other bad grant names are, in the same sentence (the config's own
    // tests in `config.rs` have the load; this is the command).
    let mut cfg = may(base_config("/nonexistent.sock", "/nonexistent", 0));
    cfg = cfg.replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\ngrants.\"own.x\" = { scope = {} }\n", 1);
    let path = h.dir.join("own-grant.toml");
    std::fs::write(&path, &cfg).unwrap();
    let (code, _out, err) = check_config(&path);
    assert_ne!(code, Some(0), "`--check-config` refuses it: {err}");
    assert!(err.contains(&format!("client {ME}: {OWN_GRANT}")) && !err.contains("\"own.x\""), "{err}");
}

/// A grants change on a running session with own capabilities is a grants change: the runner gets
/// no `revoke`, and the session keeps its own capabilities and the row its names.
#[tokio::test]
async fn a_grants_change_leaves_a_session_s_own_capabilities_and_the_row_s_names_alone() {
    let h = start_ctl_with(with_git_push).await;
    let name = h.create(ME, json!({"grants": ["git.push"], "own": own()})).await;
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["own.search","own.weather"]"#));
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": []}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["own"], names(), "the answer still says them");
    let asked = grants_calls(&h);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0], json!({"grants": {}}), "a grants change, no revoke in it");
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["own.search","own.weather"]"#), "the row's names are as they were");
    assert_eq!(controlled(&h, &name).await["own"], names());
    // Back again, with a narrow: the same.
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/repo"]}}}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["own"], names());
    assert_eq!(grants_calls(&h).len(), 2);
    assert!(grants_calls(&h).iter().all(|b| b.get("revoke").is_none()), "{:?}", grants_calls(&h));
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["own.search","own.weather"]"#));
    assert_eq!(h.status_of(&name), "running");
    // A revoke, now, is the revoke: `revoke: true`, and the names go.
    revoke(&h, &name).await;
    assert_eq!(grants_calls(&h).last().unwrap().clone(), json!({"grants": {}, "revoke": true}));
    assert_eq!(kept(&h, &name), None);
}

// ------------------------------------------------------------------ a database from before

/// A row from a database made before the column (no `own` on any row) opens and reads as no
/// names: the broker on it shows no `own`, and a new session's names are kept as ever.
#[tokio::test]
async fn a_database_from_before_the_column_opens_and_reads_as_no_names() {
    let h = start_with(may).await;
    let old = h.create(ME, json!({"persistent": true})).await;
    let running = h.create(ME, json!({"own": own()})).await;
    assert!(kept(&h, &running).is_some());
    // The column goes, as a database made before it has none: the broker that opens it next adds
    // it back, and every row reads as no names.
    h.sql_exec("ALTER TABLE sandboxes DROP COLUMN own", []);
    let cols: i64 = h.sql("SELECT count(*) FROM pragma_table_info('sandboxes') WHERE name = 'own'");
    assert_eq!(cols, 0);
    let _second = restart(&h, |s| s).await;
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM pragma_table_info('sandboxes') WHERE name = 'own'"), 1, "added at open");
    assert!(get(&h, &old).await.get("own").is_none());
    assert!(get(&h, &running).await.get("own").is_none(), "a row from before keeps no names");
    assert_eq!(h.status_of(&running), "running");
    // A session booted now keeps its names as ever, on the same database.
    let name = h.create(ME, json!({"own": own()})).await;
    assert_eq!(get(&h, &name).await["own"], names());
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["own.search","own.weather"]"#));
}
