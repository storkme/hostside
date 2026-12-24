//! A sandbox's own capabilities, kept by name (proposal 0013, stage 2, the broker's part; SPEC.md,
//! *A client's own capabilities*): the sandbox object and the control socket's fleet list say the
//! names, and nothing else of the part is kept anywhere (H-56; `own_log.rs` reads the log and the
//! files); the names stay when the session ends, by a stop, a deadline, a crash the sweep sees, a
//! guest the runner no longer lists or a delete (proposal 0016, `R-111`); a create or a resume the
//! runner refuses for the part keeps none; an operator's revoke asks the runner to take them back
//! (`"revoke": true`), names what it removed, clears them, and from then on the field is refused
//! for that sandbox and for a copy of it; a name the part has is the client's in that sandbox,
//! whatever its spelling (proposal 0016, `R-88`).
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

/// A part with two capabilities: the names are kept sorted, `search.items` before `weather.now`.
fn own() -> Value {
    json!({
        "upstreams": {"search": {"kind": "http", "base": format!("https://{HOST}/v1"), "auth": {"kind": "bearer"}}},
        "capabilities": {
            "weather.now": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/weather"},
            "search.items": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": PATH},
        },
        "keys": {"search": key()},
    })
}

fn names() -> Value {
    json!(["search.items", "weather.now"])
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
/// row keep the names, sorted, and no key at all when it has none; a stop keeps them (proposal
/// 0016, `R-111`); a resume without the field leaves none; a resume with it keeps its own.
#[tokio::test]
async fn the_object_the_fleet_list_and_the_row_say_the_names_while_the_session_runs() {
    let h = start_ctl_with(may).await;
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": own(), "grants": names(), "persistent": true}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let with = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(r.json()["own"], names(), "the create's answer: {}", text(&r));
    assert_eq!(kept(&h, &with).as_deref(), Some(r#"["search.items","weather.now"]"#), "the row: the names alone, sorted");
    assert_eq!(get(&h, &with).await["own"], names());
    assert_eq!(listed(&h, &with).await["own"], names());
    assert_eq!(controlled(&h, &with).await["own"], names(), "the control socket's view says the same names");
    // The client has no grant on the host's menu, and the sandbox is still granted names: its
    // object says `grants`, the client's names in it (proposal 0016, `R-104`).
    assert_eq!(r.json()["grants"], names(), "the create's answer: {}", text(&r));
    assert_eq!(get(&h, &with).await["grants"], names());
    assert_eq!(listed(&h, &with).await["grants"], names());
    // A sandbox made without the field has no key anywhere, and NULL in the row.
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let bare = r.json()["name"].as_str().unwrap().to_string();
    assert!(r.json().get("own").is_none(), "no key at all: {}", text(&r));
    assert!(r.json().get("grants").is_none(), "no menu grant and no name granted: no key: {}", text(&r));
    assert!(get(&h, &bare).await.get("own").is_none());
    assert!(listed(&h, &bare).await.get("own").is_none());
    assert!(controlled(&h, &bare).await.get("own").is_none());
    assert_eq!(kept(&h, &bare), None);
    // The log and the files: the names are the row's and the audit rows' alone (the log holds
    // none), and nothing else of the part is anywhere.
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
    // A stop ends the session and keeps the names, in the row and in every view.
    h.stop(ME, &with).await;
    assert_eq!(kept(&h, &with).as_deref(), Some(r#"["search.items","weather.now"]"#), "kept at the stop");
    assert_eq!(get(&h, &with).await["own"], names(), "a stopped sandbox says them");
    assert_eq!(listed(&h, &with).await["own"], names());
    assert_eq!(controlled(&h, &with).await["own"], names());
    // A resume without the field, its grants written out, boots without them: the part is
    // replaced whole. (With no grants it is refused: the stored grants have the client's names.)
    let r = resume(&h, &with, json!({})).await;
    assert_eq!(r.status, 403, "{}", text(&r));
    let r = resume(&h, &with, json!({"grants": []})).await;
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
    assert_eq!(kept(&h, &with).as_deref(), Some(r#"["own.copy"]"#), "kept at the delete, as the grants are");
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
}

/// A session that ends without the client (its deadline, a crash the sweep sees, a guest the
/// runner no longer lists) keeps its names, as a stop does (proposal 0016, `R-111`).
#[tokio::test]
async fn a_deadline_a_crash_and_a_guest_gone_keep_the_names() {
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    let vm = h.vm_id(&name);
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["search.items","weather.now"]"#));
    // The deadline: the runner ended the guest; the sweep records the end.
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().deadline_ms = Some(1);
        f.tick();
    }
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert!(kept(&h, &name).is_some(), "kept at the deadline");
    assert_eq!(get(&h, &name).await["own"], names());
    // A crash: the same.
    resume(&h, &name, json!({"own": own()})).await;
    assert!(kept(&h, &name).is_some());
    h.fake.lock().unwrap().crash(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert!(kept(&h, &name).is_some(), "kept at the crash");
    // A guest the runner no longer has: the row is `gone` after the recheck.
    resume(&h, &name, json!({"own": own()})).await;
    assert!(kept(&h, &name).is_some());
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "gone");
    assert!(kept(&h, &name).is_some(), "kept when the row went gone");
    let o = get(&h, &name).await;
    assert_eq!(o["status"], "gone");
    assert_eq!(o["own"], names(), "{o}");
}

/// A create or a resume the runner refuses for the part (the gateway's `own_refused`, or a runner
/// from before the field) keeps no name ever: the row never reached `running`, and the database
/// holds no capability name at all.
#[tokio::test]
async fn a_call_the_runner_refuses_for_the_part_writes_no_names_ever() {
    use common::fake_runner::Own;
    let h = start_with(may).await;
    h.fake.lock().unwrap().own = Own::Refused { r#where: "capability search.items".into(), word: "per_day".into() };
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": own(), "persistent": true}))).await;
    assert_eq!((r.status, r.code().as_str()), (422, "broker_own_refused"), "{}", text(&r));
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE own IS NOT NULL"), 0);
    assert!(!holds(&db_bytes(&h), "search.items") && !holds(&db_bytes(&h), "weather.now"), "no name anywhere, the audit rows included");
    // The same from a runner from before the field, for a create and for a resume.
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    h.fake.lock().unwrap().own = Own::Older;
    let r = resume(&h, &name, json!({"own": own()})).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE own IS NOT NULL"), 0);
    assert!(!holds(&db_bytes(&h), "search.items"), "no name anywhere");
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
    let name = h.create(ME, json!({"own": own(), "grants": names(), "persistent": true})).await;
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["search.items","weather.now"]"#));
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let v = r.json();
    assert_eq!((v["status"].clone(), v["changed"].clone(), v["stopped"].clone()), (json!("running"), json!(true), json!(false)), "{v}");
    assert_eq!(v["own_removed"], names(), "the answer names what was removed: {v}");
    assert_eq!(v["grants"], json!([]));
    // The runner was asked once, with `revoke: true` beside empty grants: the names go with the grants.
    let asked = grants_calls(&h);
    assert_eq!(asked.len(), 1, "one grants call: {asked:?}");
    assert_eq!(asked[0], json!({"grants": {}, "own_grants": [], "revoke": true}), "exactly this, and no name in it");
    // The row: the names cleared with the grants, the mark set.
    assert_eq!(kept(&h, &name), None);
    assert_eq!(h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{name}'")), 1);
    assert!(get(&h, &name).await.get("own").is_none(), "the object says none now");
    assert!(controlled(&h, &name).await.get("own").is_none());
    assert_eq!(h.status_of(&name), "running", "and the session runs on");
    // The audit row of the grants names what was removed; the admin's line says it.
    // Its `own` would be the names held after, which are none: those taken are `own_revoked`.
    assert_eq!(last_audit(&h, "grants", &name), json!({"from": ["search.items", "weather.now"], "to": [], "by": "control", "own_revoked": ["search.items", "weather.now"]}));
    let line = admin_line(&h, "grants");
    assert!(line.contains(&name) && line.contains("search.items,weather.now -> [] (by control), own capabilities search.items,weather.now removed"), "{line}");
    // A second revoke changes nothing and removed nothing, but asks the runner again, with
    // `revoke`: capabilities remain enabled for this session.
    let again = revoke(&h, &name).await;
    assert_eq!((again.status, again.json()["changed"].clone()), (200, json!(false)), "{}", text(&again));
    assert!(again.json().get("own_removed").is_none(), "{}", text(&again));
    assert_eq!(grants_calls(&h).len(), 2, "{:?}", grants_calls(&h));
    assert_eq!(grants_calls(&h)[1], json!({"grants": {}, "own_grants": [], "revoke": true}));
    let renewal = h.call(ME, "PUT", &sb(&name, "/own/keys"), Some({ let mut v = own(); v["keys"] = json!({"search": "OWN-RENEW-KEY-a1"}); v })).await;
    assert_eq!((renewal.status, renewal.code().as_str()), (403, "broker_refused"));
    // From then on: the field is refused for a resume of it and for a copy of it, by the code a
    // widening of a revoked sandbox gets, in the fixed sentences.
    let before = h.reqs().len();
    let r = resume(&h, &name, json!({"own": own()})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "running still: as any resume with the field of a running one: {}", text(&r));
    assert!(h.reqs().iter().skip(before).all(|r| r.method == "GET"), "nothing but the guest's state is read");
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
    assert!(line.contains("revoked, profile deny-all; own capabilities removed: search.items,weather.now"), "{line}");
    assert_eq!(grants_calls(&h).last().unwrap().clone(), json!({"grants": {}, "own_grants": [], "revoke": true}));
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
    assert_eq!(grants_calls(&h), [json!({"grants": {}, "own_grants": [], "revoke": true})], "a capability-enabled session's revoke call carries revoke");
    assert_eq!(last_audit(&h, "grants", &granted), json!({"from": ["git.push"], "to": [], "by": "control"}), "no own key on the row");
    assert!(!admin_line(&h, "grants").contains("own capabilities"), "nor on the line");
    // This client has configured grants, so even an empty grant selection enables capabilities.
    let plain = h.create(ME, json!({"persistent": true})).await;
    let r = revoke(&h, &plain).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("own_removed").is_none(), "{}", text(&r));
    assert_eq!(grants_calls(&h).len(), 2, "asked again: {:?}", grants_calls(&h));
    assert_eq!(grants_calls(&h)[1], json!({"grants": {}, "own_grants": [], "revoke": true}));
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
    assert_eq!(grants_calls(&h), [json!({"grants": {}, "own_grants": [], "revoke": true})], "the call went out, with revoke");
    assert_eq!(h.reqs_to("PUT", "/names").len(), 1);
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(kept(&h, &name), None, "the row keeps none");
    assert!(get(&h, &name).await.get("own").is_none());
    let notices = h.notices(ME).await;
    let stopped = notices.iter().find(|n| n["type"] == "stopped").unwrap();
    assert_eq!((stopped["reason"].as_str(), stopped["sandbox"].as_str()), (Some("control"), Some(name.as_str())));
    let row = last_audit(&h, "stop", &name);
    assert_eq!(row, json!({"by": "control", "reason": "revoke_fallback", "own_revoked": ["search.items", "weather.now"]}), "{row}");
    let line = admin_line(&h, "stop");
    assert!(line.trim_end().ends_with(", own capabilities search.items,weather.now removed"), "{line}");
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
    assert_eq!(grants_calls(&h).last().unwrap().clone(), json!({"grants": {}, "own_grants": [], "revoke": true}), "the call carried revoke, and the older runner refused it");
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
    // Still running, the session holds its own capabilities, so the object says them held; the
    // revoke took every grant, the client's (none here) among them.
    assert_eq!(get(&h, &name).await["grants"], json!([]));
    assert_eq!(get(&h, &name).await["own"], names());
    assert_eq!(controlled(&h, &name).await["own"], names());
    assert!(kept(&h, &name).is_some());
    let count: i64 = h.db().query_row("SELECT count(*) FROM audit WHERE sandbox = ?1 AND kind IN ('grants', 'stop') AND json_extract(details, '$.own') IS NOT NULL", [&name], |r| r.get(0)).unwrap();
    assert_eq!(count, 0);
    // The audit says that it failed and what the guest may still hold (HS-294).
    let row = last_audit(&h, "profile", &name);
    assert_eq!((row["reason"].clone(), row["from"].clone(), row["grants"].clone(), row["own"].clone(), row.get("to")), (json!("revoke_failed"), json!("github"), json!(["git.push"]), names(), None), "{row}");
    h.fake.lock().unwrap().fail_on = None;
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["own_removed"], names());
    assert_eq!(last_audit(&h, "profile", &name)["reason"], "revoke_applied");
    assert_eq!(last_audit(&h, "grants", &name)["own_revoked"], names());
    assert!(last_audit(&h, "grants", &name).get("own").is_none());
    assert_eq!(kept(&h, &name), None);
}

/// A revoke whose grants call and stop both fail leaves the guest running with its part. From
/// then on it is granted none of its client's it was not granted already, by `PUT …/grants` or by
/// a resume of it, and takes no fresh keys; a later ordinary stop clears its names, and any of
/// them among its stored grants.
#[tokio::test]
async fn a_revoked_sandbox_still_running_gains_nothing_of_its_client_s() {
    let h = start_ctl_with(with_git_push).await;
    let name = h.create(ME, json!({"own": own(), "grants": ["search.items"], "profile": "github", "persistent": true})).await;
    h.fake.lock().unwrap().fail_grants = true;
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "stop failed"}})));
    assert_eq!(revoke(&h, &name).await.status, 502);
    h.fake.lock().unwrap().fail_grants = false;
    h.fake.lock().unwrap().fail_on = None;
    assert_eq!((h.status_of(&name), get(&h, &name).await["own"].clone()), ("running".to_string(), names()));
    let calls = grants_calls(&h).len();
    let says = "this sandbox was revoked by an operator: weather.now of its client's may not be granted on it";
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["weather.now"]}))).await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["message"].clone()), (403, "broker_widen", json!(says)), "{}", text(&r));
    let r = resume(&h, &name, json!({"grants": ["weather.now"]})).await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["message"].clone()), (403, "broker_widen", json!(says)), "{}", text(&r));
    let r = h.call(ME, "PUT", &sb(&name, "/own/keys"), Some({ let mut v = own(); v["keys"] = json!({"search": key()}); v })).await;
    assert_eq!((r.status, r.code().as_str(), r.json()["error"]["message"].clone()), (403, "broker_refused", json!("this sandbox was revoked by an operator: its client's keys are not renewed")), "{}", text(&r));
    assert_eq!(grants_calls(&h).len(), calls, "nothing sent to the runner");
    assert_eq!(h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'")), "[]");
}

/// After a revoke whose stop failed, a later ordinary stop keeps nothing of the client's: its
/// names, and any of them among its stored grants (as a row from before this could have).
#[tokio::test]
async fn a_later_stop_of_a_revoked_sandbox_clears_its_client_s_names() {
    let h = start_ctl_with(with_git_push).await;
    let name = h.create(ME, json!({"own": own(), "grants": ["search.items"], "profile": "github", "persistent": true})).await;
    h.fake.lock().unwrap().fail_grants = true;
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "stop failed"}})));
    assert_eq!(revoke(&h, &name).await.status, 502);
    h.fake.lock().unwrap().fail_grants = false;
    h.fake.lock().unwrap().fail_on = None;
    assert!(kept(&h, &name).is_some());
    h.sql_exec("UPDATE sandboxes SET grants = '[\"weather.now\"]' WHERE name = ?1", rusqlite::params![&name]);
    h.stop(ME, &name).await;
    assert_eq!((kept(&h, &name), h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'"))), (None, "[]".to_string()));
    assert!(get(&h, &name).await.get("own").is_none());
}

/// A sandbox granted a client's name, whose revoke's grants call and stop both failed (it
/// stays running, revoked, its names kept), and whose guest the runner then loses.
async fn half_revoked_then_lost(h: &H) -> String {
    let name = h.create(ME, json!({"own": own(), "grants": ["search.items"], "profile": "github", "persistent": true})).await;
    h.fake.lock().unwrap().fail_grants = true;
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "stop failed"}})));
    assert_eq!(revoke(h, &name).await.status, 502);
    h.fake.lock().unwrap().fail_grants = false;
    h.fake.lock().unwrap().fail_on = None;
    assert!(kept(h, &name).is_some());
    h.sql_exec("UPDATE sandboxes SET grants = '[\"weather.now\"]' WHERE name = ?1", rusqlite::params![&name]);
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.remove(&vm);
    name
}

/// The same when the guest of such a revoked sandbox is lost: the sweep finding it gone, and
/// a call the runner answers `not_found`, clear the client's names as a stop does (`R-111`).
#[tokio::test]
async fn a_revoked_sandbox_whose_guest_is_gone_keeps_nothing_of_its_client_s() {
    let h = start_ctl_with(with_git_push).await;
    let cleared = |h: &H, name: &str| (h.status_of(name), kept(h, name), h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'")));
    // The sweep finds the guest gone.
    let swept = half_revoked_then_lost(&h).await;
    h.sweep(0).await;
    assert_eq!(cleared(&h, &swept), ("gone".to_string(), None, "[]".to_string()));
    // A stop the runner answers `not_found`.
    let lost = half_revoked_then_lost(&h).await;
    let r = h.call(ME, "POST", &sb(&lost, "/stop"), None).await;
    assert!(r.status >= 400, "{}", text(&r));
    assert_eq!(cleared(&h, &lost), ("gone".to_string(), None, "[]".to_string()));
}

/// Own names alone require a revoke call even if the row says capabilities are disabled.
#[tokio::test]
async fn own_names_alone_trigger_revoke_call() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    h.sql_exec("UPDATE sandboxes SET cap_enabled = 0 WHERE name = ?1", rusqlite::params![&name]);
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(grants_calls(&h), [json!({"grants": {}, "own_grants": [], "revoke": true})]);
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
    assert_eq!(r.json()["own_removed"], names(), "the stop kept them, and the revoke took them: {}", text(&r));
    let line = admin_line(&h, "grants");
    assert!(line.contains(&name) && line.contains("(by control), own capabilities search.items,weather.now removed"), "the admin's line says it: {line}");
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

// ------------------------------------------------------------------ one name, one capability

/// A part whose one capability is named as a grant of the menu's is: `git.push`.
fn own_git_push() -> Value {
    json!({
        "upstreams": {"search": {"kind": "http", "base": format!("https://{HOST}/v1"), "auth": {"kind": "bearer"}}},
        "capabilities": {"git.push": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": PATH}},
        "keys": {"search": key()},
    })
}

const OWN_NARROWED: &str = "narrow and limits are of grants from the host's menu; a capability the sandbox's own part has is the client's, and takes neither";
const OWN_IN_GRANT_SET: &str = "a grant set, or a resume's stored grants, selects capabilities of the host's menu only, and this sandbox's own part has a capability of a name it has: write grants out";

/// Proposal 0016, `R-88`: in one sandbox a name is one capability. Where the sandbox's own part
/// has a name, it is the client's: a `grants` that names it takes the client's and nothing of the
/// menu's (the runner is sent no grant of it, the row stores none), a `narrow` or a `limits` that
/// names it is refused, and a grant set that selects it is refused. A name the part does not have
/// is a grant of the menu's whatever its spelling (`R-102`): `own.x` is an unknown grant, and a
/// config may name a grant `own.x`.
#[tokio::test]
async fn a_name_the_own_part_has_is_the_client_s_in_that_sandbox() {
    let h = start_ctl_with(|s| with_git_push(s).replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\ngrant_sets = { push = [\"git.push\"] }\n", 1)).await;
    let says = |r: &Resp, status: u16, code: &str, message: &str, what: &str| {
        assert_eq!((r.status, r.code().as_str()), (status, code), "{what}: {}", text(r));
        assert_eq!(r.json()["error"]["message"], message, "{what}: {}", text(r));
    };
    let before = h.reqs().len();
    for (body, message) in [
        (json!({"own": own_git_push(), "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/repo"]}}}), OWN_NARROWED),
        (json!({"own": own_git_push(), "grants": ["git.push"], "limits": {"git.push": {"per_minute": 1}}}), OWN_NARROWED),
        (json!({"own": own_git_push(), "grant_set": "push"}), OWN_IN_GRANT_SET),
    ] {
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(body.clone())).await;
        says(&r, 403, "broker_refused", message, &format!("a create with {body}"));
    }
    // A name of neither the part nor the menu is unknown, whatever its spelling.
    for name in ["own.x", "search.items"] {
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"grants": [name]}))).await;
        says(&r, 403, "broker_widen", &format!("capability grant {name:?} is not configured for this client"), name);
    }
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes"), 0, "nothing was made");
    assert_eq!(h.reqs().len(), before, "and the runner was asked for none of them");

    // `grants` naming it: the client's. The runner is sent the part and no grant of that name.
    let name = h.create(ME, json!({"own": own_git_push(), "grants": ["git.push"], "persistent": true})).await;
    let asked = h.reqs_to("POST", "/v1/vms");
    let sent = asked.last().unwrap().json();
    assert_eq!((sent["grants"].clone(), sent["own_grants"].clone()), (json!({}), json!(["git.push"])), "the client's, and nothing of the menu's grant of that name: {sent}");
    assert!(sent["own"]["capabilities"].get("git.push").is_some(), "{sent}");
    assert_eq!((kept(&h, &name).as_deref(), h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'")).as_str()), (Some(r#"["git.push"]"#), r#"["git.push"]"#), "stored granted, and the client's");
    let o = get(&h, &name).await;
    assert_eq!((o["grants"].clone(), o["own"].clone()), (json!(["git.push"]), json!(["git.push"])), "granted, and the client's: {o}");
    assert_eq!(controlled(&h, &name).await["grants"], json!(["git.push"]));

    // A grants change naming it: the client's again, and the change's row says whose.
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["git.push"]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(grants_calls(&h).last().unwrap().clone(), json!({"grants": {}, "own_grants": ["git.push"]}), "no grant of the menu's of that name");
    let row = last_audit(&h, "grants", &name);
    assert_eq!((row["from"].clone(), row["to"].clone(), row["own"].clone()), (json!(["git.push"]), json!(["git.push"]), json!(["git.push"])), "granted names, and whose: {row}");
    assert_eq!(last_audit(&h, "create", &name)["grants"], json!(["git.push"]));
    // A resume of the running sandbox boots nothing; its row says what the session holds.
    let r = resume(&h, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last_audit(&h, "resume", &name);
    assert_eq!((row["grants"].clone(), row["own"].clone()), (json!(["git.push"]), json!(["git.push"])), "{row}");
    for (body, code, message) in [
        (json!({"grants": [], "narrow": {"git.push": {}}}), "broker_refused", OWN_NARROWED),
        (json!({"grant_set": "push"}), "broker_refused", OWN_IN_GRANT_SET),
        (json!({"grants": ["own.x"]}), "broker_widen", "capability grant \"own.x\" is not configured for this client"),
    ] {
        let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(body.clone())).await;
        says(&r, 403, code, message, &format!("a grants change with {body}"));
    }

    // Stopped, it keeps the name, and whose it was (stage 2, `R-111`).
    h.stop(ME, &name).await;
    let o = get(&h, &name).await;
    assert_eq!((o["grants"].clone(), o["own"].clone()), (json!(["git.push"]), json!(["git.push"])), "{o}");
    // A resume that boots the part again with the stored grants is judged the same way.
    let r = resume(&h, &name, json!({"own": own_git_push(), "grants": ["git.push"], "limits": {"git.push": {"per_minute": 1}}})).await;
    says(&r, 403, "broker_refused", OWN_NARROWED, "a resume with limits");
    let r = resume(&h, &name, json!({"grants": ["git.push"]})).await;
    assert_eq!(r.status, 200, "a resume with no part that writes the name out grants the menu's: {}", text(&r));
    assert_eq!((kept(&h, &name), h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'"))), (None, r#"["git.push"]"#.to_string()));
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({"own": own_git_push()})).await;
    says(&r, 403, "broker_refused", "this sandbox was granted git.push from the host's menu, and this resume's own part has a capability of that name: write grants out (with git.push for the client's, without it for neither)", "a resume whose stored grants name the part's");
    assert_eq!(h.status_of(&name), "stopped");

    // A config may name a grant `own.x` (R-102): `--check-config` takes it.
    let mut cfg = may(base_config("/nonexistent.sock", "/nonexistent", 0));
    cfg = cfg.replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\ngrants.\"own.x\" = { scope = {} }\n", 1);
    let path = h.dir.join("own-grant.toml");
    std::fs::write(&path, &cfg).unwrap();
    let (code, _out, err) = check_config(&path);
    assert_eq!(code, Some(0), "`--check-config` takes it: {err}");
}

/// A grants change on a running session with own capabilities is a grants change: the runner gets
/// no `revoke`, and the session keeps its own capabilities and the row its names.
#[tokio::test]
async fn a_grants_change_leaves_a_session_s_own_capabilities_and_the_row_s_names_alone() {
    let h = start_ctl_with(with_git_push).await;
    let all = json!(["git.push", "search.items", "weather.now"]);
    let name = h.create(ME, json!({"grants": all.clone(), "own": own()})).await;
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["search.items","weather.now"]"#));
    // Granted: the menu's and the client's, one list, sorted; `own` says which are the client's.
    assert_eq!(get(&h, &name).await["grants"], all);
    assert_eq!(controlled(&h, &name).await["grants"], all);
    assert_eq!(last_audit(&h, "create", &name)["grants"], all);
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": names()}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["own"], names(), "the answer still says them");
    assert_eq!(r.json()["grants"], names(), "the client's, granted");
    let row = last_audit(&h, "grants", &name);
    assert_eq!((row["from"].clone(), row["to"].clone(), row["own"].clone()), (all.clone(), names(), names()), "{row}");
    let asked = grants_calls(&h);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0], json!({"grants": {}, "own_grants": ["search.items", "weather.now"]}), "a grants change, no revoke in it");
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["search.items","weather.now"]"#), "the row's names are as they were");
    assert_eq!(controlled(&h, &name).await["own"], names());
    // Back again, with a narrow: the same.
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": all.clone(), "narrow": {"git.push": {"repos": ["org/repo"]}}}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["own"], names());
    assert_eq!(grants_calls(&h).len(), 2);
    assert!(grants_calls(&h).iter().all(|b| b.get("revoke").is_none()), "{:?}", grants_calls(&h));
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["search.items","weather.now"]"#));
    assert_eq!(h.status_of(&name), "running");
    // A revoke, now, is the revoke: `revoke: true`, and the names go. Its row says everything
    // that was granted before it, the client's among the menu's.
    revoke(&h, &name).await;
    let row = last_audit(&h, "grants", &name);
    assert_eq!((row["from"].clone(), row["to"].clone(), row["own_revoked"].clone()), (all, json!([]), names()), "{row}");
    assert!(row.get("own").is_none(), "none is held after: {row}");
    assert_eq!(grants_calls(&h).last().unwrap().clone(), json!({"grants": {}, "own_grants": [], "revoke": true}));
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
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["search.items","weather.now"]"#));
}

// ------------------------------------------------------------------ HS-206 (review job 20261219-044754-hs206-r3-glm-ddd219)

/// A revoke on a runner from before `own_grants` is refused at that field (the body always
/// carries it now), which is a failure of the revoke's call as any other: the guest is stopped
/// (fail closed), the row is revoked with deny-all and empty grants, and its client's names are
/// gone, named by the answer and the stop's audit row.
#[tokio::test]
async fn a_revoke_on_a_runner_from_before_own_grants_stops_the_guest_and_clears_the_names() {
    use common::fake_runner::Own;
    let h = start_ctl_with(with_git_push).await;
    let name = h.create(ME, json!({"own": own(), "grants": names(), "profile": "github", "persistent": true})).await;
    assert_eq!(kept(&h, &name).as_deref(), Some(r#"["search.items","weather.now"]"#));
    h.fake.lock().unwrap().own = Own::Older;
    let r = revoke(&h, &name).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["stopped"], json!(true), "{}", text(&r));
    assert_eq!(r.json()["own_removed"], names(), "the answer names what the stop took");
    assert_eq!((h.status_of(&name), h.on_runner(&name).0), ("stopped".to_string(), "stopped".to_string()), "failed closed");
    assert_eq!(kept(&h, &name), None, "the stop took the names");
    assert_eq!(h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'")), "[]");
    assert_eq!(h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{name}'")), 1);
    assert_eq!(last_audit(&h, "stop", &name)["own_revoked"], names());
    assert!(last_audit(&h, "stop", &name).get("own").is_none());
}

/// In the revoked-with-own window (the revoke's call failed and the stop failed too) the one
/// change of grants the row still takes is the narrowing to none, and the call it sends carries
/// no client's name at all: `own_grants: []`, `grants: {}`, never a client's name as a key.
#[tokio::test]
async fn the_one_change_the_window_takes_sends_no_client_s_name() {
    let h = start_ctl_with(with_git_push).await;
    let name = h.create(ME, json!({"own": own(), "grants": ["search.items"], "profile": "github", "persistent": true})).await;
    h.fake.lock().unwrap().fail_grants = true;
    h.fake.lock().unwrap().fail_on = Some(("/stop".into(), 500, json!({"error": {"code": "internal", "message": "stop failed"}})));
    assert_eq!(revoke(&h, &name).await.status, 502);
    h.fake.lock().unwrap().fail_grants = false;
    h.fake.lock().unwrap().fail_on = None;
    assert_eq!((h.status_of(&name), get(&h, &name).await["own"].clone()), ("running".to_string(), names()));
    let calls = grants_calls(&h).len();
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": []}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(grants_calls(&h).len(), calls + 1, "the narrowing went to the runner");
    assert_eq!(last_grants_call_of(&h), json!({"grants": {}, "own_grants": []}), "no client's name anywhere in the call");
    // The runner's session now holds nothing granted, its part kept: the window is closed from
    // the session's side too.
    let vm = h.vm_id(&name);
    let held = h.fake.lock().unwrap().vms[&vm].grants.clone();
    assert_eq!(held, Some(json!({})), "the session holds no grants");
}

fn last_grants_call_of(h: &H) -> Value {
    h.reqs_to("PUT", "/grants").last().map(|r| r.json()).unwrap_or(Value::Null)
}
