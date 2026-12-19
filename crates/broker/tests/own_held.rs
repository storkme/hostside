//! Held and granted (proposal 0016, stage 2; SPEC.md, *A client's own capabilities*): a capability
//! a client sends with a sandbox is held, and granted only where `grants` names it (`R-90`); a grant
//! set never selects one; `PUT …/grants` grants and ungrants the client's as the menu's (`R-91`); a
//! stopped sandbox keeps the names its client sent, granted and held, and a resume reads them by
//! their supplier (`R-111`); the object and the records say which names are the client's
//! (`R-104`).
//!
//! In this config `chatbot-a` is trusted with neither `profiles` nor `widen` written, so it may
//! send its own (H-62), and has the menu's `git.push`, and a grant set `push` of it.

mod common;
use common::*;
use common::fake_runner::Own;
use serde_json::{json, Value};

const ME: &str = "chatbot-a";
const HOST: &str = "api.heldsandbox.example";

const OWN_IN_GRANT_SET: &str = "a grant set, or a resume's stored grants, selects capabilities of the host's menu only, and this sandbox's own part has a capability of a name it has: write grants out";

fn not_sent(name: &str) -> String {
    format!("this sandbox was granted {name} from its client, and this resume sends no capability of that name: send it in own, or write grants out")
}

// ------------------------------------------------------------------ the config

fn may(s: String) -> String {
    let s = s.replace("max_running = 2\n", "max_running = 40\n").replace("max_persistent = 3\n", "max_persistent = 20\n");
    let s = s
        .replacen("widen = \"own-profiles\"\n", "trusted = true\n", 1)
        .replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)
        .replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\ngrant_sets = { push = [\"git.push\"] }\n", 1);
    format!("{s}\n[clients.{ME}.grants.\"git.push\"]\nscope = {{ repos = [\"org/repo\"] }}\n")
}

/// [`may`], with `push` the client's default grant set.
fn by_default(s: String) -> String {
    may(s).replacen("grant_sets = { push = [\"git.push\"] }\n", "grant_sets = { push = [\"git.push\"] }\ndefault_grant_set = \"push\"\n", 1)
}

// ------------------------------------------------------------------ the part

/// A part with these capabilities, each a route on one upstream.
fn part(names: &[&str]) -> Value {
    let mut caps = serde_json::Map::new();
    for n in names {
        caps.insert(n.to_string(), json!({"kind": "http_route", "upstream": "up", "methods": ["GET"], "path_template": "/x"}));
    }
    json!({
        "upstreams": {"up": {"kind": "http", "base": format!("https://{HOST}/v1"), "auth": {"kind": "bearer"}}},
        "capabilities": caps,
        "keys": {"up": format!("{}{}", "t_", "held-K9e2F6a1B4c7D8e3F5a0")},
    })
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn column(h: &H, col: &str, name: &str) -> Option<String> {
    h.db().query_row(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'"), [], |r| r.get(0)).unwrap()
}

/// The row's stored `grants` and `own`, as JSON (`null` for NULL).
fn stored(h: &H, name: &str) -> (Value, Value) {
    let read = |c: &str| column(h, c, name).map(|s| serde_json::from_str(&s).unwrap()).unwrap_or(Value::Null);
    (read("grants"), read("own"))
}

async fn get(h: &H, name: &str) -> Value {
    let r = h.call(ME, "GET", &sb(name, ""), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    r.json()
}

async fn controlled(h: &H, name: &str) -> Value {
    let r = h.ctl("GET", "/control/v1/sandboxes", None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    r.json()["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == name).cloned().unwrap_or(Value::Null)
}

fn last_audit(h: &H, kind: &str, name: &str) -> Value {
    let d: String = h
        .db()
        .query_row("SELECT details FROM audit WHERE kind = ?1 AND sandbox = ?2 ORDER BY id DESC LIMIT 1", [kind, name], |r| r.get(0))
        .unwrap();
    serde_json::from_str(&d).unwrap()
}

/// The `grants` the runner was last sent at a boot (a create or a start).
fn booted_with(h: &H) -> Value {
    let boot = h.reqs().into_iter().rfind(|r| r.method == "POST" && (r.path == "/v1/vms" || r.path.ends_with("/start")));
    boot.unwrap().json()
}

fn last_grants_call(h: &H) -> Value {
    h.reqs_to("PUT", "/grants").last().map(|r| r.json()).unwrap_or(Value::Null)
}

async fn resume(h: &H, name: &str, body: Value) -> Resp {
    h.call(ME, "POST", &sb(name, "/resume"), Some(body)).await
}

fn refused(r: &Resp, status: u16, code: &str, message: &str, what: &str) {
    assert_eq!((r.status, r.code().as_str()), (status, code), "{what}: {}", text(r));
    assert_eq!(r.json()["error"]["message"], message, "{what}: {}", text(r));
}

/// The menu's `git.push` as the runner is sent it.
fn push_grant() -> Value {
    json!({"scope": {"repos": ["org/repo"]}, "limits": {}})
}

// ------------------------------------------------------------------ R-90: held, and granted where named

/// A capability sent is held; `grants` grants it. The runner is sent every held one in the part,
/// and the granted ones in `own_grants` (HS-206), beside the menu's in `grants` with theirs.
#[tokio::test]
async fn a_capability_sent_is_granted_only_where_grants_names_it() {
    let h = start_ctl_with(may).await;
    let two = || part(&["search.items", "weather.now"]);

    let name = h.create(ME, json!({"own": two(), "grants": ["search.items"]})).await;
    let sent = booted_with(&h);
    assert_eq!((sent["grants"].clone(), sent["own_grants"].clone()), (json!({}), json!(["search.items"])), "the granted one alone, as the client's: {sent}");
    assert_eq!(sent["own"]["capabilities"].as_object().unwrap().len(), 2, "both held: {sent}");
    assert_eq!(stored(&h, &name), (json!(["search.items"]), json!(["search.items", "weather.now"])));
    let o = get(&h, &name).await;
    assert_eq!((o["grants"].clone(), o["own"].clone()), (json!(["search.items"]), json!(["search.items", "weather.now"])), "{o}");
    let row = last_audit(&h, "create", &name);
    assert_eq!((row["grants"].clone(), row["own"].clone()), (json!(["search.items"]), json!(["search.items", "weather.now"])), "{row}");

    // No `grants`, and no default set: every one held, none granted.
    let name = h.create(ME, json!({"own": two()})).await;
    assert_eq!(booted_with(&h)["grants"], json!({}));
    assert_eq!(stored(&h, &name), (json!([]), json!(["search.items", "weather.now"])));
    assert_eq!(get(&h, &name).await["grants"], json!([]));

    // The menu's and the client's in one list, each sent as its supplier's.
    let name = h.create(ME, json!({"own": two(), "grants": ["git.push", "weather.now"]})).await;
    assert_eq!((booted_with(&h)["grants"].clone(), booted_with(&h)["own_grants"].clone()), (json!({"git.push": push_grant()}), json!(["weather.now"])));
    assert_eq!(stored(&h, &name).0, json!(["git.push", "weather.now"]));
    assert_eq!(controlled(&h, &name).await["grants"], json!(["git.push", "weather.now"]));
}

/// A grant set, the default one included, selects the menu's only: one that has a name the part
/// has is refused, at a create, a resume and a grants change (`R-90`, `R-91`). A default set that
/// has none of the part's names applies as ever, and the part's are held.
#[tokio::test]
async fn a_grant_set_never_selects_a_client_s_capability() {
    let h = start_ctl_with(by_default).await;
    let before = h.reqs().len();
    for body in [json!({"own": part(&["git.push"])}), json!({"own": part(&["git.push"]), "grant_set": "push"})] {
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(body.clone())).await;
        refused(&r, 403, "broker_refused", OWN_IN_GRANT_SET, &format!("a create with {body}"));
    }
    assert_eq!(h.reqs().len(), before, "the runner was asked for neither");

    let name = h.create(ME, json!({"own": part(&["search.items"])})).await;
    assert_eq!(booted_with(&h)["grants"], json!({"git.push": push_grant()}), "the default set's, and none of the part's");
    assert_eq!(stored(&h, &name), (json!(["git.push"]), json!(["search.items"])));

    let name = h.create(ME, json!({"own": part(&["git.push"]), "grants": [], "persistent": true})).await;
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grant_set": "push"}))).await;
    refused(&r, 403, "broker_refused", OWN_IN_GRANT_SET, "a grants change to the set");
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({"own": part(&["git.push"]), "grant_set": "push"})).await;
    refused(&r, 403, "broker_refused", OWN_IN_GRANT_SET, "a resume naming the set");
    assert_eq!(h.status_of(&name), "stopped");
}

// ------------------------------------------------------------------ R-91: a grants change

/// `PUT …/grants` grants and ungrants the client's as it does the menu's, name by name; the part
/// stays as it is, and the records say what was granted before and after, and whose.
#[tokio::test]
async fn a_grants_change_switches_the_client_s_capabilities() {
    let h = start_ctl_with(may).await;
    let held = json!(["search.items", "weather.now"]);
    let name = h.create(ME, json!({"own": part(&["search.items", "weather.now"]), "grants": ["search.items"]})).await;

    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["weather.now", "git.push"]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(last_grants_call(&h), json!({"grants": {"git.push": push_grant()}, "own_grants": ["weather.now"]}), "no part: the gateway keeps it");
    assert_eq!(stored(&h, &name), (json!(["git.push", "weather.now"]), held.clone()));
    assert_eq!(r.json()["grants"], json!(["git.push", "weather.now"]));
    let row = last_audit(&h, "grants", &name);
    assert_eq!((row["from"].clone(), row["to"].clone(), row["own"].clone()), (json!(["search.items"]), json!(["git.push", "weather.now"]), held.clone()), "{row}");

    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": []}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(last_grants_call(&h), json!({"grants": {}, "own_grants": []}));
    assert_eq!(stored(&h, &name), (json!([]), held.clone()), "ungranted, still held");
    assert_eq!(get(&h, &name).await["own"], held);
}

// ------------------------------------------------------------------ R-111, R-104: a stop keeps them

/// A stop keeps the names the client sent, granted and held; the stopped object shows them, as
/// the fleet list does.
#[tokio::test]
async fn a_stopped_sandbox_keeps_its_client_s_names() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": part(&["search.items", "weather.now"]), "grants": ["git.push", "search.items"], "persistent": true})).await;
    h.stop(ME, &name).await;
    assert_eq!(stored(&h, &name), (json!(["git.push", "search.items"]), json!(["search.items", "weather.now"])));
    let o = get(&h, &name).await;
    assert_eq!((o["status"].clone(), o["grants"].clone(), o["own"].clone()), (json!("stopped"), json!(["git.push", "search.items"]), json!(["search.items", "weather.now"])), "{o}");
    let c = controlled(&h, &name).await;
    assert_eq!((c["grants"].clone(), c["own"].clone()), (json!(["git.push", "search.items"]), json!(["search.items", "weather.now"])), "{c}");
    // And across a broker's restart.
    let _again = restart(&h, |s| s).await;
    assert_eq!(stored(&h, &name).1, json!(["search.items", "weather.now"]));
}

/// An operator's revoke of a stopped sandbox clears the client's names with its grants, and its
/// row says what was granted and which were the client's.
#[tokio::test]
async fn a_revoke_of_a_stopped_sandbox_clears_the_client_s_names() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": part(&["search.items", "weather.now"]), "grants": ["git.push", "search.items"], "persistent": true})).await;
    h.stop(ME, &name).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(stored(&h, &name), (json!([]), Value::Null));
    let row = last_audit(&h, "grants", &name);
    assert_eq!((row["from"].clone(), row["to"].clone(), row["own_revoked"].clone()), (json!(["git.push", "search.items"]), json!([]), json!(["search.items", "weather.now"])), "{row}");
    assert!(row.get("own").is_none(), "none is held after: {row}");
    assert_eq!(r.json()["own_removed"], json!(["search.items", "weather.now"]), "the answer names them: {}", text(&r));
}

// ------------------------------------------------------------------ R-111: a resume that boots

/// A stopped sandbox granted `git.push` (the menu's) and `search.items` (the client's), holding
/// `weather.now` too; persistent.
async fn stopped_with_both(h: &H) -> String {
    let name = h.create(ME, json!({"own": part(&["search.items", "weather.now"]), "grants": ["git.push", "search.items"], "persistent": true})).await;
    h.stop(ME, &name).await;
    name
}

/// A resume with no `grants` selects the stored names: the menu's as the menu's, the client's
/// only where its own part has them. One the client's that was granted and that the part lacks
/// is refused, naming it, with no part as with one; one that was only held is dropped. The part
/// replaces the stored client names whole.
#[tokio::test]
async fn a_resume_with_no_grants_reads_the_stored_names_by_supplier() {
    let h = start_ctl_with(may).await;
    let name = stopped_with_both(&h).await;
    let starts = h.reqs_to("POST", "/start").len();
    for body in [json!({}), json!({"own": part(&["weather.now"])})] {
        let r = resume(&h, &name, body.clone()).await;
        refused(&r, 403, "broker_refused", &not_sent("search.items"), &format!("a resume with {body}"));
    }
    assert_eq!((h.status_of(&name), h.reqs_to("POST", "/start").len()), ("stopped".to_string(), starts), "nothing booted");
    assert_eq!(stored(&h, &name), (json!(["git.push", "search.items"]), json!(["search.items", "weather.now"])), "nothing written");

    // The part has the granted one and not the held one: the held one is dropped.
    let r = resume(&h, &name, json!({"own": part(&["search.items"])})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!((booted_with(&h)["grants"].clone(), booted_with(&h)["own_grants"].clone()), (json!({"git.push": push_grant()}), json!(["search.items"])));
    assert_eq!(stored(&h, &name), (json!(["git.push", "search.items"]), json!(["search.items"])));
    let row = last_audit(&h, "resume", &name);
    assert_eq!((row["grants"].clone(), row["own"].clone()), (json!(["git.push", "search.items"]), json!(["search.items"])), "{row}");

    // A part with more: the new names are held, not granted.
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({"own": part(&["search.items", "tracker.write"])})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(stored(&h, &name), (json!(["git.push", "search.items"]), json!(["search.items", "tracker.write"])));
    assert_eq!((booted_with(&h)["grants"].clone(), booted_with(&h)["own_grants"].clone()), (json!({"git.push": push_grant()}), json!(["search.items"])));
}

/// A resume that writes `grants` out says everything: each name is the client's where the part has
/// it and the menu's where not, whatever was stored; a stored name of either supplier it does not
/// name is not granted. With no part a name the client sent before is no grant of the menu's.
#[tokio::test]
async fn a_resume_that_writes_grants_out_reads_each_name_against_its_part() {
    let h = start_ctl_with(may).await;
    let name = stopped_with_both(&h).await;

    let r = resume(&h, &name, json!({"own": part(&["search.items"]), "grants": ["search.items"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!((booted_with(&h)["grants"].clone(), booted_with(&h)["own_grants"].clone()), (json!({}), json!(["search.items"])), "git.push not named, not granted");
    assert_eq!(stored(&h, &name), (json!(["search.items"]), json!(["search.items"])));
    h.stop(ME, &name).await;

    // No part: the client's old name is nobody's grant now.
    let r = resume(&h, &name, json!({"grants": ["search.items"]})).await;
    refused(&r, 403, "broker_widen", "capability grant \"search.items\" is not configured for this client", "a resume with no part");
    let r = resume(&h, &name, json!({"grants": ["git.push"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(stored(&h, &name), (json!(["git.push"]), Value::Null), "no part: none held");
    let o = get(&h, &name).await;
    assert!(o.get("own").is_none(), "{o}");
    assert!(last_audit(&h, "resume", &name).get("own").is_none());

    // Stopped with the menu's alone, a resume with no `grants` and no part boots as ever.
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(booted_with(&h)["grants"], json!({"git.push": push_grant()}));
    // And a stored name of the menu's that a part now has is refused: it was the host's.
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({"own": part(&["git.push"])})).await;
    refused(&r, 403, "broker_refused", "this sandbox was granted git.push from the host's menu, and this resume's own part has a capability of that name: write grants out (with git.push for the client's, without it for neither)", "a resume whose part has a stored menu name");
}

// ------------------------------------------------------------------ R-111: a resume of a running sandbox

/// A resume of a running sandbox boots nothing and takes no part: with no `grants` it changes no
/// name; a `grants` it writes out is read against the part the session has, as a grants change.
#[tokio::test]
async fn a_resume_of_a_running_sandbox_reads_grants_against_its_part() {
    let h = start_ctl_with(may).await;
    let held = json!(["search.items", "weather.now"]);
    let name = h.create(ME, json!({"own": part(&["search.items", "weather.now"]), "grants": ["search.items"]})).await;
    let calls = h.reqs_to("PUT", "/grants").len();
    let r = resume(&h, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(h.reqs_to("PUT", "/grants").len(), calls, "no grants change");
    let row = last_audit(&h, "resume", &name);
    assert_eq!((row["grants"].clone(), row["own"].clone()), (json!(["search.items"]), held.clone()), "{row}");

    let r = resume(&h, &name, json!({"grants": ["weather.now", "git.push"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(last_grants_call(&h), json!({"grants": {"git.push": push_grant()}, "own_grants": ["weather.now"]}));
    assert_eq!(stored(&h, &name), (json!(["git.push", "weather.now"]), held.clone()));
    let row = last_audit(&h, "resume", &name);
    assert_eq!((row["grants"].clone(), row["own"].clone()), (json!(["git.push", "weather.now"]), held), "{row}");

    let r = resume(&h, &name, json!({"own": part(&["search.items"])})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", text(&r));
}

// ------------------------------------------------------------------ R-88: the menu's egress

/// A granted name of the client's is no grant of the menu's: an upload into a sandbox granted
/// the client's `git.push` does not count it as holding the menu's egress grant of that name,
/// at the upload or at the sweep; a sandbox granted the menu's `git.push` does.
#[tokio::test]
async fn a_client_s_name_is_not_the_menu_s_egress_grant() {
    let h = start_with(may).await;
    let tree = targz(&[("notes.txt", &b"notes\n"[..])]);
    let tainted_open = |m: &str| m.lines().find(|l| l.starts_with("hostside_tainted_open{client=\"chatbot-a\"}")).and_then(|l| l.rsplit(' ').next()).and_then(|v| v.parse::<i64>().ok());
    let own = h.create(ME, json!({"own": part(&["git.push"]), "grants": ["git.push"]})).await;
    assert_eq!(h.send(ME, &Req::new("PUT", &sb(&own, "/files")).gzip(tree.clone())).await.status, 204);
    h.sweep(0).await;
    assert_eq!(tainted_open(&h.metrics().await), Some(0), "the client's git.push is no egress grant of the menu's");
    let menu = h.create(ME, json!({"grants": ["git.push"]})).await;
    assert_eq!(h.send(ME, &Req::new("PUT", &sb(&menu, "/files")).gzip(tree)).await.status, 204);
    h.sweep(0).await;
    assert_eq!(tainted_open(&h.metrics().await), Some(1), "the menu's is");
}

/// An environment's lists are what its `PUT`'s body wrote (proposal 0016, `R-106`): one made from
/// a stopped sandbox granted the menu's `git.push` and the client's `search.items` has no list,
/// and a create from it with nothing named gets the client's default grant set, as any create.
/// What the record keeps of the sandbox is the menu's granted names alone, as the limit a
/// `widen` rule judges a create from it against (`R-55`), never a default: a sandbox that held
/// the client's `git.push` and not the menu's leaves an empty limit, so a create from its
/// environment that asks the menu's `git.push` is audited as widened for a client with no rule,
/// and is `broker_widen` once its config writes one.
#[tokio::test]
async fn an_environment_has_only_its_body_s_lists_and_its_sandbox_s_menu_grants_as_a_limit() {
    let h = start_with(by_default).await;
    let s = h.create(ME, json!({"own": part(&["search.items"]), "grants": ["git.push", "search.items"], "persistent": true})).await;
    assert_eq!(get(&h, &s).await["grants"], json!(["git.push", "search.items"]));
    h.stop(ME, &s).await;
    let r = h.call(ME, "PUT", "/v1/environments/ea", Some(json!({"source": {"sandbox": s}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["sandbox"], json!({}), "no list written, none kept: {}", text(&r));
    assert!(r.json().get("grants").is_none() && r.json().get("source_grants").is_none(), "the limit is not shown");
    assert_eq!(h.sql::<String>("SELECT defaults FROM environments WHERE name = 'ea'"), "{}");
    assert_eq!(h.sql::<String>("SELECT grants FROM environments WHERE name = 'ea'"), "[\"git.push\"]", "the menu's granted name, as the limit; not the client's search.items");
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "ea"}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["grants"], json!(["git.push"]), "the default set (push), as any create with no list");
    let made = r.json()["name"].as_str().unwrap().to_string();
    assert!(last_audit(&h, "create", &made).get("widened").is_none(), "within the limit");

    // The client's git.push, not the menu's: the record's limit is empty.
    let b = h.create(ME, json!({"own": part(&["git.push"]), "grants": ["git.push"], "persistent": true})).await;
    h.stop(ME, &b).await;
    let r = h.call(ME, "PUT", "/v1/environments/eb", Some(json!({"source": {"sandbox": b}, "sandbox": {"wants": ["notes.read"]}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(h.sql::<String>("SELECT grants FROM environments WHERE name = 'eb'"), "[]", "the client's git.push is not in the limit");
    assert_eq!(r.json()["sandbox"], json!({"wants": ["notes.read"]}), "the body's list alone");
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "eb"}, "grants": ["git.push"]}))).await;
    assert_eq!(r.status, 201, "no rule, nothing refused: {}", text(&r));
    let made = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(last_audit(&h, "create", &made)["widened"], json!(true), "the menu's git.push is past the limit");
    h.stop(ME, &made).await;
    // The same client under a widen rule: the menu's git.push past the limit is refused.
    let _ruled = restart(&h, |t| {
        assert_eq!(t.matches("trusted = true\n").count(), 1);
        t.replacen("trusted = true\n", "trusted = true\nwiden = \"tighten-only\"\n", 1)
    })
    .await;
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "eb"}, "grants": ["git.push"]}))).await;
    assert_eq!(r.code(), "broker_widen", "{}", text(&r));
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "ea"}, "grants": ["git.push"]}))).await;
    assert_eq!(r.status, 201, "within ea's limit: {}", text(&r));
}

// ------------------------------------------------------------------ the verifier's table (stage 2)

/// `grants` written out at a resume moves a name between suppliers where the menu has the name,
/// both ways: the client's `git.push` resumed with no part is the menu's; the menu's resumed
/// with a part that has it is the client's.
#[tokio::test]
async fn a_resume_that_writes_grants_out_switches_a_name_s_supplier_both_ways() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": part(&["git.push"]), "grants": ["git.push"], "persistent": true})).await;
    assert_eq!((booted_with(&h)["grants"].clone(), booted_with(&h)["own_grants"].clone()), (json!({}), json!(["git.push"])));
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({"grants": ["git.push"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(booted_with(&h)["grants"], json!({"git.push": push_grant()}), "the client's to the host's");
    assert_eq!(stored(&h, &name), (json!(["git.push"]), Value::Null));
    h.stop(ME, &name).await;
    let r = resume(&h, &name, json!({"own": part(&["git.push"]), "grants": ["git.push"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!((booted_with(&h)["grants"].clone(), booted_with(&h)["own_grants"].clone()), (json!({}), json!(["git.push"])), "the host's to the client's");
    assert_eq!(stored(&h, &name), (json!(["git.push"]), json!(["git.push"])));
    assert_eq!(get(&h, &name).await["own"], json!(["git.push"]));
}

/// A resume with a grant set, of a stopped sandbox granted a client's name and of a running
/// one: the set selects the menu's alone, and the client's names it held stay held, not
/// granted; the row, the object and the audit row say so.
#[tokio::test]
async fn a_grant_set_resume_leaves_the_client_s_names_held() {
    let h = start_ctl_with(may).await;
    let held = json!(["search.items", "weather.now"]);
    let name = stopped_with_both(&h).await;
    let r = resume(&h, &name, json!({"own": part(&["search.items", "weather.now"]), "grant_set": "push"})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(booted_with(&h)["grants"], json!({"git.push": push_grant()}));
    assert_eq!(stored(&h, &name), (json!(["git.push"]), held.clone()));
    let o = get(&h, &name).await;
    assert_eq!((o["grants"].clone(), o["own"].clone()), (json!(["git.push"]), held.clone()), "{o}");
    let row = last_audit(&h, "resume", &name);
    assert_eq!((row["grants"].clone(), row["own"].clone()), (json!(["git.push"]), held.clone()), "{row}");

    // Running, granted the client's search.items: a set resume ungrants it, and it stays held.
    let r = resume(&h, &name, json!({"grants": ["search.items"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let r = resume(&h, &name, json!({"grant_set": "push"})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(last_grants_call(&h), json!({"grants": {"git.push": push_grant()}, "own_grants": []}));
    assert_eq!(stored(&h, &name), (json!(["git.push"]), held.clone()));
    let row = last_audit(&h, "resume", &name);
    assert_eq!((row["grants"].clone(), row["own"].clone()), (json!(["git.push"]), held), "{row}");
}

/// A row that ended at its deadline keeps its client's names, and a resume with its part grants
/// the granted one again; a failed row keeps its names, and is not resumed.
#[tokio::test]
async fn an_expired_and_a_failed_row_keep_their_client_s_names() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": part(&["search.items"]), "grants": ["search.items"], "persistent": true})).await;
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().deadline_ms = Some(1);
        f.tick();
    }
    h.sweep(0).await;
    assert_eq!((h.status_of(&name), stored(&h, &name)), ("stopped".to_string(), (json!(["search.items"]), json!(["search.items"]))));
    let r = resume(&h, &name, json!({"own": part(&["search.items"])})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!((booted_with(&h)["grants"].clone(), booted_with(&h)["own_grants"].clone()), (json!({}), json!(["search.items"])));

    let failed = stopped_with_both(&h).await;
    h.sql_exec("UPDATE sandboxes SET status = 'failed' WHERE name = ?1", rusqlite::params![&failed]);
    let r = resume(&h, &failed, json!({"own": part(&["search.items"])})).await;
    assert!(r.status >= 400, "a failed row is not resumed: {}", text(&r));
    assert_eq!(stored(&h, &failed), (json!(["git.push", "search.items"]), json!(["search.items", "weather.now"])), "and keeps its names");
}

/// Rows from before the stage, at the API. A stopped one kept no names (`own` NULL): it resumes
/// with its menu grants as ever. A running one holds its client's capabilities and has none of
/// them in its grants (they were granted without being named): they are held now, and a grants
/// change that names them grants them again.
#[tokio::test]
async fn rows_from_before_the_stage_read_as_held_and_can_be_granted_again() {
    let h = start_ctl_with(may).await;
    let stopped = h.create(ME, json!({"own": part(&["search.items"]), "grants": ["git.push"], "persistent": true})).await;
    h.stop(ME, &stopped).await;
    h.sql_exec("UPDATE sandboxes SET own = NULL WHERE name = ?1", rusqlite::params![&stopped]);
    let o = get(&h, &stopped).await;
    assert!(o.get("own").is_none() && o["grants"] == json!(["git.push"]), "{o}");
    let r = resume(&h, &stopped, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(booted_with(&h)["grants"], json!({"git.push": push_grant()}));

    let running = h.create(ME, json!({"own": part(&["search.items"]), "grants": ["git.push"]})).await;
    let o = get(&h, &running).await;
    assert_eq!((o["grants"].clone(), o["own"].clone()), (json!(["git.push"]), json!(["search.items"])), "held, not granted: {o}");
    let r = h.call(ME, "PUT", &sb(&running, "/grants"), Some(json!({"grants": ["git.push", "search.items"]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(last_grants_call(&h), json!({"grants": {"git.push": push_grant()}, "own_grants": ["search.items"]}));
}

/// HS-206, the two divergence sequences of the review (a revoke or a resume whose row writes did
/// not all land, leaving the row naming a client's capability the running session's part does not
/// have), simulated by writing the row's `own` by hand: a grants change naming it sends it in
/// `own_grants`, never as a key of `grants`; the gateway refuses it (the stand-in refuses as the
/// gateway would), and the broker fails closed: the guest is stopped, as for any change the
/// runner did not take, and the row's grants are not written.
#[tokio::test]
async fn stale_supplier_is_sent_as_own_and_a_gateway_refusal_fails_closed() {
    let h = start_ctl_with(may).await;
    for resume_first in [false, true] {
        let name = h.create(ME, json!({"persistent": true, "grants": ["git.push"]})).await;
        if resume_first {
            h.stop(ME, &name).await;
            let r = resume(&h, &name, json!({"grants": ["git.push"]})).await;
            assert_eq!(r.status, 200, "{}", text(&r));
        }
        // The row a half-written revoke or resume would have left: it names `git.push` the
        // client's, and the session's part (none here) does not have it.
        h.sql_exec("UPDATE sandboxes SET own = '[\"git.push\"]' WHERE name = ?1", rusqlite::params![&name]);
        h.fake.lock().unwrap().fail_on = Some(("\"own_grants\":[\"git.push\"]".into(), 500, json!({"error": {
            "code": "internal", "message": "capability registration failed"
        }})));
        let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["git.push"]}))).await;
        assert_ne!(r.status, 200, "{}", text(&r));
        assert_eq!(last_grants_call(&h), json!({"grants": {}, "own_grants": ["git.push"]}), "the client's, in its own field");
        assert_eq!((h.status_of(&name), h.on_runner(&name).0), ("stopped".to_string(), "stopped".to_string()), "failed closed");
        assert_eq!(stored(&h, &name).0, json!(["git.push"]), "the row's grants are as they were");
        h.fake.lock().unwrap().fail_on = None;
    }
}

/// HS-206, the review's scratch test of the broker's half, kept: after a revoke the runner took,
/// the row is put back as a revoke whose writes all failed after the runner's answer would have
/// left it (the order is the other way round now: the row is written first). A grants change
/// naming the client's name sends it in `own_grants`, never `{}` in `grants`, so the gateway,
/// whose slot holds no part, refuses it instead of granting the menu's capability of that name.
#[tokio::test]
async fn after_a_revoke_s_lost_writes_a_grants_change_sends_the_client_s_name_as_the_client_s() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": part(&["search.items", "weather.now"]), "grants": ["search.items", "weather.now"], "persistent": true})).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    h.sql_exec(
        "UPDATE sandboxes SET grants = '[\"search.items\"]', own = '[\"search.items\",\"weather.now\"]', revoked = 0 WHERE name = ?1",
        rusqlite::params![&name],
    );
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["search.items"]}))).await;
    assert_eq!(r.status, 200, "the stand-in runner holds no gateway: {}", text(&r));
    assert_eq!(last_grants_call(&h), json!({"grants": {}, "own_grants": ["search.items"]}), "never a key of grants");
}

/// HS-206, `B`: a create whose running row the database does not take (status, session, the
/// client's names and the grants are one transaction) leaves no running row and no guest.
#[tokio::test]
async fn a_create_whose_running_row_is_not_written_leaves_no_guest_running() {
    let h = start_ctl_with(may).await;
    h.sql_exec("CREATE TRIGGER fail_own BEFORE UPDATE OF own ON sandboxes WHEN NEW.own IS NOT NULL BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": part(&["search.items"]), "grants": ["search.items"]}))).await;
    assert!(r.status >= 500, "{}", text(&r));
    h.sql_exec("DROP TRIGGER fail_own", []);
    let statuses: Vec<String> = {
        let db = h.db();
        let mut q = db.prepare("SELECT status FROM sandboxes").unwrap();
        q.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert!(!statuses.is_empty() && statuses.iter().all(|s| s != "running"), "{statuses:?}");
    assert!(h.fake.lock().unwrap().vms.values().all(|vm| vm.state != "running"), "no guest left running");
}

#[tokio::test]
async fn revoke_and_resume_row_writes_roll_back_on_database_failure() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"persistent": true, "own": part(&["search.items"]), "grants": ["search.items"]})).await;
    h.sql_exec("CREATE TRIGGER fail_revoke BEFORE UPDATE OF revoked ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let before = h.reqs().len();
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await;
    assert!(r.status >= 400);
    assert_eq!(h.reqs().len(), before, "revoke intent failed before calling the runner");
    assert_eq!(stored(&h, &name), (json!(["search.items"]), json!(["search.items"])));
    h.sql_exec("DROP TRIGGER fail_revoke", []);
    h.stop(ME, &name).await;
    h.sql_exec("CREATE TRIGGER fail_own BEFORE UPDATE OF own ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let stop_count = h.reqs_to("POST", "/stop").len();
    let r = resume(&h, &name, json!({"own": part(&["search.items"]), "grants": ["search.items"]})).await;
    assert!(r.status >= 400);
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(stored(&h, &name), (json!(["search.items"]), json!(["search.items"])));
    assert_eq!(h.reqs_to("POST", "/stop").len(), stop_count + 1, "the booted guest was stopped");
    h.sql_exec("DROP TRIGGER fail_own", []);
}

/// HS-206: a runner from before `own_grants` refuses every capability call the broker makes now,
/// a client's that sends no `own` included: a create is answered as an older runner's refusal of
/// `own` is (502 `broker_upstream`, the runner's version), and a grants change on a running
/// sandbox fails closed, its guest stopped, with the same answer.
#[tokio::test]
async fn a_runner_from_before_own_grants_fails_closed_with_the_older_runner_answer() {
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"grants": ["git.push"], "persistent": true})).await;
    h.fake.lock().unwrap().own = Own::Older;
    let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": []}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("An operator's fix: the runner's version"), "{}", text(&r));
    assert_eq!((h.status_of(&name), h.on_runner(&name).0), ("stopped".to_string(), "stopped".to_string()), "failed closed");
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"]}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("An operator's fix: the runner's version"), "{}", text(&r));
}

// ------------------------------------------------------------------ R-106, R-108: an environment's names

/// An environment of `client`'s with these `sandbox` defaults, made from a stopped kept sandbox.
async fn env_with(h: &H, client: &str, name: &str, defaults: Value) -> Resp {
    let s = h.create(client, json!({"persistent": true, "grants": []})).await;
    h.stop(client, &s).await;
    h.call(client, "PUT", &format!("/v1/environments/{name}"), Some(json!({"source": {"sandbox": s}, "sandbox": defaults}))).await
}

/// For a client that may send its own capabilities, an environment's `grants` and `wants` are
/// not judged against the menu when it is stored; each create from it judges them: a needed name
/// neither the create's own part nor the menu supplies is refused by name, a wanted one is left
/// out. The sandbox keeps the environment's lines for the names it has, across a stop.
#[tokio::test]
async fn an_environment_s_names_are_judged_at_each_create_from_it() {
    let h = start_with(may).await;
    let defaults = json!({
        "grants": ["git.push", "tracker.read"],
        "wants": ["errors.read", "notes.read"],
        "describe": {"tracker.read": "read the team's tracker", "errors.read": "read this service's errors", "git.push": "push the work"},
    });
    let r = env_with(&h, ME, "team", defaults.clone()).await;
    assert_eq!(r.status, 201, "a name the menu lacks is stored for a client that may send its own: {}", text(&r));
    let env = h.call(ME, "GET", "/v1/environments/team", None).await.json();
    assert_eq!((&env["sandbox"]["wants"], &env["sandbox"]["describe"]), (&defaults["wants"], &defaults["describe"]), "{env}");

    // No part: tracker.read is the menu's, and the menu has none.
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "team"}}))).await;
    refused(&r, 403, "broker_widen", "capability grant \"tracker.read\" is not configured for this client", "a needed name nobody supplies");

    // A part that has tracker.read and notes.read, and one more, held.
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "team"}, "own": part(&["notes.read", "spare.read", "tracker.read"])}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_string();
    let o = get(&h, &name).await;
    assert_eq!(o["grants"], json!(["git.push", "notes.read", "tracker.read"]), "errors.read, wanted and supplied by nobody, is left out: {o}");
    assert_eq!(o["own"], json!(["notes.read", "spare.read", "tracker.read"]), "{o}");
    assert_eq!(o["describe"], json!({"git.push": "push the work", "tracker.read": "read the team's tracker"}), "the lines of the names it has: {o}");
    // The client's names granted travel in `own_grants`, the menu's alone in `grants` (HS-206).
    let boot = booted_with(&h);
    assert_eq!(boot["grants"], json!({"git.push": push_grant()}), "the menu's alone");
    assert_eq!(boot["own_grants"], json!(["notes.read", "tracker.read"]), "a client's name is the client's");

    // Kept across a stop, with the names.
    h.stop(ME, &name).await;
    assert_eq!(get(&h, &name).await["describe"], o["describe"], "a stopped sandbox keeps its lines");

    // A create that states its grants takes none of the environment's names.
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "team"}, "grants": []}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = get(&h, r.json()["name"].as_str().unwrap()).await;
    assert!(o.get("describe").is_none() && o["grants"] == json!([]), "{o}");
}

/// `wants` alone is a list of its own: the client's default grant set is not added. And a
/// client that may not send its own capabilities stores `wants` unjudged too (a name nobody
/// supplies is left out at the create), while its `grants` are judged at the store as ever.
#[tokio::test]
async fn wants_are_never_judged_against_the_menu_when_stored() {
    let h = start_with(|s| by_default(s).replacen("[clients.chatbot-b]\n", "[clients.chatbot-b]\nenvironments_max = 2\n", 1)).await;
    assert_eq!(env_with(&h, ME, "wanting", json!({"wants": ["errors.read", "git.push"]})).await.status, 201);
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "wanting"}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(get(&h, r.json()["name"].as_str().unwrap()).await["grants"], json!(["git.push"]), "wanted and on the menu: granted, and no default set beside it");
    // `wants` present and empty is a list too: still no default set.
    assert_eq!(env_with(&h, ME, "wanting-none", json!({"wants": []})).await.status, 201);
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "wanting-none"}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(get(&h, r.json()["name"].as_str().unwrap()).await["grants"], json!([]), "an empty wants: no default set");

    // chatbot-b: own-profiles, and may keep environments.
    let other = "chatbot-b";
    let r = env_with(&h, other, "theirs", json!({"wants": ["errors.read"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = env_with(&h, other, "needs", json!({"grants": ["errors.read"]})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "a client that may not send its own: grants judged at the store: {}", text(&r));
}

/// The shapes of `wants` and `describe`, each refused at the store in one sentence.
#[tokio::test]
async fn an_environment_s_wants_and_describe_are_refused_when_malformed() {
    let h = start_with(may).await;
    let long = "x".repeat(121);
    for (defaults, message) in [
        (json!({"wants": "notes.read"}), "sandbox.wants must be an array of capability names (strings, by the rule for a grant's name)"),
        (json!({"wants": ["Notes"]}), "sandbox.wants must be an array of capability names (strings, by the rule for a grant's name)"),
        (json!({"grants": ["notes.read"], "wants": ["notes.read"]}), "sandbox.wants: \"notes.read\" is in sandbox.grants too; a name is needed or wanted, not both"),
        (json!({"grant_set": "push", "wants": ["notes.read"]}), "cannot combine wants with grant_set; name grants instead"),
        (json!({"grant_set": "push", "wants": []}), "cannot combine wants with grant_set; name grants instead"),
        (json!({"wants": ["notes.read"], "describe": {"other.read": "a line"}}), "sandbox.describe: \"other.read\" is in neither sandbox.grants nor sandbox.wants"),
        (json!({"wants": ["notes.read"], "describe": {"notes.read": long}}), "sandbox.describe: \"notes.read\" must be one line of 1 to 120 characters, none a control, invisible or line-separator character"),
        (json!({"wants": ["notes.read"], "describe": {"notes.read": "two\nlines"}}), "sandbox.describe: \"notes.read\" must be one line of 1 to 120 characters, none a control, invisible or line-separator character"),
        (json!({"wants": ["notes.read"], "describe": ["notes.read"]}), "sandbox.describe must be an object of capability names and lines"),
        (json!({"grants": ["Not A Name"]}), "sandbox.grants: \"Not A Name\" is not a capability's name"),
        // A line a terminal would not show as it is (bidi, zero-width, a line separator): not printable.
        (json!({"wants": ["notes.read"], "describe": {"notes.read": "safe \u{202E}txt.exe"}}), "sandbox.describe: \"notes.read\" must be one line of 1 to 120 characters, none a control, invisible or line-separator character"),
        (json!({"wants": ["notes.read"], "describe": {"notes.read": "a\u{200B}b"}}), "sandbox.describe: \"notes.read\" must be one line of 1 to 120 characters, none a control, invisible or line-separator character"),
        (json!({"wants": ["notes.read"], "describe": {"notes.read": "a\u{2028}b"}}), "sandbox.describe: \"notes.read\" must be one line of 1 to 120 characters, none a control, invisible or line-separator character"),
        // More names than an environment keeps: refused before any two lists are compared.
        (json!({"grants": many("g", 257)}), "sandbox.grants has 257 entries; an environment keeps at most 256"),
        (json!({"wants": many("w", 257)}), "sandbox.wants has 257 entries; an environment keeps at most 256"),
        (json!({"wants": many("w", 3), "describe": many_lines(257)}), "sandbox.describe has 257 entries; an environment keeps at most 256"),
    ] {
        let r = env_with(&h, ME, "shapes", defaults.clone()).await;
        refused(&r, 400, "broker_bad_request", message, &format!("{defaults}"));
    }
    // 256 of each is kept.
    let mut lines = serde_json::Map::new();
    for i in 0..256 {
        lines.insert(format!("w.{i}"), json!("a line"));
    }
    let r = env_with(&h, ME, "full", json!({"grants": many("g", 256), "wants": many("w", 256), "describe": lines})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
}

/// `n` capability names `{prefix}.0` ...
fn many(prefix: &str, n: usize) -> Value {
    json!((0..n).map(|i| format!("{prefix}.{i}")).collect::<Vec<_>>())
}

/// `n` describe lines, for names `d.0` ...
fn many_lines(n: usize) -> Value {
    Value::Object((0..n).map(|i| (format!("d.{i}"), json!("a line"))).collect())
}
