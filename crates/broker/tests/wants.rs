//! A create's `wants` (HS-216): the wanted names someone supplies beside a create's grants,
//! each left out whole where it is not allowed or nobody supplies it, with the reason in the
//! create's answer's `left_out`; the environment's stored `wants` read the same way.
//!
//! In this config `chatbot-a` is trusted with neither `profiles` nor `widen` written, so it
//! may send its own, and has the menu's `git.push`; `chatbot-b` is an own-profiles client that
//! may not send its own, and has `git.push` and `git.fetch`.

mod common;
use common::*;
use serde_json::{json, Value};

const ME: &str = "chatbot-a";
const OTHER: &str = "chatbot-b";

const NOT_ALLOWED: &str = "not allowed on this sandbox: this client may not widen capability grants on this sandbox";
const NOT_SUPPLIED: &str = "neither this sandbox's own capabilities nor the host's menu has it";

// ------------------------------------------------------------------ the config

fn own(s: String) -> String {
    let s = s.replace("max_running = 2\n", "max_running = 40\n").replace("max_persistent = 3\n", "max_persistent = 20\n");
    // An untrusted client keeps no environments without a count of its own.
    let s = s.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 4\n");
    let s = s
        .replacen("widen = \"own-profiles\"\n", "trusted = true\n", 1)
        .replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)
        .replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\ngrant_sets = { push = [\"git.push\"] }\n", 1);
    format!(
        "{s}\n[clients.{ME}.grants.\"git.push\"]\nscope = {{ repos = [\"org/repo\"] }}\n[clients.{OTHER}.grants.\"git.push\"]\nscope = {{ repos = [\"org/repo\"] }}\n[clients.{OTHER}.grants.\"git.fetch\"]\nscope = {{ repos = [\"org/repo\"] }}\n"
    )
}

/// [`own`], with `push` chatbot-a's default grant set.
fn by_default(s: String) -> String {
    own(s).replacen("grant_sets = { push = [\"git.push\"] }\n", "grant_sets = { push = [\"git.push\"] }\ndefault_grant_set = \"push\"\n", 1)
}

// ------------------------------------------------------------------ helpers

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn refused(r: &Resp, status: u16, code: &str, message: &str, what: &str) {
    assert_eq!((r.status, r.code().as_str()), (status, code), "{what}: {}", text(r));
    assert_eq!(r.json()["error"]["message"], json!(message), "{what}: {}", text(r));
}

async fn make_kept(h: &H, client: &str, body: Value) -> String {
    let name = h.create(client, body).await;
    h.stop(client, &name).await;
    name
}

/// An environment of `client` named `env`, made from `from`, with these defaults.
async fn save(h: &H, client: &str, env: &str, from: &str, defaults: Value) {
    let r = h.call(client, "PUT", &format!("/v1/environments/{env}"), Some(json!({"source": {"sandbox": from}, "sandbox": defaults}))).await;
    assert_eq!(r.status, 201, "{env}: {}", text(&r));
}

/// A create from the environment `env`, with the extra body keys merged in.
async fn start_from_env(h: &H, client: &str, env: &str, extra: Value) -> Resp {
    let mut body = json!({"source": {"environment": env}});
    for (k, v) in extra.as_object().unwrap() {
        body.as_object_mut().unwrap().insert(k.clone(), v.clone());
    }
    h.call(client, "POST", "/v1/sandboxes", Some(body)).await
}

async fn shown(h: &H, client: &str, name: &str) -> Value {
    let r = h.call(client, "GET", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    r.json()
}

/// The grants the runner was last sent at a boot.
fn booted_grants(h: &H) -> Value {
    let boot = h.reqs().into_iter().rfind(|r| r.method == "POST" && r.path == "/v1/vms");
    boot.unwrap().json()["grants"].clone()
}

/// What the row stores of the grants: (grants, scopes, limits, until), `Null` where it keeps none.
fn stored(h: &H, name: &str) -> (Value, Value, Value, Value) {
    let read = |col: &str| -> Value {
        let s: Option<String> = h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'"));
        s.map(|s| serde_json::from_str(&s).unwrap()).unwrap_or(Value::Null)
    };
    (read("grants"), read("grant_scopes"), read("grant_limits"), read("grant_until"))
}

// ------------------------------------------------------------------ the ticket's case

/// An own-profiles client, an environment saved from a sandbox with no grants, `wants` a menu
/// name: 201, the name in `left_out`, and nothing granted on the runner.
#[tokio::test]
async fn a_wanted_name_the_record_refuses_is_left_out_at_a_create_from_an_environment() {
    let h = start_with(own).await;
    let s = make_kept(&h, OTHER, json!({"persistent": true})).await;
    save(&h, OTHER, "empty", &s, json!({"wants": ["git.push"]})).await;
    let r = start_from_env(&h, OTHER, "empty", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([{"name": "git.push", "reason": NOT_ALLOWED}]), "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    assert_eq!(booted_grants(&h), json!({}), "nothing granted on the runner");
    assert_eq!(shown(&h, OTHER, &name).await["grants"], json!([]), "nothing granted on the sandbox");
}

/// The same, from a `source.from` sandbox: judged under its turn, at the same place the
/// create's grants are judged.
#[tokio::test]
async fn a_wanted_name_the_source_refuses_is_left_out_at_a_copy() {
    let h = start_with(own).await;
    let s = make_kept(&h, OTHER, json!({"persistent": true})).await;
    let r = h.call(OTHER, "POST", "/v1/sandboxes", Some(json!({"source": {"from": s}, "wants": ["git.push"]}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([{"name": "git.push", "reason": NOT_ALLOWED}]), "{}", text(&r));
    assert_eq!(booted_grants(&h), json!({}), "nothing granted on the runner");
}

/// A needed name that is not allowed still refuses the create (`broker_widen`), a wanted one
/// beside it or not.
#[tokio::test]
async fn a_needed_name_not_allowed_still_refuses_with_a_wanted_one_beside_it() {
    let h = start_with(own).await;
    let s = make_kept(&h, OTHER, json!({"persistent": true})).await;
    save(&h, OTHER, "empty", &s, json!({})).await;
    let r = h.call(OTHER, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "empty"}, "grants": ["git.push"], "wants": ["git.fetch"]}))).await;
    refused(&r, 403, "broker_widen", "this client may not widen capability grants on this sandbox", "a needed name with a wanted one beside it");
    assert!(r.json().get("left_out").is_none(), "{}", text(&r));
    // The wanted one beside it is not what refused the create: without it, the same refusal.
    let r = h.call(OTHER, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "empty"}, "grants": ["git.push"]}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", text(&r));
}

/// One wanted name the limit allows, one it refuses: the mix is 201, one granted, one in
/// `left_out`.
#[tokio::test]
async fn a_mix_of_an_allowed_and_a_refused_wanted_name() {
    let h = start_with(own).await;
    let s = h.create(OTHER, json!({"persistent": true, "grants": ["git.push"]})).await;
    h.stop(OTHER, &s).await;
    save(&h, OTHER, "mix", &s, json!({"wants": ["git.push", "git.fetch"]})).await;
    let r = start_from_env(&h, OTHER, "mix", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([{"name": "git.fetch", "reason": NOT_ALLOWED}]), "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    assert_eq!(shown(&h, OTHER, &name).await["grants"], json!(["git.push"]));
    assert_eq!(booted_grants(&h), json!({"git.push": {"scope": {"repos": ["org/repo"]}, "limits": {}}}));
}

/// A wanted name left out takes its `narrow`, `limits` and `until` entries with it: nothing
/// of it is stored.
#[tokio::test]
async fn a_left_out_name_takes_its_entries_with_it() {
    let h = start_with(own).await;
    let s = make_kept(&h, OTHER, json!({"persistent": true})).await;
    let until = hostsided::rfc3339_ms(hostsided::now_ms() + 3_600_000);
    let r = h.call(
        OTHER,
        "POST",
        "/v1/sandboxes",
        Some(json!({
            "source": {"from": s},
            "wants": ["git.fetch"],
            "narrow": {"git.fetch": {"branch_prefix": "bot/"}},
            "limits": {"git.fetch": {"per_minute": 2}},
            "until": {"git.fetch": until},
        })),
    )
    .await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([{"name": "git.fetch", "reason": NOT_ALLOWED}]), "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    assert_eq!(stored(&h, &name), (json!([]), Value::Null, Value::Null, Value::Null), "nothing of the name stored");
    let o = shown(&h, OTHER, &name).await;
    assert!(o.get("until").is_none(), "{o}");
}

/// A name neither the create's own part nor the menu has is left out, with its plain reason.
#[tokio::test]
async fn a_wanted_name_nobody_supplies_is_left_out() {
    let h = start_with(own).await;
    let s = make_kept(&h, ME, json!({"persistent": true})).await;
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"from": s}, "wants": ["notes.read"]}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([{"name": "notes.read", "reason": NOT_SUPPLIED}]), "{}", text(&r));
    assert_eq!(booted_grants(&h), json!({}));
}

/// A wanted name the create's own part has is granted, as today: the client's, not judged
/// against the record.
#[tokio::test]
async fn a_wanted_name_the_own_part_supplies_is_granted() {
    let h = start_with(own).await;
    let s = make_kept(&h, ME, json!({"persistent": true})).await;
    save(&h, ME, "empty", &s, json!({"wants": ["notes.read"]})).await;
    let part = json!({
        "upstreams": {"up": {"kind": "http", "base": "https://api.wanted.example/v1", "auth": {"kind": "bearer"}}},
        "capabilities": {"notes.read": {"kind": "http_route", "upstream": "up", "methods": ["GET"], "path_template": "/x"}},
        "keys": {"up": format!("{}{}", "t_", "held-K9e2F6a1B4c7D8e3F5a0")},
    });
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "empty"}, "own": part}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([]), "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    let o = shown(&h, ME, &name).await;
    assert_eq!(o["grants"], json!(["notes.read"]), "{o}");
    assert_eq!(o["own"], json!(["notes.read"]), "{o}");
    let boot = h.reqs().into_iter().rfind(|r| r.method == "POST" && r.path == "/v1/vms").unwrap().json();
    assert_eq!(boot["own_grants"], json!(["notes.read"]), "{boot}");
}

/// Everything wanted allowed: the key is there, and empty. With no `wants` read, the key is
/// not there.
#[tokio::test]
async fn an_empty_left_out_and_an_absent_one() {
    let h = start_with(own).await;
    let s = h.create(OTHER, json!({"persistent": true, "grants": ["git.push"]})).await;
    h.stop(OTHER, &s).await;
    // A create that states an empty `wants` reads one: `left_out` is [], and no default grant
    // set would be added.
    let r = h.call(OTHER, "POST", "/v1/sandboxes", Some(json!({"source": {"from": s}, "wants": []}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([]), "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    assert_eq!(shown(&h, OTHER, &name).await["grants"], json!([]), "no default grant set");
    // A plain create, and one that names grants without `wants`: no key.
    let r = h.call(OTHER, "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(r.json().get("left_out").is_none(), "{}", text(&r));
    let r = h.call(OTHER, "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"]}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(r.json().get("left_out").is_none(), "{}", text(&r));
}

// ------------------------------------------------------------------ the shapes

/// Every bad shape of a create's `wants`, and its neighbours: a resume, a grants change and
/// an environment's top level refuse the field as any unknown field there.
#[tokio::test]
async fn the_bad_shapes_are_refused() {
    let h = start_with(own).await;
    let s = make_kept(&h, ME, json!({"persistent": true})).await;
    let many: Value = json!((0..257).map(|i| format!("w.{i}")).collect::<Vec<_>>());
    for (body, message) in [
        (json!({"wants": "git.push"}), "wants must be an array of capability names (strings, by the rule for a grant's name)"),
        (json!({"wants": ["Git.Push"]}), "wants must be an array of capability names (strings, by the rule for a grant's name)"),
        (json!({"wants": [42]}), "wants must be an array of capability names (strings, by the rule for a grant's name)"),
        (json!({"wants": many}), "wants has 257 entries; at most 256"),
        (json!({"grant_set": "push", "wants": []}), "cannot combine wants with grant_set; name grants instead"),
        (json!({"grants": ["git.push"], "wants": ["git.push"]}), "wants: \"git.push\" is in grants too; a name is needed or wanted, not both"),
        // A bad `grants` is refused beside a `wants` as it is alone, not replaced by it.
        (json!({"grants": "git.push", "wants": []}), "grants must be an array of capability names (strings)"),
        (json!({"grants": [42], "wants": ["git.push"]}), "grants must be an array of capability names (strings)"),
    ] {
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(body.clone())).await;
        refused(&r, 400, "broker_bad_request", message, &format!("{body}"));
    }
    // A resume refuses it as any unknown field there.
    let r = h.call(ME, "POST", &format!("/v1/sandboxes/{s}/resume"), Some(json!({"wants": ["git.push"]}))).await;
    refused(
        &r,
        400,
        "broker_bad_request",
        "body may only contain disk_mib (disk_mb), timeout_ms, grants, grant_set, narrow, limits, for_ms, until, or task",
        "a resume",
    );
    // A grants change refuses it (on a running sandbox: the state check comes first there).
    let run = h.create(ME, json!({})).await;
    let r = h.call(ME, "PUT", &format!("/v1/sandboxes/{run}/grants"), Some(json!({"wants": ["git.push"]}))).await;
    refused(
        &r,
        400,
        "broker_bad_request",
        "body must be {\"grants\": [...]} or {\"grant_set\": \"<name>\"}, and may carry \"narrow\", \"limits\", \"for_ms\" and \"until\"",
        "a grants change",
    );
    // An environment PUT's top level refuses it.
    let r = h.call(ME, "PUT", "/v1/environments/top", Some(json!({"wants": ["git.push"], "source": {"sandbox": s}}))).await;
    refused(&r, 403, "broker_refused", "unknown field wants", "an environment PUT's top level");
}

// ------------------------------------------------------------------ defaults and trust

/// `wants` over an environment with defaults: the create takes none of the environment's
/// `grants`, `grant_set` or `wants`, and gets no default grant set.
#[tokio::test]
async fn wants_states_the_whole_group_over_an_environment_with_defaults() {
    let h = start_with(by_default).await;
    // A kept sandbox seeds one environment: each of these gets its own.
    let s1 = h.create(ME, json!({"persistent": true, "grants": ["git.push"]})).await;
    h.stop(ME, &s1).await;
    let s2 = h.create(ME, json!({"persistent": true, "grants": ["git.push"]})).await;
    h.stop(ME, &s2).await;
    let s3 = h.create(ME, json!({"persistent": true, "grants": ["git.push"]})).await;
    h.stop(ME, &s3).await;
    // Defaults with a grants list, a grant set, and wants of their own.
    save(&h, ME, "with-grants", &s1, json!({"grants": ["git.push"]})).await;
    save(&h, ME, "with-set", &s2, json!({"grant_set": "push"})).await;
    save(&h, ME, "with-wants", &s3, json!({"wants": ["notes.read"]})).await;
    // `wants` alone beside the source: an empty list of its own, the environment's grants and
    // set untaken, and the default grant set untaken.
    for env in ["with-grants", "with-set"] {
        let r = start_from_env(&h, ME, env, json!({"wants": []})).await;
        assert_eq!(r.status, 201, "{env}: {}", text(&r));
        assert_eq!(r.json()["left_out"], json!([]), "{env}: {}", text(&r));
        let name = r.json()["name"].as_str().unwrap().to_owned();
        assert_eq!(shown(&h, ME, &name).await["grants"], json!([]), "{env}: no default set, none of the defaults' lists");
    }
    // The environment's stored `wants`, read at a create that states no list: the same path as
    // a stated one. Its wanted name nobody supplies is left out, and the default grant set is
    // not added.
    let r = start_from_env(&h, ME, "with-wants", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([{"name": "notes.read", "reason": NOT_SUPPLIED}]), "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    assert_eq!(shown(&h, ME, &name).await["grants"], json!([]), "no default grant set added");
}

/// A trusted client gets all it wants: a name the record's limit refuses an own-profiles
/// client is granted where the client has no widen rule.
#[tokio::test]
async fn a_trusted_client_gets_all_it_wants() {
    let h = start_with(own).await;
    let s = make_kept(&h, ME, json!({"persistent": true})).await;
    save(&h, ME, "empty", &s, json!({"wants": ["git.push"]})).await;
    let r = start_from_env(&h, ME, "empty", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["left_out"], json!([]), "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    assert_eq!(shown(&h, ME, &name).await["grants"], json!(["git.push"]));
    assert_eq!(booted_grants(&h), json!({"git.push": {"scope": {"repos": ["org/repo"]}, "limits": {}}}));
}

/// A name sent twice is one name: granted once, left out once.
#[tokio::test]
async fn a_name_wanted_twice_is_one_name() {
    let h = start_with(own).await;
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"wants": ["no.body", "git.push", "no.body", "git.push"]}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["grants"], json!(["git.push"]), "{}", text(&r));
    let out = r.json()["left_out"].as_array().unwrap().iter().map(|e| e["name"].clone()).collect::<Vec<_>>();
    assert_eq!(out, [json!("no.body")], "{}", text(&r));
}

/// A bad entry for a name nobody supplies is refused as it is for any name, not dropped with it;
/// a good one goes with the name.
#[tokio::test]
async fn a_bad_entry_for_a_name_left_out_is_refused() {
    let h = start_with(own).await;
    for (key, bad) in [
        ("for_ms", json!({"no.body": 0})),
        ("for_ms", json!({"other": 1000})),
        ("until", json!({"no.body": "nonsense"})),
        ("until", json!({"no.body": "2020-01-01T00:00:00Z"})),
        ("limits", json!({"no.body": {"per_minute": 0}})),
        ("limits", json!({"no.body": 7})),
        ("limits", json!({"other": {"per_minute": 1}})),
        ("narrow", json!({"no.body": "all"})),
        ("narrow", json!({"no.body": {"repos": []}})),
        ("narrow", json!({"other": {}})),
    ] {
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"wants": ["no.body"], key: bad}))).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{key} {bad}: {}", text(&r));
    }
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"wants": ["no.body"], "for_ms": {"no.body": 60000}, "limits": {"no.body": {"per_minute": 1}}, "narrow": {"no.body": {"repos": ["o/r"]}}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let name = r.json()["name"].as_str().unwrap().to_owned();
    let none = |v: &Value| v.is_null() || v == &json!([]) || v == &json!({});
    let (g, s, l, u) = stored(&h, &name);
    assert!([&g, &s, &l, &u].into_iter().all(none), "{g} {s} {l} {u}");
}
