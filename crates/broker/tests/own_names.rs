//! A trusted client's own hosts (SPEC.md, *A client's own hosts*; HS-157, proposal 0014
//! `R-76`): `allow` beside `profile`/`profiles` in a create, a profile change and an
//! environment's defaults. The names are one more list in a sandbox's union, kept with the
//! sandbox.
//!
//! In this config `chatbot-a` is trusted with no `profiles` written (it may name its own, and
//! its `widen` is `own-profiles` as written), `assistant` is trusted with `profiles` written
//! (it may not), and `chatbot-b` has no key. `nowiden` takes `widen` off `chatbot-a`.

mod common;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn rc(r: &Resp) -> (u16, String) {
    (r.status, if r.status < 300 { String::new() } else { r.code() })
}

fn msg(r: &Resp) -> String {
    r.json()["error"]["message"].as_str().unwrap_or("").to_string()
}

const NO_KEY: &str = "only a trusted client may name its own hosts (allow); a profile from the operator that allows them would do";
const WRITTEN: &str = "this client's profiles are written in its config, so it may not name its own hosts (allow); a profile from the operator that allows them would do";

/// Room for many sandboxes; no idle stop; environments allowed; `chatbot-a` trusted with no
/// `profiles` written, its `widen = "own-profiles"` as written; `assistant` trusted with its
/// profiles written; a profile with its own long window.
fn own(s: String) -> String {
    let s = s
        .replace("idle_secs = 600", "idle_secs = 99999")
        .replace("max_running = 2\n", "max_running = 40\n")
        .replace("max_running = 3\n", "max_running = 40\n")
        .replace("max_persistent = 2\n", "max_persistent = 20\n")
        .replace("max_persistent = 3\n", "max_persistent = 20\n")
        .replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 5\n")
        .replace("[profiles.github]\nallow = [\"github.com\"]", "[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 3600");
    let s = s.replacen("widen = \"own-profiles\"", "widen = \"own-profiles\"\ntrusted = true", 1);
    let s = s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1);
    s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)
}

/// [`own`], and `chatbot-a` with no `widen` written: its changes are not judged.
fn nowiden(s: String) -> String {
    own(s).replacen("widen = \"own-profiles\"\ntrusted = true", "trusted = true", 1)
}

/// [`own`], and `chatbot-a` under `tighten-only` written.
fn tight(s: String) -> String {
    own(s).replacen("widen = \"own-profiles\"\ntrusted = true", "widen = \"tighten-only\"\ntrusted = true", 1)
}

/// What a restart changes in the file `own`/`nowiden`/`tight` wrote: `chatbot-a` loses the key.
fn untrust(s: String) -> String {
    s.replacen("\ntrusted = true\npersistent_allowed", "\nprofiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\npersistent_allowed", 1)
}

/// ... or has `profiles` written.
fn write_profiles(s: String) -> String {
    s.replacen("\ntrusted = true\npersistent_allowed", "\ntrusted = true\nprofiles = [\"github\"]\npersistent_allowed", 1)
}

fn hosts(from: usize, to: usize) -> String {
    (from..to).map(|i| format!("\"h{i}.example\"")).collect::<Vec<_>>().join(", ")
}

async fn create(h: &H, client: &str, body: Value) -> Resp {
    h.call(client, "POST", "/v1/sandboxes", Some(body)).await
}

async fn change(h: &H, client: &str, name: &str, body: Value) -> Resp {
    h.call(client, "PUT", &sb(name, "/profile"), Some(body)).await
}

async fn object(h: &H, client: &str, name: &str) -> Value {
    let r = h.call(client, "GET", &sb(name, ""), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    r.json()
}

async fn kept(h: &H, client: &str, mut body: Value) -> String {
    body["persistent"] = json!(true);
    let name = h.create(client, body).await;
    h.stop(client, &name).await;
    name
}

fn stored_allow(h: &H, name: &str) -> Option<String> {
    h.sql(&format!("SELECT names FROM sandboxes WHERE name = '{name}'"))
}

fn audited(h: &H, kind: &str) -> Vec<Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = ?1 ORDER BY id").unwrap();
    st.query_map([kind], |r| r.get::<_, String>(0)).unwrap().map(|d| serde_json::from_str(&d.unwrap()).unwrap()).collect()
}

fn runner_calls(h: &H) -> usize {
    h.reqs().len()
}

// ------------------------------------------------------------------ who may

/// From a client without the key, and from a trusted one whose `profiles` are written, the key
/// `allow` is refused before anything is made, in a create, a change and an environment's
/// defaults, whatever its value; the answers carry no key of the feature.
#[tokio::test]
async fn only_a_trusted_client_with_no_written_profiles_may_name_its_own() {
    let h = start_with(own).await;
    for (client, why, profile) in [("chatbot-b", NO_KEY, "github"), ("assistant", WRITTEN, "docs")] {
        let calls = runner_calls(&h);
        for allow in [json!(["api.example.com"]), json!([]), json!("x"), json!(5), json!(["localhost"])] {
            let r = create(&h, client, json!({"profile": profile, "allow": allow})).await;
            assert_eq!((rc(&r), msg(&r)), ((403, "broker_refused".into()), why.to_string()), "{client} {allow}");
        }
        let r = create(&h, client, json!({"allow": ["api.example.com"]})).await;
        assert_eq!(rc(&r), (403, "broker_refused".into()), "{client}: names alone");
        assert_eq!(runner_calls(&h), calls, "{client}: no guest was asked for");
        let name = h.create(client, json!({"profile": profile, "persistent": true})).await;
        let r = change(&h, client, &name, json!({"profile": profile, "allow": ["api.example.com"]})).await;
        assert_eq!((rc(&r), msg(&r)), ((403, "broker_refused".into()), why.to_string()), "{client}: a change");
        h.stop(client, &name).await;
        let r = h
            .call(client, "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": name}, "sandbox": {"allow": ["api.example.com"]}})))
            .await;
        assert_eq!((rc(&r), msg(&r)), ((403, "broker_refused".into()), format!("{}", why.replace("(allow)", "(sandbox.allow)"))), "{client}: an environment");
        // Nothing of the feature is in what the client sees.
        let o = object(&h, client, &name).await;
        assert!(o.get("allow").is_none(), "{o}");
        let status = h.call(client, "GET", "/v1/status", None).await.json();
        assert_eq!(status.get("own_hosts"), if client == "assistant" { Some(&json!(false)) } else { None }, "{status}");
        let list = h.call(client, "GET", "/v1/sandboxes", None).await.json();
        assert!(!list.to_string().contains("\"allow\""), "{list}");
    }
}

#[tokio::test]
async fn a_trusted_client_that_may_name_its_own_says_so_in_status() {
    let h = start_with(own).await;
    let status = h.call("chatbot-a", "GET", "/v1/status", None).await.json();
    assert_eq!(status["own_hosts"], json!(true), "{status}");
    assert_eq!(status["trusted"], json!(true));
}

// ------------------------------------------------------------------ a create

/// Names are lowercased, sorted and kept once; the runner gets the union of the profiles and
/// the names; names alone are `deny-all` and the names; the object shows them under `allow`.
#[tokio::test]
async fn a_create_with_names_gives_the_runner_the_union() {
    let h = start_with(own).await;
    let r = create(&h, "chatbot-a", json!({"profile": "github", "allow": ["B.example.com", "api.example.com", "b.example.com", "*.cdn.example.com"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    let name = o["name"].as_str().unwrap().to_string();
    assert_eq!(o["allow"], json!(["*.cdn.example.com", "api.example.com", "b.example.com"]), "{o}");
    assert_eq!((o["profile"].clone(), o["profiles"].clone()), (json!("github"), json!(["github"])));
    assert_eq!(h.on_runner(&name).1, ["*.cdn.example.com", "api.example.com", "b.example.com", "github.com"], "the proxy's list is the union, sorted");
    assert!(!h.on_runner(&name).2);
    assert_eq!(stored_allow(&h, &name).as_deref(), Some(r#"["*.cdn.example.com","api.example.com","b.example.com"]"#));
    // Names alone: deny-all, and those names.
    let r = create(&h, "chatbot-a", json!({"allow": ["api.example.com"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    assert_eq!((o["profiles"].clone(), o["allow"].clone()), (json!(["deny-all"]), json!(["api.example.com"])), "{o}");
    assert_eq!(h.on_runner(o["name"].as_str().unwrap()).1, ["api.example.com"]);
    // `deny-all` named beside names is the same.
    let r = create(&h, "chatbot-a", json!({"profile": "deny-all", "allow": ["api.example.com"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(h.on_runner(r.json()["name"].as_str().unwrap()).1, ["api.example.com"]);
    // The same GET and list show them.
    let got = object(&h, "chatbot-a", &name).await;
    assert_eq!(got["allow"], o_allow(&r_names(&h, &name)));
    let list = h.call("chatbot-a", "GET", "/v1/sandboxes", None).await.json();
    assert!(list["sandboxes"].as_array().unwrap().iter().any(|s| s["name"] == name.as_str() && s["allow"].is_array()), "{list}");
    // A sandbox with no names has no key.
    let plain = h.create("chatbot-a", json!({"profile": "github"})).await;
    assert!(object(&h, "chatbot-a", &plain).await.get("allow").is_none());
    assert_eq!(stored_allow(&h, &plain), None);
}

fn r_names(h: &H, name: &str) -> Vec<String> {
    serde_json::from_str(&stored_allow(h, name).unwrap()).unwrap()
}

fn o_allow(v: &[String]) -> Value {
    json!(v)
}

/// Every kind of bad entry is `broker_bad_request`, naming its closed reason, before a guest.
#[tokio::test]
async fn a_bad_entry_is_refused_before_a_guest() {
    let h = start_with(own).await;
    let calls = runner_calls(&h);
    let long = format!("{}.{}.com", "a".repeat(63), "b".repeat(63)).repeat(2);
    assert!(long.len() > 253);
    let cases: Vec<(Value, &str)> = vec![
        (json!([]), "allow must be an array of one or more host names"),
        (json!("api.example.com"), "allow must be an array of one or more host names"),
        (json!([5]), "allow must be an array of one or more host names"),
        (json!(["localhost"]), "(no_dot)"),
        (json!(["192.0.2.7"]), "(address_literal)"),
        (json!(["api.example.com."]), "(trailing_dot)"),
        (json!(["*"]), "(wildcard)"),
        (json!(["*.com"]), "(no_dot)"),
        (json!(["a*.example.com"]), "(wildcard)"),
        (json!(["-a.example.com"]), "(label)"),
        (json!(["a b.example.com"]), "(case_or_character)"),
        (json!([long]), "(length_or_ascii)"),
        (json!(["api.example.com", "nope"]), "(no_dot)"),
    ];
    for (allow, why) in cases {
        let r = create(&h, "chatbot-a", json!({"allow": allow})).await;
        assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{allow}: {}", text(&r));
        assert!(msg(&r).contains(why), "{allow}: {}", msg(&r));
    }
    assert_eq!(runner_calls(&h), calls);
}

/// Profiles that stand alone are never beside names (but `deny-all` is), a union counted
/// past 100 is refused whatever the number of profiles, and each check keeps its place.
#[tokio::test]
async fn names_join_the_union_checks() {
    let h = start_with(|s| {
        own(s).replace("[profiles.open]", &format!("[profiles.big]\nallow = [{}]\n[profiles.shut]\nmode = \"deny-all\"\n[profiles.open]", hosts(0, 90)))
    })
    .await;
    // 90 names in one profile are not counted alone; with 10 names beside, 100 is the limit.
    let ten: Vec<String> = (1000..1010).map(|i| format!("n{i}.example.com")).collect();
    let r = create(&h, "chatbot-a", json!({"profile": "big"})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = create(&h, "chatbot-a", json!({"profile": "big", "allow": ten})).await;
    assert_eq!(r.status, 201, "exactly 100: {}", text(&r));
    let eleven: Vec<String> = (1000..1011).map(|i| format!("n{i}.example.com")).collect();
    let r = create(&h, "chatbot-a", json!({"profile": "big", "allow": eleven})).await;
    assert_eq!((rc(&r), msg(&r)), ((400, "broker_bad_request".into()), "these profiles and hosts allow 101 names together, over 100".into()));
    // A name a profile also holds is counted once.
    let dup: Vec<String> = (0..10).map(|i| format!("h{i}.example")).chain((1000..1010).map(|i| format!("n{i}.example.com"))).collect();
    let r = create(&h, "chatbot-a", json!({"profile": "big", "allow": dup})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    // `deny-all` and a profile of that mode stand alone, and are allowed beside names.
    let r = create(&h, "chatbot-a", json!({"profile": "shut", "allow": ["api.example.com"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(h.on_runner(r.json()["name"].as_str().unwrap()).1, ["api.example.com"]);
    // But not with another profile, as before.
    for list in [json!(["deny-all", "github"]), json!(["shut", "github"])] {
        let r = create(&h, "chatbot-a", json!({"profiles": list, "allow": ["api.example.com"]})).await;
        assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{list}: {}", text(&r));
        assert!(msg(&r).ends_with("stands alone: it cannot be in a list with another profile"), "{}", msg(&r));
    }
    // An unknown profile (check 3) is told before the names are counted.
    let r = create(&h, "chatbot-a", json!({"profile": "nope", "allow": ["api.example.com"]})).await;
    assert_eq!(r.code(), "broker_unknown_profile");
    // Both profile keys (check 1) and the key's shape (check 2) before the names.
    let r = create(&h, "chatbot-a", json!({"profile": "github", "profiles": ["github"], "allow": ["localhost"]})).await;
    assert_eq!(msg(&r), "give profile or profiles, not both");
    // Not a request for every host: `*` and a suffix with no dot are off the rule (above), and
    // a trusted client cannot name `open` at all (an allow-all profile is not its own).
    let r = create(&h, "chatbot-a", json!({"profile": "open", "allow": ["api.example.com"]})).await;
    assert_eq!(r.code(), "broker_unknown_profile", "{}", text(&r));
}

// ------------------------------------------------------------------ a change

/// A change states the whole network: with `allow`, without (names dropped), `deny-all`
/// clears, names alone; `net_since` follows the union; the row says when it widened.
#[tokio::test]
async fn a_change_states_the_whole_network() {
    let h = start_with(nowiden).await;
    let name = h.create("chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    // With names: that profile and those names, replacing both.
    let r = change(&h, "chatbot-a", &name, json!({"profile": "deps-rust", "allow": ["b.example.com", "a.example.com"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["allow"], json!(["a.example.com", "b.example.com"]));
    assert_eq!(h.on_runner(&name).1, ["a.example.com", "b.example.com", "index.crates.io", "static.crates.io"]);
    let row = audited(&h, "profile").pop().unwrap();
    assert_eq!(row["from_allow"], json!(["api.example.com"]), "{row}");
    assert_eq!(row["to_allow"], json!(["a.example.com", "b.example.com"]));
    assert_eq!(row["widened"], json!(true), "wider than the sandbox's network: said");
    // Without `allow`: the names are dropped.
    let r = change(&h, "chatbot-a", &name, json!({"profile": "deps-rust"})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("allow").is_none(), "{}", r.json());
    assert_eq!(h.on_runner(&name).1, ["index.crates.io", "static.crates.io"]);
    assert_eq!(stored_allow(&h, &name), None);
    let row = audited(&h, "profile").pop().unwrap();
    assert_eq!((row.get("to_allow").is_none(), row["from_allow"].clone(), row.get("widened").is_none()), (true, json!(["a.example.com", "b.example.com"]), true), "{row}");
    // Names alone are `deny-all` and the names, and open the network (the clock starts).
    let r = change(&h, "chatbot-a", &name, json!({"allow": ["only.example.com"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!((r.json()["profiles"].clone(), r.json()["allow"].clone()), (json!(["deny-all"]), json!(["only.example.com"])));
    assert_eq!(h.on_runner(&name).1, ["only.example.com"]);
    // `deny-all` clears the names, closes the network, stops the clock.
    let r = change(&h, "chatbot-a", &name, json!({"profile": "deny-all"})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("allow").is_none());
    assert!(h.on_runner(&name).1.is_empty());
    let (since, _): (Option<i64>, i64) = h.db().query_row(&format!("SELECT net_since, net_warned FROM sandboxes WHERE name = '{name}'"), [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(since, None);
    // Names alone from deny-all start the clock.
    let r = change(&h, "chatbot-a", &name, json!({"allow": ["only.example.com"]})).await;
    assert_eq!(r.status, 200);
    let since: Option<i64> = h.sql(&format!("SELECT net_since FROM sandboxes WHERE name = '{name}'"));
    assert!(since.is_some());
    // The body's shape: nothing else, and not empty (before the turn).
    for body in [json!({}), json!({"allow": ["a.example.com"], "x": 1}), json!({"profile": "github", "x": 1})] {
        assert_eq!(change(&h, "chatbot-a", &name, body.clone()).await.code(), "broker_bad_request", "{body}");
    }
    // A client that lost the right can still drop its names, by a change with no `allow`.
    assert!(stored_allow(&h, &name).is_some());
    let _second = restart(&h, untrust).await;
    let r = change(&h, "chatbot-a", &name, json!({"allow": ["again.example.com"]})).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "it may not name them now: {}", text(&r));
    let r = change(&h, "chatbot-a", &name, json!({"profile": "deny-all"})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(stored_allow(&h, &name), None);
    assert!(r.json().get("allow").is_none());
}

/// `tighten-only` written: a new name is refused (a widening); a name already in the union is
/// kept; a profile's name may become a name of its own, and the reverse.
#[tokio::test]
async fn under_tighten_only_a_new_name_is_refused() {
    let h = start_with(tight).await;
    let name = h.create("chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    let r = change(&h, "chatbot-a", &name, json!({"profile": "github", "allow": ["api.example.com", "new.example.com"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    assert!(msg(&r).contains("github+api.example.com") && msg(&r).contains("new.example.com"), "{}", msg(&r));
    // Fewer names, the same.
    let r = change(&h, "chatbot-a", &name, json!({"profile": "github"})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    // A name the current list holds by a profile may be kept as a name.
    let r = change(&h, "chatbot-a", &name, json!({"allow": ["github.com"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let o = object(&h, "chatbot-a", &name).await;
    assert_eq!((o["profiles"].clone(), o["allow"].clone()), (json!(["deny-all"]), json!(["github.com"])));
    // ... and a name of its own may not become a new profile's name.
    let r = change(&h, "chatbot-a", &name, json!({"profile": "github"})).await;
    assert_eq!(r.status, 200, "the reverse: github.com is in the union: {}", text(&r));
    let r = change(&h, "chatbot-a", &name, json!({"allow": ["x.example.com"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()));
}

/// `own-profiles`: a new name must be one of the current union's; the profiles are judged as before.
#[tokio::test]
async fn under_own_profiles_a_new_name_must_be_in_the_current_union() {
    let h = start_with(own).await;
    let name = h.create("chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    // A name the sandbox already has: fine, with any profile of the client's.
    let r = change(&h, "chatbot-a", &name, json!({"profile": "deps-rust", "allow": ["api.example.com"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    // A name the old union held through a profile is not new.
    let r = change(&h, "chatbot-a", &name, json!({"allow": ["index.crates.io"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    // A new name is not an operator's profile: refused.
    let r = change(&h, "chatbot-a", &name, json!({"allow": ["index.crates.io", "new.example.com"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    // A create is not judged by the rule (nothing to judge against).
    assert_eq!(create(&h, "chatbot-a", json!({"allow": ["new.example.com"]})).await.status, 201);
}

/// A sandbox the operator revoked stays tighten-only: no new name, under any rule.
#[tokio::test]
async fn a_revoked_sandbox_takes_no_new_name() {
    let h = start_with(nowiden).await;
    let name = h.create("chatbot-a", json!({"profile": "github"})).await;
    h.sql_exec(&format!("UPDATE sandboxes SET revoked = 1 WHERE name = '{name}'"), []);
    let r = change(&h, "chatbot-a", &name, json!({"profile": "github", "allow": ["api.example.com"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    let r = change(&h, "chatbot-a", &name, json!({"profile": "github"})).await;
    assert_eq!(r.status, 200);
    // A trusted client with no `widen` is not judged, and its row says it widened.
    let ok = h.create("chatbot-a", json!({"profile": "github"})).await;
    let r = change(&h, "chatbot-a", &ok, json!({"profile": "github", "allow": ["api.example.com"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(audited(&h, "profile").pop().unwrap()["widened"], json!(true));
}

// ------------------------------------------------------------------ the window, the cut

/// The limit with names is the smallest of the profiles' and the host's; the sweep's cut and an
/// operator's revoke clear the names, in the row, the object and the notice.
#[tokio::test]
async fn the_window_and_what_clears_the_names() {
    let h = start_ctl_with(nowiden).await;
    // `github` has open_secs 3600; alone it keeps its own, beside names it is held to 900.
    let alone = h.create("chatbot-a", json!({"profile": "github"})).await;
    let beside = h.create("chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    let only = h.create("chatbot-a", json!({"allow": ["only.example.com"]})).await;
    for (name, want) in [(&alone, 3600), (&beside, 900), (&only, 900)] {
        let profile: String = h.sql(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'"));
        let allow = stored_allow(&h, name);
        let limit = hostsided::profiles::now(&h.app.cfg, "chatbot-a", &profile, allow.as_deref()).limit;
        assert_eq!(limit, want, "{name}");
    }
    // Past the window: the sweep cuts to deny-all and clears the names.
    h.sweep(901).await;
    for name in [&beside, &only] {
        assert_eq!(stored_allow(&h, name), None, "{name}");
        assert!(h.on_runner(name).1.is_empty(), "{name}");
        let o = object(&h, "chatbot-a", name).await;
        assert_eq!((o["profiles"].clone(), o.get("allow").is_none()), (json!(["deny-all"]), true), "{o}");
    }
    let done: Vec<Value> = h.notices("chatbot-a").await.into_iter().filter(|n| n["action"] == "cut_network" && n["type"] == "done").collect();
    assert!(done.len() >= 2 && done.iter().all(|n| n.get("allow").is_none() && n["profiles"] == json!(["deny-all"])), "{done:?}");
    assert_eq!(object(&h, "chatbot-a", &alone).await["profiles"], json!(["github"]), "3600 has not passed");
    // A revoke clears them too, and its audit row says what they were.
    let live = h.create("chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    let fleet = h.ctl("GET", "/control/v1/sandboxes", None).await.json();
    let row = fleet["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == live.as_str()).unwrap().clone();
    assert_eq!(row["allow"], json!(["api.example.com"]), "{row}");
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{live}/revoke"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json().get("allow").is_none(), "a revoke's answer names deny-all and no names");
    assert_eq!(stored_allow(&h, &live), None);
    let row = audited(&h, "profile").pop().unwrap();
    assert_eq!((row["from_allow"].clone(), row.get("to_allow").is_none(), row["by"].clone()), (json!(["api.example.com"]), true, json!("control")), "{row}");
    // A revoke of a sandbox on names alone is audited as a change.
    let names_only = h.create("chatbot-a", json!({"allow": ["only.example.com"]})).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{names_only}/revoke"), Some(json!({}))).await;
    assert_eq!(r.status, 200);
    let done: Vec<Value> = h.notices("chatbot-a").await.into_iter().filter(|n| n["sandbox"] == names_only.as_str() && n["action"] == "cut_network").collect();
    assert_eq!(done.len(), 1, "{done:?}");
    assert!(done[0]["profiles"] == json!(["deny-all"]) && done[0].get("allow").is_none(), "{:?}", done[0]);
    assert_eq!(r.json()["changed"], json!(true));
    let row = audited(&h, "profile").pop().unwrap();
    assert_eq!(row["from_allow"], json!(["only.example.com"]), "{row}");
}

/// The warning and the reminder carry the names.
#[tokio::test]
async fn the_warning_names_them() {
    let h = start_with(nowiden).await;
    let name = h.create("chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    h.sweep(700).await;
    let warn: Vec<Value> = h.notices("chatbot-a").await.into_iter().filter(|n| n["sandbox"] == name.as_str() && n["type"] == "warning").collect();
    assert_eq!(warn.len(), 1, "{warn:?}");
    assert_eq!(warn[0]["allow"], json!(["api.example.com"]));
}

// ------------------------------------------------------------------ resume, copy

/// A resume keeps the names and the runner is handed them; after the key is taken off, or
/// `profiles` is written, a resume boots on `deny-all` and the names are gone.
#[tokio::test]
async fn a_resume_keeps_the_names_until_the_key_goes() {
    let h = start_with(nowiden).await;
    let name = kept(&h, "chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    assert!(stored_allow(&h, &name).is_some(), "a stop does not clear them");
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["allow"], json!(["api.example.com"]));
    assert_eq!(h.on_runner(&name).1, ["api.example.com", "github.com"], "booted on the union");
    assert_eq!(audited(&h, "resume").pop().unwrap()["allow"], json!(["api.example.com"]));
    h.stop("chatbot-a", &name).await;
    // The key is taken off (the same config without `trusted`): the network counts as deny-all.
    let _second = restart(&h, untrust).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let o = r.json();
    assert_eq!((o["profiles"].clone(), o.get("allow").is_none()), (json!(["deny-all"]), true), "{o}");
    assert!(h.on_runner(&name).1.is_empty());
    assert_eq!(stored_allow(&h, &name), None);
    assert!(audited(&h, "resume").pop().unwrap().get("allow").is_none());
}

#[tokio::test]
async fn a_resume_after_profiles_are_written_boots_on_deny_all() {
    let h = start_with(nowiden).await;
    let name = kept(&h, "chatbot-a", json!({"allow": ["api.example.com"]})).await;
    let _second = restart(&h, write_profiles).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(h.on_runner(&name).1.is_empty(), "no names on the runner");
    assert_eq!(stored_allow(&h, &name), None);
}

/// A copy and a create from an environment are judged with names, against the source's union.
#[tokio::test]
async fn a_copy_and_an_environment_create_are_judged_with_names() {
    let h = start_with(tight).await;
    let src = kept(&h, "chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    // Under tighten-only: within the source's union.
    let r = create(&h, "chatbot-a", json!({"source": {"from": src}, "profile": "github", "allow": ["api.example.com"], "persistent": true})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["allow"], json!(["api.example.com"]));
    let r = create(&h, "chatbot-a", json!({"source": {"from": src}, "allow": ["new.example.com"], "persistent": true})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    // A copy that states no network has none: nothing is taken from the source unstated.
    let r = create(&h, "chatbot-a", json!({"source": {"from": src}, "persistent": true})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(r.json().get("allow").is_none());
}

/// A git source may be on a name; on neither, it is refused, naming both.
#[tokio::test]
async fn a_git_source_may_be_on_a_name() {
    let h = start_with(own).await;
    let git = |url: &str| json!({"git": {"url": url}});
    let r = create(&h, "chatbot-a", json!({"allow": ["git.example.com"], "source": git("https://git.example.com/o/r")})).await;
    assert_ne!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = create(&h, "chatbot-a", json!({"profile": "github", "allow": ["api.example.com"], "source": git("https://git.example.com/o/r")})).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(msg(&r), "a git source must come from a host the create's network allows; github+api.example.com doesn't allow git.example.com");
    let r = create(&h, "chatbot-a", json!({"profile": "github", "source": git("https://github.com/o/r")})).await;
    assert_eq!(r.status, 201, "a profile's host, as before: {}", text(&r));
}

// ------------------------------------------------------------------ environments

/// An environment's defaults carry names: judged, kept sorted, shown, audited; a create from it
/// takes the network whole or states its own.
#[tokio::test]
async fn an_environments_defaults_carry_names() {
    let h = start_with(nowiden).await;
    let src = kept(&h, "chatbot-a", json!({"profile": "github"})).await;
    let r = h
        .call("chatbot-a", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": src}, "sandbox": {"allow": ["B.example.com", "a.example.com"]}})))
        .await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["sandbox"], json!({"allow": ["a.example.com", "b.example.com"]}), "defaults with allow and no profile key");
    assert_eq!(audited(&h, "environment_put").pop().unwrap()["allow"], json!(["a.example.com", "b.example.com"]));
    // A create that states nothing takes the defaults' network whole: deny-all and the names.
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    assert_eq!((o["profiles"].clone(), o["allow"].clone()), (json!(["deny-all"]), json!(["a.example.com", "b.example.com"])));
    // `profile: deny-all` over defaults with names reaches nothing.
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}, "profile": "deny-all"})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(r.json().get("allow").is_none());
    assert!(h.on_runner(r.json()["name"].as_str().unwrap()).1.is_empty());
    // `allow` alone is deny-all and those names, without the default profiles.
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}, "allow": ["c.example.com"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["allow"], json!(["c.example.com"]));
    // A bad name in the defaults is refused at the PUT.
    let src2 = kept(&h, "chatbot-a", json!({"profile": "github"})).await;
    let r = h.call("chatbot-a", "PUT", "/v1/environments/f", Some(json!({"source": {"sandbox": src2}, "sandbox": {"allow": ["localhost"]}}))).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{}", text(&r));
    // The record keeps the sandbox's last names, judged against by a create from it.
    let src3 = kept(&h, "chatbot-a", json!({"allow": ["kept.example.com"]})).await;
    let r = h.call("chatbot-a", "PUT", "/v1/environments/g", Some(json!({"source": {"sandbox": src3}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let env_allow: Option<String> = h.sql("SELECT names FROM environments WHERE name = 'g'");
    assert_eq!(env_allow.as_deref(), Some(r#"["kept.example.com"]"#));
}

/// Under `tighten-only`, defaults with a name not in the sandbox's network are refused (judged
/// against the sandbox's last names); a create from an environment whose defaults name names
/// is refused for a client that may no longer name its own.
#[tokio::test]
async fn defaults_with_names_are_judged_and_a_lost_key_refuses_them() {
    let h = start_with(tight).await;
    let src = kept(&h, "chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    let r = h
        .call("chatbot-a", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": src}, "sandbox": {"profile": "github", "allow": ["new.example.com"]}})))
        .await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    let r = h
        .call("chatbot-a", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": src}, "sandbox": {"profile": "github", "allow": ["api.example.com"]}})))
        .await;
    assert_eq!(r.status, 201, "{}", text(&r));
    // The key is taken off: a create that takes the defaults' network is refused; one that
    // states its own goes through.
    let _second = restart(&h, untrust).await;
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}})).await;
    assert_eq!((rc(&r), msg(&r)), ((403, "broker_refused".into()), NO_KEY.into()), "{}", text(&r));
    // The environment's kept network counts as deny-all now: stating one goes through when it
    // is within that.
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}, "profile": "deny-all"})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}, "profile": "github"})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
}

// ------------------------------------------------------------------ the audit

#[tokio::test]
async fn the_audit_carries_the_names() {
    let h = start_with(own).await;
    h.create("chatbot-a", json!({"profile": "github", "allow": ["api.example.com"]})).await;
    let row = audited(&h, "create").pop().unwrap();
    assert_eq!(row["allow"], json!(["api.example.com"]), "{row}");
    assert_eq!(row["profiles"], json!(["github"]));
    h.create("chatbot-a", json!({"profile": "github"})).await;
    assert!(audited(&h, "create").pop().unwrap().get("allow").is_none());
}

/// A client without the key sees what it saw: no key of the feature anywhere.
#[tokio::test]
async fn a_client_without_the_key_sees_no_new_key() {
    let h = start_with(own).await;
    let name = h.create("chatbot-b", json!({"profile": "github"})).await;
    let o = object(&h, "chatbot-b", &name).await;
    assert!(o.get("allow").is_none() && o["profile"] == "github");
    let status = h.call("chatbot-b", "GET", "/v1/status", None).await.json();
    assert!(status.get("own_hosts").is_none() && status.get("trusted").is_none(), "{status}");
    // The change's own wrong-body message is the one it always was.
    let r = change(&h, "chatbot-b", &name, json!({"x": 1})).await;
    assert_eq!(msg(&r), "body must be {\"profile\": \"<name>\"} or {\"profiles\": [\"<name>\", ...]}");
}
