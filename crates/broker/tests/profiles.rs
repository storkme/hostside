//! Profiles that compose (SPEC.md, *Profiles that compose*; HS-87, proposal 0011 `R-50`): a
//! list named on a create, a profile change and an environment's defaults, in the order of its
//! checks; the switch rule over unions; a list's limit; a stored list read under the config as
//! it is now (G2), a resume's and a running sandbox's (G3); and the key rule in every record.

mod common;
use common::*;
use hostsided::admin;
use serde_json::{json, Value};

const MIN: i64 = 60;
const SLACK: i64 = 30;

const GITHUB: &str = "[profiles.github]\nallow = [\"github.com\"]";
const DEPS_RUST: &str = "[profiles.deps-rust]\nallow = [\"index.crates.io\", \"static.crates.io\"]";
const DOCS: &str = "[profiles.docs]\nallow = [\"registry.npmjs.org\", \"docs.rs\"]";

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn rc(r: &Resp) -> (u16, String) {
    (r.status, r.code())
}

fn msg(r: &Resp) -> String {
    r.json()["error"]["message"].as_str().unwrap_or("").to_string()
}

/// Room for many sandboxes, and no idle stop while a test's clock runs.
fn roomy(s: String) -> String {
    s.replace("idle_secs = 600", "idle_secs = 99999")
        .replace("max_running = 2\n", "max_running = 40\n")
        .replace("max_running = 3\n", "max_running = 40\n")
        .replace("max_persistent = 2\n", "max_persistent = 20\n")
        .replace("max_persistent = 3\n", "max_persistent = 20\n")
}

/// Adds top-level profile definitions and explicit profile names to chatbot-a.
fn bot_a_has(s: String, extra: &str, additions: &[&str]) -> String {
    let mut t = s.replacen("[clients.chatbot-a]\n", &format!("{extra}\n[clients.chatbot-a]\n"), 1);
    if !additions.is_empty() {
        let existing = "profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]";
        let names = additions.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", ");
        t = t.replacen(existing, &format!("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\", {names}]"), 1);
    }
    assert_ne!(t, s);
    t
}

/// chatbot-a under `tighten-only` (its block comes before chatbot-b's).
fn bot_a_tight(s: String) -> String {
    s.replacen("widen = \"own-profiles\"", "widen = \"tighten-only\"", 1)
}

/// Each client may keep environments.
fn envs(s: String) -> String {
    s.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 3\n")
}

/// `from` replaced by `to`, which must be there.
fn swap(s: String, from: &str, to: &str) -> String {
    assert!(s.contains(from), "{from}");
    let mut out = s.replace(from, to);
    if to.is_empty() {
        if let Some(name) = from.strip_prefix("[profiles.").and_then(|n| n.split(']').next()) {
            out = out.replace(&format!(", \"{name}\""), "").replace(&format!("\"{name}\", "), "");
        }
    }
    out
}

fn hosts(from: usize, to: usize) -> String {
    (from..to).map(|i| format!("\"h{i}.example\"")).collect::<Vec<_>>().join(", ")
}

async fn create(h: &H, client: &str, body: Value) -> Resp {
    h.call(client, "POST", "/v1/sandboxes", Some(body)).await
}

async fn set(h: &H, client: &str, name: &str, body: Value) -> Resp {
    h.call(client, "PUT", &sb(name, "/profile"), Some(body)).await
}

async fn object(h: &H, client: &str, name: &str) -> Value {
    let r = h.call(client, "GET", &sb(name, ""), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    r.json()
}

/// A kept sandbox of `client`'s on `profiles`, stopped.
async fn kept_on(h: &H, client: &str, profiles: Value) -> String {
    let name = h.create(client, json!({"profiles": profiles, "persistent": true})).await;
    h.stop(client, &name).await;
    name
}

fn stored(h: &H, name: &str) -> String {
    h.sql(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'"))
}

fn net(h: &H, name: &str) -> (Option<i64>, i64) {
    h.db()
        .query_row(&format!("SELECT net_since, net_warned FROM sandboxes WHERE name = '{name}'"), [], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
}

/// The network opened `secs` ago.
fn opened_ago(h: &H, name: &str, secs: i64) {
    h.sql_exec(&format!("UPDATE sandboxes SET net_since = net_since - {secs} WHERE name = '{name}'"), []);
}

/// The audit's rows of a kind, their details, oldest first.
fn audited(h: &H, kind: &str) -> Vec<Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = ?1 ORDER BY id").unwrap();
    st.query_map([kind], |r| r.get::<_, String>(0)).unwrap().map(|d| serde_json::from_str(&d.unwrap()).unwrap()).collect()
}

/// A sandbox's notices, as `type/action`, and the notices themselves.
async fn notices_of(h: &H, client: &str, name: &str) -> (Vec<String>, Vec<Value>) {
    let ns: Vec<Value> = h.notices(client).await.into_iter().filter(|n| n["sandbox"] == name).collect();
    let kinds = ns
        .iter()
        .map(|n| format!("{}/{}", n["type"].as_str().unwrap_or(""), n["reason"].as_str().or(n["action"].as_str()).unwrap_or("")))
        .collect();
    (kinds, ns)
}

async fn metrics_of(r: &hostsided::Running) -> String {
    let io = tokio::net::TcpStream::connect(r.metrics_addr.unwrap()).await.unwrap();
    let resp = send(io, &Req::new("GET", "/metrics")).await.unwrap();
    String::from_utf8(resp.body.to_vec()).unwrap()
}

fn tainted_open(metrics: &str, client: &str) -> Option<i64> {
    let key = format!("hostside_tainted_open{{client=\"{client}\"}} ");
    metrics.lines().find_map(|l| l.strip_prefix(key.as_str())).map(|v| v.trim().parse().unwrap())
}

async fn upload(h: &H, client: &str, name: &str) -> Resp {
    let tree = targz(&[("notes.txt", &b"notes\n"[..])]);
    h.send(client, &Req::new("PUT", &sb(name, "/files")).gzip(tree)).await
}

fn last_names(h: &H) -> Value {
    h.reqs_to("PUT", "/names").last().unwrap().json()
}

// ------------------------------------------------------------------ naming a list

/// One profile, as `profile` or as a list of one; several, their union on the runner, sorted,
/// the record by the key rule.
#[tokio::test]
async fn a_create_names_one_profile_or_several() {
    let h = start_with(roomy).await;
    for body in [json!({"profile": "github"}), json!({"profiles": ["github"]})] {
        let r = create(&h, "chatbot-a", body.clone()).await;
        assert_eq!(r.status, 201, "{body}: {}", text(&r));
        let o = r.json();
        assert_eq!((o["profile"].clone(), o["profiles"].clone()), (json!("github"), json!(["github"])), "{body}");
        let name = o["name"].as_str().unwrap();
        assert_eq!(stored(&h, name), "github", "a list of one is stored as its name");
        assert_eq!(h.on_runner(name).1, ["github.com"]);
    }
    let r = create(&h, "chatbot-a", json!({"profiles": ["github", "deps-rust"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    let name = o["name"].as_str().unwrap().to_string();
    assert_eq!(o["profiles"], json!(["deps-rust", "github"]), "sorted");
    assert!(o.get("profile").is_none(), "a list of two has no one name: {o}");
    assert_eq!(stored(&h, &name), r#"["deps-rust","github"]"#);
    let (_, names, any) = h.on_runner(&name);
    assert_eq!((names, any), (vec!["github.com".to_string(), "index.crates.io".into(), "static.crates.io".into()], false), "the union, sorted");
    assert!(net(&h, &name).0.is_some(), "off deny-all: the clock runs");
    assert_eq!(object(&h, "chatbot-a", &name).await["profiles"], json!(["deps-rust", "github"]));
    let listed = h.call("chatbot-a", "GET", "/v1/sandboxes", None).await.json();
    let mine = listed["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == name.as_str()).unwrap().clone();
    assert_eq!((mine["profiles"].clone(), mine.get("profile").is_none()), (json!(["deps-rust", "github"]), true));
    let audit = audited(&h, "create");
    assert_eq!(audit.last().unwrap()["profiles"], json!(["deps-rust", "github"]));
    assert!(audit.last().unwrap().get("profile").is_none());
    assert_eq!(audit[0]["profile"], "github");
}

/// Checks 1 to 5 on a create, each refused with its code; the first that applies wins.
#[tokio::test]
async fn a_create_refuses_a_list_by_its_checks_in_order() {
    let nine: String = (1..=9).map(|i| format!("[profiles.p{i}]\nallow = [\"p{i}.example\"]\n")).collect();
    let h = start_with(|s| {
        bot_a_has(
            roomy(s),
            &format!(
                "[profiles.shut]\nmode = \"deny-all\"\n[profiles.allow-all]\nallow = [\"example.com\"]\n{nine}\
                 [profiles.a60]\nallow = [{}]\n[profiles.b60]\nallow = [{}]\n[profiles.c60]\nallow = [{}]\n[profiles.big]\nallow = [{}]",
                hosts(0, 60),
                hosts(60, 120),
                hosts(40, 100),
                hosts(0, 150),
            ),
            &["shut", "allow-all", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "a60", "b60", "c60", "big"],
        )
    })
    .await;
    let refused = |r: &Resp| (r.status, r.code(), msg(r));
    let bad = |m: &str| (400, "broker_bad_request".to_string(), m.to_string());
    // A name twice, never merged.
    let r = create(&h, "chatbot-a", json!({"profiles": ["github", "github"]})).await;
    assert_eq!(refused(&r), bad("profiles names \"github\" twice"));
    // An unknown name: the first in the order given.
    let r = create(&h, "chatbot-a", json!({"profiles": ["github", "nope", "also-nope"]})).await;
    assert_eq!(
        refused(&r),
        (400, "broker_unknown_profile".into(), "no profile \"nope\" for this client (has: deny-all, a60, allow-all, b60, big, c60, deps-npm, deps-py, deps-rust, github, p1, p2, p3, p4, p5, p6, p7, p8, p9, shut)".into())
    );
    // Each that stands alone, with company.
    for (client, list, first) in [
        ("chatbot-a", json!(["deny-all", "github"]), "deny-all"),
        ("chatbot-a", json!(["github", "deny-all"]), "deny-all"),
        ("assistant", json!(["open", "deps-npm"]), "open"),
        ("chatbot-a", json!(["allow-all", "github"]), "allow-all"),
        ("chatbot-a", json!(["github", "shut"]), "shut"),
    ] {
        let r = create(&h, client, json!({"profiles": list})).await;
        assert_eq!(refused(&r), bad(&format!("{first} stands alone: it cannot be in a list with another profile")), "{list}");
    }
    // Alone, each is as before.
    for one in ["deny-all", "shut", "allow-all"] {
        assert_eq!(create(&h, "chatbot-a", json!({"profiles": [one]})).await.status, 201, "{one}");
    }
    assert_eq!(create(&h, "assistant", json!({"profiles": ["open"]})).await.status, 201);
    // One to eight.
    let p = |n: usize| (1..=n).map(|i| format!("p{i}")).collect::<Vec<_>>();
    let r = create(&h, "chatbot-a", json!({"profiles": p(9)})).await;
    assert_eq!(refused(&r), bad("profiles names one to eight profiles"));
    let r = create(&h, "chatbot-a", json!({"profiles": p(8)})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(h.on_runner(r.json()["name"].as_str().unwrap()).1.len(), 8);
    let r = create(&h, "chatbot-a", json!({"profiles": []})).await;
    assert_eq!(refused(&r), bad("profiles names one to eight profiles"));
    // The union: 120 names refused; 100 (overlapping) allowed; 150 in one profile alone allowed.
    let r = create(&h, "chatbot-a", json!({"profiles": ["a60", "b60"]})).await;
    assert_eq!(refused(&r), bad("these profiles allow 120 names together, over 100"));
    let r = create(&h, "chatbot-a", json!({"profiles": ["a60", "c60"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(h.on_runner(r.json()["name"].as_str().unwrap()).1.len(), 100);
    let r = create(&h, "chatbot-a", json!({"profiles": ["big"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    // Where two apply, the first.
    let r = create(&h, "chatbot-a", json!({"profile": 5, "profiles": ["x", "x"]})).await;
    assert_eq!(refused(&r), bad("give profile or profiles, not both"));
    let r = create(&h, "chatbot-a", json!({"profiles": ["nope", "deny-all", "github"]})).await;
    assert_eq!(r.code(), "broker_unknown_profile");
    let r = create(&h, "chatbot-a", json!({"profiles": ["deny-all", "a60", "b60"]})).await;
    assert_eq!(refused(&r), bad("deny-all stands alone: it cannot be in a list with another profile"));
    let r = create(&h, "chatbot-a", json!({"profiles": "github"})).await;
    assert_eq!(refused(&r), bad("profiles must be an array of profile names"));
    let r = create(&h, "chatbot-a", json!({"profiles": ["github", "github"], "persistent": "yes"})).await;
    assert_eq!(msg(&r), "profiles names \"github\" twice", "the profiles before persistent");
    let r = create(&h, "chatbot-a", json!({"profiles": ["github"], "nope": 1})).await;
    assert_eq!(r.code(), "broker_refused", "an unknown field first");
}

/// G1: a profile change's checks, in their order: not running before the body; the body's
/// shape before the turn; the names after it.
#[tokio::test]
async fn a_profile_change_checks_in_order() {
    let h = start_with(roomy).await;
    let stopped = kept_on(&h, "chatbot-a", json!(["github"])).await;
    let r = set(&h, "chatbot-a", &stopped, json!({"profiles": []})).await;
    assert_eq!(rc(&r), (409, "broker_not_running".into()), "{}", text(&r));
    let live = h.create("chatbot-a", json!({"profile": "github"})).await;
    let r = set(&h, "chatbot-a", &live, json!({"profiles": []})).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{}", text(&r));
    let r = set(&h, "chatbot-a", &live, json!({"profiles": ["github", "nope"]})).await;
    assert_eq!(rc(&r), (400, "broker_unknown_profile".into()), "{}", text(&r));
    let r = set(&h, "chatbot-a", &live, json!({"profile": "github", "profiles": ["github"]})).await;
    assert_eq!(msg(&r), "give profile or profiles, not both");
    // Both keys, one of them malformed: the both-keys message, not the malformed key's own.
    for body in [json!({"profile": 5, "profiles": ["github"]}), json!({"profile": "github", "profiles": "github"})] {
        let r = set(&h, "chatbot-a", &live, body.clone()).await;
        assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{body}: {}", text(&r));
        assert_eq!(msg(&r), "give profile or profiles, not both", "{body}");
    }
    let one_key = "body must be {\"profile\": \"<name>\"} or {\"profiles\": [\"<name>\", ...]}";
    for body in [json!({}), json!({"mode": "deny-all"}), json!({"profiles": ["github"], "x": 1})] {
        let r = set(&h, "chatbot-a", &live, body.clone()).await;
        assert_eq!((r.status, msg(&r)), (400, one_key.to_string()), "{body}");
    }
    let r = set(&h, "chatbot-a", &live, json!({"profiles": ["deny-all", "github"]})).await;
    assert!(msg(&r).ends_with("stands alone: it cannot be in a list with another profile"), "{}", text(&r));
    assert_eq!(stored(&h, &live), "github", "nothing refused changed the row");
    let r = set(&h, "chatbot-a", &live, json!({"profiles": ["github", "deps-rust"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(r.json()["profiles"], json!(["deps-rust", "github"]));
    assert_eq!(last_names(&h), json!({"names": ["github.com", "index.crates.io", "static.crates.io"], "any_name": false}));
    assert_eq!(stored(&h, &live), r#"["deps-rust","github"]"#);
}

// ------------------------------------------------------------------ the switch rule

/// `tighten-only`: a list's union within the current one, whatever its names.
#[tokio::test]
async fn the_switch_rule_under_tighten_only() {
    let h = start_with(|s| {
        roomy(s)
            .replacen(
                "[clients.assistant]\n",
                "[profiles.wild]\nallow = [\"*.example.org\"]\n[profiles.one]\nallow = [\"a.example.org\"]\n[clients.assistant]\n",
                1,
            )
            .replace(
                "profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]",
                "profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\", \"wild\", \"one\"]",
            )
    })
    .await;
    // Each from a fresh sandbox, stopped (so deleted) after, to stay inside the runner's room.
    let go = |from: Value, to: Value| {
        let h = &h;
        async move {
            let name = h.create("assistant", json!({"profiles": from})).await;
            let r = set(h, "assistant", &name, json!({"profiles": to})).await;
            let after = stored(h, &name);
            h.stop("assistant", &name).await;
            (r, after)
        }
    };
    for (from, to) in [
        (json!(["deps-e2e", "docs"]), json!(["deps-npm"])),
        (json!(["deps-e2e", "docs"]), json!(["docs"])),
        (json!(["docs"]), json!(["deps-npm", "docs"])),
        (json!(["deps-e2e", "docs"]), json!(["deny-all"])),
        (json!(["deps-npm"]), json!(["deny-all"])),
    ] {
        let (r, _) = go(from.clone(), to.clone()).await;
        assert_eq!(r.status, 200, "{from} -> {to}: {}", text(&r));
    }
    let (r, after) = go(json!(["deps-npm"]), json!(["deps-npm", "docs"])).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()));
    assert_eq!(msg(&r), "this client may not move from profile deps-npm to deps-npm+docs");
    assert_eq!(after, "deps-npm");
    let (r, _) = go(json!(["deps-e2e", "docs"]), json!(["open"])).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()));
    // Names compared as written: `*.example.org` covers itself alone.
    let (r, _) = go(json!(["deps-npm", "wild"]), json!(["wild"])).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    for (from, to) in [(json!(["wild"]), json!(["one"])), (json!(["deps-npm", "wild"]), json!(["deps-npm", "one"])), (json!(["one"]), json!(["wild"]))] {
        let (r, _) = go(from.clone(), to.clone()).await;
        assert_eq!(rc(&r), (403, "broker_widen".into()), "{from} -> {to}: {}", text(&r));
    }
}

/// `own-profiles`: any list of its own, never one that allows every host; a revoked sandbox
/// only tightens.
#[tokio::test]
async fn the_switch_rule_under_own_profiles_and_revoked() {
    let h = start_with(|s| bot_a_has(roomy(s), "[profiles.allow-all]\nmode = \"deny-all\"", &["allow-all", "open"])).await;
    let name = h.create("chatbot-a", json!({"profiles": ["github"]})).await;
    for to in [json!(["deps-rust", "github"]), json!(["github"]), json!(["deps-npm", "deps-py"])] {
        let r = set(&h, "chatbot-a", &name, json!({"profiles": to})).await;
        assert_eq!(r.status, 200, "{to}: {}", text(&r));
    }
    let r = set(&h, "chatbot-a", &name, json!({"profiles": ["open"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "a mode allow-all profile never");
    let r = set(&h, "chatbot-a", &name, json!({"profile": "allow-all"})).await;
    assert_eq!(r.status, 200, "named allow-all, configured deny-all: {}", text(&r));
    // Revoked: tighten-only, whatever the client's rule.
    let revoked = h.create("chatbot-a", json!({"profile": "github"})).await;
    h.sql_exec(&format!("UPDATE sandboxes SET revoked = 1 WHERE name = '{revoked}'"), []);
    let r = set(&h, "chatbot-a", &revoked, json!({"profiles": ["deps-rust", "github"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    assert_eq!(set(&h, "chatbot-a", &revoked, json!({"profiles": ["github"]})).await.status, 200);
}

/// A copy (`source.from`) and a create from an environment are judged against the stored
/// list's union; `source.git`'s host against the new list's.
#[tokio::test]
async fn copies_and_git_sources_against_lists() {
    let h = start_with(|s| envs(bot_a_tight(roomy(s)))).await;
    let src = kept_on(&h, "chatbot-a", json!(["deps-rust", "github"])).await;
    let r = create(&h, "chatbot-a", json!({"source": {"from": src}, "profiles": ["github"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    h.stop("chatbot-a", r.json()["name"].as_str().unwrap()).await;
    let r = create(&h, "chatbot-a", json!({"source": {"from": src}, "profiles": ["deps-npm", "github"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    assert_eq!(msg(&r), "this client may not move from profile deps-rust+github to deps-npm+github");
    // Under own-profiles (chatbot-b) a copy may name any list of its own.
    let other = kept_on(&h, "chatbot-b", json!(["github"])).await;
    let r = create(&h, "chatbot-b", json!({"source": {"from": other}, "profiles": ["deps-npm", "deps-rust"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    // The same against an environment's record of that list.
    let r = h.call("chatbot-a", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": src}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let from_env = |more: Value| {
        let mut b = json!({"source": {"environment": "e"}});
        for (k, v) in more.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    let r = create(&h, "chatbot-a", from_env(json!({"profiles": ["deps-rust", "github"]}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = create(&h, "chatbot-a", from_env(json!({"profiles": ["deps-npm", "github"]}))).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    // source.git: the host in the union.
    let git = |list: Value| json!({"profiles": list, "source": {"git": {"url": "https://github.com/o/r"}}});
    let r = create(&h, "chatbot-a", git(json!(["deps-rust", "github"]))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let r = create(&h, "chatbot-a", git(json!(["deps-npm", "deps-rust"]))).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(msg(&r).ends_with("profile deps-npm+deps-rust doesn't allow github.com"), "{}", text(&r));
    let r = create(&h, "chatbot-a", git(json!(["deps-rust"]))).await;
    assert!(msg(&r).ends_with("profile deps-rust doesn't allow github.com"), "{}", text(&r));
}

// ------------------------------------------------------------------ a list's limit

/// A list is held to the smallest of its members' limits; one member alone to its own; a move
/// keeps the clock and warns again under the new limit. A notice for a sandbox on one profile
/// carries its name and the list; on two, the list alone.
#[tokio::test]
async fn a_lists_limit_is_its_smallest() {
    let h = start_with(|s| swap(roomy(s), GITHUB, "[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 600")).await;
    let two = h.create("chatbot-a", json!({"profiles": ["github", "deps-rust"]})).await;
    let one = h.create("chatbot-a", json!({"profiles": ["deps-rust"]})).await;
    let gh = h.create("chatbot-b", json!({"profile": "github"})).await;
    h.sweep(4 * MIN).await;
    assert!(h.notices("chatbot-a").await.is_empty());
    h.sweep(5 * MIN + SLACK).await;
    let (kinds, ns) = notices_of(&h, "chatbot-a", &two).await;
    assert_eq!(kinds, ["warning/cut_network"]);
    assert_eq!(ns[0]["profiles"], json!(["deps-rust", "github"]));
    assert!(ns[0].get("profile").is_none(), "two: the list alone: {}", ns[0]);
    assert_eq!(ns[0]["in_min"], 5);
    let (_, ns) = notices_of(&h, "chatbot-b", &gh).await;
    assert_eq!((ns[0]["profile"].clone(), ns[0]["profiles"].clone()), (json!("github"), json!(["github"])), "one: both");
    assert!(notices_of(&h, "chatbot-a", &one).await.0.is_empty(), "deps-rust alone: the sweep's 15 minutes");
    h.sweep(10 * MIN + SLACK).await;
    let (kinds, ns) = notices_of(&h, "chatbot-a", &two).await;
    assert_eq!(kinds, ["warning/cut_network", "done/cut_network"]);
    assert_eq!((ns[1]["profile"].clone(), ns[1]["profiles"].clone()), (json!("deny-all"), json!(["deny-all"])));
    assert_eq!(h.on_runner(&two).1, Vec::<String>::new());
    assert_eq!(object(&h, "chatbot-a", &two).await["profiles"], json!(["deny-all"]));
    assert_eq!(notices_of(&h, "chatbot-a", &one).await.0, ["warning/cut_network"]);
    h.sweep(15 * MIN + SLACK).await;
    assert_eq!(notices_of(&h, "chatbot-a", &one).await.0, ["warning/cut_network", "done/cut_network"]);
}

#[tokio::test]
async fn a_move_off_a_list_keeps_the_clock_and_warns_again() {
    let h = start_with(|s| swap(roomy(s), GITHUB, "[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 600")).await;
    let name = h.create("chatbot-a", json!({"profiles": ["github", "deps-rust"]})).await;
    opened_ago(&h, &name, 400);
    h.sweep(0).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network"]);
    let (since, warned) = net(&h, &name);
    assert_eq!(warned, 600, "warned under the list's limit, github's 600");
    assert_eq!(set(&h, "chatbot-a", &name, json!({"profiles": ["deps-rust"]})).await.status, 200);
    assert_eq!(net(&h, &name), (since, 600), "the same clock; the warning kept under the limit it was given under");
    h.sweep(0).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0.len(), 1, "400s of 900");
    h.sweep(3 * MIN + SLACK).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network", "warning/cut_network"]);
}

/// H2, with SPEC's numbers (`network_open_secs = 900`, `p` at 120, `q` at 1800; the warning a
/// minute ahead): a list that falls back keeps the smallest of its members' limits; only removing
/// the member that set it lengthens it.
#[tokio::test]
async fn a_fallen_back_lists_limit_is_still_its_smallest() {
    const WARN: i64 = 60;
    const SLACK: i64 = 10;
    let p = "[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 120";
    let q = "[profiles.deps-rust]\nallow = [\"index.crates.io\", \"static.crates.io\"]\nopen_secs = 1800";
    let base = move |s: String| swap(swap(swap(roomy(s), "network_warn_secs = 300", "network_warn_secs = 60"), GITHUB, p), DEPS_RUST, q);
    // (the config after, the limit it is cut at)
    #[allow(clippy::type_complexity)]
    let cases: [(&str, Box<dyn Fn(String) -> String>, i64); 4] = [
        ("as it was", Box::new(|t| t), 120),
        ("q removed", Box::new(move |t| swap(t, q, "")), 120),
        ("q now deny-all", Box::new(move |t| swap(t, q, "[profiles.deps-rust]\nmode = \"deny-all\"")), 120),
        ("p removed", Box::new(move |t| swap(t, p, "")), 900),
    ];
    for (what, tweak, limit) in cases {
        let h = start_with(base).await;
        let name = h.create("chatbot-a", json!({"profiles": ["github", "deps-rust"]})).await;
        let again = restart(&h, tweak).await;
        sweep_on(&again, limit - WARN - SLACK).await;
        assert!(notices_of(&h, "chatbot-a", &name).await.0.is_empty(), "{what}");
        sweep_on(&again, limit - WARN + SLACK).await;
        assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network"], "{what}");
        sweep_on(&again, limit - SLACK).await;
        assert_eq!(notices_of(&h, "chatbot-a", &name).await.0.len(), 1, "{what}");
        sweep_on(&again, limit + SLACK).await;
        assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network", "done/cut_network"], "{what}");
    }
    // A move from it to q (own-profiles) keeps the clock, and warns again under q's.
    let h = start_with(base).await;
    let name = h.create("chatbot-a", json!({"profiles": ["github", "deps-rust"]})).await;
    opened_ago(&h, &name, 100);
    h.sweep(0).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network"]);
    let since = net(&h, &name).0;
    assert_eq!(set(&h, "chatbot-a", &name, json!({"profiles": ["deps-rust"]})).await.status, 200);
    assert_eq!(net(&h, &name), (since, 120), "the same clock; the warning kept under p's 120 s");
    h.sweep(0).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0.len(), 1, "100s of 1800");
    h.sweep(1800 - WARN - 100 + SLACK).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network", "warning/cut_network"]);
}

// ------------------------------------------------------------------ a stored list, read now

/// A resume of a list with a member since removed boots on `deny-all`: the runner's start, the
/// object, the row and the audit.
#[tokio::test]
async fn a_resume_with_a_member_removed_boots_on_deny_all() {
    let h = start_with(roomy).await;
    let name = kept_on(&h, "chatbot-a", json!(["deps-rust", "github"])).await;
    let _again = restart(&h, |t| swap(t, DEPS_RUST, "")).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let start = h.reqs_to("POST", "/start").last().unwrap().json();
    assert_eq!((start["names"].clone(), start["any_name"].clone()), (json!([]), json!(false)));
    let o = r.json();
    assert_eq!((o["profile"].clone(), o["profiles"].clone()), (json!("deny-all"), json!(["deny-all"])));
    assert_eq!(stored(&h, &name), "deny-all");
    assert_eq!(net(&h, &name).0, None);
    let audit = audited(&h, "resume");
    assert_eq!((audit[0]["profile"].clone(), audit[0]["profiles"].clone()), (json!("deny-all"), json!(["deny-all"])));
}

/// G3: a running sandbox's resume, its list fallen back: the proxy swapped to `deny-all`, the
/// row and its clock with it, the session kept.
#[tokio::test]
async fn a_running_resume_whose_list_fell_back_swaps_to_deny_all() {
    let h = start_with(roomy).await;
    let name = h.create("chatbot-a", json!({"profiles": ["deps-rust", "github"], "persistent": true})).await;
    let sid = h.sid(&name);
    let _again = restart(&h, |t| swap(t, DEPS_RUST, "")).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(last_names(&h), json!({"names": [], "any_name": false}));
    assert!(h.reqs_to("POST", "/start").is_empty(), "nothing booted");
    assert_eq!(stored(&h, &name), "deny-all");
    assert_eq!(net(&h, &name), (None, 0));
    assert_eq!(h.sid(&name), sid);
    assert_eq!((r.json()["profile"].clone(), r.json()["profiles"].clone()), (json!("deny-all"), json!(["deny-all"])));
    let audit = audited(&h, "resume");
    assert_eq!(
        (audit[0]["was"].clone(), audit[0]["profile"].clone(), audit[0]["profiles"].clone()),
        (json!("running"), json!("deny-all"), json!(["deny-all"]))
    );
}

/// A running sandbox's resume on a list that still passes: its union to the proxy again,
/// nothing booted, its clock and warning kept.
#[tokio::test]
async fn a_running_resume_on_a_list_keeps_its_union_and_clock() {
    let h = start_with(roomy).await;
    let name = h.create("chatbot-a", json!({"profiles": ["github", "deps-rust"], "persistent": true})).await;
    let sid = h.sid(&name);
    opened_ago(&h, &name, 700);
    h.sweep(0).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network"]);
    let clock = net(&h, &name);
    assert_eq!(clock.1, 900, "warned under the list's limit, the sweep's 900");
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(last_names(&h), json!({"names": ["github.com", "index.crates.io", "static.crates.io"], "any_name": false}));
    assert!(h.reqs_to("POST", "/start").is_empty(), "nothing booted");
    assert_eq!(net(&h, &name), clock, "the clock and its warning kept");
    assert_eq!(h.sid(&name), sid);
    assert_eq!(stored(&h, &name), r#"["deps-rust","github"]"#);
    let o = r.json();
    assert_eq!((o["profiles"].clone(), o.get("profile").is_none()), (json!(["deps-rust", "github"]), true));
    let audit = audited(&h, "resume");
    assert_eq!((audit[0]["was"].clone(), audit[0]["profiles"].clone(), audit[0].get("profile").is_none()), (json!("running"), json!(["deps-rust", "github"]), true));
}

/// G2: a list saved while valid, one member now `mode = "allow-all"`: never read as allow-all,
/// read as `deny-all` everywhere it is judged.
#[tokio::test]
async fn a_list_whose_member_is_now_allow_all_is_deny_all() {
    let h = start_with(|s| envs(roomy(s))).await;
    let list = json!(["deps-e2e", "docs"]);
    let to_resume = kept_on(&h, "assistant", list.clone()).await;
    let to_copy = kept_on(&h, "assistant", list.clone()).await;
    let to_save = kept_on(&h, "assistant", list.clone()).await;
    let running = h.create("assistant", json!({"profiles": list})).await;
    let _again = restart(&h, |t| swap(t, DOCS, "[profiles.docs]\nmode = \"allow-all\"")).await;
    // The resume boots on deny-all.
    let r = h.call("assistant", "POST", &sb(&to_resume, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let start = h.reqs_to("POST", "/start").last().unwrap().json();
    assert_eq!((start["names"].clone(), start["any_name"].clone()), (json!([]), json!(false)));
    assert_eq!(r.json()["profiles"], json!(["deny-all"]));
    // An upload is not refused as allow-all.
    let r = upload(&h, "assistant", &running).await;
    assert_eq!(r.status, 204, "{}", text(&r));
    // tighten-only: from deny-all, only deny-all.
    let r = set(&h, "assistant", &running, json!({"profiles": ["deps-npm"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    assert_eq!(msg(&r), "this client may not move from profile deps-e2e+docs to deps-npm", "the list as stored");
    let r = set(&h, "assistant", &running, json!({"profiles": ["deny-all"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    // A copy is judged against deny-all.
    let r = create(&h, "assistant", json!({"source": {"from": to_copy}, "profiles": ["deps-npm"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    let r = create(&h, "assistant", json!({"source": {"from": to_copy}})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    // An environment's defaults are judged against deny-all.
    let r = h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": to_save}, "sandbox": {"profile": "deps-npm"}}))).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
}

/// G2: a member now `mode = "deny-all"`, or the union grown past 100: the resume boots on
/// `deny-all`; a running sandbox on it is off deny-all for the taint's gauge (its proxy keeps
/// what it was given) and is cut at its list's limit.
#[tokio::test]
async fn a_list_now_invalid_is_deny_all_but_still_counted_and_cut() {
    let p = "[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 600";
    let grown = format!("[profiles.deps-rust]\nallow = [{}]", hosts(0, 100));
    for (what, after) in [("deps-rust now deny-all", "[profiles.deps-rust]\nmode = \"deny-all\"".to_string()), ("the union now 101", grown)] {
        let h = start_with(|s| swap(roomy(s), GITHUB, p)).await;
        let stopped = kept_on(&h, "chatbot-a", json!(["deps-rust", "github"])).await;
        let running = h.create("chatbot-a", json!({"profiles": ["deps-rust", "github"]})).await;
        assert_eq!(upload(&h, "chatbot-a", &running).await.status, 204);
        let again = restart(&h, |t| swap(t, DEPS_RUST, &after)).await;
        sweep_on(&again, 0).await;
        assert_eq!(tainted_open(&metrics_of(&again).await, "chatbot-a"), Some(1), "{what}");
        sweep_on(&again, 5 * MIN + SLACK).await;
        let (kinds, ns) = notices_of(&h, "chatbot-a", &running).await;
        assert_eq!(kinds, ["warning/cut_network"], "{what}");
        assert_eq!(ns[0]["profiles"], json!(["deps-rust", "github"]), "{what}: the list as stored");
        sweep_on(&again, 10 * MIN + SLACK).await;
        assert_eq!(notices_of(&h, "chatbot-a", &running).await.0, ["warning/cut_network", "done/cut_network"], "{what}");
        assert_eq!(stored(&h, &running), "deny-all");
        sweep_on(&again, 10 * MIN + SLACK).await;
        assert_eq!(tainted_open(&metrics_of(&again).await, "chatbot-a"), Some(0), "{what}: on deny-all now");
        let r = h.call("chatbot-a", "POST", &sb(&stopped, "/resume"), None).await;
        assert_eq!(r.status, 200, "{what}: {}", text(&r));
        assert_eq!(h.reqs_to("POST", "/start").last().unwrap().json()["names"], json!([]), "{what}");
        assert_eq!(stored(&h, &stopped), "deny-all", "{what}");
    }
}

/// A listed profile removed from the config, at a change and at a copy, under `tighten-only`:
/// the stored list is `deny-all`, so only `deny-all` (or nothing named) passes.
#[tokio::test]
async fn a_removed_member_at_a_change_and_a_copy() {
    let h = start_with(|s| bot_a_tight(roomy(s))).await;
    let live = h.create("chatbot-a", json!({"profiles": ["deps-rust", "github"]})).await;
    let src = kept_on(&h, "chatbot-a", json!(["deps-rust", "github"])).await;
    let _again = restart(&h, |t| swap(t, DEPS_RUST, "")).await;
    let r = set(&h, "chatbot-a", &live, json!({"profiles": ["github"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    assert_eq!(msg(&r), "this client may not move from profile deps-rust+github to github");
    let r = set(&h, "chatbot-a", &live, json!({"profile": "deny-all"})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let rows = audited(&h, "profile");
    assert_eq!(rows[0], json!({"refused": "broker_widen"}), "a refusal is audited as one");
    assert_eq!(rows[1], json!({"from_profiles": ["deps-rust", "github"], "to": "deny-all", "to_profiles": ["deny-all"]}), "the list as stored");
    let r = create(&h, "chatbot-a", json!({"source": {"from": src}, "profiles": ["github"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    let r = create(&h, "chatbot-a", json!({"source": {"from": src}})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
}

/// A resume of a list that still passes boots on its union, and keeps the list.
#[tokio::test]
async fn a_resume_boots_on_the_union() {
    let h = start_with(roomy).await;
    let name = kept_on(&h, "chatbot-a", json!(["github", "deps-rust"])).await;
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let start = h.reqs_to("POST", "/start").last().unwrap().json();
    assert_eq!((start["names"].clone(), start["any_name"].clone()), (json!(["github.com", "index.crates.io", "static.crates.io"]), json!(false)));
    assert_eq!(r.json()["profiles"], json!(["deps-rust", "github"]));
    assert_eq!(stored(&h, &name), r#"["deps-rust","github"]"#);
    assert!(net(&h, &name).0.is_some());
    let audit = audited(&h, "resume");
    assert_eq!((audit[0]["profiles"].clone(), audit[0].get("profile").is_none()), (json!(["deps-rust", "github"]), true));
}

/// A kept sandbox's reminder names its list by the key rule.
#[tokio::test]
async fn a_reminder_names_the_list() {
    let h = start_with(roomy).await;
    let two = kept_on(&h, "chatbot-a", json!(["deps-rust", "github"])).await;
    let one = kept_on(&h, "chatbot-a", json!(["github"])).await;
    h.sweep(23 * 3600 + SLACK).await;
    let (kinds, ns) = notices_of(&h, "chatbot-a", &two).await;
    assert_eq!(kinds, ["reminder/"]);
    assert_eq!((ns[0]["profiles"].clone(), ns[0].get("profile").is_none()), (json!(["deps-rust", "github"]), true), "{}", ns[0]);
    let (_, ns) = notices_of(&h, "chatbot-a", &one).await;
    assert_eq!((ns[0]["profile"].clone(), ns[0]["profiles"].clone()), (json!("github"), json!(["github"])));
}

/// A create from an environment whose recorded list has since fallen back (a member removed,
/// or now `mode = "allow-all"`): judged against `deny-all` under `tighten-only`.
#[tokio::test]
async fn a_create_from_an_environment_whose_list_fell_back() {
    for (what, after) in [("removed", ""), ("now allow-all", "[profiles.deps-rust]\nmode = \"allow-all\"")] {
        let h = start_with(|s| envs(bot_a_tight(roomy(s)))).await;
        let src = kept_on(&h, "chatbot-a", json!(["deps-rust", "github"])).await;
        let r = h.call("chatbot-a", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": src}}))).await;
        assert_eq!(r.status, 201, "{what}: {}", text(&r));
        let _again = restart(&h, |t| swap(t, DEPS_RUST, after)).await;
        let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}, "profiles": ["github"]})).await;
        assert_eq!(rc(&r), (403, "broker_widen".into()), "{what}: {}", text(&r));
        assert_eq!(msg(&r), "this client may not move from profile deps-rust+github to github", "{what}");
        let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}})).await;
        assert_eq!(r.status, 201, "{what}: {}", text(&r));
        assert_eq!(r.json()["profiles"], json!(["deny-all"]), "{what}");
    }
}

/// A move between two open lists with the same limit keeps the clock and its warning (none
/// given again); a move to `deny-all`, or to a profile of that mode, clears both.
#[tokio::test]
async fn a_move_with_the_same_limit_keeps_the_warning_and_a_close_clears_the_clock() {
    let h = start_with(|s| {
        bot_a_has(swap(roomy(s), GITHUB, "[profiles.github]\nallow = [\"github.com\"]\nopen_secs = 600"), "[profiles.shut]\nmode = \"deny-all\"", &["shut"])
    })
    .await;
    let warned = |name: String| {
        let h = &h;
        async move {
            opened_ago(h, &name, 400);
            h.sweep(0).await;
            assert_eq!(notices_of(h, "chatbot-a", &name).await.0, ["warning/cut_network"]);
            assert_eq!(net(h, &name).1, 600, "warned under the list's limit, github's 600");
            name
        }
    };
    let name = warned(h.create("chatbot-a", json!({"profiles": ["deps-rust", "github"]})).await).await;
    let clock = net(&h, &name);
    assert_eq!(set(&h, "chatbot-a", &name, json!({"profiles": ["deps-npm", "github"]})).await.status, 200);
    assert_eq!(net(&h, &name), clock, "the same limit: the clock and the warning kept");
    h.sweep(SLACK).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network"], "no second warning");
    h.sweep(200 + SLACK).await;
    assert_eq!(notices_of(&h, "chatbot-a", &name).await.0, ["warning/cut_network", "done/cut_network"]);
    for close in [json!({"profile": "deny-all"}), json!({"profiles": ["shut"]})] {
        let name = warned(h.create("chatbot-a", json!({"profiles": ["deps-rust", "github"]})).await).await;
        assert_eq!(set(&h, "chatbot-a", &name, close.clone()).await.status, 200, "{close}");
        assert_eq!(net(&h, &name), (None, 0), "{close}: the clock cleared");
        assert_eq!(h.on_runner(&name).1, Vec::<String>::new(), "{close}");
    }
}

// ------------------------------------------------------------------ records

/// A change from one to two and back: the audit by the key rule, and `hostsided audit`'s line.
#[tokio::test]
async fn the_audit_of_a_change_follows_the_key_rule() {
    let h = start_with(roomy).await;
    let name = h.create("chatbot-a", json!({"profile": "github"})).await;
    assert_eq!(set(&h, "chatbot-a", &name, json!({"profiles": ["github", "deps-rust"]})).await.status, 200);
    assert_eq!(set(&h, "chatbot-a", &name, json!({"profile": "github"})).await.status, 200);
    let rows = audited(&h, "profile");
    assert_eq!(rows[0], json!({"from": "github", "from_profiles": ["github"], "to_profiles": ["deps-rust", "github"]}));
    assert_eq!(rows[1], json!({"from_profiles": ["deps-rust", "github"], "to": "github", "to_profiles": ["github"]}));
    let args: Vec<String> = ["--config", h.config.to_str().unwrap(), "--kind", "profile"].iter().map(|s| s.to_string()).collect();
    let out = admin::audit(&args, hostsided::now_ms()).unwrap();
    assert!(out.contains("github -> deps-rust+github") && out.contains("deps-rust+github -> github"), "{out}");
    // `hostsided ps`: the stored list, joined.
    assert_eq!(set(&h, "chatbot-a", &name, json!({"profiles": ["deps-py", "github"]})).await.status, 200);
    let ps = admin::ps(&args[..2], hostsided::now_ms()).await.unwrap();
    assert!(ps.lines().any(|l| l.contains(&name) && l.contains(" deps-py+github ")), "{ps}");
    h.create("chatbot-a", json!({"profiles": ["github", "deps-rust"]})).await;
    let kind = |k: &str| admin::audit(&[args[0].clone(), args[1].clone(), "--kind".into(), k.into()], hostsided::now_ms()).unwrap();
    let creates = kind("create");
    assert!(creates.contains("profile github,") && creates.contains("profile deps-rust+github,"), "{creates}");
    // Two to two: the lists alone.
    assert_eq!(set(&h, "chatbot-a", &name, json!({"profiles": ["deps-npm", "deps-py"]})).await.status, 200);
    assert_eq!(audited(&h, "profile")[3], json!({"from_profiles": ["deps-py", "github"], "to_profiles": ["deps-npm", "deps-py"]}));
    assert!(kind("profile").contains("deps-py+github -> deps-npm+deps-py"));
    // A resume of a list of two.
    let kept = kept_on(&h, "chatbot-a", json!(["deps-rust", "github"])).await;
    assert_eq!(h.call("chatbot-a", "POST", &sb(&kept, "/resume"), None).await.status, 200);
    assert!(kind("resume").contains("was stopped, profile deps-rust+github"), "{}", kind("resume"));
    // Rows written before lists: the one name.
    let before = [
        ("create", r#"{"profile": "deps-py", "persistent": true, "vcpus": 1, "mem_mb": 512, "disk_mb": 2048, "timeout_ms": 300000}"#),
        ("profile", r#"{"from": "deps-py", "to": "deny-all"}"#),
        ("resume", r#"{"was": "stopped", "profile": "deny-all"}"#),
    ];
    for (k, details) in before {
        h.sql_exec(
            "INSERT INTO audit (at, agent, sandbox, kind, details) VALUES (?1, 'chatbot-a', 'sw-chatbot-a-old', ?2, ?3)",
            rusqlite::params![hostsided::now_ms(), k, details],
        );
    }
    let old = admin::audit(&[args[0].clone(), args[1].clone(), "--sandbox".into(), "sw-chatbot-a-old".into()], hostsided::now_ms()).unwrap();
    assert!(
        old.contains("profile deps-py, persistent,") && old.contains("deps-py -> deny-all") && old.contains("was stopped, profile deny-all"),
        "{old}"
    );
}

/// The control socket: the fleet's list, a revoke of a sandbox on two (running and stopped),
/// its audit, answer and notice, and the `control ls` table.
#[tokio::test]
async fn the_control_socket_on_a_list() {
    let h = start_ctl_with(roomy).await;
    let live = h.create("chatbot-a", json!({"profiles": ["github", "deps-rust"]})).await;
    let stopped = kept_on(&h, "chatbot-a", json!(["deps-npm", "github"])).await;
    let fleet = h.ctl("GET", "/control/v1/sandboxes", None).await.json();
    let row = fleet["sandboxes"].as_array().unwrap().iter().find(|s| s["name"] == live.as_str()).unwrap().clone();
    assert_eq!((row["profiles"].clone(), row.get("profile").is_none()), (json!(["deps-rust", "github"]), true), "{row}");
    let sock = h.csock().display().to_string();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_hostsided")).args(["control", "ls", "--socket", &sock]).output().await.unwrap();
    let table = String::from_utf8_lossy(&out.stdout);
    assert!(table.lines().any(|l| l.contains(&live) && l.contains(" deps-rust+github ")), "{table}");
    for name in [&live, &stopped] {
        let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), Some(json!({}))).await;
        assert_eq!(r.status, 200, "{}", text(&r));
        let v = r.json();
        assert_eq!((v["profile"].clone(), v["profiles"].clone()), (json!("deny-all"), json!(["deny-all"])), "{v}");
    }
    let rows = audited(&h, "profile");
    assert_eq!(rows[0], json!({"from_profiles": ["deps-rust", "github"], "to": "deny-all", "to_profiles": ["deny-all"], "by": "control"}));
    assert_eq!(rows[1], json!({"from_profiles": ["deps-npm", "github"], "to": "deny-all", "to_profiles": ["deny-all"], "by": "control"}));
    let (kinds, ns) = notices_of(&h, "chatbot-a", &live).await;
    assert_eq!(kinds, ["done/cut_network"]);
    assert_eq!((ns[0]["profile"].clone(), ns[0]["profiles"].clone(), ns[0]["by"].clone()), (json!("deny-all"), json!(["deny-all"]), json!("control")));
}

/// An environment's defaults name a list: kept sorted; both keys refused at check 1; an unknown
/// name before the other defaults' refusals; a memory over the cap before a wider list; and a
/// create that names `profile` over defaults that name `profiles` takes its one.
#[tokio::test]
async fn an_environments_defaults_name_a_list() {
    let h = start_with(|s| envs(roomy(s))).await;
    // A PUT that is made takes its source's disk: each from a source of its own.
    let first = kept_on(&h, "chatbot-a", json!(["github"])).await;
    let src = kept_on(&h, "chatbot-a", json!(["github"])).await;
    let put_from = |env: &str, src: &str, defaults: Value| {
        let (h, env, src) = (&h, env.to_string(), src.to_string());
        async move { h.call("chatbot-a", "PUT", &format!("/v1/environments/{env}"), Some(json!({"source": {"sandbox": src}, "sandbox": defaults}))).await }
    };
    let put = |env: &str, defaults: Value| put_from(env, &src, defaults);
    let r = put_from("e", &first, json!({"profiles": ["github", "deps-rust"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let got = h.call("chatbot-a", "GET", "/v1/environments/e", None).await.json();
    assert_eq!(got["sandbox"], json!({"profiles": ["deps-rust", "github"]}), "{got}");
    for both in [json!({"profile": "github", "profiles": ["github"]}), json!({"profile": 5, "profiles": ["github"]}), json!({"profile": "github", "profiles": 5})] {
        let r = put("f", both.clone()).await;
        assert_eq!((r.status, msg(&r)), (400, "give sandbox.profile or sandbox.profiles, not both".into()), "{both}: check 1 before 2");
    }
    let r = put("f", json!({"profiles": ["github", "nope"], "snapshot_expiry_ms": 1000})).await;
    assert_eq!(rc(&r), (400, "broker_unknown_profile".into()), "before the expiry's refusal: {}", text(&r));
    let r = put("f", json!({"profiles": ["github", "nope"], "persistent": "yes"})).await;
    assert_eq!(r.code(), "broker_bad_request", "a malformed default at check 1, before the names");
    // A create naming one profile over the list: the one, not refused.
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}, "profile": "github"})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!((r.json()["profile"].clone(), r.json()["profiles"].clone()), (json!("github"), json!(["github"])));
    let r = create(&h, "chatbot-a", json!({"source": {"environment": "e"}})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["profiles"], json!(["deps-rust", "github"]), "the defaults' list");
    // Under tighten-only: the memory over the cap first, then the wider list.
    let tight = restart(&h, bot_a_tight).await;
    let r = put("g", json!({"profiles": ["deps-npm", "github"], "mem_mib": 4096})).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    let r = put("g", json!({"profiles": ["deps-npm", "github"]})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    drop(tight);
}

/// An unknown profile's refusal lists the client's profiles, as `GET /v1/status` does, for a
/// create and for a profile change; a client with one profile; and never another client's names.
#[tokio::test]
async fn an_unknown_profile_names_what_the_client_has() {
    let h = start_with(|s| roomy(s).replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]", "profiles = [\"github\"]", 1)).await;
    let has = |st: &Resp| st.json()["profiles"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect::<Vec<_>>().join(", ");
    // One profile: deny-all and it.
    let st = h.call("chatbot-a", "GET", "/v1/status", None).await;
    assert_eq!(has(&st), "deny-all, github");
    let r = create(&h, "chatbot-a", json!({"profile": "nosuch"})).await;
    assert_eq!(
        (r.status, r.code(), msg(&r)),
        (400, "broker_unknown_profile".into(), "no profile \"nosuch\" for this client (has: deny-all, github)".into())
    );
    let live = h.create("chatbot-a", json!({"profile": "github"})).await;
    let r = set(&h, "chatbot-a", &live, json!({"profile": "nosuch"})).await;
    assert_eq!(
        (r.status, r.code(), msg(&r)),
        (400, "broker_unknown_profile".into(), "no profile \"nosuch\" for this client (has: deny-all, github)".into())
    );
    // Another client's profile is unknown here, and the other client's names are not listed.
    let st = h.call("assistant", "GET", "/v1/status", None).await;
    assert!(has(&st).contains("docs"));
    let r = create(&h, "chatbot-a", json!({"profile": "docs"})).await;
    let m = msg(&r);
    assert_eq!(m, "no profile \"docs\" for this client (has: deny-all, github)");
    for other in ["deps-e2e", "open", "deps-npm"] {
        assert!(!m.contains(other), "{m}");
    }
    // And the same list, in the status's own order, for the client with several.
    let r = create(&h, "assistant", json!({"profile": "nosuch"})).await;
    assert_eq!(msg(&r), format!("no profile \"nosuch\" for this client (has: {})", has(&st)));
}

/// HS-270: a profile change the runner took and whose row write fails: the guest is stopped (fail
/// closed), so it never runs on with a network its row does not say, and the client is told.
#[tokio::test]
async fn a_profile_change_whose_row_is_not_written_stops_the_guest() {
    for (persistent, after) in [(true, "stopped"), (false, "deleted")] {
        let h = start_with(roomy).await;
        let name = h.create("chatbot-a", json!({"profiles": ["deny-all"], "persistent": persistent})).await;
        let id = h.vm_id(&name);
        h.sql_exec("CREATE TRIGGER fail_profile BEFORE UPDATE OF profile ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
        let r = set(&h, "chatbot-a", &name, json!({"profiles": ["deps-rust"]})).await;
        assert_eq!((r.status, r.code()), (500, "broker_internal".to_string()), "{}", text(&r));
        assert_eq!(h.reqs_to("PUT", "/names").len(), 1, "the runner took the names");
        assert_eq!(h.status_of(&name), after, "persistent {persistent}");
        assert_eq!(h.fake.lock().unwrap().vms.get(&id).map(|vm| vm.state.to_string()), persistent.then(|| "stopped".to_string()));
        assert_eq!(stored(&h, &name), "deny-all", "the row is as it was");
        let (kinds, ns) = notices_of(&h, "chatbot-a", &name).await;
        assert_eq!(kinds, ["stopped/sweep"], "{ns:?}");
        assert_eq!(ns[0]["persistent"], json!(persistent));
    }
}
