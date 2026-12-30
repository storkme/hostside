//! Named network grants (proposal 0019; SPEC.md, *Network grants*): `PUT` and `DELETE
//! …/network/grants/{name}`, a create's `network`, their ends, and every place that reads the
//! network through the union of them all.
//!
//! In this config `chatbot-a` is trusted with neither `profiles` nor `widen` written: it may give
//! named grants and name its own hosts. `chatbot-b` is not trusted and on `own-profiles`; `widen`
//! puts that rule on `chatbot-a` too.

mod common;
use common::*;
use serde_json::{json, Value};

const X: &str = "x.example.com";
const Z: &str = "z.example.com";

fn trusted(s: String) -> String {
    let s = s
        .replace("idle_secs = 600", "idle_secs = 99999")
        .replace("max_running = 2\n", "max_running = 40\n")
        .replace("max_persistent = 3\n", "max_persistent = 20\n")
        .replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 5\n");
    let s = s.replacen("widen = \"own-profiles\"\n", "trusted = true\n", 1);
    s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)
}

fn widen(s: String) -> String {
    trusted(s).replacen("trusted = true\n", "trusted = true\nwiden = \"own-profiles\"\n", 1)
}

fn path(name: &str, grant: &str) -> String {
    format!("/v1/sandboxes/{name}/network/grants/{grant}")
}

async fn give(h: &H, name: &str, grant: &str, body: Value) -> Resp {
    h.call("chatbot-a", "PUT", &path(name, grant), Some(body)).await
}

async fn withdraw(h: &H, name: &str, grant: &str) -> Resp {
    h.call("chatbot-a", "DELETE", &path(name, grant), None).await
}

fn ok(r: &Resp) -> Value {
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()
}

fn refused(r: &Resp) -> (u16, String) {
    (r.status, r.code())
}

fn names(h: &H, name: &str) -> Vec<String> {
    h.on_runner(name).1
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn stored(h: &H, name: &str) -> Option<String> {
    h.sql(&format!("SELECT net_grants FROM sandboxes WHERE name = '{name}'"))
}

fn audit(h: &H, name: &str) -> Vec<Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = 'network_grant' AND sandbox = ?1 ORDER BY id").unwrap();
    let rows = st.query_map([name], |r| r.get::<_, String>(0)).unwrap();
    rows.map(|d| serde_json::from_str(&d.unwrap()).unwrap()).collect()
}

async fn told(h: &H, name: &str) -> Vec<Value> {
    h.notices("chatbot-a").await.into_iter().filter(|n| n["sandbox"] == name).collect()
}

fn kinds(ns: &[Value]) -> Vec<String> {
    ns.iter().map(|n| format!("{}/{}", n["type"].as_str().unwrap(), n["action"].as_str().or(n["reason"].as_str()).unwrap_or(""))).collect()
}

/// Until the stored grants no longer name `grant` (the timer's end).
async fn ended(h: &H, name: &str, grant: &str) {
    let key = format!("\"{grant}\"");
    h.until("a grant's end", |h| !stored(h, name).is_some_and(|t| t.contains(&key))).await;
}

/// The proposal's example, both ways round: `lookup` (x, a short end) beside `reports` (x and z,
/// until withdrawn). When `lookup` ends nothing closes and nothing is said; with `reports`
/// withdrawn first, z closes at once and x when `lookup` ends.
#[tokio::test]
async fn the_two_grants_of_the_proposal_both_ways_round() {
    let h = start_with(trusted).await;
    for reports_first in [false, true] {
        let name = h.create("chatbot-a", json!({})).await;
        let o = ok(&give(&h, &name, "lookup", json!({"allow": [X], "for_ms": 1500})).await);
        assert_eq!(o["allow"], json!([X]), "the whole network");
        assert_eq!(o["network"]["lookup"]["allow"], json!([X]));
        assert!(o["network"]["lookup"]["until"].as_str().unwrap().ends_with('Z'));
        let o = ok(&give(&h, &name, "reports", json!({"allow": [X, Z], "until": "withdrawn"})).await);
        assert_eq!(o["network"]["reports"]["until"], "withdrawn");
        assert_eq!(names(&h, &name), s(&[X, Z]));
        if reports_first {
            let o = ok(&withdraw(&h, &name, "reports").await);
            assert!(o["network"].get("reports").is_none());
            assert_eq!(names(&h, &name), s(&[X]), "z closes at once, x stays");
            ended(&h, &name, "lookup").await;
            h.until("x closes", |h| names(h, &name).is_empty()).await;
            let ns = told(&h, &name).await;
            assert_eq!(kinds(&ns), ["done/end_grant"]);
            assert_eq!((ns[0]["grants"].clone(), ns[0]["hosts"].clone()), (json!(["lookup"]), json!([X])));
        } else {
            ended(&h, &name, "lookup").await;
            assert_eq!(names(&h, &name), s(&[X, Z]), "nothing closes");
            assert!(told(&h, &name).await.is_empty(), "and nothing is said");
            assert_eq!(h.call("chatbot-a", "GET", &format!("/v1/sandboxes/{name}"), None).await.json()["network"], json!({"reports": {"allow": [X, Z], "until": "withdrawn"}}));
        }
        let rows: Vec<(Value, Value)> = audit(&h, &name).iter().map(|d| (d["grant"].clone(), d["action"].clone())).collect();
        let want = if reports_first {
            vec![(json!("lookup"), json!("given")), (json!("reports"), json!("given")), (json!("reports"), json!("withdrawn")), (json!("lookup"), json!("ended"))]
        } else {
            vec![(json!("lookup"), json!("given")), (json!("reports"), json!("given")), (json!("lookup"), json!("ended"))]
        };
        assert_eq!(rows, want);
    }
}

/// Sent again, a grant replaces its namesake: one grant, its hosts and end the new ones. This is
/// also how one is extended. A withdrawal of what is not there is a 404.
#[tokio::test]
async fn resend_replace_extend_and_withdraw() {
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({})).await;
    for _ in 0..2 {
        ok(&give(&h, &name, "a", json!({"allow": [X], "for_ms": 600_000})).await);
    }
    let o = ok(&give(&h, &name, "a", json!({"profile": "github", "allow": [Z], "for_ms": 1_200_000})).await);
    assert_eq!(o["network"].as_object().unwrap().len(), 1, "{o}");
    assert_eq!(o["network"]["a"]["profiles"], json!(["github"]));
    assert_eq!(o["network"]["a"]["allow"], json!([Z]));
    assert_eq!(names(&h, &name), s(&["github.com", Z]), "x went with the old one");
    let rows = audit(&h, &name);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2]["replaced"], true);
    let o = ok(&withdraw(&h, &name, "a").await);
    assert_eq!(o["network"], json!({}));
    assert_eq!(names(&h, &name), Vec::<String>::new());
    assert_eq!(refused(&withdraw(&h, &name, "a").await), (404, "broker_not_found".into()));
    assert_eq!(refused(&withdraw(&h, &name, "default").await), (404, "broker_not_found".into()), "default opens nothing");
    // An extend changes no grant.
    ok(&give(&h, &name, "b", json!({"allow": [X], "for_ms": 600_000})).await);
    let before = stored(&h, &name);
    let r = h.call("chatbot-a", "POST", &format!("/v1/sandboxes/{name}/extend"), Some(json!({"ms": 1000}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(stored(&h, &name), before);
}

/// The body's rules: an end always, a name's shape, which hosts, and the limits.
#[tokio::test]
async fn what_a_grant_may_say() {
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({})).await;
    for (grant, body) in [
        ("a", json!({"allow": [X]})),
        ("a", json!({"allow": [X], "for_ms": 1, "until": "withdrawn"})),
        ("a", json!({"allow": [X], "for_ms": 0})),
        ("a", json!({"allow": [X], "until": "2001-01-01T00:00:00Z"})),
        ("a", json!({"allow": [X], "until": "later"})),
        ("a", json!({"until": "withdrawn"})),
        ("a", json!({"profile": "open", "until": "withdrawn"})),
        ("a", json!({"profile": "deny-all", "allow": [X], "until": "withdrawn"})),
        ("a", json!({"profile": "nope", "until": "withdrawn"})),
        ("a", json!({"allow": [X], "until": "withdrawn", "extra": 1})),
        ("A", json!({"allow": [X], "until": "withdrawn"})),
        ("-a", json!({"allow": [X], "until": "withdrawn"})),
        ("default", json!({"allow": [X], "until": "withdrawn"})),
    ] {
        let r = give(&h, &name, grant, body.clone()).await;
        assert_eq!(r.status, 400, "{grant} {body}: {}", String::from_utf8_lossy(&r.body));
    }
    assert_eq!(stored(&h, &name), None);
    // 32 grants, and no more.
    for i in 0..32 {
        ok(&give(&h, &name, &format!("g{i}"), json!({"allow": [format!("h{i}.example.com")], "until": "withdrawn"})).await);
    }
    assert_eq!(refused(&give(&h, &name, "g32", json!({"allow": [X], "until": "withdrawn"})).await).0, 400);
    ok(&give(&h, &name, "g0", json!({"allow": [X], "until": "withdrawn"})).await);
    // 100 hosts in all, and no more.
    let other = h.create("chatbot-a", json!({})).await;
    let hosts = |from: usize, to: usize| (from..to).map(|i| format!("h{i}.example.com")).collect::<Vec<_>>();
    ok(&give(&h, &other, "a", json!({"allow": hosts(0, 60), "until": "withdrawn"})).await);
    ok(&give(&h, &other, "b", json!({"allow": hosts(20, 100), "until": "withdrawn"})).await);
    let r = give(&h, &other, "c", json!({"allow": ["one.example.com"], "until": "withdrawn"})).await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("101 names"), "{}", String::from_utf8_lossy(&r.body));
}

/// Who may: a trusted client with no `widen` rule, and one on `own-profiles` for its listed
/// profiles, on a sandbox not revoked. A client on `tighten-only`, hosts of its own or a profile
/// it is not given on `own-profiles`, and a revoked sandbox are refused, by the call and by a create.
#[tokio::test]
async fn who_may_give_grants() {
    let h = start_ctl_with(trusted).await;
    // `assistant` is on `tighten-only`, the default.
    let t = h.create("assistant", json!({})).await;
    let r = h.call("assistant", "PUT", &path(&t, "a"), Some(json!({"profile": "deps-npm", "until": "withdrawn"}))).await;
    assert_eq!(refused(&r), (403, "broker_refused".into()));
    let r = h.call("assistant", "DELETE", &path(&t, "a"), None).await;
    assert_eq!(refused(&r), (403, "broker_refused".into()));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"network": {"a": {"profile": "deps-npm", "until": "withdrawn"}}}))).await;
    assert_eq!(refused(&r), (403, "broker_refused".into()));
    // `chatbot-b` is not trusted, and on `own-profiles`.
    let b = h.create("chatbot-b", json!({"network": {"c": {"profile": "deps-npm", "for_ms": 600_000}}})).await;
    let r = h.call("chatbot-b", "PUT", &path(&b, "a"), Some(json!({"profile": "github", "until": "withdrawn"}))).await;
    assert_eq!(ok(&r)["network"]["a"]["until"], "withdrawn");
    assert_eq!(names(&h, &b), s(&["github.com", "registry.npmjs.org"]));
    for body in [json!({"allow": [X], "until": "withdrawn"}), json!({"allow": ["github.com"], "until": "withdrawn"})] {
        let r = h.call("chatbot-b", "PUT", &path(&b, "x"), Some(body)).await;
        assert_eq!(refused(&r), (403, "broker_refused".into()), "no hosts of its own");
    }
    for p in ["docs", "open"] {
        let r = h.call("chatbot-b", "PUT", &path(&b, "x"), Some(json!({"profile": p, "until": "withdrawn"}))).await;
        assert_eq!(r.status, 400, "{p}: {}", String::from_utf8_lossy(&r.body));
    }
    assert_eq!(h.call("chatbot-b", "DELETE", &path(&b, "a"), None).await.status, 200);
    assert_eq!(names(&h, &b), s(&["registry.npmjs.org"]));
    assert_eq!(h.call("chatbot-b", "DELETE", &format!("/v1/sandboxes/{b}"), None).await.status, 204);
    // Revoked.
    let name = h.create("chatbot-a", json!({})).await;
    ok(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await);
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!((stored(&h, &name), names(&h, &name)), (None, vec![]), "a revoke removes every grant");
    assert_eq!(refused(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await), (403, "broker_refused".into()));
    drop(h);
    // Trusted, its `widen` written `own-profiles`: its profiles, and no hosts of its own.
    let h = start_with(widen).await;
    let name = h.create("chatbot-a", json!({})).await;
    ok(&give(&h, &name, "a", json!({"profile": "github", "until": "withdrawn"})).await);
    assert_eq!(refused(&give(&h, &name, "b", json!({"allow": [X], "until": "withdrawn"})).await), (403, "broker_refused".into()));
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"network": {"a": {"allow": [X], "until": "withdrawn"}}}))).await;
    assert_eq!(refused(&r), (403, "broker_refused".into()));
}

/// `PUT …/profile` states the whole network: every named grant goes. `default` is shown and
/// can be closed like a grant, and the sweep's cut of it leaves the named ones standing, never
/// more and never nothing.
#[tokio::test]
async fn default_beside_named_grants() {
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({"profile": "github"})).await;
    let o = ok(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await);
    assert_eq!(o["network"]["default"]["profiles"], json!(["github"]));
    assert!(o["network"]["default"]["until"].is_string());
    assert_eq!((o["profiles"].clone(), o["allow"].clone()), (json!(["github"]), json!([X])));
    let r = h.call("chatbot-a", "PUT", &format!("/v1/sandboxes/{name}/profile"), Some(json!({"profile": "deps-npm"}))).await;
    let o = ok(&r);
    assert_eq!(o["network"].as_object().unwrap().keys().collect::<Vec<_>>(), ["default"]);
    assert_eq!((stored(&h, &name), names(&h, &name)), (None, s(&["registry.npmjs.org"])));
    // Closed by the client.
    ok(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await);
    let o = ok(&withdraw(&h, &name, "default").await);
    assert_eq!((o["profiles"].clone(), o["allow"].clone()), (json!(["deny-all"]), json!([X])));
    assert_eq!(names(&h, &name), s(&[X]));

    // The sweep: x stands, github closes and is told of; a named grant covering default's hosts
    // makes the cut say nothing.
    for covered in [false, true] {
        let name = h.create("chatbot-a", json!({"profile": "github"})).await;
        let hosts = if covered { json!(["github.com"]) } else { json!([X]) };
        ok(&give(&h, &name, "a", json!({"allow": hosts, "until": "withdrawn"})).await);
        h.sweep(15 * 60 - 200).await;
        h.sweep(15 * 60 + 5).await;
        let want = if covered { s(&["github.com"]) } else { s(&[X]) };
        assert_eq!(names(&h, &name), want, "covered {covered}");
        assert_eq!(h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")), "deny-all");
        assert!(stored(&h, &name).is_some(), "the named grant stands");
        let ns = told(&h, &name).await;
        if covered {
            assert!(ns.is_empty(), "{ns:?}");
        } else {
            assert_eq!(kinds(&ns), ["warning/cut_network", "done/cut_network"]);
            assert_eq!(ns[0]["hosts"], json!(["github.com"]));
            assert_eq!(ns[1]["hosts"], json!(["github.com"]));
            assert_eq!(ns[1]["allow"], json!([X]));
        }
    }
}

/// A stop keeps the grants; their times run on, and a resume never boots one that has ended.
/// A broker that restarts with an end passed takes it away before it serves a request.
#[tokio::test]
async fn stop_resume_and_restart() {
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    ok(&give(&h, &name, "keep", json!({"allow": [X], "until": "withdrawn"})).await);
    ok(&give(&h, &name, "short", json!({"allow": [Z], "for_ms": 1500})).await);
    assert_eq!(h.stop("chatbot-a", &name).await.status, 200);
    // Written while stopped: the row alone.
    ok(&give(&h, &name, "later", json!({"profile": "github", "until": "withdrawn"})).await);
    ended(&h, &name, "short").await;
    let r = h.call("chatbot-a", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(names(&h, &name), s(&["github.com", X]));
    // An end that passed while no broker ran: ended before a request is served.
    let past = hostsided::now_ms() - 1000;
    h.sql_exec(
        "UPDATE sandboxes SET net_grants = ?1 WHERE name = ?2",
        rusqlite::params![format!("{{\"keep\":{{\"allow\":[\"{X}\"],\"until\":null}},\"gone\":{{\"allow\":[\"{Z}\"],\"until\":{past}}}}}"), name],
    );
    let r2 = restart(&h, |s| s).await;
    assert_eq!(names(&h, &name), s(&[X]));
    assert_eq!(stored(&h, &name).as_deref(), Some(format!("{{\"keep\":{{\"allow\":[\"{X}\"],\"until\":null,\"warned\":false}}}}").as_str()));
    let rows = audit(&h, &name);
    assert_eq!((rows.last().unwrap()["grant"].clone(), rows.last().unwrap()["action"].clone()), (json!("gone"), json!("ended")));
    drop(r2);
}

/// The row's named grants written past the broker, as if a time had passed with the timer not yet
/// at them (it sleeps up to a minute while it knows of no end).
fn set_stored(h: &H, name: &str, v: Value) {
    h.sql_exec("UPDATE sandboxes SET net_grants = ?1 WHERE name = ?2", rusqlite::params![v.to_string(), name]);
}

/// A resume ends what is over itself: a boot never has it, nor does a running resume, one that
/// names its capabilities included.
#[tokio::test]
async fn a_resume_does_not_wait_for_the_timer() {
    let h = start_with(trusted).await;
    for (running, body) in [(false, json!({})), (true, json!({})), (true, json!({"grants": []}))] {
        let name = h.create("chatbot-a", json!({"persistent": true})).await;
        ok(&give(&h, &name, "keep", json!({"allow": [X], "until": "withdrawn"})).await);
        ok(&give(&h, &name, "over", json!({"allow": [Z], "until": "withdrawn"})).await);
        if !running {
            assert_eq!(h.stop("chatbot-a", &name).await.status, 200);
        }
        set_stored(&h, &name, json!({"keep": {"allow": [X], "until": null}, "over": {"allow": [Z], "until": hostsided::now_ms() - 1}}));
        ok(&h.call("chatbot-a", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(body.clone())).await);
        assert_eq!(names(&h, &name), s(&[X]), "running {running} {body}");
        assert_eq!(audit(&h, &name).last().unwrap()["action"], "ended", "running {running} {body}: by the resume");
    }
}

/// A resume whose answer was lost leaves a guest running under a `stopped` row: a change of its
/// network, or a grant's end, stops that guest first.
#[tokio::test]
async fn a_lost_boot_is_stopped_before_its_row_is_changed() {
    let h = start_with(trusted).await;
    for by_time in [false, true] {
        let name = h.create("chatbot-a", json!({"persistent": true})).await;
        ok(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await);
        assert_eq!(h.stop("chatbot-a", &name).await.status, 200);
        if by_time {
            ok(&give(&h, &name, "a", json!({"allow": [X], "for_ms": 1500})).await);
        }
        h.fake.lock().unwrap().fail_start_after_boot = true;
        assert_eq!(h.call("chatbot-a", "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await.status, 502);
        assert_eq!((h.status_of(&name).as_str(), names(&h, &name)), ("stopped", s(&[X])));
        assert_eq!(h.on_runner(&name).0, "running");
        if by_time {
            ended(&h, &name, "a").await;
        } else {
            ok(&withdraw(&h, &name, "a").await);
        }
        assert_eq!(stored(&h, &name), None);
        assert_eq!(h.on_runner(&name).0, "stopped", "by time {by_time}");
    }
}

/// The sweep's cut is made at the proxy and its row is not written: the guest is stopped, or the
/// next change of a named grant would open `default` again from the row.
#[tokio::test]
async fn a_cut_whose_row_is_not_written_stops_a_guest_with_named_grants() {
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    ok(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await);
    h.sql_exec("CREATE TRIGGER fail_write BEFORE UPDATE OF net_since ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    h.sweep(15 * 60 + 5).await;
    h.sql_exec("DROP TRIGGER fail_write", []);
    assert_eq!(h.on_runner(&name).0, "stopped");
}

/// A warning names what really closes: not `default`'s hosts, which end by themselves, and not a
/// host another grant covers. One under an allow-all `default` that ends sooner is given.
#[tokio::test]
async fn a_warning_beside_a_default_that_ends_first() {
    for (profile, covered) in [("github", true), ("github", false), ("open", false)] {
        let h = start_with(|s| trusted(s).replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)).await;
        // `assistant` may name `open`, `chatbot-a` hosts of its own.
        let (client, grant, closes) = match profile {
            "open" => ("assistant", json!({"profile": "deps-npm"}), "registry.npmjs.org"),
            _ => ("chatbot-a", json!({"allow": [X]}), X),
        };
        let name = h.create(client, json!({"profile": profile})).await;
        for (g, end) in [("a", json!(1_000_000)), ("b", Value::Null)] {
            let mut body = grant.clone();
            match end {
                Value::Null if !covered => continue,
                Value::Null => body["until"] = json!("withdrawn"),
                ms => body["for_ms"] = ms,
            }
            ok(&h.call(client, "PUT", &path(&name, g), Some(body)).await);
        }
        h.sweep(750).await;
        let hosts: Vec<Value> = h.notices(client).await.iter().filter(|n| n["action"] == "end_grant").map(|n| n["hosts"].clone()).collect();
        assert_eq!(hosts, if covered { vec![] } else { vec![json!([closes])] }, "{profile} {covered}");
    }
}

/// A create's long `network` leaves its audit row for a marker, and the rest of the row stands.
#[tokio::test]
async fn a_long_network_does_not_wipe_the_creates_row() {
    let h = start_with(trusted).await;
    let hosts: Vec<String> = (0..99).map(|i| format!("h{i}.{}.{}.example.com", "a".repeat(60), "b".repeat(50))).collect();
    let g = json!({"allow": hosts, "until": "withdrawn"});
    let name = h.create("chatbot-a", json!({"network": {"a": g, "b": g, "c": g}})).await;
    let d: String = h.sql(&format!("SELECT details FROM audit WHERE kind = 'create' AND sandbox = '{name}'"));
    let d: Value = serde_json::from_str(&d).unwrap();
    assert_eq!((d["network_truncated"].clone(), d["profiles"].clone()), (json!(true), json!(["deny-all"])), "{d}");
}

/// A grant the config no longer allows is over when the broker starts on that config, though its
/// end is a withdrawal: the running guest's proxy, which still has its hosts, is told.
#[tokio::test]
async fn a_grant_the_config_no_longer_allows_closes_on_a_running_guest() {
    // The last is of a profile the client may still name: its trust alone is what it lost.
    for body in [
        json!({"allow": [X], "until": "withdrawn"}),
        json!({"allow": [X], "for_ms": 600_000}),
        json!({"profile": "github", "until": "withdrawn"}),
    ] {
        let h = start_with(trusted).await;
        let name = h.create("chatbot-a", json!({"persistent": true})).await;
        ok(&give(&h, &name, "a", body.clone()).await);
        assert_eq!(names(&h, &name).len(), 1);
        let r = restart(&h, |t| t.replacen("trusted = true\n", "widen = \"tighten-only\"\nprofiles = [\"github\"]\n", 1)).await;
        assert_eq!((stored(&h, &name), names(&h, &name)), (None, vec![]), "{body}");
        assert_eq!(h.status_of(&name), "running");
        drop(r);
    }
    // On `own-profiles` now: the profile's grant stands, the one of its own hosts is over.
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    ok(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await);
    ok(&give(&h, &name, "b", json!({"profile": "github", "until": "withdrawn"})).await);
    let r = restart(&h, |t| t.replacen("trusted = true\n", "trusted = true\nwiden = \"own-profiles\"\n", 1)).await;
    assert_eq!(names(&h, &name), s(&["github.com"]));
    drop(r);
}

/// A host taken out of a profile closes on a running guest when the broker starts on that config,
/// though the grant that names the profile stands.
#[tokio::test]
async fn a_host_taken_out_of_a_profile_closes_at_the_brokers_start() {
    let h = start_with(|s| trusted(s).replacen("[profiles.docs]\nallow = [", "[profiles.docs]\nallow = [\"gone.example.com\", ", 1)).await;
    let b = h.create("chatbot-a", json!({"network": {"a": {"profile": "docs", "until": "withdrawn"}}})).await;
    assert_eq!(names(&h, &b), s(&["docs.rs", "gone.example.com", "registry.npmjs.org"]));
    let r = restart(&h, |t| t.replacen("\"gone.example.com\", ", "", 1)).await;
    assert_eq!(names(&h, &b), s(&["docs.rs", "registry.npmjs.org"]));
    assert!(stored(&h, &b).is_some() && h.status_of(&b) == "running");
    drop(r);
}

/// A copy has only the grants its own create states; an environment keeps `default` alone.
#[tokio::test]
async fn copies_and_environments() {
    let h = start_with(trusted).await;
    let src = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    ok(&give(&h, &src, "a", json!({"allow": [X], "until": "withdrawn"})).await);
    assert_eq!(h.stop("chatbot-a", &src).await.status, 200);
    let copy = h.create("chatbot-a", json!({"source": {"from": src}, "profile": "github"})).await;
    assert_eq!(stored(&h, &copy), None);
    assert_eq!(names(&h, &copy), s(&["github.com"]));
    let copy = h.create("chatbot-a", json!({"source": {"from": src}, "profile": "github", "network": {"b": {"allow": [Z], "until": "withdrawn"}}})).await;
    assert_eq!(names(&h, &copy), s(&["github.com", Z]));
    let o = h.call("chatbot-a", "GET", &format!("/v1/sandboxes/{copy}"), None).await.json();
    assert_eq!(o["network"]["b"], json!({"allow": [Z], "until": "withdrawn"}));
    // A create's grants are judged as the call's.
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"network": {"b": {"allow": [Z]}}}))).await;
    assert_eq!(r.status, 400);
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"network": {"b": {"profile": "open", "until": "withdrawn"}}}))).await;
    assert_eq!(r.status, 400);
    // The environment.
    let build = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    ok(&give(&h, &build, "a", json!({"allow": [X], "until": "withdrawn"})).await);
    assert_eq!(h.stop("chatbot-a", &build).await.status, 200);
    let r = h.call("chatbot-a", "PUT", "/v1/environments/env1", Some(json!({"source": {"sandbox": build}}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.sql::<String>("SELECT profile FROM environments WHERE name = 'env1'"), "github", "default alone");
    assert_eq!(h.sql::<Option<String>>("SELECT names FROM environments WHERE name = 'env1'"), None);
    let made = h.create("chatbot-a", json!({"source": {"environment": "env1"}, "profile": "github"})).await;
    assert_eq!((stored(&h, &made), names(&h, &made)), (None, s(&["github.com"])));
}

/// Uploads: a sandbox whose `default` is allow-all takes none, named grants or not, and no named
/// grant is allow-all, so none can race an upload. Here `assistant` is trusted, its profiles
/// written: it gives grants of profiles, and names no hosts.
#[tokio::test]
async fn uploads_and_allow_all() {
    let h = start_with(|s| trusted(s).replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\nuploads_taint = true\n", 1)).await;
    let call = |name: &str, grant: &str, body: Value| {
        let (h, p) = (&h, path(name, grant));
        async move { h.call("assistant", "PUT", &p, Some(body)).await }
    };
    let open = h.create("assistant", json!({"profile": "open"})).await;
    ok(&call(&open, "a", json!({"profile": "deps-npm", "until": "withdrawn"})).await);
    let tar = targz(&[("f", b"x")]);
    let r = h.send("assistant", &Req::new("PUT", &format!("/v1/sandboxes/{open}/files")).gzip(tar.clone())).await;
    assert_eq!(refused(&r), (403, "broker_refused".into()));
    let name = h.create("assistant", json!({})).await;
    assert_eq!(call(&name, "a", json!({"profile": "open", "until": "withdrawn"})).await.status, 400);
    assert_eq!(refused(&call(&name, "a", json!({"allow": [X], "until": "withdrawn"})).await), (403, "broker_refused".into()), "no hosts of its own");
    ok(&call(&name, "a", json!({"profile": "deps-npm", "until": "withdrawn"})).await);
    let r = h.send("assistant", &Req::new("PUT", &format!("/v1/sandboxes/{name}/files")).gzip(tar)).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    // Off deny-all by its named grant alone: the taint's gauge counts it.
    h.sweep(0).await;
    let m = h.metrics().await;
    assert!(m.contains("hostside_tainted_open{client=\"assistant\"} 1"), "{m}");
}

/// Every change of a running network fails closed: a 5xx from the runner, or a row not written
/// for a change that opens hosts, stops the guest; a 4xx leaves it as it was. An end the runner
/// will not make stops it too.
#[tokio::test]
async fn the_runner_failing_at_each_change() {
    let h = start_with(trusted).await;
    let fail = |h: &H, status: u16| h.fake.lock().unwrap().fail_on = Some(("/names".into(), status, json!({"error": {"code": "internal", "message": "x"}})));
    // A grant given, a grant withdrawn, `default` closed, a profile change.
    for step in ["give", "withdraw", "default", "profile"] {
        for status in [500, 400] {
            let name = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
            ok(&give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await);
            fail(&h, status);
            let r = match step {
                "give" => give(&h, &name, "b", json!({"allow": [Z], "until": "withdrawn"})).await,
                "withdraw" => withdraw(&h, &name, "a").await,
                "default" => withdraw(&h, &name, "default").await,
                _ => h.call("chatbot-a", "PUT", &format!("/v1/sandboxes/{name}/profile"), Some(json!({"profile": "deps-npm"}))).await,
            };
            assert!(r.status >= 400, "{step} {status}");
            let want = if status == 500 { "stopped" } else { "running" };
            h.until("the stop", |h| h.status_of(&name) == want).await;
            assert_eq!(h.status_of(&name), want, "{step} {status}");
            if status == 400 {
                let (t, p) = (stored(&h, &name).unwrap(), h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")));
                assert!(t.contains("\"a\"") && !t.contains("\"b\"") && p == "github", "{step}: nothing written: {t} {p}");
            }
        }
    }
    // A row not written stops the guest.
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    h.sql_exec("CREATE TRIGGER fail_write BEFORE UPDATE OF net_grants ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let r = give(&h, &name, "a", json!({"allow": [X], "until": "withdrawn"})).await;
    h.sql_exec("DROP TRIGGER fail_write", []);
    assert_eq!(r.status, 500);
    assert_eq!(h.status_of(&name), "stopped");
    // An end the runner refuses, even with a 4xx: stopped.
    let name = h.create("chatbot-a", json!({"persistent": true})).await;
    ok(&give(&h, &name, "a", json!({"allow": [X], "for_ms": 1000})).await);
    fail(&h, 400);
    h.until("the stop", |h| h.status_of(&name) == "stopped").await;
    ended(&h, &name, "a").await;
}

/// An end or a withdrawal the proxy took and the row did not: the guest is stopped, as the next
/// swap would open the host again from the row.
#[tokio::test]
async fn a_close_whose_row_is_not_written_stops_the_guest() {
    let h = start_with(trusted).await;
    for by_time in [false, true] {
        let name = h.create("chatbot-a", json!({"persistent": true})).await;
        ok(&give(&h, &name, "b", json!({"allow": [Z], "until": "withdrawn"})).await);
        let end = if by_time { json!({"allow": [X], "for_ms": 1000}) } else { json!({"allow": [X], "until": "withdrawn"}) };
        ok(&give(&h, &name, "a", end).await);
        h.sql_exec("CREATE TRIGGER fail_write BEFORE UPDATE OF net_grants ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
        if !by_time {
            assert_eq!(withdraw(&h, &name, "a").await.status, 500);
        }
        h.until("the stop", |h| h.status_of(&name) == "stopped").await;
        h.sql_exec("DROP TRIGGER fail_write", []);
    }
}

/// A create's own short grant ends on time, not at the timer's next look, and is in its audit row.
#[tokio::test]
async fn a_creates_grant_ends_on_time() {
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({"network": {"a": {"allow": [X], "for_ms": 1000}}})).await;
    assert_eq!(names(&h, &name), s(&[X]));
    let d: String = h.sql(&format!("SELECT details FROM audit WHERE kind = 'create' AND sandbox = '{name}'"));
    assert!(d.contains("\"network\":{\"a\":"), "{d}");
    let began = std::time::Instant::now();
    h.until("x closes", |h| names(h, &name).is_empty()).await;
    assert!(began.elapsed().as_secs() < 15, "{:?}", began.elapsed());
}

/// The 100 hosts are counted beside an allow-all `default` too: closing it must not leave more.
#[tokio::test]
async fn hosts_are_counted_beside_allow_all() {
    let many = |p: &str| format!("[profiles.{p}]\nallow = [{}]\n", (0..60).map(|i| format!("\"{p}{i}.example.com\"")).collect::<Vec<_>>().join(", "));
    let h = start_with(move |s| {
        trusted(s)
            .replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1)
            .replacen("\"docs\", \"open\"]", "\"docs\", \"open\", \"m\", \"n\"]", 1)
            .replacen("[profiles.open]\n", &format!("{}{}[profiles.open]\n", many("m"), many("n")), 1)
    })
    .await;
    let name = h.create("assistant", json!({"profile": "open"})).await;
    let r = h.call("assistant", "PUT", &path(&name, "a"), Some(json!({"profile": "m", "until": "withdrawn"}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let r = h.call("assistant", "PUT", &path(&name, "b"), Some(json!({"profile": "n", "until": "withdrawn"}))).await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("120 names"));
}

/// The warning: 5 minutes before a host really closes, naming the hosts. None for a grant whose
/// hosts another covers (until that one goes), and none for one given for less than the warning
/// time.
#[tokio::test]
async fn the_warning_rules() {
    let h = start_with(trusted).await;
    let name = h.create("chatbot-a", json!({})).await;
    ok(&give(&h, &name, "lookup", json!({"allow": [X], "for_ms": 390_000})).await);
    ok(&give(&h, &name, "reports", json!({"allow": [X, Z], "until": "withdrawn"})).await);
    ok(&give(&h, &name, "brief", json!({"allow": ["b.example.com"], "for_ms": 200_000})).await);
    h.sweep(150).await;
    assert!(told(&h, &name).await.is_empty(), "covered, and given for less than the warning time");
    ok(&withdraw(&h, &name, "reports").await);
    h.sweep(160).await;
    let ns = told(&h, &name).await;
    assert_eq!(kinds(&ns), ["warning/end_grant"]);
    assert_eq!((ns[0]["grants"].clone(), ns[0]["hosts"].clone(), ns[0]["in_min"].clone()), (json!(["lookup"]), json!([X]), json!(4)));
    h.sweep(170).await;
    assert_eq!(told(&h, &name).await.len(), 1, "once");
}
