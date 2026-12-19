//! Limits for one sandbox (HS-159, proposal 0014 `R-77`, SPEC.md *Limits for one sandbox*): a
//! create, a grants change and a resume may carry `limits` beside `narrow`.

mod common;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// `git.push` writes `per_minute = 10, concurrent = 3`; `git.fetch` writes no limits. Beside the
/// harness's two clients, `foreman` is trusted, with the same grants.
fn config(s: String) -> String {
    let dir = {
        let line = s.lines().find(|l| l.starts_with("db_path")).unwrap();
        let path = line.split('"').nth(1).unwrap();
        std::path::Path::new(path).parent().unwrap().to_str().unwrap().to_string()
    };
    let uid = unsafe { libc::getuid() };
    let grants = |a: &str| {
        format!(
            "[clients.{a}.grants.\"git.push\"]\n\
             scope = {{ repos = [\"org/*\"], branch_prefix = \"bot/\" }}\n\
             limits = {{ per_minute = 10, concurrent = 3 }}\n\
             [clients.{a}.grants.\"git.fetch\"]\n\
             scope = {{ repos = [\"org/*\"] }}\n\
             [clients.{a}.grant_sets]\n\
             both = [\"git.push\", \"git.fetch\"]\n"
        )
    };
    format!(
        "{s}\n[clients.foreman]\nlisten = {{ path = \"{dir}/foreman/api.sock\", uid = {uid} }}\ntrusted = true\n{}{}{}",
        grants("foreman"),
        grants("assistant"),
        grants("chatbot-a"),
    )
}

fn vm_grants(h: &H, name: &str) -> Value {
    h.fake.lock().unwrap().vms[&h.vm_id(name)].grants.clone().unwrap()
}

fn lim(h: &H, name: &str, cap: &str) -> Value {
    vm_grants(h, name)[cap]["limits"].clone()
}

fn stored(h: &H, name: &str) -> Option<Value> {
    let s: Option<String> = h.sql(&format!("SELECT grant_limits FROM sandboxes WHERE name = '{name}'"));
    s.map(|s| serde_json::from_str(&s).unwrap())
}

async fn put(h: &H, client: &str, name: &str, body: Value) -> Resp {
    h.call(client, "PUT", &sb(name, "/grants"), Some(body)).await
}

async fn resume(h: &H, client: &str, name: &str, body: Value) -> Resp {
    h.call(client, "POST", &sb(name, "/resume"), Some(body)).await
}

fn msg(r: &Resp) -> String {
    let v = r.json();
    v["error"]["message"].as_str().or(v["message"].as_str()).unwrap_or_default().to_string()
}

fn say(r: &Resp) -> String {
    format!("{} {}", r.status, String::from_utf8_lossy(&r.body))
}

fn audit(h: &H, name: &str, kind: &str) -> Value {
    let d: String = h.sql(&format!("SELECT details FROM audit WHERE kind = '{kind}' AND sandbox = '{name}' ORDER BY rowid DESC LIMIT 1"));
    serde_json::from_str(&d).unwrap()
}

#[tokio::test]
async fn a_create_lowers_a_grants_limits_for_that_sandbox_and_no_other() {
    let h = start_with(config).await;
    let a = h
        .create(
            "assistant",
            json!({"grant_set": "both", "limits": {"git.push": {"per_minute": 2}, "git.fetch": {"per_minute": 5, "concurrent": 1}}}),
        )
        .await;
    assert_eq!(lim(&h, &a, "git.push"), json!({"per_minute": 2, "concurrent": 3}), "the client's concurrent stands");
    assert_eq!(lim(&h, &a, "git.fetch"), json!({"per_minute": 5, "concurrent": 1}));
    assert_eq!(stored(&h, &a), Some(json!({"git.push": {"per_minute": 2}, "git.fetch": {"per_minute": 5, "concurrent": 1}})));
    assert_eq!(audit(&h, &a, "create")["limits"]["git.push"], json!({"per_minute": 2}));
    // Another sandbox of the same client has the client's numbers; nothing stored, nothing audited.
    let b = h.create("assistant", json!({"grant_set": "both"})).await;
    assert_eq!(lim(&h, &b, "git.push"), json!({"per_minute": 10, "concurrent": 3}));
    assert_eq!(lim(&h, &b, "git.fetch"), json!({}));
    assert_eq!(stored(&h, &b), None);
    assert!(audit(&h, &b, "create").get("limits").is_none());
    // A limit equal to the client's grant is taken.
    let c = h.create("assistant", json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 10, "concurrent": 3}}})).await;
    assert_eq!(lim(&h, &c, "git.push"), json!({"per_minute": 10, "concurrent": 3}));
    // The sandbox's own object shows no limits, as it shows no narrowed scope.
    let shown = h.call("assistant", "GET", &sb(&a, ""), None).await;
    assert!(!String::from_utf8_lossy(&shown.body).contains("per_minute"), "{}", say(&shown));
}

#[tokio::test]
async fn every_refusal_at_a_create_names_the_key_and_makes_nothing() {
    let h = start_with(config).await;
    let g = "limits.\"git.push\"";
    let cases: Vec<(Value, u16, &str, String)> = vec![
        (json!([1]), 400, "broker_bad_request", "limits must be an object keyed by grant name, each {\"per_minute\": n, \"concurrent\": n}".into()),
        (json!({"git.fetch": {"per_minute": 1}}), 400, "broker_bad_request", "limits.\"git.fetch\": \"git.fetch\" is not among the grants selected".into()),
        (json!({"git.push": 3}), 400, "broker_bad_request", format!("{g} must be an object with per_minute, concurrent or both")),
        (json!({"git.push": {}}), 400, "broker_bad_request", format!("{g} must be an object with per_minute, concurrent or both")),
        (json!({"git.push": {"per_day": 5}}), 400, "broker_bad_request", format!("{g}.per_day: a sandbox's limits are per_minute and concurrent; a day's count is the client's, shared by its sandboxes")),
        (json!({"git.push": {"body_max_bytes": 5}}), 400, "broker_bad_request", format!("{g}.body_max_bytes: a sandbox's limits are per_minute and concurrent")),
        (json!({"git.push": {"response_max_bytes": 5}}), 400, "broker_bad_request", format!("{g}.response_max_bytes: a sandbox's limits are per_minute and concurrent")),
        (json!({"git.push": {"per_minute": 0}}), 400, "broker_bad_request", format!("{g}.per_minute: a whole number from 1, or null")),
        (json!({"git.push": {"per_minute": -1}}), 400, "broker_bad_request", format!("{g}.per_minute: a whole number from 1, or null")),
        (json!({"git.push": {"per_minute": 1.5}}), 400, "broker_bad_request", format!("{g}.per_minute: a whole number from 1, or null")),
        (json!({"git.push": {"per_minute": "2"}}), 400, "broker_bad_request", format!("{g}.per_minute: a whole number from 1, or null")),
        (json!({"git.push": {"concurrent": 0}}), 400, "broker_bad_request", format!("{g}.concurrent: a whole number from 1 to 4294967295, or null")),
        (json!({"git.push": {"concurrent": 4294967296u64}}), 400, "broker_bad_request", format!("{g}.concurrent: a whole number from 1 to 4294967295, or null")),
        (json!({"git.push": {"per_minute": 11}}), 409, "broker_grant_refused", "the grant \"git.push\" was refused: over_ceiling (limits.per_minute 11 is over this client's grant's 10)".into()),
        (json!({"git.push": {"concurrent": 4}}), 409, "broker_grant_refused", "the grant \"git.push\" was refused: over_ceiling (limits.concurrent 4 is over this client's grant's 3)".into()),
    ];
    for (limits, status, code, want) in cases {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"], "limits": limits}))).await;
        assert_eq!((r.status, r.code().as_str()), (status, code), "{limits}: {}", say(&r));
        assert_eq!(msg(&r), want, "{limits}");
    }
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), 0, "the runner was never asked");
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 11}}}))).await;
    assert_eq!(r.json()["error"]["word"], "over_ceiling", "{}", say(&r));
    assert_eq!(r.json()["error"]["grant"], "git.push");
}

#[tokio::test]
async fn a_grants_change_keeps_adds_replaces_and_removes_a_limit_by_null() {
    let h = start_with(config).await;
    let n = h.create("foreman", json!({"grant_set": "both", "limits": {"git.push": {"per_minute": 2, "concurrent": 1}}})).await;
    // No `limits`: the stored ones stand.
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push"]})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push"), json!({"per_minute": 2, "concurrent": 1}));
    assert!(audit(&h, &n, "grants").get("limits").is_none(), "unchanged: not audited");
    // A key omitted keeps its stored value; the one given replaces it.
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 4}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push"), json!({"per_minute": 4, "concurrent": 1}));
    assert_eq!(audit(&h, &n, "grants")["limits"], json!({"git.push": {"per_minute": 4, "concurrent": 1}}));
    // null removes the sandbox's own value: the client's grant decides again.
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push"], "limits": {"git.push": {"concurrent": null}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push"), json!({"per_minute": 4, "concurrent": 3}));
    assert_eq!(stored(&h, &n), Some(json!({"git.push": {"per_minute": 4}})));
    // Both keys null: no entry at all.
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": null}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push"), json!({"per_minute": 10, "concurrent": 3}));
    assert_eq!(stored(&h, &n), None);
    // A grant newly selected starts with none; one dropped takes its limits with it.
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}})).await;
    assert_eq!(r.status, 200);
    let r = put(&h, "chatbot-a", &n, json!({"grants": ["git.push"]})).await;
    assert_eq!(r.status, 404, "another client's sandbox: {}", say(&r));
    let r = put(&h, "foreman", &n, json!({"grants": ["git.fetch"]})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(stored(&h, &n), None, "the dropped grant's limits are gone");
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push", "git.fetch"]})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push"), json!({"per_minute": 10, "concurrent": 3}), "back with none of its own");
    // The names must be among the grants this change selects, and the numbers within the client's.
    let r = put(&h, "foreman", &n, json!({"grants": ["git.fetch"], "limits": {"git.push": {"per_minute": 1}}})).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{}", say(&r));
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 11}}})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push"), json!({"per_minute": 10, "concurrent": 3}), "nothing changed");
    // The refusal's own text for an unknown body key lists limits (and for_ms, proposal 0016 stage 4).
    let r = put(&h, "foreman", &n, json!({"grants": ["git.push"], "nope": 1})).await;
    assert!(msg(&r).contains("\"narrow\", \"limits\", \"for_ms\" and \"until\""), "{}", msg(&r));
}

#[tokio::test]
async fn raising_or_removing_a_limit_is_no_widen_under_either_rule() {
    let h = start_with(config).await;
    for client in ["assistant", "chatbot-a"] {
        let n = h.create(client, json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}})).await;
        let r = put(&h, client, &n, json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 9}}})).await;
        assert_eq!(r.status, 200, "{client} raised: {}", say(&r));
        assert_eq!(lim(&h, &n, "git.push")["per_minute"], 9);
        assert!(audit(&h, &n, "grants").get("widened").is_none(), "{client}: not recorded as widened");
        let r = put(&h, client, &n, json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": null}}})).await;
        assert_eq!(r.status, 200, "{client} removed: {}", say(&r));
        assert_eq!(lim(&h, &n, "git.push")["per_minute"], 10, "the client's grant's number again");
        assert!(audit(&h, &n, "grants").get("widened").is_none());
    }
}

#[tokio::test]
async fn a_resume_keeps_or_changes_the_limits_and_a_running_one_registers_a_change() {
    let h = start_with(config).await;
    let n = h.create("assistant", json!({"persistent": true, "grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}})).await;
    // Running: a resume that says nothing changes nothing and registers nothing.
    let before = h.reqs_to("PUT", "/grants").len();
    let r = resume(&h, "assistant", &n, json!({})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(h.reqs_to("PUT", "/grants").len(), before);
    // A resume of a running sandbox that changes only a limit registers it.
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.push": {"per_minute": 5}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(h.reqs_to("PUT", "/grants").len(), before + 1);
    assert_eq!(lim(&h, &n, "git.push")["per_minute"], 5);
    assert_eq!(audit(&h, &n, "resume")["limits"]["git.push"]["per_minute"], 5);
    // Stopped, then resumed: kept; and replaced or dropped by the resume's own.
    h.stop("assistant", &n).await;
    let r = resume(&h, "assistant", &n, json!({})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push")["per_minute"], 5, "kept across a stop");
    assert!(audit(&h, &n, "resume").get("limits").is_none());
    h.stop("assistant", &n).await;
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.push": {"per_minute": 8}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push")["per_minute"], 8, "raised on a resume: no widen");
    h.stop("assistant", &n).await;
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.push": {"per_minute": null}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push")["per_minute"], 10);
    assert_eq!(stored(&h, &n), None);
    // Refused on a resume: a name not selected, and a number over the client's grant.
    h.stop("assistant", &n).await;
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.fetch": {"per_minute": 1}}})).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{}", say(&r));
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.push": {"concurrent": 9}}})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", say(&r));
    assert_eq!(h.status_of(&n), "stopped");
}

#[tokio::test]
async fn a_stored_limit_over_a_grant_the_operator_lowered_is_refused_and_a_request_replaces_it() {
    let h = start_with(config).await;
    let n = h.create("assistant", json!({"persistent": true, "grants": ["git.push"]})).await;
    h.stop("assistant", &n).await;
    // As if the config had lowered the grant's per_minute since the limit was stored.
    h.sql_exec("UPDATE sandboxes SET grant_limits = ?1 WHERE name = ?2", rusqlite::params![json!({"git.push": {"per_minute": 20}}).to_string(), n]);
    let starts = h.reqs_to("POST", "/start").len();
    let r = resume(&h, "assistant", &n, json!({})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", say(&r));
    assert_eq!(
        msg(&r),
        "the grant \"git.push\" was refused: over_ceiling (the sandbox's stored limits.per_minute 20 is over this client's grant's 10)"
    );
    assert_eq!(h.reqs_to("POST", "/start").len(), starts, "refused before the runner was asked");
    assert_eq!(h.status_of(&n), "stopped");
    // A limit for that grant in the request replaces it (and null drops it).
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.push": {"per_minute": 6}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(lim(&h, &n, "git.push")["per_minute"], 6);
    h.stop("assistant", &n).await;
    h.sql_exec("UPDATE sandboxes SET grant_limits = ?1 WHERE name = ?2", rusqlite::params![json!({"git.push": {"per_minute": 20}}).to_string(), n]);
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.push": {"per_minute": null}}})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(stored(&h, &n), None);
    // The same on a grants change of a running sandbox.
    h.sql_exec("UPDATE sandboxes SET grant_limits = ?1 WHERE name = ?2", rusqlite::params![json!({"git.push": {"per_minute": 20}}).to_string(), n]);
    let r = put(&h, "assistant", &n, json!({"grants": ["git.push"]})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", say(&r));
    assert!(msg(&r).contains("the sandbox's stored limits.per_minute 20"), "{}", msg(&r));
}

#[tokio::test]
async fn unreadable_stored_limits_fail_closed() {
    let h = start_with(config).await;
    let n = h.create("assistant", json!({"persistent": true, "grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}})).await;
    h.sql_exec("UPDATE sandboxes SET grant_limits = '[1]' WHERE name = ?1", rusqlite::params![n]);
    let r = put(&h, "assistant", &n, json!({"grants": ["git.push"]})).await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{}", say(&r));
    assert!(msg(&r).contains("unreadable"), "{}", msg(&r));
    h.stop("assistant", &n).await;
    h.sql_exec("UPDATE sandboxes SET grant_limits = 'not json' WHERE name = ?1", rusqlite::params![n]);
    let r = resume(&h, "assistant", &n, json!({})).await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{}", say(&r));
    assert_eq!(h.status_of(&n), "stopped");
}

#[tokio::test]
async fn a_revoke_clears_a_copy_and_a_copy_takes_its_own() {
    let h = start_ctl_with(config).await;
    let n = h.create("assistant", json!({"persistent": true, "grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}})).await;
    h.stop("assistant", &n).await;
    // A copy has its own request's limits, none of the source's.
    let plain = h.create("assistant", json!({"source": {"from": n}, "grants": ["git.push"]})).await;
    assert_eq!(stored(&h, &plain), None);
    assert_eq!(lim(&h, &plain, "git.push")["per_minute"], 10);
    let own = h.create("assistant", json!({"source": {"from": n}, "grants": ["git.push"], "limits": {"git.push": {"per_minute": 7}}})).await;
    assert_eq!(lim(&h, &own, "git.push")["per_minute"], 7);
    assert_eq!(stored(&h, &n), Some(json!({"git.push": {"per_minute": 2}})), "the source's are as they were");
    // A revoke clears them with the grants.
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{n}/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(stored(&h, &n), None);
    let r = resume(&h, "assistant", &n, json!({})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert_eq!(vm_grants(&h, &n), json!({}));
    h.stop("assistant", &n).await;
    // A revoked sandbox holds no grants to name: a limit for one is refused as not selected.
    let r = resume(&h, "assistant", &n, json!({"limits": {"git.push": {"per_minute": 1}}})).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{}", say(&r));
}

#[tokio::test]
async fn an_environment_takes_no_limits_in_its_defaults_and_a_create_from_it_takes_its_own() {
    let h = start_with(|s| config(s).replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 2\n")).await;
    h.fake.lock().unwrap().image = Some("img".into());
    let n = h.create("assistant", json!({"persistent": true, "grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}})).await;
    h.stop("assistant", &n).await;
    let r = h
        .call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": n}, "sandbox": {"limits": {"git.push": {"per_minute": 2}}}})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "{}", say(&r));
    assert!(msg(&r).contains("sandbox.limits is not a default an environment keeps"), "{}", msg(&r));
    let r = h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": n}}))).await;
    assert!(r.status == 200 || r.status == 201, "{}", say(&r));
    let from_env = h.create("assistant", json!({"source": {"environment": "e"}, "grants": ["git.push"], "limits": {"git.push": {"per_minute": 4}}})).await;
    assert_eq!(lim(&h, &from_env, "git.push")["per_minute"], 4);
    let plain = h.create("assistant", json!({"source": {"environment": "e"}, "grants": ["git.push"]})).await;
    assert_eq!(lim(&h, &plain, "git.push")["per_minute"], 10, "none of the source sandbox's");
}

#[tokio::test]
async fn the_runner_hears_of_trust_for_a_trusted_client_alone() {
    let h = start_with(config).await;
    let t = h.create("foreman", json!({"persistent": true, "grants": ["git.push"]})).await;
    let p = h.fake.lock().unwrap().vms[&h.vm_id(&t)].principal.clone().unwrap();
    assert_eq!(p, json!({"client": "foreman", "sandbox": t, "session": h.sid(&t), "trusted": true}));
    h.stop("foreman", &t).await;
    let r = resume(&h, "foreman", &t, json!({})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    let p = h.fake.lock().unwrap().vms[&h.vm_id(&t)].principal.clone().unwrap();
    assert_eq!(p, json!({"client": "foreman", "sandbox": t, "session": h.sid(&t), "trusted": true}), "on a resume too");
    // A client without the key: the principal is exactly the three keys it always was, and the
    // recorded create body carries no `trusted` anywhere.
    let a = h.create("assistant", json!({"grants": ["git.push"]})).await;
    let p = h.fake.lock().unwrap().vms[&h.vm_id(&a)].principal.clone().unwrap();
    assert_eq!(p, json!({"client": "assistant", "sandbox": a, "session": h.sid(&a)}));
    assert!(h.reqs_with("trusted").iter().all(|r| !String::from_utf8_lossy(&r.body).contains(&a)), "no request about {a} says trusted");
}

#[tokio::test]
async fn a_client_that_sends_no_limits_is_as_it_was() {
    let h = start_with(config).await;
    let n = h.create("assistant", json!({"persistent": true, "grants": ["git.push", "git.fetch"]})).await;
    assert_eq!(vm_grants(&h, &n)["git.push"], json!({"scope": {"repos": ["org/*"], "branch_prefix": "bot/"}, "limits": {"per_minute": 10, "concurrent": 3}}));
    assert_eq!(stored(&h, &n), None);
    let r = put(&h, "assistant", &n, json!({"grants": ["git.push"]})).await;
    assert_eq!(r.status, 200, "{}", say(&r));
    assert!(audit(&h, &n, "grants").get("limits").is_none());
    // An unknown key of a create is still the refusal it was.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"], "limit": {}}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "{}", say(&r));
}

#[tokio::test]
async fn a_stored_entry_of_the_wrong_shape_fails_closed_and_a_null_day_is_refused() {
    let h = start_with(config).await;
    let n = h.create("assistant", json!({"persistent": true, "grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}})).await;
    let bad = [
        json!({"git.push": 5}),
        json!({"git.push": {}}),
        json!({"git.push": {"per_day": 5}}),
        json!({"git.push": {"per_minute": 0}}),
        json!({"git.push": {"per_minute": "2"}}),
        json!({"git.push": {"concurrent": 4294967296u64}}),
        json!({"git.push": {"per_minute": 2, "body_max_bytes": 1}}),
        json!({"git.push": {"per_minute": null}}),
    ];
    for stored in &bad {
        h.sql_exec("UPDATE sandboxes SET grant_limits = ?1 WHERE name = ?2", rusqlite::params![stored.to_string(), n]);
        let r = put(&h, "assistant", &n, json!({"grants": ["git.push"]})).await;
        assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{stored}: {}", say(&r));
        assert!(msg(&r).contains("unreadable"), "{}", msg(&r));
    }
    h.stop("assistant", &n).await;
    let starts = h.reqs_to("POST", "/start").len();
    for stored in &bad {
        h.sql_exec("UPDATE sandboxes SET grant_limits = ?1 WHERE name = ?2", rusqlite::params![stored.to_string(), n]);
        let r = resume(&h, "assistant", &n, json!({})).await;
        assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{stored}: {}", say(&r));
    }
    assert_eq!(h.reqs_to("POST", "/start").len(), starts, "the runner was never asked");
    assert_eq!(h.status_of(&n), "stopped");
    // A null is no way round the shape: per_day and the sizes are refused whatever they are given.
    for (key, why) in [
        ("per_day", "a sandbox's limits are per_minute and concurrent; a day's count is the client's, shared by its sandboxes"),
        ("body_max_bytes", "a sandbox's limits are per_minute and concurrent"),
    ] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"], "limits": {"git.push": {key: null}}}))).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{key}: {}", say(&r));
        assert_eq!(msg(&r), format!("limits.\"git.push\".{key}: {why}"));
    }
}
