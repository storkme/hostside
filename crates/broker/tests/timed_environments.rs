//! HS-319: an environment holds no time limit of a grant, so a `PUT` whose sandbox has one still
//! running is refused where its defaults name that grant, and leaves the grant out where they do
//! not; and a limit that has passed counts as passed before the timer applied it.

mod common;

use common::*;
use rusqlite::params;
use serde_json::{json, Value};

fn cfg(t: String) -> String {
    t.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 3\n") + &grants("chatbot-a")
}

/// A stopped kept sandbox with `gh.push`, whose limit ends `for_ms` from now.
async fn timed(h: &H, for_ms: i64) -> String {
    let body = json!({"persistent": true, "grants": ["gh.push"], "for_ms": {"gh.push": for_ms}});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let name = r.json()["name"].as_str().unwrap().to_string();
    h.stop("chatbot-a", &name).await;
    name
}

/// The limit put in the past behind the timer's back: it sleeps to the end it read.
fn pass(h: &H, name: &str) {
    let past = json!({"gh.push": hostsided::now_ms() - 1}).to_string();
    h.sql_exec("UPDATE sandboxes SET grant_until = ?1 WHERE name = ?2", params![past, name]);
}

fn stored(h: &H, name: &str) -> Value {
    serde_json::from_str(&h.sql::<String>(&format!("SELECT grants FROM sandboxes WHERE name = '{name}'"))).unwrap()
}

#[tokio::test]
async fn a_put_that_names_a_grant_with_a_running_limit_is_refused() {
    let h = start_with(cfg).await;
    let name = timed(&h, 600_000).await;
    for defaults in [json!({"grants": ["gh.push"]}), json!({"grant_set": "push"})] {
        let r = h.call("chatbot-a", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": name}, "sandbox": defaults}))).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"));
        let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
        assert!(msg.contains("gh.push") && msg.contains("time limit"), "{msg}");
    }
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 0);
    assert!(h.reqs_to("POST", "/seal").is_empty(), "nothing is sealed");
    assert_eq!((h.status_of(&name), stored(&h, &name)), ("stopped".into(), json!(["gh.push"])));
}

/// The files can be saved at once; the grant is not in what the environment records.
#[tokio::test]
async fn a_put_that_does_not_name_it_leaves_the_grant_out() {
    let h = start_with(cfg).await;
    let body = json!({"persistent": true, "grants": ["gh.push", "gh.read"], "for_ms": {"gh.push": 600_000}});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let name = r.json()["name"].as_str().unwrap().to_string();
    h.stop("chatbot-a", &name).await;
    let put = json!({"source": {"sandbox": name}, "sandbox": {"grants": ["gh.read"]}});
    let r = h.call("chatbot-a", "PUT", "/v1/environments/e", Some(put)).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.sql::<String>("SELECT grants FROM environments"), r#"["gh.read"]"#);

    let create = |grants: Value| json!({"source": {"environment": "e"}, "grants": grants});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(create(json!(["gh.push"])))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(create(json!(["gh.read"])))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));

    // A kept sandbox made from it, saved again under another name: still without the grant.
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "e"}, "persistent": true}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let again = r.json()["name"].as_str().unwrap().to_string();
    h.stop("chatbot-a", &again).await;
    let r = h.call("chatbot-a", "PUT", "/v1/environments/f", Some(json!({"source": {"sandbox": again}, "sandbox": {"grants": ["gh.push"]}}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
}

#[tokio::test]
async fn a_put_applies_a_passed_limit_first() {
    let h = start_with(cfg).await;
    let name = timed(&h, 600_000).await;
    pass(&h, &name);
    let put = |defaults: Value| json!({"source": {"sandbox": name}, "sandbox": defaults});
    let r = h.call("chatbot-a", "PUT", "/v1/environments/e", Some(put(json!({"grants": ["gh.push"]})))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "the grant is over");
    assert_eq!(stored(&h, &name), json!([]));
    let r = h.call("chatbot-a", "PUT", "/v1/environments/e", Some(put(json!({"grants": []})))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let body = json!({"source": {"environment": "e"}, "grants": ["gh.push"]});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body)).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
}

#[tokio::test]
async fn a_copy_is_judged_without_a_passed_grant() {
    let h = start_with(cfg).await;
    let name = timed(&h, 600_000).await;
    pass(&h, &name);
    let body = |grants: Value| json!({"source": {"from": name}, "grants": grants});
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body(json!(["gh.push"])))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(body(json!([])))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
}

fn grants(client: &str) -> String {
    let grant = |g: &str| format!("\n[clients.{client}.grants.\"{g}\"]\nscope = {{ repos = [\"o/r\"] }}\n");
    grant("gh.push") + &grant("gh.read") + &format!("\n[clients.{client}.grant_sets]\npush = [\"gh.push\"]\n")
}
