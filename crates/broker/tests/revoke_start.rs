//! HS-208: a revoke writes its row and then asks the runner. A broker that died between the two
//! is finished by the next one's start: before it serves, it revokes every running sandbox
//! marked revoked again.

mod common;

use common::*;
use serde_json::{json, Value};

fn caps(base: String) -> String {
    format!(
        "{base}\n[clients.assistant.grants.\"gh.read\"]\nscope = {{ repos = [\"org/repo\"] }}\n"
    )
}

/// A running sandbox with a grant, persistent so that a stop would leave it to look at.
async fn granted(h: &H) -> String {
    h.create("assistant", json!({"profile": "deps-npm", "grants": ["gh.read"], "persistent": true})).await
}

/// What the runner holds: the grants, and the proxy's names.
fn held(h: &H, name: &str) -> (Value, Vec<String>) {
    let f = h.fake.lock().unwrap();
    let vm = &f.vms[&h.vm_id(name)];
    (vm.grants.clone().unwrap_or(Value::Null), vm.names.clone())
}

fn holds_grants(h: &H, name: &str) -> bool {
    held(h, name).0.as_object().is_some_and(|g| !g.is_empty())
}

/// The row as a revoke leaves it before it has asked the runner anything.
fn marked_revoked(h: &H, name: &str) {
    let n = h.sql_exec(
        "UPDATE sandboxes SET profile = 'deny-all', names = NULL, net_since = NULL, net_warned = 0, revoked = 1, grants = '[]', grant_scopes = NULL, grant_limits = NULL, grant_until = NULL WHERE name = ?1",
        [name],
    );
    assert_eq!(n, 1);
}

fn grants_calls(h: &H) -> usize {
    h.reqs().iter().filter(|r| r.method == "PUT" && r.path.ends_with("/grants")).count()
}

#[tokio::test]
async fn a_start_ends_the_grants_of_a_revoke_cut_short_before_it_serves() {
    let h = start_with(caps).await;
    let revoked = granted(&h).await;
    let other = granted(&h).await;
    let other_held = held(&h, &other);
    marked_revoked(&h, &revoked);
    assert!(holds_grants(&h, &revoked), "the runner still holds them: {:?}", held(&h, &revoked));
    // The runner's answer is late, so a pass left running beside the listeners would not have
    // ended when the start returns.
    h.fake.lock().unwrap().delay.push(("\"revoke\":true".into(), 500));
    let before = h.reqs().len();
    let _again = restart(&h, |s| s).await;
    assert!(!holds_grants(&h, &revoked), "{:?}", held(&h, &revoked));
    assert!(held(&h, &revoked).1.is_empty(), "the network's names are cut too");
    let sent = h.reqs().split_off(before);
    let call = sent.iter().find(|r| r.path.ends_with("/grants")).expect("a grants call");
    assert_eq!(call.json(), json!({"grants": {}, "own_grants": [], "revoke": true}));
    let v = h.call("assistant", "GET", &format!("/v1/sandboxes/{revoked}"), None).await.json();
    assert_eq!((v["status"].as_str(), v["grants"].clone()), (Some("running"), json!([])), "{v}");
    // A sandbox that is not revoked is left alone.
    assert_eq!(held(&h, &other), other_held);
    let other_id = h.vm_id(&other);
    assert!(sent.iter().all(|r| !r.path.contains(&other_id) || r.method == "GET"), "{:?}", sent.iter().map(|r| format!("{} {}", r.method, r.path)).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_runner_that_is_down_leaves_the_start_and_the_sweep_revokes_later() {
    let h = start_with(caps).await;
    let name = granted(&h).await;
    marked_revoked(&h, &name);
    let away = h.socket.with_extension("away");
    std::fs::rename(&h.socket, &away).unwrap();
    let calls = grants_calls(&h);
    let again = restart(&h, |s| s).await;
    assert_eq!(h.status_of(&name), "running");
    assert!(holds_grants(&h, &name), "nothing could reach the runner");
    // Still down: the sweep leaves it owed.
    sweep_on(&again, 0).await;
    assert!(holds_grants(&h, &name));
    std::fs::rename(&away, &h.socket).unwrap();
    sweep_on(&again, 0).await;
    assert!(!holds_grants(&h, &name), "{:?}", held(&h, &name));
    assert_eq!(grants_calls(&h), calls + 1);
    // Done with: the next pass sends nothing.
    sweep_on(&again, 0).await;
    assert_eq!(grants_calls(&h), calls + 1);
}

/// The start waits 10 seconds for a runner that is slow to answer, then serves; the revoke goes
/// on beside it and is applied when the runner does answer.
#[tokio::test]
async fn a_slow_runner_does_not_hold_the_start_and_its_revoke_still_lands() {
    let h = start_with(caps).await;
    let name = granted(&h).await;
    marked_revoked(&h, &name);
    h.fake.lock().unwrap().delay.push(("/names".into(), 14_000));
    let begun = std::time::Instant::now();
    let _again = restart(&h, |s| s).await;
    assert!(begun.elapsed().as_secs() < 13, "the start waited {:?}", begun.elapsed());
    assert!(holds_grants(&h, &name), "the runner has not answered yet");
    let v = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await.json();
    assert_eq!(v["grants"], json!([]), "it serves, and the row grants nothing: {v}");
    while holds_grants(&h, &name) {
        assert!(begun.elapsed().as_secs() < 40, "the revoke never landed: {:?}", held(&h, &name));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(h.status_of(&name), "running");
}
