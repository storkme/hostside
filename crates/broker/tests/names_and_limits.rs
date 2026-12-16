//! Both columns the two stages added to `sandboxes` (`names`, HS-157; `grant_limits`, HS-159) are
//! written and read back together, by position in crates/broker/src/db.rs: a sandbox's own host
//! names and its limits for one grant, through a create, a stop, a resume and a change of each.

mod common;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// `chatbot-a` trusted with no `profiles` written (it may name hosts) and with `git.push`
/// writing `per_minute = 10, concurrent = 3`.
fn config(s: String) -> String {
    let s = s
        .replace("idle_secs = 600", "idle_secs = 99999")
        .replace("max_running = 2\n", "max_running = 40\n")
        .replace("max_persistent = 3\n", "max_persistent = 20\n");
    let s = s.replacen("widen = \"own-profiles\"", "widen = \"own-profiles\"\ntrusted = true", 1);
    let s = s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1);
    format!(
        "{s}\n[clients.chatbot-a.grants.\"git.push\"]\nscope = {{ repos = [\"org/*\"], branch_prefix = \"bot/\" }}\nlimits = {{ per_minute = 10, concurrent = 3 }}\n"
    )
}

fn column(h: &H, col: &str, name: &str) -> Option<Value> {
    let s: Option<String> = h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'"));
    s.map(|s| serde_json::from_str(&s).unwrap())
}

fn on_vm_limits(h: &H, name: &str) -> Value {
    h.fake.lock().unwrap().vms[&h.vm_id(name)].grants.clone().unwrap()["git.push"]["limits"].clone()
}

async fn object(h: &H, name: &str) -> Value {
    h.call("chatbot-a", "GET", &sb(name, ""), None).await.json()
}

#[tokio::test]
async fn a_sandbox_keeps_its_names_and_its_limits_side_by_side() {
    let h = start_with(config).await;
    let r = h
        .call(
            "chatbot-a",
            "POST",
            "/v1/sandboxes",
            Some(json!({
                "profile": "github", "allow": ["b.example.com", "a.example.com"], "persistent": true,
                "grants": ["git.push"], "limits": {"git.push": {"per_minute": 2}}
            })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let name = r.json()["name"].as_str().unwrap().to_string();
    let both = |h: &H, name: &str| {
        assert_eq!(column(h, "names", name), Some(json!(["a.example.com", "b.example.com"])), "names column");
        assert_eq!(column(h, "grant_limits", name), Some(json!({"git.push": {"per_minute": 2}})), "grant_limits column");
    };
    both(&h, &name);
    let o = object(&h, &name).await;
    assert_eq!(o["allow"], json!(["a.example.com", "b.example.com"]), "{o}");
    assert_eq!(o["profiles"], json!(["github"]));
    assert_eq!(on_vm_limits(&h, &name)["per_minute"], json!(2));
    assert_eq!(h.on_runner(&name).1, ["a.example.com", "b.example.com", "github.com"]);
    // A stop and a resume keep both.
    h.stop("chatbot-a", &name).await;
    both(&h, &name);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    both(&h, &name);
    assert_eq!(r.json()["allow"], json!(["a.example.com", "b.example.com"]));
    assert_eq!(on_vm_limits(&h, &name)["per_minute"], json!(2));
    // A change of the network keeps the limits; a change of the grants keeps the names.
    let r = h.call("chatbot-a", "PUT", &sb(&name, "/profile"), Some(json!({"profile": "github", "allow": ["a.example.com"]}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(column(&h, "names", &name), Some(json!(["a.example.com"])));
    assert_eq!(column(&h, "grant_limits", &name), Some(json!({"git.push": {"per_minute": 2}})));
    let r = h.call("chatbot-a", "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["git.push"], "limits": {"git.push": {"concurrent": 1}}}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(column(&h, "names", &name), Some(json!(["a.example.com"])), "names untouched by a grants change");
    assert!(column(&h, "grant_limits", &name).is_some());
    assert_eq!(object(&h, &name).await["allow"], json!(["a.example.com"]));
    // A sandbox with limits and no names, and one with names and no limits.
    let only_limits = h.create("chatbot-a", json!({"grants": ["git.push"], "limits": {"git.push": {"per_minute": 1}}})).await;
    assert_eq!((column(&h, "names", &only_limits), column(&h, "grant_limits", &only_limits).is_some()), (None, true));
    let only_names = h.create("chatbot-a", json!({"allow": ["z.example.com"]})).await;
    assert_eq!((column(&h, "names", &only_names), column(&h, "grant_limits", &only_names)), (Some(json!(["z.example.com"])), None));
}
