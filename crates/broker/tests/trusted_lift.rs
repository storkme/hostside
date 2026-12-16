//! A trusted client's lifted rules (SPEC.md, *Trusted clients*; HS-153, proposal 0014 `R-75`):
//! the changes `widen` judges for any other client, and the four places a secret shape is
//! refused, are not refused for a trusted client with no `widen` written; each is recorded in
//! the audit. The rules kept for every client are still kept.
//!
//! In this config `assistant` is trusted with no `widen`, `chatbot-a` is trusted with
//! `widen = "tighten-only"` written, and `chatbot-b` has no key (and is tighten-only).

mod common;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn ctl(rest: &str) -> String {
    format!("/control/v1/sandboxes{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

fn rc(r: &Resp) -> (u16, String) {
    (r.status, if r.status < 300 { String::new() } else { r.code() })
}

const WIDEN: (u16, &str) = (403, "broker_widen");

fn rc_is(r: &Resp, want: (u16, &str)) {
    assert_eq!(rc(r), (want.0, want.1.to_string()), "{}", text(r));
}

fn config(s: String) -> String {
    let grants = |a: &str| {
        format!(
            "[clients.{a}.grants.\"git.push\"]\n\
             scope = {{ repos = [\"org/*\"], branch_prefix = \"bot/\" }}\n\
             [clients.{a}.grants.\"git.fetch\"]\n\
             scope = {{ repos = [\"org/*\"] }}\n"
        )
    };
    let s = s.replacen("[clients.assistant]\n", "[clients.assistant]\ntrusted = true\n", 1);
    let s = s.replacen("widen = \"own-profiles\"", "widen = \"tighten-only\"\ntrusted = true", 1);
    let s = s.replacen("widen = \"own-profiles\"", "widen = \"tighten-only\"", 1);
    let s = s.replace("max_persistent = 2\n", "max_persistent = 8\nenvironments_max = 3\n");
    let s = s.replace("max_persistent = 3\n", "max_persistent = 8\nenvironments_max = 3\n");
    let s = s.replace("max_running = 3\n", "max_running = 10\n").replace("max_running = 2\n", "max_running = 10\n");
    format!("{s}\n{}{}{}", grants("assistant"), grants("chatbot-a"), grants("chatbot-b"))
}

/// Every audit row of a kind, oldest first: its sandbox and details.
fn all_rows(h: &H, kind: &str) -> Vec<Value> {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = ?1 ORDER BY id").unwrap();
    st.query_map([kind], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|d| serde_json::from_str(&d.unwrap()).unwrap())
        .collect()
}

/// The rows of calls that went ahead (a refused call's row is its code alone).
fn rows(h: &H, kind: &str) -> Vec<Value> {
    all_rows(h, kind).into_iter().filter(|r| r.get("refused").is_none()).collect()
}

fn last(h: &H, kind: &str) -> Value {
    rows(h, kind).pop().unwrap_or_else(|| panic!("no {kind} row"))
}

fn widened(row: &Value) -> bool {
    row.get("widened") == Some(&json!(true))
}

fn db_bytes(h: &H) -> Vec<u8> {
    let mut all = std::fs::read(h.dir.join("broker.db")).unwrap();
    if let Ok(wal) = std::fs::read(h.dir.join("broker.db-wal")) {
        all.extend(wal);
    }
    all
}

fn holds(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

async fn put_profile(h: &H, c: &str, name: &str, profile: &str) -> Resp {
    h.call(c, "PUT", &sb(name, "/profile"), Some(json!({"profile": profile}))).await
}

async fn put_grants(h: &H, c: &str, name: &str, body: Value) -> Resp {
    h.call(c, "PUT", &sb(name, "/grants"), Some(body)).await
}

/// A kept, stopped sandbox of `c`'s.
async fn kept(h: &H, c: &str, mut body: Value) -> String {
    body["persistent"] = json!(true);
    let name = h.create(c, body).await;
    h.stop(c, &name).await;
    name
}

// ---------------------------------------------------------------- a profile change

#[tokio::test]
async fn a_trusted_client_changes_profile_any_way_and_the_row_says_when_it_widened() {
    let h = start_with(config).await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    // Narrower: judged by no rule, and no `widened`.
    let r = put_profile(&h, "assistant", &name, "deps-npm").await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(!widened(&last(&h, "profile")), "{}", last(&h, "profile"));
    // Wider than the sandbox's, and onto allow-all: both go ahead, and say so.
    for to in ["deps-e2e", "open"] {
        let r = put_profile(&h, "assistant", &name, to).await;
        assert_eq!(r.status, 200, "{to}: {}", text(&r));
        assert!(widened(&last(&h, "profile")), "{to}: {}", last(&h, "profile"));
    }
    // Back to deny-all: a tightening, so no `widened` again.
    let r = put_profile(&h, "assistant", &name, "deny-all").await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(!widened(&last(&h, "profile")));
    assert_eq!(rows(&h, "profile").iter().filter(|r| widened(r)).count(), 2);
}

#[tokio::test]
async fn a_client_without_the_key_or_with_widen_written_is_refused_as_before() {
    let h = start_with(config).await;
    for c in ["chatbot-a", "chatbot-b"] {
        let name = h.create(c, json!({"profile": "github"})).await;
        // Not within the sandbox's: tighten-only refuses it.
        let r = put_profile(&h, c, &name, "deps-npm").await;
        rc_is(&r, WIDEN);
        let r = put_grants(&h, c, &name, json!({"grants": ["git.push"]})).await;
        rc_is(&r, WIDEN);
        let r = put_profile(&h, c, &name, "deny-all").await;
        assert_eq!(r.status, 200, "{}", text(&r));
    }
    assert!(rows(&h, "profile").iter().all(|r| !widened(r)), "no row of a refused change says widened");
    assert!(rows(&h, "grants").iter().all(|r| !widened(r)));
    assert!(rows(&h, "profile").iter().all(|r| r.get("widened").is_none()));
}

// ---------------------------------------------------------------- grants

#[tokio::test]
async fn a_trusted_client_widens_its_grants_and_the_scope_and_the_row_says_so() {
    let h = start_with(config).await;
    let narrow = json!({"git.push": {"repos": ["org/a"], "branch_prefix": "bot/job-1/"}});
    let name = h.create("assistant", json!({"grants": ["git.fetch"]})).await;
    // A grant not held yet.
    let r = put_grants(&h, "assistant", &name, json!({"grants": ["git.fetch", "git.push"], "narrow": narrow})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "grants");
    assert!(widened(&row), "{row}");
    assert_eq!(row["to"], json!(["git.fetch", "git.push"]));
    // The same names with a scope wider than the stored one.
    let back = json!({"git.push": {"repos": ["org/*"], "branch_prefix": "bot/"}});
    let r = put_grants(&h, "assistant", &name, json!({"grants": ["git.fetch", "git.push"], "narrow": back})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(widened(&last(&h, "grants")), "{}", last(&h, "grants"));
    // A subset: no `widened`.
    let r = put_grants(&h, "assistant", &name, json!({"grants": ["git.fetch"]})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(!widened(&last(&h, "grants")));
    // A client with `widen` written is refused the same change as before.
    let b = h.create("chatbot-a", json!({"profile": "github", "grants": ["git.fetch"]})).await;
    rc_is(&put_grants(&h, "chatbot-a", &b, json!({"grants": ["git.fetch", "git.push"]})).await, WIDEN);
}

#[tokio::test]
async fn a_grant_the_config_lacks_is_refused_for_a_trusted_client_too() {
    let h = start_with(config).await;
    let name = h.create("assistant", json!({})).await;
    let r = put_grants(&h, "assistant", &name, json!({"grants": ["no.such"]})).await;
    assert_eq!(r.status / 100, 4, "{}", text(&r));
    assert!(matches!(r.code().as_str(), "broker_widen" | "broker_bad_request"), "{}", text(&r));
    assert!(rows(&h, "grants").is_empty());
    let r = put_grants(&h, "assistant", &name, json!({"grant_set": "no.such"})).await;
    assert_eq!(r.status / 100, 4, "{}", text(&r));
    // A narrow past the configured scope: broker_widen, not lifted.
    let wide = json!({"git.push": {"repos": ["other/*"], "branch_prefix": "bot/"}});
    let r = put_grants(&h, "assistant", &name, json!({"grants": ["git.push"], "narrow": wide})).await;
    rc_is(&r, WIDEN);
    assert!(rows(&h, "grants").is_empty());
}

// ---------------------------------------------------------------- resume

#[tokio::test]
async fn a_trusted_clients_resume_may_name_more_grants_and_a_wider_scope() {
    let h = start_with(config).await;
    let narrow = json!({"git.push": {"repos": ["org/a"], "branch_prefix": "bot/job-1/"}});
    let name = kept(&h, "assistant", json!({"grants": ["git.push"], "narrow": narrow})).await;
    // A bare resume: nothing wider.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(!widened(&last(&h, "resume")));
    h.stop("assistant", &name).await;
    // More grants than were stored.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"grants": ["git.push", "git.fetch"]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "resume");
    assert!(widened(&row), "{row}");
    assert_eq!(row["grants"], json!(["git.fetch", "git.push"]), "the names the resume named");
    h.stop("assistant", &name).await;
    // The same names with a scope wider than the stored one.
    let wide = json!({"git.push": {"repos": ["org/a", "org/b"], "branch_prefix": "bot/"}});
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"grants": ["git.push"], "narrow": wide}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(widened(&last(&h, "resume")), "{}", last(&h, "resume"));
    h.stop("assistant", &name).await;
    // A subset named: `grants` is in the row, `widened` is not.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"grants": ["git.push"]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "resume");
    assert!(!widened(&row) && row["grants"] == json!(["git.push"]), "{row}");
    // A narrow past the configured scope is still refused.
    h.stop("assistant", &name).await;
    let past = json!({"git.push": {"repos": ["other/x"], "branch_prefix": "bot/"}});
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"narrow": past}))).await;
    rc_is(&r, WIDEN);
}

#[tokio::test]
async fn a_resume_of_a_client_without_the_key_or_with_widen_written_is_refused_as_before() {
    let h = start_with(config).await;
    for c in ["chatbot-a", "chatbot-b"] {
        let name = kept(&h, c, json!({"profile": "github", "grants": ["git.fetch"]})).await;
        let r = h.call(c, "POST", &sb(&name, "/resume"), Some(json!({"grants": ["git.fetch", "git.push"]}))).await;
        rc_is(&r, WIDEN);
    }
    assert!(rows(&h, "resume").is_empty());
}

// ---------------------------------------------------------------- copy and environments

#[tokio::test]
async fn a_copy_and_a_create_from_an_environment_may_be_wider_than_their_source() {
    let h = start_with(config).await;
    let src = kept(&h, "assistant", json!({"profile": "docs"})).await;
    // A copy on a profile the source had not.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": src}, "profile": "deps-e2e", "persistent": true}))).await;
    assert!(r.status < 300,  "{}", text(&r));
    assert!(widened(&last(&h, "create")), "{}", last(&h, "create"));
    // A copy that is no wider has no `widened`.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": src}, "profile": "deps-npm"}))).await;
    assert!(r.status < 300,  "{}", text(&r));
    assert!(!widened(&last(&h, "create")), "{}", last(&h, "create"));
    // An environment, and a create from it with more.
    let env_src = kept(&h, "assistant", json!({"profile": "deps-npm"})).await;
    let r = h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": env_src}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(!widened(&last(&h, "environment_put")));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "e"}, "profile": "open", "grants": ["git.push"]}))).await;
    assert!(r.status < 300,  "{}", text(&r));
    assert!(widened(&last(&h, "create")), "{}", last(&h, "create"));
    // An environment's defaults wider than the sandbox it is made from.
    let env_src = kept(&h, "assistant", json!({"profile": "deps-npm"})).await;
    let r = h.call("assistant", "PUT", "/v1/environments/wide", Some(json!({"source": {"sandbox": env_src}, "sandbox": {"profile": "deps-e2e", "grants": ["git.fetch"]}}))).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(widened(&last(&h, "environment_put")), "{}", last(&h, "environment_put"));
}

#[tokio::test]
async fn the_same_copies_and_defaults_are_refused_for_a_client_with_widen_written() {
    let h = start_with(config).await;
    for c in ["chatbot-a", "chatbot-b"] {
        let src = kept(&h, c, json!({"profile": "github"})).await;
        let r = h.call(c, "POST", "/v1/sandboxes", Some(json!({"source": {"from": src}, "profile": "deps-npm", "persistent": true}))).await;
        rc_is(&r, WIDEN);
        let r = h.call(c, "PUT", "/v1/environments/x", Some(json!({"source": {"sandbox": src}, "sandbox": {"profile": "deps-npm"}}))).await;
        rc_is(&r, WIDEN);
        let r = h.call(c, "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": src}}))).await;
        assert_eq!(r.status, 201, "{}", text(&r));
        let r = h.call(c, "POST", "/v1/sandboxes", Some(json!({"source": {"environment": "e"}, "profile": "deps-npm"}))).await;
        rc_is(&r, WIDEN);
    }
    assert!(rows(&h, "create").iter().all(|r| r.get("widened").is_none()));
    assert!(rows(&h, "environment_put").iter().all(|r| r.get("widened").is_none()));
}

// ---------------------------------------------------------------- kept after a revoke

#[tokio::test]
async fn a_revoked_sandbox_of_a_trusted_client_stays_tighten_only() {
    let h = start_ctl_with(config).await;
    let live = h.create("assistant", json!({"profile": "docs", "grants": ["git.fetch"]})).await;
    let stopped = kept(&h, "assistant", json!({"profile": "docs", "grants": ["git.fetch"]})).await;
    for n in [&live, &stopped] {
        let r = h.ctl("POST", &ctl(&format!("/{n}/revoke")), Some(json!({}))).await;
        assert_eq!(r.status, 200, "{}", text(&r));
    }
    // The live one: a profile or a grants change that widens.
    rc_is(&put_profile(&h, "assistant", &live, "deps-npm").await, WIDEN);
    rc_is(&put_profile(&h, "assistant", &live, "open").await, WIDEN);
    rc_is(&put_grants(&h, "assistant", &live, json!({"grants": ["git.push"]})).await, WIDEN);
    // The stopped one: a resume with more grants, a resume with a wider scope.
    let r = h.call("assistant", "POST", &sb(&stopped, "/resume"), Some(json!({"grants": ["git.fetch", "git.push"]}))).await;
    rc_is(&r, WIDEN);
    // A copy of it with more.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": stopped}, "profile": "deps-npm", "persistent": true}))).await;
    rc_is(&r, WIDEN);
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": stopped}, "grants": ["git.push"], "persistent": true}))).await;
    rc_is(&r, WIDEN);
    // An environment is not made from it.
    let r = h.call("assistant", "PUT", "/v1/environments/e", Some(json!({"source": {"sandbox": stopped}}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "{}", text(&r));
    // Nothing of it was recorded as widened.
    for k in ["profile", "grants", "resume"] {
        assert!(rows(&h, k).iter().all(|r| !widened(r)), "{k}");
    }
    // What a revoked sandbox may still do: narrow.
    let r = h.call("assistant", "POST", &sb(&stopped, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
}

// ---------------------------------------------------------------- secret shapes

/// A secret shape (a fake GitHub token), built from pieces at runtime, that is not
/// `a_secret()`'s and so tells the two apart in a row.
fn token() -> String {
    format!("{}{}{}", "gh", "p_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2")
}

fn log_free(h: &H, secret: &str) {
    assert!(!holds(&db_bytes(h), secret), "the secret is in the database");
}

#[tokio::test]
async fn a_trusted_clients_command_with_a_secret_shape_goes_ahead_and_the_row_names_it() {
    let h = start_with(config).await;
    let name = h.create("assistant", json!({})).await;
    let secret = token();
    // In the args.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": ["a", &secret, "b"]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "command");
    assert_eq!(row["secret_shape"], "a GitHub token", "{row}");
    assert_eq!(row["secret_shape_in"], "args");
    assert!(row.get("secret_shape_env").is_none());
    assert_eq!(row["argv"], json!(["echo", "a", "[secret]", "b"]));
    // In the command's string, which comes first; a shape in the args too is not the one named.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": format!("x-{secret}"), "args": [&secret]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "command");
    assert_eq!((row["secret_shape_in"].as_str(), row["secret_shape"].as_str()), (Some("command"), Some("a GitHub token")), "{row}");
    assert_eq!(row["argv"], json!(["x-[secret]", "[secret]"]));
    // In the env: the variable's name, and the value is in no row.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true", "env": {"A_PLAIN": "ok", "GH_TOKEN": &secret}}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "command");
    assert_eq!((row["secret_shape_in"].as_str(), row["secret_shape_env"].as_str()), (Some("env"), Some("GH_TOKEN")), "{row}");
    assert_eq!(row["env_names"], json!(["A_PLAIN", "GH_TOKEN"]));
    assert!(row.get("secret_env_allowed").is_none());
    // A command with no shape has none of the three keys, and the value is nowhere.
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "ls"}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "command");
    assert!(row.get("secret_shape").is_none() && row.get("secret_shape_in").is_none(), "{row}");
    let all = rows(&h, "command").iter().map(Value::to_string).collect::<String>();
    assert!(!all.contains(&secret), "{all}");
    log_free(&h, &secret);
    // The record, the list and the logs of a command give back no value.
    let id = rows(&h, "command")[0]["cmd"].as_str().unwrap().to_string();
    for rest in [format!("/commands/{id}"), "/commands".to_string(), format!("/commands/{id}/logs")] {
        let r = h.call("assistant", "GET", &sb(&name, &rest), None).await;
        assert!(!text(&r).contains(&secret), "{rest}: {}", text(&r));
    }
}

#[tokio::test]
async fn a_secret_shape_is_still_refused_without_the_key_and_the_operators_pattern_is_recorded() {
    let h = start_with(|s| config(s).replacen("db_path", "secret_patterns_extra = [\"vcp_[A-Za-z0-9]{20}\"]\ndb_path", 1)).await;
    let secret = token();
    for c in ["chatbot-b", "chatbot-a"] {
        let name = h.create(c, json!({"profile": "github"})).await;
        let trusted = c == "chatbot-a";
        // chatbot-a is trusted (with `widen` written): the shape is recorded for it too.
        let r = h.call(c, "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": [&secret]}))).await;
        if trusted {
            assert_eq!(r.status, 200, "{}", text(&r));
        } else {
            rc_is(&r, (403, "broker_secret"));
        }
        let r = h.call(c, "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "env": {"T": &secret}}))).await;
        if trusted {
            assert_eq!(r.status, 200, "{}", text(&r));
        } else {
            rc_is(&r, (403, "broker_secret"));
        }
    }
    let refused: Vec<Value> = all_rows(&h, "command").into_iter().filter(|r| r.get("refused").is_some()).collect();
    assert_eq!(refused, vec![json!({"refused": "broker_secret"}); 2], "chatbot-b's two, by their code alone");
    // The operator's own pattern: recorded, as the kind says.
    let name = h.create("assistant", json!({})).await;
    let mine = format!("{}{}", "vc", "p_abcdefghij0123456789");
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": [&mine]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "command");
    assert_eq!(row["secret_shape_in"], "args", "{row}");
    assert_eq!(row["argv"], json!(["echo", "[secret]"]));
    assert!(!holds(&db_bytes(&h), &mine));
    assert!(!holds(&db_bytes(&h), &secret));
}

#[tokio::test]
async fn an_uploads_secret_check_is_the_clients_own_even_when_it_is_trusted() {
    let h = start_with(|s| config(s).replacen("[clients.assistant]\n", "[clients.assistant]\nuploads_secret_check = true\n", 1)).await;
    let name = h.create("assistant", json!({"profile": "deny-all"})).await;
    let tree = targz(&[("leak.txt", token().as_bytes())]);
    let r = h.send("assistant", &Req::new("PUT", &sb(&name, "/files")).gzip(tree)).await;
    rc_is(&r, (403, "broker_secret"));
}

#[tokio::test]
async fn a_trusted_clients_create_env_with_a_secret_shape_goes_ahead_and_the_row_names_it() {
    let h = start_with(config).await;
    let secret = token();
    let name = h.create("assistant", json!({"env": {"PLAIN": "ok", "GH_TOKEN": &secret}})).await;
    let row = last(&h, "create");
    assert_eq!((row["secret_shape"].as_str(), row["secret_shape_in"].as_str(), row["secret_shape_env"].as_str()), (Some("a GitHub token"), Some("env"), Some("GH_TOKEN")), "{row}");
    assert_eq!(row["env_names"], json!(["GH_TOKEN", "PLAIN"]));
    assert!(!all_rows(&h, "create").iter().any(|r| r.to_string().contains(&secret)));
    // The sandbox's own record, its list and a command's rows give back no value.
    for rest in ["", "/commands"] {
        let r = h.call("assistant", "GET", &sb(&name, rest), None).await;
        assert!(!text(&r).contains(&secret), "{rest}: {}", text(&r));
    }
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "true"}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(rows(&h, "command").iter().all(|r| !r.to_string().contains(&secret)));
    // A client without the key is refused, a code alone.
    let r = h.call("chatbot-b", "POST", "/v1/sandboxes", Some(json!({"profile": "deny-all", "env": {"T": &secret}}))).await;
    rc_is(&r, (403, "broker_secret"));
    assert!(!text(&r).contains(&secret));
    // A deleted sandbox keeps no env.
    let env_of = |n: &str| h.sql::<Option<String>>(&format!("SELECT env FROM sandboxes WHERE name = '{n}'"));
    assert!(env_of(&name).is_some_and(|e| e.contains(&secret)), "a live sandbox's env is its commands'");
    assert_eq!(h.call("assistant", "DELETE", &sb(&name, ""), None).await.status, 204);
    assert_eq!(env_of(&name), None);
    // Nor does the database file or its write-ahead log: the clearing truncates the log.
    assert!(!holds(&db_bytes(&h), &secret), "the token is in broker.db or broker.db-wal after the delete");
}

#[tokio::test]
async fn a_stop_that_deletes_and_a_database_from_before_both_leave_no_env() {
    let h = start_with(config).await;
    // Not persistent: its stop deletes it (after_stop).
    let a = h.create("chatbot-b", json!({"profile": "deny-all", "env": {"K": "v1"}})).await;
    let env_of = |n: &str| h.sql::<Option<String>>(&format!("SELECT env FROM sandboxes WHERE name = '{n}'"));
    assert!(env_of(&a).is_some());
    h.stop("chatbot-b", &a).await;
    h.until("deleted", |h| h.status_of(&a) == "deleted").await;
    assert_eq!(env_of(&a), None);
    // An old deleted row that kept its env: cleared when the database is opened.
    let b = h.create("chatbot-b", json!({"profile": "deny-all", "env": {"K": "v2"}})).await;
    h.sql_exec("UPDATE sandboxes SET status = 'deleted' WHERE name = ?1", [&b]);
    assert!(env_of(&b).is_some());
    let _second = restart(&h, |s| s).await;
    assert_eq!(env_of(&b), None);
}

#[tokio::test]
async fn a_private_keys_body_is_not_in_a_trusted_clients_command_row() {
    let h = start_with(config).await;
    let name = h.create("assistant", json!({})).await;
    let key = format!("{}{}\nQkFTRTY0Qk9EWUxJTkU=\nU0VDUkVUQk9EWQ==\n{}{}", "-----BEGIN OPENSSH ", "PRIVATE KEY-----", "-----END OPENSSH ", "PRIVATE KEY-----");
    let r = h.call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": [&key, "tail"]}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let row = last(&h, "command");
    assert_eq!(row["secret_shape"], "a private key", "{row}");
    assert_eq!(row["argv"], json!(["echo", "[secret]", "tail"]));
    for body in ["QkFTRTY0Qk9EWUxJTkU=", "U0VDUkVUQk9EWQ==", "END OPENSSH"] {
        assert!(!holds(&db_bytes(&h), body), "{body} is in the database");
    }
}

#[tokio::test]
async fn a_failed_create_keeps_no_env() {
    let h = start_with(config).await;
    let secret = token();
    // Over the runner's memory limit: the runner refuses after the row is made.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"mem_mib": 999_999, "env": {"GH_TOKEN": &secret}}))).await;
    assert!(r.status >= 400, "{}", text(&r));
    let rows: i64 = h.sql("SELECT COUNT(*) FROM sandboxes");
    assert!(rows >= 1, "the create made its row before the runner refused it");
    // Neither broker.db nor broker.db-wal holds the token (the clearing truncates the log).
    assert!(!holds(&db_bytes(&h), &secret), "the token is in broker.db or broker.db-wal after a failed create");
    let left: i64 = h.sql("SELECT COUNT(*) FROM sandboxes WHERE env IS NOT NULL");
    assert_eq!(left, 0, "no row of a failed create keeps its env");
}

#[tokio::test]
async fn a_create_with_no_env_stores_null() {
    let h = start_with(config).await;
    let a = h.create("assistant", json!({})).await;
    let b = h.create("assistant", json!({"env": {}})).await;
    let c = h.create("assistant", json!({"env": {"K": "v"}})).await;
    let env_of = |n: &str| h.sql::<Option<String>>(&format!("SELECT env FROM sandboxes WHERE name = '{n}'"));
    assert_eq!((env_of(&a), env_of(&b)), (None, None));
    assert_eq!(env_of(&c).as_deref(), Some("{\"K\":\"v\"}"));
}
