//! A grant's scope narrowed per sandbox (HS-64): on create, on a grants change and
//! on resume, within the client's configured scope.

mod common;
use common::*;
use serde_json::{json, Value};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// `assistant` is tighten-only, `chatbot-a` own-profiles; both have the same grants.
fn config(base: String) -> String {
    let grants = |a: &str| {
        format!(
            "[clients.{a}.grants.\"git.push\"]\n\
             scope = {{ repos = [\"org/*\", \"example-org/one\"], branch_prefix = \"bot/\" }}\n\
             [clients.{a}.grants.\"github.fork\"]\n\
             scope = {{ owner = [\"friend\", \"other\"] }}\n\
             [clients.{a}.grants.\"git.fetch\"]\n\
             scope = {{ repos = [\"org/*\"] }}\n\
             [clients.{a}.grant_sets]\n\
             push = [\"git.push\"]\n\
             fork = [\"github.fork\"]\n\
             both = [\"git.push\", \"github.fork\"]\n"
        )
    };
    format!("{base}\n{}{}", grants("assistant"), grants("chatbot-a"))
}

fn vm_grants(h: &H, name: &str) -> Value {
    h.fake.lock().unwrap().vms[&h.vm_id(name)].grants.clone().unwrap()
}

fn scope(h: &H, name: &str, cap: &str) -> Value {
    vm_grants(h, name)[cap]["scope"].clone()
}

async fn put(h: &H, client: &str, name: &str, body: Value) -> (u16, String, Value) {
    let r = h.call(client, "PUT", &sb(name, "/grants"), Some(body)).await;
    let code = if r.status < 300 { String::new() } else { r.code() };
    (r.status, code, r.json())
}

fn message(v: &Value) -> String {
    v["error"]["message"].as_str().or(v["message"].as_str()).unwrap_or_default().to_string()
}

#[tokio::test]
async fn a_create_narrows_and_the_runner_gets_the_effective_scope() {
    let h = start_with(config).await;
    let name = h
        .create(
            "assistant",
            json!({"grant_set": "both", "narrow": {
                "git.push": {"repos": ["org/the-fork"], "branch_prefix": "bot/job-42/"},
                "github.fork": {"owner": ["friend"]},
            }}),
        )
        .await;
    assert_eq!(
        scope(&h, &name, "git.push"),
        json!({"repos": ["org/the-fork"], "branch_prefix": "bot/job-42/"})
    );
    assert_eq!(scope(&h, &name, "github.fork"), json!({"owner": ["friend"]}));
    h.stop("assistant", &name).await;
    // Another sandbox with no narrow has the configured scopes.
    let plain = h.create("assistant", json!({"grant_set": "both"})).await;
    assert_eq!(
        scope(&h, &plain, "git.push"),
        json!({"repos": ["org/*", "example-org/one"], "branch_prefix": "bot/"})
    );
    h.stop("assistant", &plain).await;
    // A narrow that omits a key keeps the configured one; `owner/*` is within `org/*`.
    let part = h
        .create("assistant", json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/*"]}}}))
        .await;
    assert_eq!(scope(&h, &part, "git.push"), json!({"repos": ["org/*"], "branch_prefix": "bot/"}));
    h.stop("assistant", &part).await;
    // Repos compare lowercased, with `.git` off: the case and the suffix are accepted (`org/*`
    // covers the repository), and the scope is kept and sent as written.
    let cased = h
        .create("assistant", json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["ORG/Thing.git"]}}}))
        .await;
    assert_eq!(scope(&h, &cased, "git.push"), json!({"repos": ["ORG/Thing.git"], "branch_prefix": "bot/"}));
    let stored: String = h.sql(&format!("SELECT grant_scopes FROM sandboxes WHERE name = '{cased}'"));
    assert_eq!(
        serde_json::from_str::<Value>(&stored).unwrap(),
        json!({"git.push": {"repos": ["ORG/Thing.git"], "branch_prefix": "bot/"}})
    );
}

#[tokio::test]
async fn a_narrow_outside_the_configured_scope_is_widen_and_a_malformed_one_is_bad() {
    let h = start_with(config).await;
    let create = |narrow: Value| {
        let h = &h;
        async move {
            let r = h
                .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grant_set": "both", "narrow": narrow})))
                .await;
            (r.status, if r.status < 300 { String::new() } else { r.code() }, message(&r.json()))
        }
    };
    for (narrow, key) in [
        (json!({"git.push": {"repos": ["other/x"]}}), "repos"),
        (json!({"git.push": {"repos": ["example-org/*"]}}), "repos"),
        (json!({"git.push": {"branch_prefix": "feature/"}}), "branch_prefix"),
        (json!({"git.push": {"branch_prefix": "bo"}}), "branch_prefix"),
        (json!({"github.fork": {"owner": ["friend", "stranger"]}}), "owner"),
    ] {
        let (status, code, msg) = create(narrow.clone()).await;
        assert_eq!((status, code.as_str()), (403, "broker_widen"), "{narrow}: {msg}");
        let cap = narrow.as_object().unwrap().keys().next().unwrap().clone();
        assert!(msg.contains(&format!("narrow.\"{cap}\".{key}")), "{msg}");
        assert!(msg.contains("is not within this client's scope"), "{msg}");
    }
    let (_, _, msg) = create(json!({"git.push": {"repos": ["other/x"]}})).await;
    assert_eq!(msg, "narrow.\"git.push\".repos: \"other/x\" is not within this client's scope for git.push");

    for narrow in [
        json!("org/x"),
        json!(["git.push"]),
        json!({"git.push": "org/x"}),
        json!({"git.push": {"repos": "org/x"}}),
        json!({"git.push": {"repos": []}}),
        json!({"git.push": {"repos": ["org"]}}),
        json!({"git.push": {"branch_prefix": ["bot/"]}}),
        json!({"git.push": {"branch_prefix": "bot/../x"}}),
        json!({"github.fork": {"owner": "friend"}}),
        json!({"github.fork": {"owner": ["a/b"]}}),
        json!({"git.fetch": {"repos": ["org/x"]}}),
        json!({"nope.cap": {"repos": ["org/x"]}}),
    ] {
        let (status, code, msg) = create(narrow.clone()).await;
        assert_eq!((status, code.as_str()), (400, "broker_bad_request"), "{narrow}: {msg}");
        if narrow.is_object() {
            let cap = narrow.as_object().unwrap().keys().next().unwrap();
            assert!(msg.contains(&format!("narrow.\"{cap}\"")), "{msg}");
        }
    }
}

#[tokio::test]
async fn a_put_that_only_narrows_is_allowed_under_both_rules() {
    let h = start_with(config).await;
    for client in ["assistant", "chatbot-a"] {
        let name = h.create(client, json!({"grant_set": "push"})).await;
        let (status, _, body) = put(
            &h,
            client,
            &name,
            json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}),
        )
        .await;
        assert_eq!(status, 200, "{client}: {body}");
        assert_eq!(scope(&h, &name, "git.push")["repos"], json!(["org/a"]), "{client}");
        // Narrower still.
        let (status, ..) = put(
            &h,
            client,
            &name,
            json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"], "branch_prefix": "bot/job-1/"}}}),
        )
        .await;
        assert_eq!(status, 200, "{client}");
        assert_eq!(
            scope(&h, &name, "git.push"),
            json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/"})
        );
        // The same grants again, no narrow: the stored scope stays.
        let (status, ..) = put(&h, client, &name, json!({"grants": ["git.push"]})).await;
        assert_eq!(status, 200, "{client}");
        assert_eq!(scope(&h, &name, "git.push")["branch_prefix"], json!("bot/job-1/"));
        // Out of the configured scope, or not among the grants, or malformed.
        let (status, code, _) = put(
            &h,
            client,
            &name,
            json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["other/x"]}}}),
        )
        .await;
        assert_eq!((status, code.as_str()), (403, "broker_widen"), "{client}");
        let (status, code, _) = put(
            &h,
            client,
            &name,
            json!({"grants": ["git.push"], "narrow": {"github.fork": {"owner": ["friend"]}}}),
        )
        .await;
        assert_eq!((status, code.as_str()), (400, "broker_bad_request"), "{client}");
        let (status, code, _) = put(&h, client, &name, json!({"narrow": {"git.push": {"repos": ["org/a"]}}})).await;
        assert_eq!((status, code.as_str()), (400, "broker_bad_request"), "{client}");
        // Nothing of the refused ones took.
        assert_eq!(
            scope(&h, &name, "git.push"),
            json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/"})
        );
    }
}

#[tokio::test]
async fn a_put_that_widens_a_scope_is_refused_by_tighten_only_and_allowed_by_own_profiles() {
    let h = start_with(config).await;
    for (client, allowed) in [("assistant", false), ("chatbot-a", true)] {
        let name = h.create(client, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}})).await;
        // Same grants, a scope past the current one but within the configured.
        let (status, code, _) = put(
            &h,
            client,
            &name,
            json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/b"]}}}),
        )
        .await;
        if allowed {
            assert_eq!(status, 200, "{client}");
            assert_eq!(scope(&h, &name, "git.push")["repos"], json!(["org/b"]));
        } else {
            assert_eq!((status, code.as_str()), (403, "broker_widen"), "{client}");
            assert_eq!(scope(&h, &name, "git.push")["repos"], json!(["org/a"]), "the grant is as it was");
        }
    }
}

#[tokio::test]
async fn the_fork_flow_runs_under_own_profiles_and_its_second_step_is_refused_by_tighten_only() {
    let h = start_with(config).await;
    for (client, allowed) in [("assistant", false), ("chatbot-a", true)] {
        let name = h.create(client, json!({"grants": []})).await;
        // Step 1: the fork grant, narrowed to the friend's project (a widen from nothing).
        let (s1, c1, _) = put(
            &h,
            client,
            &name,
            json!({"grant_set": "fork", "narrow": {"github.fork": {"owner": ["friend"]}}}),
        )
        .await;
        // Step 2: a set holding git.push, narrowed to the fork.
        let (s2, c2, _) = put(
            &h,
            client,
            &name,
            json!({"grant_set": "push", "narrow": {"git.push": {"repos": ["org/the-fork"]}}}),
        )
        .await;
        if allowed {
            assert_eq!((s1, s2), (200, 200), "{client}");
            assert_eq!(scope(&h, &name, "git.push")["repos"], json!(["org/the-fork"]));
        } else {
            assert_eq!((s1, c1.as_str()), (403, "broker_widen"), "{client}");
            assert_eq!((s2, c2.as_str()), (403, "broker_widen"), "{client}");
        }
    }
}

#[tokio::test]
async fn the_scope_survives_stop_and_resume_and_a_resume_only_narrows() {
    let h = start_with(config).await;
    let name = h
        .create(
            "assistant",
            json!({"persistent": true, "grants": ["git.push"],
                   "narrow": {"git.push": {"repos": ["org/a", "org/b"], "branch_prefix": "bot/job-1/"}}}),
        )
        .await;
    h.stop("assistant", &name).await;
    // A bare resume reuses the stored scope.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let want = json!({"repos": ["org/a", "org/b"], "branch_prefix": "bot/job-1/"});
    assert_eq!(scope(&h, &name, "git.push"), want);
    // A resume of the running sandbox, wider than stored: refused, whatever the config says.
    for narrow in [
        json!({"git.push": {"repos": ["org/c"], "branch_prefix": "bot/job-1/"}}),
        json!({"git.push": {"repos": ["org/a"], "branch_prefix": "bot/"}}),
    ] {
        let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"narrow": narrow}))).await;
        assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{narrow}");
    }
    assert_eq!(scope(&h, &name, "git.push"), want);
    // Stopped, the same: wider is refused and narrower is allowed, and keeps.
    h.stop("assistant", &name).await;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/resume"),
            Some(json!({"narrow": {"git.push": {"repos": ["org/a", "org/b", "org/c"], "branch_prefix": "bot/job-1/"}}})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/resume"),
            Some(json!({"narrow": {"git.push": {"repos": ["org/a"], "branch_prefix": "bot/job-1/x/"}}})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let narrower = json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/x/"});
    assert_eq!(scope(&h, &name, "git.push"), narrower);
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(scope(&h, &name, "git.push"), narrower);
    // A resume on a grants selection keeps the stored scope of what it keeps.
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"grants": ["git.push"]}))).await;
    assert_eq!(r.status, 200);
    assert_eq!(scope(&h, &name, "git.push"), narrower);
    // Dropping the grant drops its scope: a later grant has the configured one.
    let (status, ..) = put(&h, "assistant", &name, json!({"grants": []})).await;
    assert_eq!(status, 200);
    let stored: Option<String> = h.sql(&format!("SELECT grant_scopes FROM sandboxes WHERE name = '{name}'"));
    assert_eq!(stored, None);
}

#[tokio::test]
async fn a_stored_scope_past_a_tightened_config_is_refused_until_a_narrow_replaces_it() {
    let h = start_with(config).await;
    let name = h
        .create(
            "assistant",
            json!({"persistent": true, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/b"]}}}),
        )
        .await;
    h.stop("assistant", &name).await;
    // The operator tightens the config to `example-org/one` and restarts: the stored scope is
    // as the row holds it, which is set here as it is after a tighten.
    let stale = json!({"git.push": {"repos": ["other/x"], "branch_prefix": "bot/"}}).to_string();
    h.sql_exec("UPDATE sandboxes SET grant_scopes = ?1 WHERE name = ?2", rusqlite::params![stale, name]);
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", String::from_utf8_lossy(&r.body));
    let msg = message(&r.json());
    assert!(msg.contains("git.push") && msg.contains("repos") && msg.contains("config changed"), "{msg}");
    // A grants selection that keeps it is refused the same, and the runner was not sent it.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"grants": ["git.push"]}))).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    // A narrow within the configured scope replaces it.
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/resume"),
            Some(json!({"narrow": {"git.push": {"repos": ["example-org/one"]}}})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(scope(&h, &name, "git.push")["repos"], json!(["example-org/one"]));
    // The same on a grants change of a running sandbox.
    h.sql_exec("UPDATE sandboxes SET grant_scopes = ?1 WHERE name = ?2", rusqlite::params![stale, name]);
    let (status, code, _) = put(&h, "assistant", &name, json!({"grants": ["git.push"]})).await;
    assert_eq!((status, code.as_str()), (403, "broker_widen"));
    let (status, ..) = put(
        &h,
        "assistant",
        &name,
        json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}),
    )
    .await;
    // (the stale scope is void, so the narrow is judged against the configured one)
    assert_eq!(status, 200);
    // A stored scope still within the config resumes as before.
    h.stop("assistant", &name).await;
    let ok = json!({"git.push": {"repos": ["org/c"], "branch_prefix": "bot/x/"}}).to_string();
    h.sql_exec("UPDATE sandboxes SET grant_scopes = ?1 WHERE name = ?2", rusqlite::params![ok, name]);
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/c"], "branch_prefix": "bot/x/"}));
}

#[tokio::test]
async fn a_narrow_keeps_the_current_value_of_the_keys_it_omits() {
    let h = start_with(config).await;
    // own-profiles: a key is widened back only when stated, within the configured scope.
    let name = h
        .create(
            "chatbot-a",
            json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"], "branch_prefix": "bot/job-1/"}}}),
        )
        .await;
    let (status, ..) = put(&h, "chatbot-a", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/b"]}}})).await;
    assert_eq!(status, 200);
    assert_eq!(
        scope(&h, &name, "git.push"),
        json!({"repos": ["org/b"], "branch_prefix": "bot/job-1/"}),
        "the prefix the narrow left out is kept, not the configured one"
    );
    let (status, ..) = put(&h, "chatbot-a", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"branch_prefix": "bot/"}}})).await;
    assert_eq!(status, 200, "stated, within the configured scope: widened");
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/b"], "branch_prefix": "bot/"}));
    // A grant newly selected starts from the configured scope.
    let (status, ..) = put(&h, "chatbot-a", &name, json!({"grant_set": "both", "narrow": {"github.fork": {"owner": ["friend"]}}})).await;
    assert_eq!(status, 200);
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/b"], "branch_prefix": "bot/"}), "the held grant keeps its scope");
    assert_eq!(scope(&h, &name, "github.fork"), json!({"owner": ["friend"]}));

    // tighten-only: one key narrowed without restating the others; a key restated wider is a widen.
    let name = h
        .create(
            "assistant",
            json!({"persistent": true, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a", "org/b"], "branch_prefix": "bot/job-1/"}}}),
        )
        .await;
    let (status, ..) = put(&h, "assistant", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}})).await;
    assert_eq!(status, 200);
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/"}));
    for wider in [json!({"branch_prefix": "bot/"}), json!({"repos": ["org/a", "org/b"]})] {
        let (status, code, _) = put(&h, "assistant", &name, json!({"grants": ["git.push"], "narrow": {"git.push": wider}})).await;
        assert_eq!((status, code.as_str()), (403, "broker_widen"), "{wider}");
    }
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/"}));
    // A resume narrows one key and keeps the rest.
    h.stop("assistant", &name).await;
    let r = h
        .call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"narrow": {"git.push": {"branch_prefix": "bot/job-1/x/"}}})))
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/x/"}));
}

#[tokio::test]
async fn a_copy_of_a_narrowed_source_may_not_widen_under_tighten_only() {
    let h = start_with(config).await;
    for (client, allowed) in [("assistant", false), ("chatbot-a", true)] {
        let src = h
            .create(client, json!({"persistent": true, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
            .await;
        h.stop(client, &src).await;
        let r = h
            .call(client, "POST", "/v1/sandboxes", Some(json!({"source": {"from": src}, "grants": ["git.push"]})))
            .await;
        if allowed {
            assert_eq!(r.status, 201, "{client}: {}", String::from_utf8_lossy(&r.body));
            let copy = r.json()["name"].as_str().unwrap().to_string();
            assert_eq!(scope(&h, &copy, "git.push")["repos"], json!(["org/*", "example-org/one"]));
            h.stop(client, &copy).await;
        } else {
            assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{client}");
        }
        // The same scope as the source's is no widen under either rule.
        let r = h
            .call(
                client,
                "POST",
                "/v1/sandboxes",
                Some(json!({"source": {"from": src}, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}})),
            )
            .await;
        assert_eq!(r.status, 201, "{client}: {}", String::from_utf8_lossy(&r.body));
        let copy = r.json()["name"].as_str().unwrap().to_string();
        assert_eq!(scope(&h, &copy, "git.push")["repos"], json!(["org/a"]));
        h.stop(client, &copy).await;
    }
}

#[tokio::test]
async fn a_revoke_clears_the_scopes_and_a_resume_after_it_has_none() {
    let h = start_ctl_with(config).await;
    let name = h
        .create("assistant", json!({"persistent": true, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
        .await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let stored: Option<String> = h.sql(&format!("SELECT grant_scopes FROM sandboxes WHERE name = '{name}'"));
    assert_eq!(stored, None);
    h.stop("assistant", &name).await;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(vm_grants(&h, &name), json!({}));
    // Neither a grant nor a narrow comes back by a resume.
    h.stop("assistant", &name).await;
    for body in [json!({"grants": ["git.push"]}), json!({"narrow": {"git.push": {"repos": ["org/a"]}}})] {
        let r = h.call("assistant", "POST", &sb(&name, "/resume"), Some(body.clone())).await;
        assert!(r.status == 403 || r.status == 400, "{body}: {}", r.status);
    }
}

#[tokio::test]
async fn unreadable_stored_scopes_fail_closed() {
    let h = start_with(config).await;
    let name = h
        .create("chatbot-a", json!({"persistent": true, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
        .await;
    h.stop("chatbot-a", &name).await;
    h.sql_exec("UPDATE sandboxes SET grant_scopes = 'not json' WHERE name = ?1", rusqlite::params![name]);
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"));
    assert!(message(&r.json()).contains("unreadable"), "{}", message(&r.json()));
    let r = h
        .call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"source": {"from": name}, "grants": ["git.push"]})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"));
    // Nothing was sent to a runner that would have the wider configured scope.
    let r = h.call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({"narrow": {"git.push": {"repos": ["org/a"]}}}))).await;
    assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"));
    // And a running sandbox's grants change.
    let live = h.create("chatbot-a", json!({"grants": ["git.push"]})).await;
    h.sql_exec("UPDATE sandboxes SET grant_scopes = '[1]' WHERE name = ?1", rusqlite::params![live]);
    let (status, code, _) = put(&h, "chatbot-a", &live, json!({"grants": ["git.push"]})).await;
    assert_eq!((status, code.as_str()), (500, "broker_internal"));
}

#[tokio::test]
async fn the_audit_shows_a_change_of_scopes_and_its_lifting() {
    let h = start_with(config).await;
    let name = h
        .create("chatbot-a", json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
        .await;
    let latest = |kind: &str| -> Value {
        let d: String = h.sql(&format!(
            "SELECT details FROM audit WHERE kind = '{kind}' AND sandbox = '{name}' ORDER BY rowid DESC LIMIT 1"
        ));
        serde_json::from_str(&d).unwrap()
    };
    let (status, ..) = put(&h, "chatbot-a", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a", "org/b"]}}})).await;
    assert_eq!(status, 200);
    assert_eq!(latest("grants")["scopes"]["git.push"]["repos"], json!(["org/a", "org/b"]));
    // A change that leaves the scopes alone says nothing of them.
    let (status, ..) = put(&h, "chatbot-a", &name, json!({"grants": ["git.push"]})).await;
    assert_eq!(status, 200);
    assert!(latest("grants").get("scopes").is_none(), "{}", latest("grants"));
    // Lifting the narrowing (the configured scope stated back) records `{}`.
    let (status, ..) = put(
        &h,
        "chatbot-a",
        &name,
        json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/*", "example-org/one"], "branch_prefix": "bot/"}}}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(latest("grants")["scopes"], json!({}));
}

fn flags_config(base: String) -> String {
    format!(
        "{}\n[clients.assistant.grants.\"git.flags\"]\n\
         scope = {{ repos = [\"org/*\"], allow_tags = false, allow_update_existing = true, allow_delete = false, protected_refs = [\"refs/heads/main\"] }}\n\
         [clients.assistant.grants.\"git.del\"]\n\
         scope = {{ repos = [\"org/*\"], allow_delete = true, allow_update_existing = true }}\n",
        config(base)
    )
}

#[tokio::test]
async fn the_push_flags_and_protected_refs_narrow_only_one_way() {
    let h = start_with(flags_config).await;
    let create = |narrow: Value| {
        let h = &h;
        async move {
            let r = h
                .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["git.flags"], "narrow": {"git.flags": narrow}})))
                .await;
            (r.status, if r.status < 300 { String::new() } else { r.code() }, r)
        }
    };
    for (narrow, want) in [
        (json!({"allow_tags": true}), (403, "broker_widen")),
        (json!({"allow_delete": true}), (403, "broker_widen")),
        (json!({"protected_refs": ["refs/heads/x"]}), (403, "broker_widen")),
        (json!({"allow_tags": "no"}), (400, "broker_bad_request")),
        (json!({"allow_update_existing": 1}), (400, "broker_bad_request")),
        (json!({"protected_refs": "refs/heads/main"}), (400, "broker_bad_request")),
    ] {
        let (status, code, _) = create(narrow.clone()).await;
        assert_eq!((status, code.as_str()), want, "{narrow}");
    }
    // The gateway's combination rule is the broker's 400 too, in words, before any runner call.
    let r = h
        .call(
            "assistant",
            "POST",
            "/v1/sandboxes",
            Some(json!({"grants": ["git.del"], "narrow": {"git.del": {"allow_update_existing": false}}})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"));
    assert!(message(&r.json()).contains("delete, then create"), "{}", message(&r.json()));
    let (status, _, r) = create(json!({"allow_update_existing": false, "allow_tags": false, "protected_refs": ["refs/heads/main", "refs/heads/x"]})).await;
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&r.body));
    let name = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(
        scope(&h, &name, "git.flags"),
        json!({"repos": ["org/*"], "allow_tags": false, "allow_update_existing": false, "allow_delete": false,
               "protected_refs": ["refs/heads/main", "refs/heads/x"]})
    );
}

#[tokio::test]
async fn a_refusal_by_the_gateway_leaves_the_stored_scope_and_grants() {
    let h = start_with(config).await;
    let name = h
        .create("chatbot-a", json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
        .await;
    let before: (String, Option<String>) = {
        let q = |col: &str| -> Option<String> { h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'")) };
        (q("grants").unwrap(), q("grant_scopes"))
    };
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("PUT /v1/vms/{vm}/grants "),
        400,
        json!({"error": {"code": "grant_refused", "message": "capability registration failed: the gateway refused a grant", "grant": "git.push", "word": "over_ceiling"}}),
    ));
    let (status, code, _) = put(&h, "chatbot-a", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/b"]}}})).await;
    assert_eq!((status, code.as_str()), (409, "broker_grant_refused"));
    assert_eq!(h.sql::<String>(&format!("SELECT status FROM sandboxes WHERE name = '{name}'")), "running");
    let after: (String, Option<String>) = {
        let q = |col: &str| -> Option<String> { h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'")) };
        (q("grants").unwrap(), q("grant_scopes"))
    };
    assert_eq!(before, after, "the row is as it was ({status} {code})");
}

#[tokio::test]
async fn a_grant_the_gateway_refuses_on_a_live_change_is_409_and_nothing_stops() {
    let h = start_with(config).await;
    let name = h
        .create("chatbot-a", json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
        .await;
    let row = |col: &str| -> Option<String> { h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'")) };
    let before = (row("grants"), row("grant_scopes"), row("status"));
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("PUT /v1/vms/{vm}/grants "),
        400,
        json!({"error": {"code": "grant_refused", "message": "capability registration failed: the gateway refused a grant", "grant": "git.push", "word": "bad_scope"}}),
    ));
    let (status, code, _) = put(&h, "chatbot-a", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/b"]}}})).await;
    assert_eq!((status, code.as_str()), (409, "broker_grant_refused"));
    assert_eq!((row("grants"), row("grant_scopes"), row("status")), before);
    assert_eq!(before.2.as_deref(), Some("running"));
    assert_eq!(scope(&h, &name, "git.push")["repos"], json!(["org/a"]), "the guest holds what it held");
    // Any other runner failure still stops the guest (an old runner's 500, say).
    h.fake.lock().unwrap().fail_on = Some((
        format!("PUT /v1/vms/{vm}/grants "),
        500,
        json!({"error": {"code": "internal", "message": "capability registration failed"}}),
    ));
    let (status, ..) = put(&h, "chatbot-a", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/b"]}}})).await;
    assert!(status >= 500, "{status}");
    // (a non-persistent sandbox's stop deletes it)
    assert_ne!(row("status").as_deref(), Some("running"));
}

#[tokio::test]
async fn a_resume_the_gateway_refuses_writes_nothing() {
    let h = start_with(config).await;
    let name = h
        .create("chatbot-a", json!({"persistent": true, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
        .await;
    h.stop("chatbot-a", &name).await;
    let row = |col: &str| -> Option<String> { h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'")) };
    let before = (row("grants"), row("grant_scopes"), row("status"));
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/start "),
        400,
        json!({"error": {"code": "grant_refused", "message": "capability registration failed: the gateway refused a grant", "grant": "git.push", "word": "bad_scope"}}),
    ));
    let r = h
        .call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({"narrow": {"git.push": {"repos": ["org/b"]}}})))
        .await;
    assert!(r.status >= 400, "{}", r.status);
    assert_eq!((row("grants"), row("grant_scopes"), row("status")), before);
}

#[tokio::test]
async fn only_the_stored_keys_past_a_tightened_config_are_voided() {
    let h = start_with(config).await;
    let name = h
        .create(
            "assistant",
            json!({"persistent": true, "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/b"], "branch_prefix": "bot/job-1/"}}}),
        )
        .await;
    // As if the config had been tightened to org/a: the stored repos are past it, the prefix is not.
    let stale = json!({"git.push": {"repos": ["other/x"], "branch_prefix": "bot/job-1/"}}).to_string();
    h.sql_exec("UPDATE sandboxes SET grant_scopes = ?1 WHERE name = ?2", rusqlite::params![stale, name]);
    let (status, ..) = put(&h, "assistant", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}})).await;
    assert_eq!(status, 200);
    assert_eq!(
        scope(&h, &name, "git.push"),
        json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/"}),
        "the prefix that was within the config stands"
    );
    let (status, code, _) = put(&h, "assistant", &name, json!({"grants": ["git.push"], "narrow": {"git.push": {"branch_prefix": "bot/"}}})).await;
    assert_eq!((status, code.as_str()), (403, "broker_widen"), "restating it wider is a widen under tighten-only");
    // The same on a resume.
    h.stop("assistant", &name).await;
    h.sql_exec("UPDATE sandboxes SET grant_scopes = ?1 WHERE name = ?2", rusqlite::params![stale, name]);
    let r = h
        .call("assistant", "POST", &sb(&name, "/resume"), Some(json!({"narrow": {"git.push": {"repos": ["org/a"]}}})))
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/a"], "branch_prefix": "bot/job-1/"}));
}

#[tokio::test]
async fn a_running_resume_the_gateway_refuses_is_409_and_stops_nothing() {
    let h = start_with(config).await;
    let name = h
        .create("chatbot-a", json!({"grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/a"]}}}))
        .await;
    let row = |col: &str| -> Option<String> { h.sql(&format!("SELECT {col} FROM sandboxes WHERE name = '{name}'")) };
    let before = (row("grants"), row("grant_scopes"), row("status"), row("session_id"));
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("PUT /v1/vms/{vm}/grants "),
        400,
        json!({"error": {"code": "grant_refused", "message": "capability registration failed: the gateway refused a grant", "grant": "git.push", "word": "bad_scope"}}),
    ));
    let r = h
        .call("chatbot-a", "POST", &sb(&name, "/resume"), Some(json!({"narrow": {"git.push": {"repos": ["org/a"], "branch_prefix": "bot/x/"}}})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!((row("grants"), row("grant_scopes"), row("status"), row("session_id")), before);
    assert_eq!(before.2.as_deref(), Some("running"));
    // The whole scope the guest holds, not a key the refused swap would also have set: the
    // narrow's `bot/x/` prefix did not arrive.
    assert_eq!(scope(&h, &name, "git.push"), json!({"repos": ["org/a"], "branch_prefix": "bot/"}));
}
