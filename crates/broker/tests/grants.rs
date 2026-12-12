//! Stage 4b capability grant lifecycle tests (`R-10`, `R-11`, `H-12`, `K-14`, `Q-30`, `Q-31`, `G-15`, `G-9`).

mod common;
use common::*;

/// Headroom past a sweep threshold, so a clock step back under load cannot leave it uncrossed.
const SLACK: i64 = 30;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logs() -> &'static Logs {
    static INIT: OnceLock<Logs> = OnceLock::new();
    INIT.get_or_init(|| {
        let l = Logs::default();
        let w = l.clone();
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter(tracing_subscriber::EnvFilter::new("hostsided=debug,info"))
            .with_writer(move || w.clone())
            .try_init();
        l
    })
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn grants_of(h: &H, name: &str) -> Vec<String> {
    let raw: Option<String> = h.sql(&format!(
        "SELECT grants FROM sandboxes WHERE name = '{name}'"
    ));
    raw.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn metric(m: &str, line: &str) -> Option<i64> {
    m.lines()
        .find_map(|l| l.strip_prefix(line).and_then(|rest| rest.trim().parse().ok()))
}

fn with_caps_config(base: String) -> String {
    format!(
        "{base}\n\
        [clients.assistant.grants.\"gh.read\"]\n\
        scope = {{ repos = [\"org/repo\"] }}\n\
        limits = {{ rpm = 30 }}\n\
        [clients.assistant.grants.\"gh.write\"]\n\
        scope = {{ repos = [\"org/repo\"] }}\n\
        limits = {{ rpm = 5 }}\n\
        [clients.assistant.grants.\"local.kv\"]\n\
        egress = false\n\
        scope = {{ prefix = \"tmp/\" }}\n\
        [clients.assistant.grant_sets]\n\
        readonly = [\"gh.read\", \"local.kv\"]\n\
        full = [\"gh.read\", \"gh.write\", \"local.kv\"]\n\
        local = [\"local.kv\"]\n\
        [clients.chatbot-a.grants.\"gh.read\"]\n\
        scope = {{ repos = [\"org/bot\"] }}\n\
        [clients.chatbot-a.grants.\"docs.search\"]\n\
        egress = false\n\
        [clients.chatbot-a.grant_sets]\n\
        read = [\"gh.read\"]\n\
        docs = [\"docs.search\"]\n\
        both = [\"gh.read\", \"docs.search\"]\n"
    )
}

#[tokio::test]
async fn empty_grants_fast_path_omits_v1_field_and_runner_cap_fields() {
    let _ = logs();
    let h = start().await;
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true})))
        .await;
    assert_eq!(r.status, 201);
    let body = r.json();
    assert!(
        body.get("grants").is_none(),
        "empty-grants fast path omits grants key: {body}"
    );
    let name = body["name"].as_str().unwrap().to_string();

    // GET, list, status, stop all omit `grants` when client has no configured grants.
    let get = h.call("assistant", "GET", &sb(&name, ""), None).await.json();
    assert!(get.get("grants").is_none(), "{get}");
    let list = h.call("assistant", "GET", "/v1/sandboxes", None).await.json();
    assert!(list["sandboxes"][0].get("grants").is_none(), "{list}");
    let status = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert!(status["sandboxes"][0].get("grants").is_none(), "{status}");

    // Runner POST /v1/vms omitted cap_enabled, principal, and grants.
    let create_req = h.reqs_to("POST", "/v1/vms")[0].json();
    assert!(create_req.get("cap_enabled").is_none(), "{create_req}");
    assert!(create_req.get("principal").is_none(), "{create_req}");
    assert!(create_req.get("grants").is_none(), "{create_req}");
    {
        let f = h.fake.lock().unwrap();
        let vm = &f.vms[&h.vm_id(&name)];
        assert!(!vm.cap_enabled);
        assert!(vm.principal.is_none());
        assert!(vm.grants.is_none());
    }

    // Stop also omits `grants`.
    let stop = h.stop("assistant", &name).await.json();
    assert!(stop.get("grants").is_none(), "{stop}");

    // Clients with no caps return 403 broker_widen on non-empty grants/grant_set,
    // and omit `grants` when given explicit `grants: []`.
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["gh.read"]})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grant_set": "read"})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": []})))
        .await;
    assert_eq!(r.status, 201);
    assert!(r.json().get("grants").is_none());

    // `audit` create row omits `grants`.
    let details: String = h.sql(&format!(
        "SELECT details FROM audit WHERE kind = 'create' AND sandbox = '{name}'"
    ));
    let d: Value = serde_json::from_str(&details).unwrap();
    assert!(d.get("grants").is_none(), "{d}");
}

#[tokio::test]
async fn create_subsetting_defaults_refusals_and_exact_principal_stamping() {
    let _ = logs();
    let h = start_with(|s| {
        with_caps_config(s).replace(
            "profiles.open = { mode = \"allow-all\" }",
            "profiles.open = { mode = \"allow-all\" }\ndefault_grant_set = \"readonly\"",
        )
    })
    .await;

    // 1. Default create uses default_grant_set (`readonly`), stamps principal with exact session_id.
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["grants"], json!(["gh.read", "local.kv"]));
    let name = v["name"].as_str().unwrap().to_string();
    let sid = h.sid(&name);
    let audit_sid: String = h.sql(&format!(
        "SELECT session_id FROM sandboxes WHERE name = '{name}'"
    ));
    assert_eq!(sid, audit_sid);
    {
        let f = h.fake.lock().unwrap();
        let vm = &f.vms[&h.vm_id(&name)];
        assert!(vm.cap_enabled);
        assert_eq!(
            vm.principal,
            Some(json!({
                "client": "assistant",
                "sandbox": name,
                "session": sid,
            }))
        );
        assert_eq!(
            vm.grants,
            Some(json!({
                "gh.read": {"scope": {"repos": ["org/repo"]}, "limits": {"rpm": 30}},
                "local.kv": {"scope": {"prefix": "tmp/"}, "limits": {}},
            }))
        );
    }

    // 2. Explicit grants deduplicated & sorted; explicit grant_set; empty grants [].
    let r = h
        .call(
            "assistant",
            "POST",
            "/v1/sandboxes",
            Some(json!({"grants": ["gh.write", "gh.read", "gh.write"]})),
        )
        .await;
    assert_eq!(r.status, 201);
    assert_eq!(r.json()["grants"], json!(["gh.read", "gh.write"]));

    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": []})))
        .await;
    assert_eq!(r.status, 201);
    assert_eq!(r.json()["grants"], json!([]));
    let empty_name = r.json()["name"].as_str().unwrap().to_string();
    {
        let f = h.fake.lock().unwrap();
        let vm = &f.vms[&h.vm_id(&empty_name)];
        assert!(vm.cap_enabled);
        assert_eq!(vm.grants, Some(json!({})));
    }
    h.stop("assistant", &empty_name).await;

    let r = h
        .call(
            "assistant",
            "POST",
            "/v1/sandboxes",
            Some(json!({"grant_set": "full"})),
        )
        .await;
    assert_eq!(r.status, 201);
    assert_eq!(r.json()["grants"], json!(["gh.read", "gh.write", "local.kv"]));

    // 3. Refusals: inline JSON objects, non-array, combining grants+grant_set, widening.
    for (body, expected_status, expected_code) in [
        (json!({"grants": [{"gh.read": {"scope": {}}}]}), 400, "broker_bad_request"),
        (json!({"grants": "gh.read"}), 400, "broker_bad_request"),
        (json!({"grants": ["gh.read"], "grant_set": "readonly"}), 400, "broker_bad_request"),
        (json!({"grants": ["admin.all"]}), 403, "broker_widen"),
        (json!({"grant_set": "nope"}), 403, "broker_widen"),
    ] {
        let resp = h.call("assistant", "POST", "/v1/sandboxes", Some(body.clone())).await;
        assert_eq!(
            (resp.status, resp.code().as_str()),
            (expected_status, expected_code),
            "body={body}"
        );
    }
}

#[tokio::test]
async fn put_grants_under_tighten_only_and_own_profiles() {
    let _ = logs();
    let h = start_with(with_caps_config).await;

    // assistant: tighten-only
    let name = h
        .create("assistant", json!({"grant_set": "full"}))
        .await;
    let r = h
        .call(
            "assistant",
            "PUT",
            &sb(&name, "/grants"),
            Some(json!({"grants": ["gh.read", "local.kv"]})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["grants"], json!(["gh.read", "local.kv"]));
    assert_eq!(grants_of(&h, &name), vec!["gh.read", "local.kv"]);
    assert_eq!(
        h.fake.lock().unwrap().vms[&h.vm_id(&name)].grants,
        Some(json!({
            "gh.read": {"scope": {"repos": ["org/repo"]}, "limits": {"rpm": 30}},
            "local.kv": {"scope": {"prefix": "tmp/"}, "limits": {}},
        }))
    );

    // Widening refused with broker_widen; VM grants unchanged.
    let r = h
        .call(
            "assistant",
            "PUT",
            &sb(&name, "/grants"),
            Some(json!({"grants": ["gh.write"]})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    assert_eq!(grants_of(&h, &name), vec!["gh.read", "local.kv"]);

    // Narrow to empty [].
    let r = h
        .call("assistant", "PUT", &sb(&name, "/grants"), Some(json!({"grants": []})))
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["grants"], json!([]));
    assert_eq!(
        h.fake.lock().unwrap().vms[&h.vm_id(&name)].grants,
        Some(json!({}))
    );

    // Already-running resume preserves/narrows grants and calls runner.grants; widening refused.
    let run_sb = h.create("assistant", json!({"grant_set": "readonly"})).await;
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&run_sb, "/resume"),
            Some(json!({"grants": ["gh.write"]})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&run_sb, "/resume"),
            Some(json!({"grants": ["local.kv"]})),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["grants"], json!(["local.kv"]));
    assert_eq!(
        h.fake.lock().unwrap().vms[&h.vm_id(&run_sb)].grants,
        Some(json!({"local.kv": {"scope": {"prefix": "tmp/"}, "limits": {}}}))
    );

    // Bad bodies rejected 400.
    for bad in [
        json!({}),
        json!({"unknown": 1}),
        json!({"grants": [], "grant_set": "readonly"}),
    ] {
        let r = h.call("assistant", "PUT", &sb(&name, "/grants"), Some(bad.clone())).await;
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{bad}");
    }

    // chatbot-a: own-profiles allows switching between named grant_sets and down to [],
    // but rejects ad-hoc widening.
    let bot_sb = h
        .create("chatbot-a", json!({"grant_set": "read"}))
        .await;
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/grants"),
            Some(json!({"grant_set": "docs"})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["grants"], json!(["docs.search"]));

    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/grants"),
            Some(json!({"grants": ["gh.read", "docs.search"]})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));

    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/grants"),
            Some(json!({"grants": []})),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["grants"], json!([]));

    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["grants"], json!(["gh.read"]));
}

#[tokio::test]
async fn control_revoke_cuts_both_and_resume_never_widens() {
    let _ = logs();
    let h = start_ctl_with(with_caps_config).await;

    // 1. Running sandbox with profile + grants on own-profiles client (`chatbot-a`).
    let bot_sb = h
        .create(
            "chatbot-a",
            json!({"profile": "github", "grant_set": "both", "persistent": true}),
        )
        .await;

    // Control ls shows `grants`.
    let ls = h.ctl("GET", "/control/v1/sandboxes", None).await.json();
    let entry = ls["sandboxes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == bot_sb)
        .unwrap()
        .clone();
    assert_eq!(entry["grants"], json!(["docs.search", "gh.read"]));

    // Control revoke cuts both 1080 (names=[]) and 1081 (grants={}).
    let r = h
        .ctl("POST", &format!("/control/v1/sandboxes/{bot_sb}/revoke"), None)
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let rv = r.json();
    assert_eq!((rv["changed"].as_bool(), rv["stopped"].as_bool()), (Some(true), Some(false)));
    assert_eq!(h.on_runner(&bot_sb), ("running".into(), vec![], false));
    assert_eq!(
        h.fake.lock().unwrap().vms[&h.vm_id(&bot_sb)].grants,
        Some(json!({}))
    );
    assert!(grants_of(&h, &bot_sb).is_empty());

    // Stop + resume preserves revoked [] grants, and resume CANNOT widen even under own-profiles!
    h.stop("chatbot-a", &bot_sb).await;
    let widen_grant_set = h
        .call(
            "chatbot-a",
            "POST",
            &sb(&bot_sb, "/resume"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!(
        (widen_grant_set.status, widen_grant_set.code().as_str()),
        (403, "broker_widen")
    );
    let widen_grants = h
        .call(
            "chatbot-a",
            "POST",
            &sb(&bot_sb, "/resume"),
            Some(json!({"grants": ["gh.read"]})),
        )
        .await;
    assert_eq!(
        (widen_grants.status, widen_grants.code().as_str()),
        (403, "broker_widen")
    );

    let res = h
        .call("chatbot-a", "POST", &sb(&bot_sb, "/resume"), None)
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["grants"], json!([]));
    assert_eq!(
        h.fake.lock().unwrap().vms[&h.vm_id(&bot_sb)].grants,
        Some(json!({}))
    );

    // 2. Resume narrowing stored grants and stamping new session id into principal.
    let assistant_sb = h
        .create(
            "assistant",
            json!({"grant_set": "full", "persistent": true}),
        )
        .await;
    let sid1 = h.sid(&assistant_sb);
    h.stop("assistant", &assistant_sb).await;
    let res = h
        .call(
            "assistant",
            "POST",
            &sb(&assistant_sb, "/resume"),
            Some(json!({"grants": ["local.kv"]})),
        )
        .await;
    assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
    assert_eq!(res.json()["grants"], json!(["local.kv"]));
    let sid2 = h.sid(&assistant_sb);
    assert_ne!(sid1, sid2);
    {
        let f = h.fake.lock().unwrap();
        let vm = &f.vms[&h.vm_id(&assistant_sb)];
        assert_eq!(
            vm.principal,
            Some(json!({"client": "assistant", "sandbox": assistant_sb, "session": sid2}))
        );
        assert_eq!(
            vm.grants,
            Some(json!({"local.kv": {"scope": {"prefix": "tmp/"}, "limits": {}}}))
        );
    }

    // 3. Running revoke fails closed (stops guest) when 1081 grants call fails.
    let fail_sb = h
        .create(
            "assistant",
            json!({"grants": ["gh.read"], "persistent": true}),
        )
        .await;
    h.fake.lock().unwrap().fail_grants = true;
    let r = h
        .ctl("POST", &format!("/control/v1/sandboxes/{fail_sb}/revoke"), None)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["stopped"], true);
    assert_eq!(h.status_of(&fail_sb), "stopped");
    assert!(grants_of(&h, &fail_sb).is_empty());
    let m = h.metrics().await;
    assert!(
        m.contains("hostside_control_actions_total{action=\"revoke_stop\"} 1"),
        "{m}"
    );
    let res = h
        .call("assistant", "POST", &sb(&fail_sb, "/resume"), None)
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["grants"], json!([]));
    assert_eq!(
        h.call("assistant", "DELETE", &sb(&assistant_sb, ""), None).await.status,
        204
    );
    assert_eq!(
        h.call("assistant", "DELETE", &sb(&fail_sb, ""), None).await.status,
        204
    );

    // 4. Stopped revoke clears stored grants even when profile is already deny-all.
    let stopped_sb = h
        .create(
            "assistant",
            json!({"grants": ["gh.read"], "persistent": true}),
        )
        .await;
    h.stop("assistant", &stopped_sb).await;
    let r = h
        .ctl("POST", &format!("/control/v1/sandboxes/{stopped_sb}/revoke"), None)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["changed"], true);
    assert!(grants_of(&h, &stopped_sb).is_empty());
    let r2 = h
        .ctl("POST", &format!("/control/v1/sandboxes/{stopped_sb}/revoke"), None)
        .await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.json()["changed"], false);
    let res = h
        .call("assistant", "POST", &sb(&stopped_sb, "/resume"), None)
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["grants"], json!([]));
}

#[tokio::test]
async fn source_from_respects_grant_switch_rules() {
    let _ = logs();
    let h = start_with(|s| {
        with_caps_config(s).replace(
            "profiles.open = { mode = \"allow-all\" }",
            "profiles.open = { mode = \"allow-all\" }\ndefault_grant_set = \"full\"",
        )
    })
    .await;

    let src = h
        .create(
            "assistant",
            json!({"grants": ["gh.read"], "persistent": true}),
        )
        .await;
    h.stop("assistant", &src).await;

    // Default create would use `full`, which widens past `src`'s ["gh.read"].
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": src}})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));

    // Explicit widening past `src` is also refused.
    let r = h
        .call(
            "assistant",
            "POST",
            "/v1/sandboxes",
            Some(json!({"source": {"from": src}, "grants": ["gh.read", "gh.write"]})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));

    // Subset or equal succeeds.
    let child = h
        .create(
            "assistant",
            json!({"source": {"from": src}, "grants": ["gh.read"]}),
        )
        .await;
    assert_eq!(grants_of(&h, &child), vec!["gh.read"]);
}

#[tokio::test]
async fn sweep_network_open_secs_cuts_1080_without_touching_1081_grants() {
    let _ = logs();
    let h = start_with(|s| {
        with_caps_config(s).replace("idle_secs = 600", "idle_secs = 99999")
    })
    .await;

    let name = h
        .create(
            "assistant",
            json!({"profile": "deps-npm", "grants": ["gh.read"]}),
        )
        .await;
    let vm_id = h.vm_id(&name);
    let grants_reqs_before = h.reqs_to("PUT", "/grants").len();

    // Past network_open_secs (900): the cut is due.
    h.sweep(900 + SLACK).await;

    // 1080 cut to deny-all.
    assert_eq!(h.on_runner(&name), ("running".into(), vec![], false));
    assert_eq!(
        h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")),
        "deny-all"
    );
    // 1081 grants untouched.
    assert_eq!(h.reqs_to("PUT", "/grants").len(), grants_reqs_before);
    assert_eq!(grants_of(&h, &name), vec!["gh.read"]);
    assert_eq!(
        h.fake.lock().unwrap().vms[&vm_id].grants,
        Some(json!({"gh.read": {"scope": {"repos": ["org/repo"]}, "limits": {"rpm": 30}}}))
    );
}

#[tokio::test]
async fn taint_accounting_for_egress_and_non_egress_grants() {
    let _ = logs();
    let h = start_with(|s| {
        with_caps_config(s).replace("idle_secs = 600", "idle_secs = 99999")
    })
    .await;

    let s_egress = h
        .create("assistant", json!({"grants": ["gh.read"]}))
        .await;
    let s_local = h
        .create("assistant", json!({"grants": ["local.kv"]}))
        .await;

    // Upload succeeds on both (warn + metric only, Q-31).
    let tree = targz(&[("notes.txt", &b"secret notes\n"[..])]);
    assert_eq!(
        h.send("assistant", &Req::new("PUT", &sb(&s_egress, "/files")).gzip(tree.clone()))
            .await
            .status,
        204
    );
    assert_eq!(
        h.send("assistant", &Req::new("PUT", &sb(&s_local, "/files")).gzip(tree.clone()))
            .await
            .status,
        204
    );

    // Sweep counts s_egress (even on deny-all!) because gh.read has egress=true,
    // and does NOT count s_local because local.kv has egress=false.
    h.sweep(0).await;
    let m = h.metrics().await;
    assert_eq!(
        metric(&m, "hostside_tainted_open{client=\"assistant\"}"),
        Some(1),
        "{m}"
    );

    // Removing gh.read drops tainted_open back to 0.
    let r = h
        .call("assistant", "PUT", &sb(&s_egress, "/grants"), Some(json!({"grants": []})))
        .await;
    assert_eq!(r.status, 200);
    h.sweep(0).await;
    let m = h.metrics().await;
    assert_eq!(
        metric(&m, "hostside_tainted_open{client=\"assistant\"}"),
        Some(0),
        "{m}"
    );

    // Under own-profiles (chatbot-a), adding an egress grant to a tainted sandbox opens it.
    let bot_sb = h
        .create("chatbot-a", json!({"grant_set": "docs"}))
        .await;
    assert_eq!(
        h.send("chatbot-a", &Req::new("PUT", &sb(&bot_sb, "/files")).gzip(tree))
            .await
            .status,
        204
    );
    h.sweep(0).await;
    assert_eq!(
        metric(&h.metrics().await, "hostside_tainted_open{client=\"chatbot-a\"}"),
        Some(0)
    );
    assert_eq!(
        h.call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await
        .status,
        200
    );
    h.sweep(0).await;
    assert_eq!(
        metric(&h.metrics().await, "hostside_tainted_open{client=\"chatbot-a\"}"),
        Some(1)
    );
}

#[tokio::test]
async fn private_audit_and_metrics_record_caps_and_shared_logs_leak_zero_cap_names() {
    let logs = logs();
    let h = start_ctl_with(|s| {
        format!(
            "{}\n\
            [clients.assistant.grants.\"cap.marker.99\"]\n\
            scope = {{ kind = \"secret-scope\" }}\n\
            [clients.assistant.grants.\"cap.other.88\"]\n\
            egress = false\n",
            with_caps_config(s)
        )
    })
    .await;

    // Pre-registered cap refusal series for clients with caps.
    let m0 = h.metrics().await;
    assert_eq!(
        metric(&m0, "hostside_cap_refusals_total{client=\"assistant\",word=\"scope\"}"),
        Some(0),
        "{m0}"
    );
    assert_eq!(
        metric(&m0, "hostside_cap_refusals_total{client=\"chatbot-b\",word=\"scope\"}"),
        None,
        "client without caps does not pre-register cap_refusals"
    );

    let name = h
        .create(
            "assistant",
            json!({"grants": ["cap.marker.99", "cap.other.88"], "persistent": true}),
        )
        .await;
    assert_eq!(
        h.call(
            "assistant",
            "PUT",
            &sb(&name, "/grants"),
            Some(json!({"grants": ["cap.marker.99"]})),
        )
        .await
        .status,
        200
    );

    // Script usage.caps on the VM before stopping.
    {
        let mut f = h.fake.lock().unwrap();
        let vm = f.vms.get_mut(&h.vm_id(&name)).unwrap();
        vm.next_caps = json!({
            "cap.marker.99": {"granted": 3, "refused": {"scope": 2, "not_granted": 1, "bogus_word": 99}},
            "BadCapName!": {"granted": 7, "refused": {"scope": 5}},
        });
    }
    h.stop("assistant", &name).await;

    // Verify sanitized caps in `session` audit row.
    let session_details: String = h.sql(&format!(
        "SELECT details FROM audit WHERE kind = 'session' AND sandbox = '{name}' ORDER BY id DESC LIMIT 1"
    ));
    let sd: Value = serde_json::from_str(&session_details).unwrap();
    assert_eq!(
        sd["caps"],
        json!({
            "cap.marker.99": {"granted": 3, "refused": {"not_granted": 1, "scope": 2}}
        }),
        "{sd}"
    );

    // Verify metrics incremented from sanitized caps only.
    let m1 = h.metrics().await;
    assert_eq!(
        metric(&m1, "hostside_cap_refusals_total{client=\"assistant\",word=\"scope\"}"),
        Some(2),
        "{m1}"
    );
    assert_eq!(
        metric(&m1, "hostside_cap_refusals_total{client=\"assistant\",word=\"not_granted\"}"),
        Some(1),
        "{m1}"
    );

    // Resume and control revoke as well, exercising all log paths.
    assert_eq!(
        h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status,
        200
    );
    assert_eq!(
        h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None)
            .await
            .status,
        200
    );

    // Shared tracing logs must contain ZERO capability names (`G-9`).
    let log_text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(log_text.contains("created"), "sanity: logs were captured");
    for cap_name in [
        "cap.marker.99",
        "cap.other.88",
        "BadCapName!",
        "gh.read",
        "gh.write",
        "local.kv",
        "docs.search",
    ] {
        assert!(
            !log_text.contains(cap_name),
            "capability name {cap_name:?} leaked into shared logs:\n{log_text}"
        );
    }
}

/// F-5(c): If `PUT /grants` fails on the runner (e.g. `revoke_cap_front` timed out
/// after the capability service already applied `set`), the broker fails closed by
/// stopping the guest so an unrecorded grant can never remain live.
#[tokio::test]
async fn put_grants_failure_fails_closed_by_stopping_guest() {
    let _ = logs();
    let h = start_with(with_caps_config).await;

    let name = h
        .create("chatbot-a", json!({"grant_set": "docs", "persistent": true}))
        .await;
    h.fake.lock().unwrap().fail_grants = true;
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&name, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(
        grants_of(&h, &name),
        vec!["docs.search"],
        "DB must not record the failed grant change"
    );
    let ns = h.notices("chatbot-a").await;
    assert!(
        ns.iter().any(|n| n["type"] == "stopped" && n["sandbox"] == name),
        "{ns:?}"
    );
}

/// F-6: `control revoke`, `PUT /grants`, and `resume` use the row's boot-time
/// `cap_enabled`, not just current config `has_caps()`, so dropping caps from
/// config and restarting the broker still cuts 1081 on revoke (and 409 "not
/// enabled" is treated as already closed).
#[tokio::test]
async fn revoke_cuts_runner_grants_even_after_config_drops_caps() {
    let _ = logs();
    let h = start_ctl_with(with_caps_config).await;

    let sb1 = h
        .create("assistant", json!({"grants": ["gh.read"], "persistent": true}))
        .await;
    let sb2 = h
        .create("assistant", json!({"grants": ["gh.read"], "persistent": true}))
        .await;
    assert_eq!(
        h.sql::<i64>(&format!("SELECT cap_enabled FROM sandboxes WHERE name = '{sb1}'")),
        1
    );

    // Restart the broker on the same DB and runner socket, with caps removed from config.
    let uid = unsafe { libc::getuid() };
    let mut no_caps_cfg = base_config(h.socket.to_str().unwrap(), h.dir.to_str().unwrap(), uid);
    no_caps_cfg = format!(
        "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"{}/control.sock\", uid = {uid} }}\nshare_client_uid = true\n",
        no_caps_cfg.trim_end_matches('\n'),
        h.dir.to_str().unwrap()
    );
    let _restarted = hostsided::start(hostsided::config::Config::parse(&no_caps_cfg).unwrap())
        .await
        .unwrap();

    // 1. Even a `PUT /grants {"grants": []}` after config drops caps must cut 1081.
    let grants_before = h.reqs_to("PUT", "/grants").len();
    let r = h
        .call("assistant", "PUT", &sb(&sb1, "/grants"), Some(json!({"grants": []})))
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.reqs_to("PUT", "/grants").len(), grants_before + 1);
    assert_eq!(
        h.fake.lock().unwrap().vms[&h.vm_id(&sb1)].grants,
        Some(json!({}))
    );

    // 2. Direct `control revoke` on sb2 still calls `runner.grants(id, {})` to cut 1081.
    let grants_before = h.reqs_to("PUT", "/grants").len();
    let r = h
        .ctl("POST", &format!("/control/v1/sandboxes/{sb2}/revoke"), None)
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["stopped"], false);
    assert_eq!(h.reqs_to("PUT", "/grants").len(), grants_before + 1);
    assert_eq!(
        h.fake.lock().unwrap().vms[&h.vm_id(&sb2)].grants,
        Some(json!({}))
    );
    assert!(grants_of(&h, &sb2).is_empty());

    // 3. Opposite drift: a sandbox booted WITHOUT caps when caps are later added to
    // config refuses widening on PUT /grants (409) and skips 1081 on control revoke,
    // and if runner ever returns 409 "not enabled" on revoke, it treats it as closed.
    let h2 = start_ctl().await;
    let no_cap_sb = h2.create("assistant", json!({"persistent": true})).await;
    assert_eq!(
        h2.sql::<i64>(&format!("SELECT cap_enabled FROM sandboxes WHERE name = '{no_cap_sb}'")),
        0
    );
    let with_caps_cfg = format!(
        "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"{}/control.sock\", uid = {uid} }}\nshare_client_uid = true\n",
        with_caps_config(base_config(
            h2.socket.to_str().unwrap(),
            h2.dir.to_str().unwrap(),
            uid
        ))
        .trim_end_matches('\n'),
        h2.dir.to_str().unwrap()
    );
    let _restarted2 = hostsided::start(hostsided::config::Config::parse(&with_caps_cfg).unwrap())
        .await
        .unwrap();

    let r = h2
        .call(
            "assistant",
            "PUT",
            &sb(&no_cap_sb, "/grants"),
            Some(json!({"grants": ["gh.read"]})),
        )
        .await;
    assert_eq!(r.status, 403); // tighten-only refuses widening first; check own-profiles too:
    let no_cap_bot = h2.create("chatbot-a", json!({"persistent": true})).await;
    // Force cap_enabled = 0 in DB for chatbot-a (simulating pre-caps boot).
    h2.sql_exec(
        "UPDATE sandboxes SET cap_enabled = 0 WHERE name = ?1",
        rusqlite::params![&no_cap_bot],
    );
    let r = h2
        .call(
            "chatbot-a",
            "PUT",
            &sb(&no_cap_bot, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_conflict"));

    // Control revoke on no_cap_sb succeeds without hitting runner.grants or stopping.
    let grants_before = h2.reqs_to("PUT", "/grants").len();
    let r = h2
        .ctl("POST", &format!("/control/v1/sandboxes/{no_cap_sb}/revoke"), None)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["stopped"], false);
    assert_eq!(h2.reqs_to("PUT", "/grants").len(), grants_before);

    // If DB says cap_enabled = 1 while runner has cap_enabled = false (409 "not enabled"),
    // control revoke treats 409 as already closed and does not stop the guest.
    h2.fake.lock().unwrap().vms.get_mut(&h2.vm_id(&no_cap_bot)).unwrap().cap_enabled = false;
    h2.sql_exec(
        "UPDATE sandboxes SET cap_enabled = 1 WHERE name = ?1",
        rusqlite::params![&no_cap_bot],
    );
    let r = h2
        .ctl("POST", &format!("/control/v1/sandboxes/{no_cap_bot}/revoke"), None)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["stopped"], false);
    assert_eq!(h2.status_of(&no_cap_bot), "running");
}

/// F-7: `control revoke` sets a sticky `revoked = 1` mark on the row so even an
/// `own-profiles` client cannot undo it via `PUT /grants`, `PUT /profile`, or
/// `source.from`.
#[tokio::test]
async fn own_profiles_cannot_undo_control_revoke_via_put_or_from() {
    let _ = logs();
    let h = start_ctl_with(with_caps_config).await;

    let bot_sb = h
        .create(
            "chatbot-a",
            json!({"profile": "github", "grant_set": "both", "persistent": true}),
        )
        .await;

    let r = h
        .ctl("POST", &format!("/control/v1/sandboxes/{bot_sb}/revoke"), None)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(
        h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{bot_sb}'")),
        1
    );

    // PUT /grants refuses widening (including named grant_set) while allowing [].
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/grants"),
            Some(json!({"grants": []})),
        )
        .await;
    assert_eq!(r.status, 200);

    // PUT /profile refuses widening while allowing deny-all.
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/profile"),
            Some(json!({"profile": "github"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&bot_sb, "/profile"),
            Some(json!({"profile": "deny-all"})),
        )
        .await;
    assert_eq!(r.status, 200);

    // Stop and try source.from: widening grants or profile is refused, and a clean
    // child inherits revoked = 1 so it cannot widen later either.
    h.stop("chatbot-a", &bot_sb).await;
    let r = h
        .call(
            "chatbot-a",
            "POST",
            "/v1/sandboxes",
            Some(json!({"source": {"from": bot_sb}, "grant_set": "read"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call(
            "chatbot-a",
            "POST",
            "/v1/sandboxes",
            Some(json!({"source": {"from": bot_sb}, "profile": "github"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));

    let child = h
        .create("chatbot-a", json!({"source": {"from": bot_sb}}))
        .await;
    assert_eq!(
        h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{child}'")),
        1
    );
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&child, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&child, "/profile"),
            Some(json!({"profile": "github"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));

    // Stopped sandbox already on deny-all & [] gets revoked = 1 on control revoke too.
    let closed_stopped = h
        .create("chatbot-a", json!({"persistent": true}))
        .await;
    h.stop("chatbot-a", &closed_stopped).await;
    let r = h
        .ctl(
            "POST",
            &format!("/control/v1/sandboxes/{closed_stopped}/revoke"),
            None,
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["changed"], true);
    assert_eq!(
        h.sql::<i64>(&format!(
            "SELECT revoked FROM sandboxes WHERE name = '{closed_stopped}'"
        )),
        1
    );
    h.call("chatbot-a", "POST", &sb(&closed_stopped, "/resume"), None)
        .await;
    let r = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&closed_stopped, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"));
}

/// F-12: When `control revoke` fails to cut and `stop_row` also fails, SQLite
/// still has `grants = []`, `profile = 'deny-all'`, and `revoked = 1`.
#[tokio::test]
async fn revoke_persists_lockdown_even_when_runner_stop_fails() {
    let _ = logs();
    let h = start_ctl_with(with_caps_config).await;

    let name = h
        .create(
            "chatbot-a",
            json!({"profile": "github", "grant_set": "both", "persistent": true}),
        )
        .await;
    h.fake.lock().unwrap().fail_grants = true;
    h.fake.lock().unwrap().fail_on = Some((
        "/stop".into(),
        500,
        json!({"error": {"code": "internal", "message": "stop failed"}}),
    ));

    let r = h
        .ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None)
        .await;
    assert_eq!(r.status, 502);
    assert!(grants_of(&h, &name).is_empty());
    assert_eq!(
        h.sql::<String>(&format!("SELECT profile FROM sandboxes WHERE name = '{name}'")),
        "deny-all"
    );
    assert_eq!(
        h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{name}'")),
        1
    );

    // When the guest later stops, resuming boots with [] grants and deny-all and stays revoked.
    h.stop("chatbot-a", &name).await;
    let res = h
        .call("chatbot-a", "POST", &sb(&name, "/resume"), None)
        .await;
    assert_eq!(res.status, 200);
    assert_eq!(res.json()["grants"], json!([]));
    assert_eq!(res.json()["profile"], "deny-all");
    let widen = h
        .call(
            "chatbot-a",
            "PUT",
            &sb(&name, "/grants"),
            Some(json!({"grant_set": "read"})),
        )
        .await;
    assert_eq!((widen.status, widen.code().as_str()), (403, "broker_widen"));
}

/// F-22: A grants-only revoke (network already deny-all) emits notice action `"cut_grants"`.
#[tokio::test]
async fn grants_only_revoke_emits_cut_grants_notice() {
    let _ = logs();
    let h = start_ctl_with(with_caps_config).await;

    let name = h
        .create("assistant", json!({"grants": ["gh.read"]}))
        .await;
    let r = h
        .ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None)
        .await;
    assert_eq!(r.status, 200);
    let notices = h.notices("assistant").await;
    let cut = notices.iter().find(|n| n["type"] == "done" && n["action"] == "cut_grants" && n["sandbox"] == name);
    let cut = cut.unwrap_or_else(|| panic!("{notices:?}"));
    // The key rule (HS-87): the one name and the list.
    assert_eq!((cut["profile"].clone(), cut["profiles"].clone()), (json!("deny-all"), json!(["deny-all"])), "{cut}");
    assert!(
        !notices.iter().any(|n| n["action"] == "cut_network"),
        "{notices:?}"
    );
}

/// F-17: `resume` records the new `sid` on the DB row before `runner.start` so if
/// `runner.start` fails/times out after booting the guest, the sweep stops the stray
/// guest under the new `sid` matching the capability service's audit principal.
#[tokio::test]
async fn resume_records_new_sid_before_start_for_stray_cleanup() {
    let _ = logs();
    let h = start_with(with_caps_config).await;

    let name = h
        .create("assistant", json!({"grants": ["gh.read"], "persistent": true}))
        .await;
    let sid1 = h.sid(&name);
    h.stop("assistant", &name).await;

    h.fake.lock().unwrap().fail_start_after_boot = true;
    let r = h
        .call("assistant", "POST", &sb(&name, "/resume"), None)
        .await;
    assert_eq!(r.status, 502);

    let sid2 = h.sid(&name);
    assert_ne!(sid1, sid2);
    let vm_principal = h.fake.lock().unwrap().vms[&h.vm_id(&name)]
        .principal
        .clone()
        .unwrap();
    assert_eq!(vm_principal["session"], sid2);

    // Sweep stops the stray guest and writes the session audit row under sid2.
    h.sweep(0).await;
    assert_eq!(h.on_runner(&name).0, "stopped");
    let latest_session_details: String = h.sql(&format!(
        "SELECT details FROM audit WHERE kind = 'session' AND sandbox = '{name}' ORDER BY id DESC LIMIT 1"
    ));
    let d: Value = serde_json::from_str(&latest_session_details).unwrap();
    assert_eq!(d["session"], sid2, "{d}");
}

#[tokio::test]
async fn status_lists_this_clients_grant_names_and_nothing_else() {
    // Grants and sets with a default, sets written unsorted and with a repeat.
    let h = start_with(|base| {
        let base = base.replace(
            "[clients.assistant]\nbudget = \"assistant\"\n",
            "[clients.assistant]\nbudget = \"assistant\"\ndefault_grant_set = \"readonly\"\n",
        );
        with_caps_config(base).replace(
            "readonly = [\"gh.read\", \"local.kv\"]",
            "readonly = [\"local.kv\", \"gh.read\", \"local.kv\"]",
        )
    })
    .await;
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    let shown = json!({
        "grants": s["grants"],
        "grant_sets": s["grant_sets"],
        "default_grant_set": s["default_grant_set"],
    });
    assert_eq!(
        shown,
        json!({
            "grants": ["gh.read", "gh.write", "local.kv"],
            "grant_sets": {
                "full": ["gh.read", "gh.write", "local.kv"],
                "local": ["local.kv"],
                "readonly": ["gh.read", "local.kv"]
            },
            "default_grant_set": "readonly"
        })
    );
    // Names only, and nothing of another client's.
    let text = s.to_string();
    for leak in ["org/repo", "rpm", "scope", "limits", "prefix", "docs.search", "org/bot"] {
        assert!(!text.contains(leak), "{leak} in {text}");
    }
    let b = h.call("chatbot-a", "GET", "/v1/status", None).await.json();
    assert_eq!(b["grants"], json!(["docs.search", "gh.read"]));
    assert_eq!(b["grant_sets"], json!({"both": ["docs.search", "gh.read"], "docs": ["docs.search"], "read": ["gh.read"]}));
    assert_eq!(b["default_grant_set"], Value::Null);
    assert!(!b.to_string().contains("gh.write"), "{b}");

    // Grants without any set.
    let h = start_with(|base| {
        format!(
            "{base}\n[clients.assistant.grants.\"gh.read\"]\nscope = {{ repos = [\"org/repo\"] }}\n\
             [clients.assistant.grants.\"a.first\"]\negress = false\n"
        )
    })
    .await;
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(
        (&s["grants"], &s["grant_sets"], &s["default_grant_set"]),
        (&json!(["a.first", "gh.read"]), &json!({}), &Value::Null)
    );
}

#[tokio::test]
async fn status_of_an_client_without_grants_shows_empty_ones() {
    let h = start().await;
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(
        (&s["grants"], &s["grant_sets"], &s["default_grant_set"]),
        (&json!([]), &json!({}), &Value::Null)
    );
}

/// HS-9: a grant the gateway refused is the client's to know. A create that asked for the grant
/// is refused 409 `broker_grant_refused` with the grant and the gateway's closed word; the
/// broker's log has the client, the sandbox, the runner and the word on one error line, and the
/// grant's name nowhere (G-9: no capability name in the shared logs). A name the create did not
/// ask for, or a word that is not one of the gateway's, is not passed on: 502, as before.
#[tokio::test]
async fn a_refused_grant_is_a_409_that_names_the_grant_and_its_word() {
    let logs = logs();
    let h = start_with(with_caps_config).await;
    let m0 = h.metrics().await;
    assert_eq!(metric(&m0, "hostside_refusals_total{client=\"assistant\",code=\"broker_grant_refused\"}"), Some(0), "{m0}");
    let m0_upstream = metric(&m0, "hostside_refusals_total{client=\"assistant\",code=\"broker_upstream\"}").expect("every code is exported at 0");
    // The fake runner answers the next create (`POST /v1/vms`) as a runner whose gateway refused a grant.
    let refuse_next_create = |grant: Option<&str>, word: &str| {
        let mut error = json!({"code": "grant_refused", "message": "capability registration failed: the gateway refused a grant"});
        if let Some(g) = grant {
            error["grant"] = json!(g);
            error["word"] = json!(word);
        }
        h.fake.lock().unwrap().fail_on = Some(("POST /v1/vms ".into(), 400, json!({"error": error})));
    };
    let rows = |h: &H| h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status != 'failed'");
    let failed_rows = |h: &H| h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status = 'failed'");
    let refused_audits = |h: &H| -> i64 {
        h.sql("SELECT count(*) FROM audit WHERE kind = 'create' AND details LIKE '%\"refused\":\"broker_grant_refused\"%'")
    };

    // 1. The grant is one of the create's own: 409, naming it and the gateway's word.
    let before = rows(&h);
    refuse_next_create(Some("gh.write"), "unknown_capability");
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["gh.read", "gh.write"]})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        r.json()["error"],
        json!({
            "code": "broker_grant_refused",
            "message": "the grant \"gh.write\" was refused: unknown_capability (not on this host's menu)",
            "grant": "gh.write",
            "word": "unknown_capability",
        })
    );
    assert_eq!(rows(&h), before, "no sandbox is left running by the refused create");
    let failed = failed_rows(&h);
    assert_eq!(refused_audits(&h), 1, "the audit keeps the refusal by its code alone");
    let audit_details: String = h.sql("SELECT details FROM audit WHERE kind = 'create' ORDER BY id DESC LIMIT 1");
    assert_eq!(audit_details, "{\"refused\":\"broker_grant_refused\"}", "never what it asked with");

    // 2. The gateway's word is a closed one: each is passed on with its gloss.
    for (word, gloss) in [
        ("bad_grant", "not a {scope, limits} object as the gateway takes one"),
        ("bad_scope", "its scope is not a table"),
        ("scope_too_large", "its scope is larger than the gateway takes"),
        ("bad_limits", "a limit of its is not a positive number the gateway knows"),
        ("over_ceiling", "a limit of its is over the menu's ceiling for it"),
    ] {
        refuse_next_create(Some("local.kv"), word);
        let r = h
            .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["local.kv"]})))
            .await;
        assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{word}: {}", String::from_utf8_lossy(&r.body));
        let e = &r.json()["error"];
        assert_eq!((e["grant"].as_str().unwrap(), e["word"].as_str().unwrap()), ("local.kv", word));
        assert_eq!(e["message"], format!("the grant \"local.kv\" was refused: {word} ({gloss})"));
    }

    // 3. A name the create did not ask for (another client's grant, or none at all): 502, as before.
    for grant in [Some("docs.search"), None] {
        refuse_next_create(grant, "unknown_capability");
        let r = h
            .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["gh.read"]})))
            .await;
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{grant:?}: {}", String::from_utf8_lossy(&r.body));
        let e = &r.json()["error"];
        assert_eq!((e["upstream_status"].as_u64(), e["upstream_code"].as_str()), (Some(400), Some("grant_refused")));
        assert!(e.get("grant").is_none() && e.get("word").is_none(), "{e}");
        assert_eq!(e["message"], "the runner failed a create (400, grant_refused)");
    }

    // 4. A word that is not one of the gateway's closed ones: the same 502.
    refuse_next_create(Some("gh.read"), "refused");
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["gh.read"]})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));

    // 5. The runner has no capability setup: a create with grants is refused with its first
    //    grant and the word `unavailable`; one with none (capabilities are still on, so that
    //    grants can be added while it runs) is 502 with the runner's code, as any other runner
    //    failure.
    h.fake.lock().unwrap().fail_on = Some((
        "POST /v1/vms ".into(),
        400,
        json!({"error": {"code": "no_capabilities", "message": "capabilities are not configured on this runner"}}),
    ));
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": ["gh.write", "local.kv"]})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        r.json()["error"],
        json!({
            "code": "broker_grant_refused",
            "message": "the grant \"gh.write\" was refused: unavailable (this host's runner offers no capabilities; an operator's fix)",
            "grant": "gh.write",
            "word": "unavailable",
        }),
        "the first grant in the create's (sorted, deduplicated) order"
    );
    h.fake.lock().unwrap().fail_on = Some((
        "POST /v1/vms ".into(),
        400,
        json!({"error": {"code": "no_capabilities", "message": "capabilities are not configured on this runner"}}),
    ));
    let r = h
        .call("assistant", "POST", "/v1/sandboxes", Some(json!({"grants": [], "persistent": true})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        r.json()["error"],
        json!({
            "code": "broker_upstream",
            "message": "the runner failed a create (400, no_capabilities)",
            "upstream_status": 400,
            "upstream_code": "no_capabilities",
        })
    );
    // Every refused create leaves its row `failed`, as a create the runner failed always did.
    assert_eq!(failed_rows(&h), failed + 10);
    // The counter: the 409s alone are `broker_grant_refused`; the last create is `broker_upstream`.
    assert_eq!(metric(&h.metrics().await, "hostside_refusals_total{client=\"assistant\",code=\"broker_upstream\"}"), Some(m0_upstream + 4), "steps 3, 4 and 5: three 502s for a refused grant, one for no capabilities");

    // The counter and the log. The log's error lines: client, sandbox, runner and word on one
    // line each, and no capability name anywhere in the log (G-9).
    let m1 = h.metrics().await;
    assert_eq!(metric(&m1, "hostside_refusals_total{client=\"assistant\",code=\"broker_grant_refused\"}"), Some(7), "{m1}");
    let log_text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = log_text.lines().filter(|l| l.contains("ERROR")).collect();
    let grant_lines: Vec<&str> = lines.iter().copied().filter(|l| l.contains("the gateway refused a grant of a create")).collect();
    assert_eq!(grant_lines.len(), 6, "{log_text}");
    for (l, word) in grant_lines.iter().zip([
        "unknown_capability", "bad_grant", "bad_scope", "scope_too_large", "bad_limits", "over_ceiling",
    ]) {
        assert!(l.contains("ERROR") && l.contains("client=assistant") && l.contains("sandbox=") && l.contains(&format!("word={word}")) && l.contains("runner=host1"), "{word}: {l}");
    }
    let unavailable: Vec<&str> = lines.iter().copied().filter(|l| l.contains("cap_* keys are missing")).collect();
    assert_eq!(unavailable.len(), 2, "{log_text}");
    assert!(unavailable[0].contains("client=assistant") && unavailable[0].contains("word=unavailable") && unavailable[0].contains("runner=host1"), "{}", unavailable[0]);
    assert!(unavailable[1].contains("client=assistant") && unavailable[1].contains("runner=host1") && unavailable[1].contains("asked for no grant"), "{}", unavailable[1]);
    assert!(!log_text.contains("the broker made a call the runner refused"), "{log_text}");
    // The 502s' words stay in the log too; the grant's name never (G-9).
    assert!(log_text.contains("code=grant_refused") && log_text.contains("word=Some(\"unknown_capability\")"), "{log_text}");
    for cap_name in ["gh.read", "gh.write", "local.kv", "docs.search"] {
        assert!(!log_text.contains(cap_name), "capability name {cap_name:?} leaked into shared logs (G-9):\n{log_text}");
    }
    // A sandbox still creates once the runner answers.
    let name = h.create("assistant", json!({"grant_set": "readonly"})).await;
    assert_eq!(h.status_of(&name), "running");
}

/// HS-9's word is a create's alone. A resume whose grant the gateway refused is answered as the
/// runner answered before HS-9 (`boot_failed`, 502): byte for byte what main gave, with no
/// `grant` or `word`. The runner's new words are the broker's log's alone, the grant's name
/// nowhere (G-9). The sandbox stays stopped, and resumes once the runner takes the grant.
#[tokio::test]
async fn a_refused_grant_at_a_resume_is_answered_as_before() {
    let logs = logs();
    let h = start_with(with_caps_config).await;
    let name = h.create("assistant", json!({"grants": ["gh.read"], "persistent": true})).await;
    h.stop("assistant", &name).await;
    assert_eq!(h.status_of(&name), "stopped");
    let refuse_start = || {
        h.fake.lock().unwrap().fail_on = Some((
            format!("POST /v1/vms/{}/start", h.vm_id(&name)),
            400,
            json!({"error": {
                "code": "grant_refused",
                "message": "capability registration failed: the gateway refused a grant",
                "grant": "gh.read",
                "word": "unknown_capability",
            }}),
        ));
    };
    let resume = format!("/v1/sandboxes/{name}/resume");
    let m0 = h.metrics().await;
    let upstream0 = metric(&m0, "hostside_refusals_total{client=\"assistant\",code=\"broker_upstream\"}").unwrap();

    for _ in 0..2 {
        refuse_start();
        let r = h.call("assistant", "POST", &resume, None).await;
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(
            r.json()["error"],
            json!({
                "code": "broker_upstream",
                "message": "the runner failed a resume (502, boot_failed)",
                "upstream_status": 502,
                "upstream_code": "boot_failed",
            }),
            "as the runner's `boot_failed` (502) of before HS-9 made the broker answer"
        );
        assert_eq!(h.status_of(&name), "stopped", "a refused resume leaves the sandbox stopped");
    }
    // The runner takes the grant: the sandbox resumes.
    let r = h.call("assistant", "POST", &resume, None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "running");

    let m1 = h.metrics().await;
    assert_eq!(metric(&m1, "hostside_refusals_total{client=\"assistant\",code=\"broker_grant_refused\"}"), Some(0), "{m1}");
    assert_eq!(metric(&m1, "hostside_refusals_total{client=\"assistant\",code=\"broker_upstream\"}"), Some(upstream0 + 2), "{m1}");
    // The broker's log has the runner's own words for each: the word, and never the grant's
    // name (G-9). (The buffer is the whole file's: a create's lines are the other test's.)
    let log_text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = log_text.lines().filter(|l| l.contains("code=grant_refused") && l.contains("what=\"a resume\"")).collect();
    assert_eq!(lines.len(), 2, "{log_text}");
    for l in &lines {
        assert!(
            l.contains("WARN") && l.contains("the runner failed a call") && l.contains("runner_status=400")
                && l.contains("word=Some(\"unknown_capability\")") && l.contains("answered=\"502 boot_failed\""),
            "{l}"
        );
    }
    assert!(!log_text.contains("gh.read"), "capability name leaked into shared logs (G-9):\n{log_text}");
}
