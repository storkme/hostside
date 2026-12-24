//! The tools a sandbox's grants make: the fixture is a real `GET /_grants` answer (the spike's), and
//! `fixtures/tools.json` is the list it must give, checked by hand against the spike's `tools.v2.json`
//! (what differs is in the report).

use hostside_cap_mcp::tools::derive;
use serde_json::{json, Value};

mod common;

fn defs(grants: &Value) -> Vec<Value> {
    derive(grants).into_iter().map(|t| t.def).collect()
}

fn names(grants: &Value) -> Vec<String> {
    derive(grants).into_iter().map(|t| t.name).collect()
}

/// A grants answer holding these capabilities.
fn grants(caps: Value) -> Value {
    json!({"caller": "vm", "client": "dev", "capabilities": caps})
}

#[test]
fn the_fixture_grants_give_the_fixture_tools() {
    let got = Value::Array(defs(&common::grants_fixture()));
    if std::env::var_os("UPDATE_FIXTURE").is_some() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tools.json"), serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
    }
    let want: Value = serde_json::from_str(include_str!("fixtures/tools.json")).unwrap();
    assert_eq!(got, want);
}

#[test]
fn the_fixture_gives_these_tools_and_no_git_or_model_tool() {
    assert_eq!(
        names(&common::grants_fixture()),
        [
            "github_pr",
            "github_pr_close",
            "github_pr_comment",
            "github_pr_comments",
            "github_pr_read",
            "github_pr_review-comments",
            "github_pr_reviews",
            "github_pr_update",
            "tools_mcp",
        ]
    );
}

#[test]
fn a_model_capability_is_never_a_tool_whatever_its_kind() {
    let g = grants(json!({
        "model.messages": {"kind": "http_route", "methods": ["POST"], "path": "/v1/messages", "query": false, "description": "x"},
        "model.other": {"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false},
        "models.list": {"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false},
    }));
    // "models.list" does not start with "model.": it is a tool.
    assert_eq!(names(&g), ["models_list"]);
}

#[test]
fn git_capabilities_are_no_tool() {
    let g = grants(json!({
        "git.fetch": {"kind": "git_fetch", "remote": "cap::github/<owner>/<repo>"},
        "git.push": {"kind": "git_push", "remote": "cap::github/<owner>/<repo>"},
    }));
    assert!(derive(&g).is_empty());
}

#[test]
fn a_grants_answer_with_no_capabilities_gives_no_tools() {
    assert!(derive(&grants(json!({}))).is_empty());
    assert!(derive(&json!({})).is_empty());
    assert!(derive(&json!({"capabilities": []})).is_empty());
}

#[test]
fn names_are_the_capabilitys_with_each_odd_character_an_underscore() {
    let g = grants(json!({
        "a.b-c_d": {"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false},
        "über.x": {"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false},
    }));
    // In the order of the capability names, whose bytes put "a" before "ü".
    assert_eq!(names(&g), ["a_b-c_d", "_ber_x"]);
}

#[test]
fn names_are_at_most_64_characters() {
    let long = format!("a.{}", "b".repeat(100));
    let g = grants(json!({ long: {"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false} }));
    let n = names(&g);
    assert_eq!(n[0].len(), 64);
    assert!(n[0].starts_with("a_bbb"));
}

#[test]
fn names_that_collide_take_suffixes_in_the_order_of_the_capability_names() {
    let backend = json!({"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false});
    let g = grants(json!({"a.b": backend, "a_b": backend, "c": backend, "a-b": backend}));
    let tools = derive(&g);
    let by_cap: Vec<(&str, &str)> = tools.iter().map(|t| (t.cap.as_str(), t.name.as_str())).collect();
    // "a-b" and "a_b" make their own names; "a.b" and "a_b" both make a_b. Order of capability
    // names: "a-b", "a.b", "a_b", "c" (bytes: '-' < '.' < '_').
    assert_eq!(by_cap, [("a-b", "a-b"), ("a.b", "a_b_1"), ("a_b", "a_b_2"), ("c", "c")]);
    // Each still calls its own capability.
    let built = tools[1].build(&json!({"method": "GET", "path": "/x"})).unwrap();
    assert_eq!(built.target, "/call/a.b/x");
    let built = tools[2].build(&json!({"method": "GET", "path": "/x"})).unwrap();
    assert_eq!(built.target, "/call/a_b/x");
}

#[test]
fn a_suffix_does_not_land_on_a_name_another_tool_keeps() {
    let backend = json!({"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false});
    // a.b and a_b collide; a_b_1 is a capability's own name.
    let g = grants(json!({"a.b": backend, "a_b": backend, "a_b_1": backend}));
    let tools = derive(&g);
    let by_cap: Vec<(&str, &str)> = tools.iter().map(|t| (t.cap.as_str(), t.name.as_str())).collect();
    assert_eq!(by_cap, [("a.b", "a_b_2"), ("a_b", "a_b_3"), ("a_b_1", "a_b_1")]);
}

#[test]
fn the_order_the_grants_list_capabilities_in_changes_nothing() {
    let g = common::grants_fixture();
    let mut reversed = g.clone();
    let caps = reversed["capabilities"].as_object().unwrap().clone();
    let mut keys: Vec<_> = caps.keys().cloned().collect();
    keys.reverse();
    let mut out = serde_json::Map::new();
    for k in keys {
        out.insert(k.clone(), caps[&k].clone());
    }
    reversed["capabilities"] = Value::Object(out);
    assert_eq!(defs(&g), defs(&reversed));
}

#[test]
fn a_body_key_that_collides_with_a_placeholder_is_prefixed_and_sent_under_its_own_name() {
    let g = grants(json!({"x.put": {
        "kind": "http_route", "methods": ["PUT"], "path": "/things/{id}", "query": false,
        "body_keys": ["id", "name"], "body_require": ["id"], "description": "Put a thing"
    }}));
    let tools = derive(&g);
    let t = &tools[0];
    let props = t.def["inputSchema"]["properties"].as_object().unwrap();
    assert!(props.contains_key("id") && props.contains_key("body_id") && props.contains_key("name"));
    assert_eq!(t.def["inputSchema"]["required"], json!(["id", "body_id"]));
    let desc = t.def["description"].as_str().unwrap();
    assert!(desc.contains("The body key id is the argument body_id here; it is sent as id."), "{desc}");
    let built = t.build(&json!({"id": "7", "body_id": "x", "name": "n"})).unwrap();
    assert_eq!(built.target, "/call/x.put/things/7");
    let body: Value = serde_json::from_slice(&built.body.unwrap()).unwrap();
    assert_eq!(body, json!({"id": "x", "name": "n"}));
}

#[test]
fn a_scope_that_lists_a_placeholders_values_makes_them_its_enum() {
    let g = grants(json!({"x.read": {
        "kind": "http_route", "methods": ["GET"], "path": "/things/{kind}", "query": false,
        "scope": {"kind": ["a", "b"]}
    }}));
    assert_eq!(defs(&g)[0]["inputSchema"]["properties"]["kind"]["enum"], json!(["a", "b"]));
}

#[test]
fn a_route_with_a_body_and_no_body_keys_takes_one_free_body_and_a_get_route_none() {
    let g = grants(json!({
        "x.post": {"kind": "http_route", "methods": ["POST"], "path": "/p", "query": false},
        "x.get": {"kind": "http_route", "methods": ["GET"], "path": "/g", "query": false},
    }));
    let d = defs(&g);
    let has_body = |n: &str| d.iter().find(|t| t["name"] == n).unwrap()["inputSchema"]["properties"].as_object().unwrap().contains_key("body");
    assert!(has_body("x_post"));
    assert_eq!(d.iter().find(|t| t["name"] == "x_post").unwrap()["inputSchema"]["properties"]["body"]["description"], "the request's JSON body: give the object or array itself, not a string holding it (a string is sent as a JSON string, not parsed)");
    assert!(!has_body("x_get"));
}

#[test]
fn the_generic_tool_lists_methods_and_prefixes_and_what_the_query_may_be() {
    let g = grants(json!({
        "tools.mcp": {"kind": "backend", "description": "A tool", "methods": ["GET", "POST"], "paths": ["/mcp", "/x"], "query": false},
        "api": {"kind": "http_api", "methods": ["GET"], "paths": ["/v1"], "query": ["page", "per_page"], "headers": []},
        "api2": {"kind": "http_api", "methods": ["GET"], "paths": ["/v2"], "query": true, "headers": []},
    }));
    let d = defs(&g);
    // Order of capability names: api, api2, tools.mcp.
    assert_eq!(d[0]["description"], "Methods: GET.\nPaths under: /v1.\nQuery: only these keys: page, per_page.");
    assert_eq!(d[1]["description"], "Methods: GET.\nPaths under: /v2.\nQuery: any query.");
    assert_eq!(d[2]["description"], "A tool\nMethods: GET, POST.\nPaths under: /mcp, /x.\nQuery: none allowed.");
    assert_eq!(d[2]["inputSchema"]["properties"]["method"]["enum"], json!(["GET", "POST"]));
    assert_eq!(d[2]["inputSchema"]["required"], json!(["method", "path"]));
    assert_eq!(d[2]["inputSchema"]["properties"]["body"]["description"], "the request's JSON body, if the method takes one: give the object or array itself, not a string holding it (a string is sent as a JSON string, not parsed)");
}

#[test]
fn the_description_names_repositories_and_the_branch_prefix_where_the_grant_has_them() {
    let d = defs(&common::grants_fixture());
    let by_name = |n: &str| d.iter().find(|t| t["name"] == n).unwrap()["description"].as_str().unwrap().to_string();
    let pr = by_name("github_pr");
    assert!(pr.contains("Allowed repositories: test-org/test-repo (as owner/repo)."), "{pr}");
    assert!(pr.contains("The head branch must start with bot/"), "{pr}");
    assert!(pr.contains("Calls: POST /repos/{owner}/{repo}/pulls"), "{pr}");
    assert!(by_name("github_pr_comment").contains("Only pull requests whose head branch starts with bot/ can be used."));
    // The generic tool of a backend has neither.
    let mcp = by_name("tools_mcp");
    assert!(!mcp.contains("Allowed repositories") && !mcp.contains("branch"));
}

#[test]
fn a_key_that_may_hold_no_mention_says_so_and_a_body_value_list_is_an_enum() {
    let g = grants(json!({"x.say": {
        "kind": "http_route", "methods": ["POST"], "path": "/say", "query": false,
        "body_keys": ["text", "mode"], "no_mentions": ["text"], "body_values": {"mode": ["a", "b"]}, "body_require": ["mode"]
    }}));
    let d = &defs(&g)[0];
    let props = &d["inputSchema"]["properties"];
    assert_eq!(props["text"]["description"], "'text' in the request's JSON body; it may hold no @ and no character reference (&#)");
    assert_eq!(props["mode"]["enum"], json!(["a", "b"]));
    assert_eq!(props["mode"]["type"], "string");
    assert_eq!(d["inputSchema"]["required"], json!(["mode"]));
}

#[test]
fn colliding_long_names_keep_a_suffix_inside_64_characters() {
    let backend = json!({"kind": "backend", "methods": ["GET"], "paths": ["/"], "query": false});
    let a = format!("{}.x", "a".repeat(70));
    let b = format!("{}_x", "a".repeat(70));
    // Both cut to 64 characters of the same base.
    let g = grants(json!({ a: backend, b: backend }));
    let n = names(&g);
    assert!(n.iter().all(|x| x.len() <= 64));
    assert_ne!(n[0], n[1]);
    assert!(n[0].ends_with("_1") && n[1].ends_with("_2"), "{n:?}");
}

#[test]
fn a_query_key_that_collides_with_a_placeholder_is_prefixed_and_sent_under_its_own_name() {
    let g = grants(json!({"x.q": {"kind": "http_route", "methods": ["GET"], "path": "/t/{page}", "query": ["page"]}}));
    let tools = derive(&g);
    assert!(tools[0].def["inputSchema"]["properties"].as_object().unwrap().contains_key("query_page"));
    let built = tools[0].build(&json!({"page": "p", "query_page": "2"})).unwrap();
    assert_eq!(built.target, "/call/x.q/t/p?page=2");
}
