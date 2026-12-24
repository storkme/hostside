//! Tool calls against a fake capability socket: the one request a call makes, and what comes back.

use std::io::Write;
use std::sync::{Arc, Mutex};

use hostside_cap_mcp::{Server, ANSWER_MAX};
use serde_json::{json, Value};

mod common;
use common::{answer, fake, grants_fixture, with_grants, Fake};

/// A diagnostic sink a test can read back.
#[derive(Clone, Default)]
struct Diag(Arc<Mutex<Vec<u8>>>);

impl Write for Diag {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Diag {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

fn server(fake: &Fake) -> Server<Diag> {
    Server::new(Some(fake.sock.clone()), Diag::default())
}

/// `tools/call name args` through the server: the result object.
fn call<E: Write>(s: &mut Server<E>, name: &str, args: Value) -> Value {
    let line = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}).to_string();
    let answer = s.handle_line(&line).expect("a call is answered");
    assert_eq!(answer["id"], 1);
    answer["result"].clone()
}

fn text(result: &Value) -> String {
    result["content"][0]["text"].as_str().unwrap().to_string()
}

/// The calls the fake saw, leaving out the `/_grants` reads.
fn calls(f: &Fake) -> Vec<common::Captured> {
    f.requests().into_iter().filter(|r| !r.request_line.starts_with("GET /_grants ")).collect()
}

fn created() -> Vec<u8> {
    answer(201, &[("content-type", "application/json")], br#"{"id":1}"#)
}

#[test]
fn a_route_call_with_placeholders_and_a_body_is_one_request_with_the_body_as_json() {
    let f = with_grants(grants_fixture(), |_| created());
    let mut s = server(&f);
    let r = call(&mut s, "github_pr", json!({"owner": "test-org", "repo": "test-repo", "title": "T", "head": "bot/x", "base": "main", "draft": true}));
    assert_eq!(r["isError"], false);
    assert_eq!(text(&r), "HTTP 201\n{\"id\":1}");
    let seen = calls(&f);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].request_line, "POST /call/github.pr/repos/test-org/test-repo/pulls HTTP/1.1");
    assert_eq!(seen[0].header("content-type"), Some("application/json"));
    assert_eq!(seen[0].header("content-length"), Some(seen[0].body.len().to_string().as_str()));
    assert_eq!(seen[0].header("host"), Some("cap"));
    assert_eq!(seen[0].header("connection"), Some("close"));
    let body: Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(body, json!({"title": "T", "head": "bot/x", "base": "main", "draft": true}));
}

#[test]
fn a_get_route_call_sends_its_query_in_menu_order_and_no_body_headers() {
    let f = with_grants(grants_fixture(), |_| answer(200, &[], b"[]"));
    let mut s = server(&f);
    // The arguments are given in another order than the menu's (per_page, page).
    let r = call(&mut s, "github_pr_comments", json!({"page": "2", "number": "5", "per_page": "10 x", "repo": "test-repo", "owner": "test-org"}));
    assert_eq!(text(&r), "HTTP 200\n[]");
    let seen = calls(&f);
    assert_eq!(seen[0].request_line, "GET /call/github.pr.comments/repos/test-org/test-repo/issues/5/comments?per_page=10%20x&page=2 HTTP/1.1");
    assert!(seen[0].header("content-type").is_none() && seen[0].header("content-length").is_none());
    assert!(seen[0].body.is_empty());
}

#[test]
fn a_route_call_without_body_arguments_sends_no_body() {
    let f = with_grants(grants_fixture(), |_| answer(200, &[], b"{}"));
    let mut s = server(&f);
    call(&mut s, "github_pr_update", json!({"owner": "o", "repo": "r", "number": "1"}));
    let seen = calls(&f);
    assert_eq!(seen[0].request_line, "PATCH /call/github.pr.update/repos/o/r/pulls/1 HTTP/1.1");
    assert!(seen[0].header("content-type").is_none() && seen[0].body.is_empty());
}

#[test]
fn a_hostile_placeholder_is_one_encoded_segment() {
    let f = with_grants(grants_fixture(), |_| answer(400, &[("capability-refusal", "bad_request")], b"{}"));
    let mut s = server(&f);
    for (value, segment) in [("1/../2", "1%2F..%2F2"), ("a b", "a%20b"), ("%2e%2e", "%252e%252e"), ("..", ".."), ("1\r\nX: y", "1%0D%0AX%3A%20y"), ("?x=1#", "%3Fx%3D1%23")] {
        let r = call(&mut s, "github_pr_read", json!({"owner": "o", "repo": "r", "number": value}));
        assert_eq!(r["isError"], true, "{value}");
        let seen = calls(&f);
        assert_eq!(seen.last().unwrap().request_line, format!("GET /call/github.pr.read/repos/o/r/pulls/{segment} HTTP/1.1"), "{value}");
    }
    // Whatever is sent, it is one request each: nothing smuggled in as a header.
    assert!(calls(&f).iter().all(|r| r.headers.iter().all(|(k, _)| k != "x")));
}

#[test]
fn a_refusal_is_an_error_whose_text_carries_the_gateways_word_and_body() {
    let refusal = br#"{"error":"scope","message":"that is outside what this grant reaches"}"#;
    let f = with_grants(grants_fixture(), move |_| answer(403, &[("capability-refusal", "scope")], refusal));
    let mut s = server(&f);
    let r = call(&mut s, "github_pr_read", json!({"owner": "o", "repo": "other", "number": "1"}));
    assert_eq!(r["isError"], true);
    assert_eq!(text(&r), format!("HTTP 403 (gateway refusal: scope)\n{}", String::from_utf8_lossy(refusal)));
}

#[test]
fn a_status_of_400_or_more_is_an_error_and_one_below_it_is_not() {
    for (status, is_error) in [(200, false), (204, false), (301, false), (399, false), (400, true), (404, true), (502, true)] {
        let f = with_grants(grants_fixture(), move |_| answer(status, &[], b"x"));
        let mut s = server(&f);
        let r = call(&mut s, "github_pr_read", json!({"owner": "o", "repo": "r", "number": "1"}));
        assert_eq!(r["isError"], is_error, "{status}");
        assert!(text(&r).starts_with(&format!("HTTP {status}")), "{status}");
    }
}

#[test]
fn an_answer_over_256_kib_is_cut_and_says_so_and_one_of_exactly_that_is_whole() {
    let big = vec![b'a'; ANSWER_MAX + 1000];
    let f = with_grants(grants_fixture(), move |_| answer(200, &[], &big));
    let mut s = server(&f);
    let r = call(&mut s, "github_pr_read", json!({"owner": "o", "repo": "r", "number": "1"}));
    assert_eq!(r["isError"], false);
    let t = text(&r);
    assert!(t.starts_with("HTTP 200\n"));
    let kept = &t["HTTP 200\n".len()..t.find("\n[cut:").unwrap()];
    assert_eq!(kept, "a".repeat(ANSWER_MAX), "the first 256 KiB and no more");
    assert!(t.ends_with(&format!("[cut: the answer is longer than {ANSWER_MAX} bytes; this is its first {ANSWER_MAX}]")), "{}", &t[t.len() - 100..]);

    let exact = vec![b'a'; ANSWER_MAX];
    let f = with_grants(grants_fixture(), move |_| answer(200, &[], &exact));
    let mut s = server(&f);
    let t = text(&call(&mut s, "github_pr_read", json!({"owner": "o", "repo": "r", "number": "1"})));
    assert!(!t.contains("[cut"));
    assert_eq!(t.len(), "HTTP 200\n".len() + ANSWER_MAX);
}

#[test]
fn an_answer_cut_short_by_the_gateway_is_an_error_that_says_so() {
    let f = with_grants(grants_fixture(), |_| b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial".to_vec());
    let mut s = server(&f);
    let r = call(&mut s, "github_pr_read", json!({"owner": "o", "repo": "r", "number": "1"}));
    assert_eq!(r["isError"], true);
    assert!(text(&r).starts_with("HTTP 200\npartial") && text(&r).contains("the answer ended early"), "{}", text(&r));
}

#[test]
fn a_gateway_that_closes_without_an_answer_is_an_error() {
    let f = with_grants(grants_fixture(), |_| Vec::new());
    let mut s = server(&f);
    let r = call(&mut s, "github_pr_read", json!({"owner": "o", "repo": "r", "number": "1"}));
    assert_eq!(r["isError"], true);
    assert!(text(&r).contains("got no answer"), "{}", text(&r));
}

#[test]
fn arguments_that_do_not_fit_are_an_error_naming_the_key_and_no_request_is_sent() {
    let f = with_grants(grants_fixture(), |_| created());
    let mut s = server(&f);
    let cases = [
        (json!({"owner": "o", "repo": "r"}), "\"number\""),                                   // a missing required key
        (json!({"owner": "o", "repo": "r", "number": "1", "color": "red"}), "\"color\""),     // an unknown key
        (json!({"owner": "o", "repo": "r", "number": 1}), "\"number\" must be a string"),     // a wrong type
        (json!({"owner": ["o"], "repo": "r", "number": "1"}), "\"owner\" must be a string"),
        (json!({"owner": "o", "repo": "r", "number": "1", "per_page": 5}), "\"per_page\""),   // unknown here, and not a string either
    ];
    for (args, named) in cases {
        let r = call(&mut s, "github_pr_read", args.clone());
        assert_eq!(r["isError"], true, "{args}");
        assert!(text(&r).contains(named) && text(&r).contains("no request was sent"), "{args}: {}", text(&r));
    }
    // A query key that is on the menu with a number for its value.
    let r = call(&mut s, "github_pr_comments", json!({"owner": "o", "repo": "r", "number": "1", "per_page": 5}));
    assert!(text(&r).contains("\"per_page\" must be a string"), "{}", text(&r));
    // A required body key missing.
    let g = json!({"capabilities": {"x.post": {"kind": "http_route", "methods": ["POST"], "path": "/p", "query": false, "body_keys": ["a", "b"], "body_require": ["b"]}}});
    let f2 = with_grants(g, |_| created());
    let mut s2 = server(&f2);
    let r = call(&mut s2, "x_post", json!({"a": "1"}));
    assert!(text(&r).contains("\"b\" is required"), "{}", text(&r));
    // Arguments that are not an object are not a tools/call the protocol allows.
    let a = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_pr_read","arguments":"nope"}}"#).unwrap();
    assert_eq!(a["error"]["code"], -32602);
    assert!(calls(&f).is_empty() && calls(&f2).is_empty(), "no call reached the gateway");
}

#[test]
fn a_name_the_grants_do_not_give_is_an_error_and_a_model_route_is_never_one() {
    let f = with_grants(grants_fixture(), |_| created());
    let mut s = server(&f);
    for name in ["nope", "model_messages", "model.messages", "git_push", "git.push"] {
        let r = call(&mut s, name, json!({}));
        assert_eq!(r["isError"], true, "{name}");
        assert!(text(&r).contains(&format!("no tool named \"{name}\"")), "{}", text(&r));
    }
    assert!(calls(&f).is_empty());
}

#[test]
fn grants_are_read_at_every_list_and_every_call() {
    let grants = Arc::new(Mutex::new(grants_fixture()));
    let shared = Arc::clone(&grants);
    let f = fake(move |req| {
        if req.request_line.starts_with("GET /_grants ") {
            answer(200, &[], shared.lock().unwrap().to_string().as_bytes())
        } else {
            created()
        }
    });
    let mut s = server(&f);
    let list = |s: &mut Server<Diag>| -> Vec<String> {
        let a = s.handle_line(r#"{"jsonrpc":"2.0","id":9,"method":"tools/list"}"#).unwrap();
        a["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
    };
    assert!(list(&mut s).contains(&"github_pr_close".to_string()));
    let ok = call(&mut s, "github_pr_close", json!({"owner": "o", "repo": "r", "number": "1", "state": "closed"}));
    assert_eq!(ok["isError"], false);
    // The sandbox loses the grant while it runs.
    grants.lock().unwrap()["capabilities"].as_object_mut().unwrap().remove("github.pr.close");
    assert!(!list(&mut s).contains(&"github_pr_close".to_string()));
    let gone = call(&mut s, "github_pr_close", json!({"owner": "o", "repo": "r", "number": "1", "state": "closed"}));
    assert_eq!(gone["isError"], true);
    assert!(text(&gone).contains("no tool named"));
    assert_eq!(calls(&f).len(), 1, "only the first call was sent");
}

#[test]
fn the_generic_tool_sends_the_method_path_query_and_body_it_is_given() {
    let f = with_grants(grants_fixture(), |_| answer(200, &[], b"{}"));
    let mut s = server(&f);
    let r = call(&mut s, "tools_mcp", json!({"method": "POST", "path": "/mcp", "body": {"jsonrpc": "2.0", "id": 1}}));
    assert_eq!(r["isError"], false);
    let seen = calls(&f);
    assert_eq!(seen[0].request_line, "POST /call/tools.mcp/mcp HTTP/1.1");
    assert_eq!(seen[0].header("content-type"), Some("application/json"));
    assert_eq!(serde_json::from_slice::<Value>(&seen[0].body).unwrap(), json!({"jsonrpc": "2.0", "id": 1}));
    call(&mut s, "tools_mcp", json!({"method": "GET", "path": "/mcp/a", "query": {"x": "a b", "n": "3", "t": "true"}}));
    call(&mut s, "tools_mcp", json!({"method": "DELETE", "path": "/mcp"}));
    let seen = calls(&f);
    assert_eq!(seen[1].request_line, "GET /call/tools.mcp/mcp/a?n=3&t=true&x=a%20b HTTP/1.1");
    assert_eq!(seen[2].request_line, "DELETE /call/tools.mcp/mcp HTTP/1.1");
    call(&mut s, "tools_mcp", json!({"method": "POST", "path": "/mcp", "body": "{\"a\":1}"}));
    assert_eq!(calls(&f)[3].body, br#""{\"a\":1}""#);
}

#[test]
fn the_generic_tool_never_sends_a_path_or_method_that_is_not_one() {
    let f = with_grants(grants_fixture(), |_| answer(200, &[], b"{}"));
    let mut s = server(&f);
    let cases = [
        (json!({"method": "GET", "path": "mcp"}), "\"path\""),
        (json!({"method": "GET", "path": "/a b"}), "\"path\""),
        (json!({"method": "GET", "path": "/a\r\nX: y"}), "\"path\""),
        (json!({"method": "GET", "path": "/a?x=1"}), "\"path\""),
        (json!({"method": "GET", "path": "/a#f"}), "\"path\""),
        (json!({"method": "GET", "path": "/é"}), "\"path\""),
        (json!({"method": "GET\r\nX: y", "path": "/a"}), "\"method\""),
        (json!({"method": "", "path": "/a"}), "\"method\""),
        (json!({"method": 1, "path": "/a"}), "\"method\" must be a string"),
        (json!({"path": "/a"}), "\"method\" is required"),
        (json!({"method": "GET"}), "\"path\" is required"),
        (json!({"method": "GET", "path": "/a", "query": "x=1"}), "\"query\" must be an object"),
        (json!({"method": "GET", "path": "/a", "query": {"x": [1]}}), "\"query\" holds \"x\", which must be a string, not an array"),
        (json!({"method": "GET", "path": "/a", "query": {"v": null}}), "\"query\" holds \"v\""),
        (json!({"method": "GET", "path": "/a", "query": {"n": 3}}), "which must be a string, not a number"),
        (json!({"method": "GET", "path": "/a", "query": {"b": true}}), "not a boolean"),
        (json!({"method": "GET", "path": "/a", "query": {"o": {}}}), "not an object"),
        (json!({"method": "GET", "path": "/a", "extra": 1}), "\"extra\""),
    ];
    for (args, named) in cases {
        let r = call(&mut s, "tools_mcp", args.clone());
        assert_eq!(r["isError"], true, "{args}");
        assert!(text(&r).contains(named), "{args}: {}", text(&r));
    }
    assert!(calls(&f).is_empty());
}

#[test]
fn the_other_methods_a_route_lists_are_not_used_the_first_is() {
    let g = json!({"capabilities": {"x.r": {"kind": "http_route", "methods": ["PUT", "PATCH"], "path": "/r/{id}", "query": false}}});
    let f = with_grants(g, |_| answer(200, &[], b"{}"));
    let mut s = server(&f);
    call(&mut s, "x_r", json!({"id": "1", "body": {"a": 1}}));
    assert_eq!(calls(&f)[0].request_line, "PUT /call/x.r/r/1 HTTP/1.1");
    call(&mut s, "x_r", json!({"id": "1", "body": "{\"a\":1}"}));
    assert_eq!(calls(&f)[1].body, br#""{\"a\":1}""#);
}

#[test]
fn no_socket_gives_an_empty_list_and_one_line_on_stderr() {
    let diag = Diag::default();
    let mut s = Server::new(None, diag.clone());
    for _ in 0..3 {
        let a = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        assert_eq!(a["result"], json!({"tools": []}));
    }
    assert_eq!(diag.text().lines().count(), 1, "{}", diag.text());
    assert!(diag.text().contains("HOSTSIDE_CAP_SOCK is not set"));
    // A call has nothing to reach.
    let r = call(&mut s, "github_pr", json!({}));
    assert_eq!(r["isError"], true);
    assert!(text(&r).contains("HOSTSIDE_CAP_SOCK is not set"));
}

#[test]
fn a_sandbox_with_no_grants_gives_an_empty_list_and_says_why_once() {
    let f = with_grants(json!({"caller": "vm", "client": "dev", "capabilities": {}}), |_| created());
    let diag = Diag::default();
    let mut s = Server::new(Some(f.sock.clone()), diag.clone());
    for _ in 0..2 {
        let a = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        assert_eq!(a["result"], json!({"tools": []}));
    }
    assert_eq!(diag.text().lines().count(), 1);
    assert!(diag.text().contains("holds no capabilities"), "{}", diag.text());
}

#[test]
fn a_socket_that_is_not_there_or_answers_wrongly_gives_an_empty_list() {
    let diag = Diag::default();
    let mut s = Server::new(Some("/nonexistent/cap.sock".into()), diag.clone());
    let a = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
    assert_eq!(a["result"], json!({"tools": []}));
    assert!(diag.text().contains("cannot connect"), "{}", diag.text());

    let f = fake(|_| answer(403, &[("capability-refusal", "not_granted")], b"{}"));
    let diag = Diag::default();
    let mut s = Server::new(Some(f.sock.clone()), diag.clone());
    let a = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
    assert_eq!(a["result"], json!({"tools": []}));
    assert!(diag.text().contains("HTTP 403"), "{}", diag.text());

    let f = fake(|_| answer(200, &[], b"not json"));
    let mut s = Server::new(Some(f.sock.clone()), Diag::default());
    let a = s.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
    assert_eq!(a["result"], json!({"tools": []}));
}

#[test]
fn the_socket_is_found_as_the_other_guest_programs_find_it() {
    use hostside_cap_mcp::resolve_sock;
    use std::path::{Path, PathBuf};
    let f = fake(|_| answer(200, &[], b"{}")); // a socket at a path of its own: the "default"
    let default = f.sock.clone();
    let s = |x: &str| Some(x.to_string());
    // The variable wins when it is not empty; the default only when it is a socket.
    assert_eq!(resolve_sock(s("/a"), &default), Some(PathBuf::from("/a")));
    assert_eq!(resolve_sock(s(""), &default), Some(default.clone()));
    assert_eq!(resolve_sock(None, &default), Some(default.clone()));
    // A set variable is used even when nothing is there (the connect then fails, as for the siblings).
    assert_eq!(resolve_sock(s("/nonexistent"), &default), Some(PathBuf::from("/nonexistent")));
    // No variable and a default that is missing, or is a file and no socket: no socket.
    assert_eq!(resolve_sock(None, Path::new("/nonexistent/cap.sock")), None);
    assert_eq!(resolve_sock(s(""), Path::new("/etc/hostname")), None);
}

#[test]
fn what_the_schema_advertises_is_enforced_before_anything_is_sent() {
    // The tool list shows these; a call outside them is an error naming the key, and sends nothing.
    let g = json!({"capabilities": {
        "x.close": {"kind": "http_route", "methods": ["PATCH"], "path": "/p/{kind}", "query": false,
                    "body_keys": ["state", "note"], "body_values": {"state": ["closed"]}, "scope": {"kind": ["a", "b"]}},
        "tools.mcp": {"kind": "backend", "methods": ["GET", "POST"], "paths": ["/mcp"], "query": false},
    }});
    let f = with_grants(g, |_| answer(200, &[], b"{}"));
    let mut s = server(&f);
    let cases = [
        ("x_close", json!({"kind": "a", "state": "open"}), "\"state\" must be one of closed"),
        ("x_close", json!({"kind": "a", "state": 42}), "\"state\" must be a string"),
        ("x_close", json!({"kind": "c"}), "\"kind\" must be one of a, b"),
        ("x_close", json!({"kind": 1}), "\"kind\" must be a string"),
        ("tools_mcp", json!({"method": "PUT", "path": "/mcp"}), "\"method\" must be one of GET, POST"),
        ("tools_mcp", json!({"method": "get", "path": "/mcp"}), "\"method\" must be one of GET, POST"),
        ("tools_mcp", json!({"method": "GET", "path": 5}), "\"path\" must be a string"),
        ("tools_mcp", json!({"method": "GET", "path": "/mcp", "query": "x"}), "\"query\" must be an object"),
    ];
    for (tool, args, named) in cases {
        let r = call(&mut s, tool, args.clone());
        assert_eq!(r["isError"], true, "{args}");
        assert!(text(&r).contains(named) && text(&r).contains("no request was sent"), "{args}: {}", text(&r));
    }
    assert!(calls(&f).is_empty());
    // What fits is sent: an untyped body key takes any value, as before.
    call(&mut s, "x_close", json!({"kind": "b", "state": "closed", "note": 7}));
    assert_eq!(calls(&f).len(), 1);
}
