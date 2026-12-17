//! The binary, over its standard input and output: a scripted session, with nothing but JSON-RPC on
//! standard output.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

mod common;
use common::{answer, grants_fixture, with_grants};

const BIN: &str = env!("CARGO_BIN_EXE_hostside-cap-mcp");

/// Runs the binary with `input` on stdin (closed after it); its stdout lines and its stderr.
fn session(sock: Option<&std::path::Path>, input: &str) -> (Vec<String>, String) {
    let mut cmd = Command::new(BIN);
    cmd.env_remove("HOSTSIDE_CAP_SOCK").env_remove("SB_CAP_SOCK").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(s) = sock {
        cmd.env("HOSTSIDE_CAP_SOCK", s);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let lines = String::from_utf8(out.stdout).unwrap().lines().map(str::to_string).collect();
    (lines, String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn a_scripted_session_answers_each_request_and_writes_nothing_else() {
    let f = with_grants(grants_fixture(), |_| answer(201, &[], br#"{"id":7}"#));
    let script = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}).to_string(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}).to_string(),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).to_string(),
        json!({"jsonrpc": "2.0", "id": "c4", "method": "tools/call", "params": {"name": "github_pr_comment", "arguments": {"owner": "test-org", "repo": "test-repo", "number": "3", "body": "hello"}}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 5, "method": "resources/list"}).to_string(),
        "this is not json".to_string(),
        String::new(),
        json!([{"jsonrpc": "2.0", "id": 6, "method": "ping"}]).to_string(),
        json!({"jsonrpc": "2.0", "id": 7}).to_string(),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {}}).to_string(),
        json!({"jsonrpc": "2.0", "method": "notifications/unheard_of", "params": {}}).to_string(),
        json!({"jsonrpc": "2.0", "id": 9, "result": {}}).to_string(),
    ]
    .join("\n")
        + "\n";
    let (lines, stderr) = session(Some(&f.sock), &script);
    // Every stdout line is one JSON-RPC 2.0 message.
    let msgs: Vec<Value> = lines.iter().map(|l| serde_json::from_str(l).unwrap_or_else(|_| panic!("not JSON on stdout: {l:?}"))).collect();
    assert!(msgs.iter().all(|m| m["jsonrpc"] == "2.0"));
    // No answer to the two notifications, the empty line or the client's own answer: 9 lines for 9 requests.
    let ids: Vec<&Value> = msgs.iter().map(|m| &m["id"]).collect();
    assert_eq!(ids, [&json!(1), &json!(2), &json!(3), &json!("c4"), &json!(5), &Value::Null, &Value::Null, &json!(7), &json!(8)]);

    assert_eq!(msgs[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(msgs[0]["result"]["capabilities"], json!({"tools": {}}));
    assert_eq!(msgs[1]["result"], json!({}));
    let names: Vec<&str> = msgs[2]["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"github_pr_comment") && !names.iter().any(|n| n.starts_with("model_") || n.starts_with("git_")), "{names:?}");
    assert_eq!(msgs[3]["result"]["isError"], false);
    assert_eq!(msgs[3]["result"]["content"][0]["text"], "HTTP 201\n{\"id\":7}");
    assert_eq!(msgs[4]["error"]["code"], -32601);
    assert_eq!(msgs[5]["error"]["code"], -32700);
    assert_eq!(msgs[6]["error"]["code"], -32600, "a batch is not a message");
    assert_eq!(msgs[7]["error"]["code"], -32600, "no method");
    assert_eq!(msgs[8]["error"]["code"], -32602, "tools/call without a name");
    assert_eq!(stderr, "");

    // The call reached the fake as the one request it is.
    let calls: Vec<_> = f.requests().into_iter().filter(|r| !r.request_line.starts_with("GET /_grants ")).collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].request_line, "POST /call/github.pr.comment/repos/test-org/test-repo/issues/3/comments HTTP/1.1");
    assert_eq!(serde_json::from_slice::<Value>(&calls[0].body).unwrap(), json!({"body": "hello"}));
}

#[test]
fn an_initialize_with_no_version_is_answered_with_the_default() {
    let (lines, _) = session(None, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n");
    let m: Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(m["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(m["result"]["serverInfo"]["name"], "hostside-cap-mcp");
}

#[test]
fn with_a_socket_that_is_not_there_it_initializes_lists_nothing_and_says_why_once_on_stderr() {
    // Pointed at a path with nothing behind it: the machine's own /run/hostside/cap.sock, which a guest
    // (or a review VM) has, is not consulted when the variable names one. (The branch where neither
    // variable names one is tested on the lookup function and on the server, in calls.rs.)
    let script = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n";
    let (lines, stderr) = session(Some(std::path::Path::new("/nonexistent/hostside/cap.sock")), script);
    assert_eq!(lines.len(), 3);
    assert_eq!(serde_json::from_str::<Value>(&lines[1]).unwrap()["result"], json!({"tools": []}));
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("cannot connect"), "{stderr}");
}

#[test]
fn a_last_line_without_a_newline_is_still_a_request() {
    let (lines, _) = session(None, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
    assert_eq!(lines.len(), 1);
}

#[test]
fn a_line_over_the_limit_is_one_parse_error_and_the_next_line_is_still_read() {
    let mut script = "x".repeat(9 << 20);
    script.push_str("\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
    let (lines, _) = session(None, &script);
    assert_eq!(lines.len(), 2);
    assert_eq!(serde_json::from_str::<Value>(&lines[0]).unwrap()["error"]["code"], -32700);
    assert_eq!(serde_json::from_str::<Value>(&lines[1]).unwrap()["result"], json!({}));
}

#[test]
fn help_exits_0_and_an_argument_it_does_not_know_exits_2() {
    let out = Command::new(BIN).arg("--help").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("usage: hostside-cap-mcp"));
    let out = Command::new(BIN).arg("--serve").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}
