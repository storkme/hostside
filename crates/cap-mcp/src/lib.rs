//! hostside-cap-mcp: a sandbox's granted capabilities as MCP tools, over stdio.
//!
//! An agent CLI starts `hostside-cap-mcp` as a stdio MCP server (newline-delimited JSON-RPC 2.0).
//! It reads the sandbox's own grants (`GET /_grants` on `$HOSTSIDE_CAP_SOCK`, at every `tools/list`
//! and every `tools/call`, so a grant that changes while the sandbox runs is seen) and offers each
//! as a tool (`tools.rs` says how). A tool call is one HTTP request to the capability, through the
//! socket any program of the guest can use, and the gateway judges it as it judges every call.
//! This program adds no authority, holds no credential, keeps no state and reads no config.
//!
//! Standard output carries protocol lines and nothing else, ever; diagnostics go to standard error.

pub mod http;
pub mod tools;

use std::collections::BTreeSet;
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Value};

use crate::http::Request;
use crate::tools::Tool;

/// The most bytes of one answer's body a tool call returns; the text says when it was cut.
pub const ANSWER_MAX: usize = 256 * 1024;
/// The longest line read from the client. A longer one is answered with an error and dropped.
const LINE_MAX: usize = 8 << 20;
/// How long one wait on the gateway may last, and the whole of one call: past the longest `max_secs` a
/// capability may have (3600).
const WAIT: Duration = Duration::from_secs(3700);
/// `GET /_grants` is the gateway's own page: no upstream is in it.
const GRANTS_WAIT: Duration = Duration::from_secs(60);
/// The protocol version answered when the client names none.
const DEFAULT_PROTOCOL: &str = "2024-11-05";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// Where the guest's agent puts the capability socket.
pub const DEFAULT_SOCK: &str = "/run/hostside/cap.sock";

/// The socket by the rule of `git-remote-cap` and `hostside-gateway-relay`: `$HOSTSIDE_CAP_SOCK` if it
/// is set and not empty, else the old name `$SB_CAP_SOCK` (compat(HS-36)) under the same condition,
/// else the default path. `None` is "no socket": neither variable names one and the default path is
/// not a socket.
pub fn resolve_sock(hostside: Option<String>, old: Option<String>, default: &std::path::Path) -> Option<PathBuf> {
    use std::os::unix::fs::FileTypeExt;
    hostside
        .filter(|s| !s.is_empty())
        .or(old.filter(|s| !s.is_empty()))
        .map(PathBuf::from)
        .or_else(|| std::fs::symlink_metadata(default).ok().filter(|m| m.file_type().is_socket()).map(|_| default.to_path_buf()))
}

/// The server: where the socket is, and where diagnostics go.
pub struct Server<E: Write> {
    sock: Option<PathBuf>,
    diag: E,
    /// What has been said on `diag`: each line once.
    said: BTreeSet<String>,
}

/// One line of the client's input.
enum Line {
    Text(String),
    /// Longer than `LINE_MAX`, or not UTF-8.
    Unreadable,
}

fn next_line<R: BufRead>(r: &mut R) -> io::Result<Option<Line>> {
    let mut buf = Vec::new();
    r.by_ref().take(LINE_MAX as u64 + 1).read_until(b'\n', &mut buf)?;
    if buf.is_empty() {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') && buf.len() > LINE_MAX {
        // Too long: the rest of the line is read and dropped.
        loop {
            let mut skip = Vec::new();
            r.by_ref().take(1 << 20).read_until(b'\n', &mut skip)?;
            if skip.is_empty() || skip.last() == Some(&b'\n') {
                break;
            }
        }
        return Ok(Some(Line::Unreadable));
    }
    Ok(Some(match String::from_utf8(buf) {
        Ok(s) => Line::Text(s),
        Err(_) => Line::Unreadable,
    }))
}

fn reply(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn tool_result(text: String, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

impl<E: Write> Server<E> {
    /// `sock`: the capability socket (`resolve_sock`); `None` when there is none.
    pub fn new(sock: Option<PathBuf>, diag: E) -> Self {
        Server { sock, diag, said: BTreeSet::new() }
    }

    /// Serves `input` line by line until it ends, one answer line on `out` for each request.
    pub fn serve<R: BufRead, W: Write>(&mut self, mut input: R, mut out: W) -> io::Result<()> {
        while let Some(line) = next_line(&mut input)? {
            let answer = match line {
                Line::Text(text) if text.trim().is_empty() => continue,
                Line::Text(text) => self.handle_line(&text),
                Line::Unreadable => Some(error(Value::Null, PARSE_ERROR, "parse error: the line is too long or is not UTF-8")),
            };
            if let Some(a) = answer {
                writeln!(out, "{a}")?;
                out.flush()?;
            }
        }
        Ok(())
    }

    /// One client message: the answer line's JSON, or `None` for a notification or a response.
    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            return Some(error(Value::Null, PARSE_ERROR, "parse error: the line is not JSON"));
        };
        let Some(obj) = msg.as_object() else {
            return Some(error(Value::Null, INVALID_REQUEST, "invalid request: a message is one JSON object"));
        };
        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // An answer to something this server sent (it sends nothing): nothing to say back.
            if id.is_some() && (obj.contains_key("result") || obj.contains_key("error")) {
                return None;
            }
            return Some(error(id.unwrap_or(Value::Null), INVALID_REQUEST, "invalid request: no method"));
        };
        // A notification has no id and is never answered, whatever its method.
        let id = id?;
        let params = obj.get("params").cloned().unwrap_or(Value::Null);
        Some(match method {
            "initialize" => {
                let version = params.get("protocolVersion").and_then(Value::as_str).unwrap_or(DEFAULT_PROTOCOL);
                reply(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "hostside-cap-mcp", "version": env!("CARGO_PKG_VERSION")},
                    }),
                )
            }
            "ping" => reply(id, json!({})),
            "tools/list" => {
                let tools = match self.tools() {
                    Ok(t) => t,
                    Err(why) => {
                        self.say(&why);
                        Vec::new()
                    }
                };
                reply(id, json!({"tools": tools.iter().map(|t| t.def.clone()).collect::<Vec<_>>()}))
            }
            "tools/call" => {
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Some(error(id, INVALID_PARAMS, "invalid params: tools/call needs a name"));
                };
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                if !args.is_object() && !args.is_null() {
                    return Some(error(id, INVALID_PARAMS, "invalid params: arguments is an object"));
                }
                reply(id, self.call(name, &args))
            }
            _ => error(id, METHOD_NOT_FOUND, "method not found"),
        })
    }

    /// Says `why` on standard error, the first time only.
    fn say(&mut self, why: &str) {
        if self.said.insert(why.to_string()) {
            let _ = writeln!(self.diag, "hostside-cap-mcp: {why}");
            let _ = self.diag.flush();
        }
    }

    /// The tools the sandbox's grants make now. `Err` says why there is no answer to ask.
    fn tools(&mut self) -> Result<Vec<Tool>, String> {
        let Some(sock) = &self.sock else {
            return Err(format!("HOSTSIDE_CAP_SOCK is not set and {DEFAULT_SOCK} is not a socket: there is no capability socket, so there are no tools"));
        };
        let req = Request { method: "GET", target: "/_grants", body: None };
        let resp = http::send(sock, &req, 4 << 20, GRANTS_WAIT, GRANTS_WAIT).map_err(|e| format!("GET /_grants failed, so there are no tools: {e}"))?;
        if resp.status != 200 || resp.cut || resp.broken.is_some() {
            return Err(format!("GET /_grants answered HTTP {}, so there are no tools", resp.status));
        }
        let grants: Value = serde_json::from_slice(&resp.body).map_err(|_| "GET /_grants did not answer JSON, so there are no tools".to_string())?;
        if grants.get("capabilities").and_then(Value::as_object).is_none_or(|c| c.is_empty()) {
            return Err("this sandbox holds no capabilities, so there are no tools".into());
        }
        Ok(tools::derive(&grants))
    }

    /// A `tools/call`: its `result`. Whatever goes wrong is a result with `isError`, which the model reads.
    fn call(&mut self, name: &str, args: &Value) -> Value {
        let tools = match self.tools() {
            Ok(t) => t,
            Err(why) => {
                self.say(&why);
                return tool_result(format!("the sandbox's grants cannot be read: {why}"), true);
            }
        };
        let Some(tool) = tools.iter().find(|t| t.name == name) else {
            return tool_result(format!("no tool named \"{name}\": the sandbox's grants do not give one now (tools/list says which they give)"), true);
        };
        let built = match tool.build(args) {
            Ok(b) => b,
            Err(why) => return tool_result(format!("{why}; no request was sent"), true),
        };
        let req = Request { method: &built.method, target: &built.target, body: built.body.as_deref() };
        let sock = self.sock.clone().unwrap_or_default();
        match http::send(&sock, &req, ANSWER_MAX, WAIT, WAIT) {
            Ok(resp) => {
                let mut text = format!("HTTP {}", resp.status);
                if let Some(word) = &resp.refusal {
                    text.push_str(&format!(" (gateway refusal: {word})"));
                }
                text.push('\n');
                text.push_str(&String::from_utf8_lossy(&resp.body));
                if resp.cut {
                    text.push_str(&format!("\n[cut: the answer is longer than {ANSWER_MAX} bytes; this is its first {ANSWER_MAX}]"));
                }
                if let Some(e) = &resp.broken {
                    text.push_str(&format!("\n[the answer ended early: {e}]"));
                }
                tool_result(text, resp.status >= 400 || resp.broken.is_some())
            }
            Err(e) => tool_result(format!("the call got no answer: {e}"), true),
        }
    }
}
