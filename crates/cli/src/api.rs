//! HTTP/1.1 to the broker on the client's Unix socket: one connection a call,
//! as the broker's own clients do. The socket is the identity; nothing else
//! is sent to prove who calls.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::fmt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use tokio::net::UnixStream;

/// The most of a broker's answer that is read into memory (its JSON, an error).
const ANSWER_MAX: usize = 16 << 20;

#[derive(Debug)]
pub enum Error {
    /// The socket did not take the connection. `stale` marks a socket file that
    /// is there and refused: nothing listens on it any more.
    Connect { sock: PathBuf, err: std::io::Error, stale: bool },
    /// The broker answered with a refusal: `{"error": {"code", "message", ...}}`.
    Broker { status: u16, code: String, message: String, extra: Vec<(String, String)>, raw: Bytes },
    /// Anything else: a broken connection, an answer that does not read.
    Other(String),
    /// A usage error found only once the broker was asked (a flag against an environment's
    /// list, proposal 0016 `R-107`): exit status 2, nothing sent.
    Usage(String),
}

impl Error {
    pub fn other(s: impl Into<String>) -> Error {
        Error::Other(s.into())
    }

    /// The broker's code, when it refused.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Broker { code, .. } => Some(code),
            _ => None,
        }
    }

    /// Whether this refusal carries the named structured quota cap.
    pub fn has_cap(&self, cap: &str) -> bool {
        matches!(self, Error::Broker { extra, .. } if extra.iter().any(|(k, v)| k == "cap" && v == cap))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Connect { sock, err, stale } => {
                // The printed path has its doubled separators collapsed: one built from
                // `$XDG_RUNTIME_DIR` and a name often carries one, and a person reads this.
                write!(
                    f,
                    "cannot connect to the broker at {}: {err} (pass --sock PATH or set HOSTSIDE_SOCK)",
                    sock.components().collect::<PathBuf>().display()
                )?;
                if *stale {
                    // Decided where the error was built (`Client::connect`): Display does not touch the filesystem.
                    write!(f, "\n  nothing is listening on this socket: if it is forwarded over SSH, the tunnel may have ended (start it again); on the host itself, check that hostsided is running")?;
                }
                Ok(())
            }
            Error::Broker { status, code, message, extra, .. } => {
                write!(f, "{code}: {message}")?;
                let inline: Vec<String> =
                    extra.iter().filter(|(k, _)| k != "stderr_tail").map(|(k, v)| format!("{k}: {v}")).collect();
                if !inline.is_empty() {
                    write!(f, " ({})", inline.join(", "))?;
                }
                write!(f, " [HTTP {status}]")?;
                if code == "broker_own_refused" {
                    let field = |name: &str| extra.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("?");
                    let word = field("word");
                    let rule = match word {
                        "per_day" => "per_day is not allowed on an own capability",
                        "over_per_minute" => "its definition asks for more calls a minute than this host allows a client's own capability",
                        "over_concurrent" => "its definition asks for more calls at once than this host allows a client's own capability",
                        "over_body_max_bytes" => "its definition asks for a larger request body than this host allows a client's own capability",
                        "over_response_max_bytes" => "its definition asks for a larger response than this host allows a client's own capability",
                        "over_max_secs" => "its definition asks for a longer call than this host allows a client's own capability",
                        "not_allowed" => "a definition contains a field that is not allowed",
                        "address" => "the upstream must use HTTPS and a public host name, unless the operator set [own] allow_private",
                        "socket" => "the operator has not set [own] sockets, or this client has no directory there",
                        "too_many" => "at most 8 upstreams and 8 capabilities are allowed",
                        "kind" => "upstreams must be http, github_app or unix and capabilities http_route, http_api, git_fetch, git_push or backend",
                        "key" => "HTTP keys must be header values of 1 to 4096 bytes; GitHub App keys must be RSA PEMs of 1 to 8192 bytes",
                        "no_key" => "an authenticated upstream needs a key",
                        "upstream" => "the capability must name an upstream in this file",
                        _ => word,
                    };
                    write!(f, "\n  {}: {} ({})", field("where"), word, rule)?;
                }

                if let Some((_, tail)) = extra.iter().find(|(k, _)| k == "stderr_tail") {
                    for l in tail.lines() {
                        write!(f, "\n  {l}")?;
                    }
                }
                Ok(())
            }
            Error::Other(s) | Error::Usage(s) => f.write_str(s),
        }
    }
}

/// The refusal in a broker's answer, or the answer's first bytes when it is
/// not one.
pub fn refusal(status: u16, body: Bytes) -> Error {
    let v: Option<Value> = serde_json::from_slice(&body).ok();
    match v.as_ref().and_then(|v| v.get("error")).and_then(Value::as_object) {
        Some(e) => {
            let s = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            let extra = e
                .iter()
                .filter(|(k, _)| *k != "code" && *k != "message")
                .map(|(k, v)| (k.clone(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string())))
                .collect();
            let code = match s("code") {
                c if c.is_empty() => "(no code)".to_string(),
                c => c,
            };
            Error::Broker { status, code, message: s("message"), extra, raw: body }
        }
        None => {
            let text = String::from_utf8_lossy(&body[..body.len().min(200)]).trim().to_string();
            Error::Other(format!("the broker answered HTTP {status}: {text}"))
        }
    }
}

/// A path segment or a query value, percent-encoded: all but A-Z a-z 0-9 - . _ ~ and `/` (when `slash`).
pub fn pct(s: &str, slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') || (slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `/v1/sandboxes/<name><rest>`.
pub fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{}{rest}", pct(name, false))
}

#[derive(Clone)]
pub struct Client {
    pub sock: PathBuf,
}

impl Client {
    pub fn new(sock: impl AsRef<Path>) -> Client {
        Client { sock: sock.as_ref().to_path_buf() }
    }

    async fn connect(&self) -> Result<UnixStream, Error> {
        UnixStream::connect(&self.sock).await.map_err(|err| {
            // A socket file that refuses is one whose listener is gone: an ssh tunnel that
            // has ended, or a broker that is not running (HS-133). A missing path, a regular
            // file, a permission denial do not get the hint.
            let stale = err.kind() == std::io::ErrorKind::ConnectionRefused
                && std::fs::metadata(&self.sock).is_ok_and(|m| m.file_type().is_socket());
            Error::Connect { sock: self.sock.clone(), err, stale }
        })
    }

    /// One request; the answer whatever its status, its body unread.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<(Bytes, &'static str)>,
    ) -> Result<Response<Incoming>, Error> {
        self.send_before(method, path, body, || Ok(())).await
    }

    /// Call `before_send` after connecting and preparing the request, just before sending it.
    pub async fn send_before<F>(
        &self, method: Method, path: &str, body: Option<(Bytes, &'static str)>, before_send: F,
    ) -> Result<Response<Incoming>, Error>
    where F: FnOnce() -> Result<(), Error> {
        let io = TokioIo::new(self.connect().await?);
        let (mut tx, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io)
            .await
            .map_err(|e| Error::other(format!("the broker's socket: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req = Request::builder().method(method).uri(path).header("host", "broker");
        let body = match body {
            Some((b, ctype)) => {
                req = req.header("content-type", ctype);
                b
            }
            None => Bytes::new(),
        };
        let req = req.body(Full::new(body)).map_err(|e| Error::other(format!("a request: {e}")))?;
        before_send()?;
        tx.send_request(req).await.map_err(|e| Error::other(format!("the broker did not answer: {e}")))
    }

    /// A call whose answer is read whole: its bytes on a 2xx, else the refusal.
    pub async fn call(&self, method: Method, path: &str, json: Option<&Value>) -> Result<Bytes, Error> {
        let body = json.map(|v| (Bytes::from(v.to_string()), "application/json"));
        let resp = self.send(method, path, body).await?;
        let status = resp.status();
        let bytes = read_all(resp.into_body()).await?;
        if !status.is_success() {
            return Err(refusal(status.as_u16(), bytes));
        }
        Ok(bytes)
    }

    /// A call whose answer is JSON: the value, and the bytes as they came.
    pub async fn json(&self, method: Method, path: &str, body: Option<&Value>) -> Result<(Value, Bytes), Error> {
        let bytes = self.call(method, path, body).await?;
        if bytes.is_empty() {
            return Ok((Value::Null, bytes));
        }
        let v = serde_json::from_slice(&bytes).map_err(|e| Error::other(format!("the broker's answer is not JSON: {e}")))?;
        Ok((v, bytes))
    }

    /// A JSON call with a callback at the point the request is sent.
    pub async fn json_before_send<F>(&self, method: Method, path: &str, body: &Value, before_send: F) -> Result<(Value, Bytes), Error>
    where F: FnOnce() -> Result<(), Error> {
        let body = Some((Bytes::from(body.to_string()), "application/json"));
        let resp = self.send_before(method, path, body, before_send).await?;
        let status = resp.status();
        let bytes = read_all(resp.into_body()).await?;
        if !status.is_success() { return Err(refusal(status.as_u16(), bytes)); }
        if bytes.is_empty() { return Ok((Value::Null, bytes)); }
        let value = serde_json::from_slice(&bytes).map_err(|e| Error::other(format!("the broker's answer is not JSON: {e}")))?;
        Ok((value, bytes))
    }

    /// A call that answers with a body to read as it comes (ND-JSON, a file):
    /// the answer on a 2xx, else the refusal.
    pub async fn open(&self, method: Method, path: &str, json: Option<&Value>) -> Result<Response<Incoming>, Error> {
        let body = json.map(|v| (Bytes::from(v.to_string()), "application/json"));
        let resp = self.send(method, path, body).await?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = read_all(resp.into_body()).await?;
            return Err(refusal(status.as_u16(), bytes));
        }
        Ok(resp)
    }

    /// `POST /v1/sandboxes/<name>/stream?<query>` switched to a raw byte
    /// stream (SPEC.md, *Stream*): the socket, and any of the stream's bytes
    /// that came in with the broker's 101.
    pub async fn stream(&self, name: &str, query: &str) -> Result<(UnixStream, Bytes), Error> {
        let io = TokioIo::new(self.connect().await?);
        let (mut tx, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io)
            .await
            .map_err(|e| Error::other(format!("the broker's socket: {e}")))?;
        let conn = tokio::spawn(conn.without_shutdown());
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("{}?{query}", sb(name, "/stream")))
            .header("host", "broker")
            .header("connection", "upgrade")
            // compat(HS-36): switch to "hostside-stream" when compat goes (a broker of the last release knows only the old name)
            .header("upgrade", "sb-stream")
            .body(Full::new(Bytes::new()))
            .map_err(|e| Error::other(format!("a request: {e}")))?;
        let resp = tx.send_request(req).await.map_err(|e| Error::other(format!("the broker did not answer: {e}")))?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            let status = resp.status().as_u16();
            let bytes = read_all(resp.into_body()).await?;
            return Err(refusal(status, bytes));
        }
        // At the 101 the connection's driver stops and hands the socket back
        // (`without_shutdown`), with whatever it read past the head.
        drop(tx);
        let parts = conn
            .await
            .map_err(|e| Error::other(format!("the stream's upgrade: {e}")))?
            .map_err(|e| Error::other(format!("the stream's upgrade: {e}")))?;
        Ok((parts.io.into_inner(), parts.read_buf))
    }
}

/// A body, whole, up to `ANSWER_MAX`.
pub async fn read_all(mut body: Incoming) -> Result<Bytes, Error> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| Error::other(format!("the broker's answer broke off: {e}")))?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > ANSWER_MAX {
                return Err(Error::other("the broker's answer is too large to read"));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

/// The API's field names that are being renamed, here and nowhere else, so that a rename is
/// one edit. The broker is moving from `mem_mb`/`disk_mb` to `mem_mib`/`disk_mib` (a request
/// will take either name and a response will carry both) and from `cap_group` to `budget`.
/// Until every broker does, requests send the old names (the only ones today's broker knows),
/// and responses are read by the new name first, then the old.
pub mod fields {
    use serde_json::Value;

    /// Sent in a create (`MEM`, `DISK`) and a resume (`DISK`), in MiB.
    pub const MEM: &str = "mem_mb";
    pub const DISK: &str = "disk_mb";
    /// Read from a sandbox object, in MiB.
    pub const MEM_READ: &[&str] = &["mem_mib", "mem_mb"];
    pub const DISK_READ: &[&str] = &["disk_mib", "disk_mb"];
    /// Read from `/v1/status`: its caps (MiB), and the client's budget (its cap group).
    pub const MEM_MAX_READ: &[&str] = &["mem_mib_max", "mem_mb_max"];
    pub const DISK_MAX_READ: &[&str] = &["disk_mib_max", "disk_mb_max"];
    pub const BUDGET_READ: &[&str] = &["budget", "cap_group"];

    /// The first of `names` that `v` carries as a number.
    pub fn read(v: &Value, names: &[&str]) -> Option<u64> {
        names.iter().find_map(|n| v.get(*n).and_then(Value::as_u64))
    }

    /// The first of `names` that `v` carries as a string.
    pub fn read_str<'a>(v: &'a Value, names: &[&str]) -> Option<&'a str> {
        names.iter().find_map(|n| v.get(*n).and_then(Value::as_str))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_socket_refusal_explains_the_operator_setting() {
        let body = Bytes::from_static(br#"{"error":{"code":"broker_own_refused","message":"refused","where":"upstream tool","word":"socket"}}"#);
        assert_eq!(refusal(409, body).to_string(), "broker_own_refused: refused (where: upstream tool, word: socket) [HTTP 409]\n  upstream tool: socket (the operator has not set [own] sockets, or this client has no directory there)");
    }

    #[test]
    fn refusals_read_as_one_line() {
        let body = Bytes::from_static(br#"{"error":{"code":"broker_quota","message":"the running cap is reached","cap":"running","scope":"client"}}"#);
        let e = refusal(403, body);
        assert_eq!(e.code(), Some("broker_quota"));
        assert_eq!(e.to_string(), "broker_quota: the running cap is reached (cap: running, scope: client) [HTTP 403]");

        let body = Bytes::from_static(br#"{"error":{"code":"broker_not_found","message":"no such sandbox"}}"#);
        assert_eq!(refusal(404, body).to_string(), "broker_not_found: no such sandbox [HTTP 404]");

        let body = Bytes::from_static(br#"{"error":{"code":"broker_clone_failed","message":"git clone failed","exit_code":128,"stderr_tail":"fatal: one\nfatal: two"}}"#);
        assert_eq!(
            refusal(422, body).to_string(),
            "broker_clone_failed: git clone failed (exit_code: 128) [HTTP 422]\n  fatal: one\n  fatal: two"
        );

        let e = refusal(502, Bytes::from_static(b"Bad Gateway"));
        assert_eq!(e.code(), None);
        assert_eq!(e.to_string(), "the broker answered HTTP 502: Bad Gateway");
    }

    /// A refused grant names the grant and the gateway's word (HS-9): the extra
    /// fields, as any other refusal's.
    #[test]
    fn a_refused_grant_prints_its_grant_and_word() {
        let body = Bytes::from_static(
            br#"{"error":{"code":"broker_grant_refused","message":"the grant \"git.push\" was refused: unknown_capability (not on this host's menu)","grant":"git.push","word":"unknown_capability"}}"#,
        );
        let e = refusal(409, body);
        assert_eq!(e.code(), Some("broker_grant_refused"));
        assert_eq!(
            e.to_string(),
            "broker_grant_refused: the grant \"git.push\" was refused: unknown_capability (not on this host's menu) (grant: git.push, word: unknown_capability) [HTTP 409]"
        );
    }

    /// A stale socket's connect error prints the path with its doubled separators collapsed and
    /// a second line naming both causes; not stale, the one line as before (HS-133).
    #[test]
    fn a_stale_socket_connect_prints_the_second_line() {
        // The error as a real connect gives it, number and all; the number is the platform's.
        let refused = || std::io::Error::from_raw_os_error(libc::ECONNREFUSED);
        let first = format!("cannot connect to the broker at /run/user/1000/bob.sock: {} (pass --sock PATH or set HOSTSIDE_SOCK)", refused());
        let e = Error::Connect { sock: "/run/user/1000//bob.sock".into(), err: refused(), stale: true };
        assert_eq!(e.to_string(), format!("{first}\n  nothing is listening on this socket: if it is forwarded over SSH, the tunnel may have ended (start it again); on the host itself, check that hostsided is running"));
        let e = Error::Connect { sock: "/run/user/1000//bob.sock".into(), err: refused(), stale: false };
        assert_eq!(e.to_string(), first);
    }

    #[test]
    fn paths_are_encoded() {
        assert_eq!(pct("/work/a b/c%d", true), "/work/a%20b/c%25d");
        assert_eq!(pct("/work/x", false), "%2Fwork%2Fx");
        assert_eq!(sb("sw-dev-1", "/stop"), "/v1/sandboxes/sw-dev-1/stop");
        assert_eq!(sb("a/b", ""), "/v1/sandboxes/a%2Fb");
    }

    #[test]
    fn renamed_fields_are_read_by_the_new_name_first() {
        use serde_json::json;
        // Today's broker: the old names only.
        let today = json!({"mem_mb": 1024, "disk_mb": 4096, "cap_group": "bots",
            "caps": {"mem_mb_max": 2048, "disk_mb_max": 8192}});
        assert_eq!(fields::read(&today, fields::MEM_READ), Some(1024));
        assert_eq!(fields::read(&today, fields::DISK_READ), Some(4096));
        assert_eq!(fields::read(&today["caps"], fields::MEM_MAX_READ), Some(2048));
        assert_eq!(fields::read(&today["caps"], fields::DISK_MAX_READ), Some(8192));
        assert_eq!(fields::read_str(&today, fields::BUDGET_READ), Some("bots"));
        // The renamed broker: both names, the new one read first.
        let next = json!({"mem_mib": 512, "mem_mb": 1024, "disk_mib": 2048, "disk_mb": 4096,
            "budget": "team", "cap_group": "bots",
            "caps": {"mem_mib_max": 4096, "mem_mb_max": 2048, "disk_mib_max": 16384, "disk_mb_max": 8192}});
        assert_eq!(fields::read(&next, fields::MEM_READ), Some(512));
        assert_eq!(fields::read(&next, fields::DISK_READ), Some(2048));
        assert_eq!(fields::read(&next["caps"], fields::MEM_MAX_READ), Some(4096));
        assert_eq!(fields::read(&next["caps"], fields::DISK_MAX_READ), Some(16384));
        assert_eq!(fields::read_str(&next, fields::BUDGET_READ), Some("team"));
        // A null new name falls back; no name at all is none.
        assert_eq!(fields::read(&json!({"disk_mib": null, "disk_mb": 4096}), fields::DISK_READ), Some(4096));
        assert_eq!(fields::read_str(&json!({"budget": null, "cap_group": null}), fields::BUDGET_READ), None);
        assert_eq!(fields::read(&json!({}), fields::MEM_READ), None);
    }

    #[test]
    fn persistent_quota_hint_uses_the_structured_cap() {
        let e = Error::Broker {
            status: 403,
            code: "broker_quota".into(),
            message: "message wording may change".into(),
            extra: vec![("cap".into(), "persistent".into())],
            raw: Bytes::new(),
        };
        assert!(e.has_cap("persistent"));
        let other = Error::Broker {
            status: 403,
            code: "broker_quota".into(),
            message: "persistent quota mentioned here".into(),
            extra: vec![("cap".into(), "running".into())],
            raw: Bytes::new(),
        };
        assert!(!other.has_cap("persistent"));
    }
}
