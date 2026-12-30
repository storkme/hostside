//! HTTP/1.1 to the broker on the client's Unix socket: one connection a call,
//! as the broker's own clients do (over ssh, calls in a row share one). The
//! socket is the identity; nothing else is sent to prove who calls.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use crate::ssh::{self, Conn};
use std::fmt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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

    /// The error's text where one line is wanted: a second, indented line (a dead forward's) is
    /// joined to the first.
    pub fn one_line(&self) -> String {
        self.to_string().replace("\n  ", "; ")
    }

    /// The broker's code, when it refused.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Broker { code, .. } => Some(code),
            _ => None,
        }
    }

    /// Of a call that starts a sandbox: whether the broker may have done it all the same. A refusal
    /// did nothing, and without a connection nothing was sent; anything else is no answer.
    pub fn may_have_been_done(&self) -> bool {
        matches!(self, Error::Other(_))
    }

    /// Whether this refusal carries the named structured quota cap.
    pub fn has_cap(&self, cap: &str) -> bool {
        matches!(self, Error::Broker { extra, .. } if extra.iter().any(|(k, v)| k == "cap" && v == cap))
    }

    /// One line of next steps for a common refusal, printed after the refusal's own line in the
    /// human output (never with `--json`). The hints live here, once, keyed on the code and on
    /// the structured `cap`, `word` and `upstream_code` the broker adds to some of them
    /// (`Refusal::body`, crates/broker/src/error.rs). `broker_not_found` (a sandbox, an
    /// environment, a command or a notice), `broker_not_running` and
    /// `broker_workspace_unavailable` carry no structured field, so their few wordings of the
    /// broker's own (`BrokerError::not_found`, `not_running`, `workspace_unavailable` in
    /// crates/broker/src/api.rs and error.rs) are told apart by the words of the message. A hint names only
    /// a command and flag `docs/cli.md` has, never repeats the broker's message, and is left
    /// out where nothing helps (a cap that is the operator's to lift has one, a wording this
    /// host does not send has none). The persistent cap's hint stays where it was: it names
    /// `new`'s own flag, so only `new` and `up` print it (main.rs).
    pub fn hint(&self) -> Option<&'static str> {
        let Error::Broker { code, message, extra, .. } = self else { return None };
        let field = |name: &str| extra.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        match (code.as_str(), field("cap"), field("word"), field("upstream_code")) {
            // The budget group's running places: three refusals share this cap. When other
            // calls are already waiting, or a wait ran out, waiting is the step the broker's
            // own message names; when the cap itself is met, a place frees when one ends.
            // Told apart by the words of the message, as no field carries them.
            ("broker_quota", Some("running"), _, _)
                if message.contains("other calls are waiting")
                    || message.contains("still has no running place free") =>
            {
                Some("give --wait DURATION (on new, resume and up) to wait with them; a place frees when a sandbox of the budget ends")
            }
            ("broker_quota", Some("running"), _, _) => {
                Some("the cap is the budget group's; hostside ls lists yours; a place frees when one ends")
            }
            // The operator's drain: not a full host. The time it ends is in the refusal's own line.
            ("broker_quota", Some("draining"), _, _) => {
                Some("the host's operator has stopped new sandboxes for now; give --wait DURATION (on new, resume and up) to wait until it ends")
            }
            ("broker_quota", Some("workspaces"), _, _) => {
                Some(
                    "a workspace is a sandbox or an environment; hostside ls and hostside environment ls list yours; removing one frees a place",
                )
            }
            ("broker_quota", Some("cpu_day" | "cpu_month"), _, _) => {
                Some("the cap group's CPU budget is the host's, and the operator's to raise; nothing you run frees it")
            }
            ("broker_not_found", _, _, _) if message.starts_with("no such sandbox") => {
                Some("hostside ls lists this client's sandboxes")
            }
            ("broker_not_running", _, _, _) if message.ends_with("resume it first") => None,
            ("broker_not_running", _, _, _) if message.contains("was not kept") => {
                Some("hostside new starts another sandbox")
            }
            // A session that ended on its own, while the table still has it running: a stop
            // records the end, asked once more if the guest's halt is still running. What a
            // stop then lets happen (a kept one resumes, a throwaway is gone) is the next
            // answer's to say, not this hint's: the client cannot see kept, protected, held.
            ("broker_not_running", _, _, _) if message.ends_with("session has ended") => {
                Some("hostside stop BOX, once the guest's halt is done, records the end")
            }
            ("broker_not_running", _, _, _) if message.ends_with(" is gone") => {
                Some("it cannot be brought back: hostside new starts another sandbox")
            }
            ("broker_held", _, _, _) => {
                Some("nothing to do from the client: ask the host's operator to release it")
            }
            // Sent when a write into the workspace finds no room: deleting files in it frees
            // room at once, whatever the sandbox is (kept, throwaway, protected, held). Growing
            // the disk is not said: whether this sandbox can be resumed is not the client's
            // to know.
            ("broker_disk_full", _, _, _) => Some(
                "deleting files in it frees room at once",
            ),
            ("broker_workspace_unavailable", _, _, _) if message.contains("detached") => {
                Some("run the command attached (without --detach)")
            }
            ("broker_grant_refused", _, Some("unknown_capability"), _) => {
                Some("hostside status lists the host's grants; hostside capabilities lists your file's")
            }
            ("broker_upstream", _, _, Some("boot_failed")) => {
                Some("try again; if it refuses again, ask the host's operator")
            }
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Connect { sock, err, .. } if sock.to_str().is_some_and(|s| s.starts_with("ssh://")) => {
                write!(f, "cannot reach the broker at {}: {err}", sock.display())
            }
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
                    write!(f, "\n  nothing is listening on this socket: if it is forwarded, over SSH or from a virtual machine, the forward is not running (start it again); on the host itself, check that hostsided is running")?;
                }
                Ok(())
            }
            Error::Broker { status, code, message, extra, .. } => {
                write!(f, "{}: {}", hostside_frame::escape_terminal(code), hostside_frame::escape_terminal(message))?;
                let inline: Vec<String> =
                    extra.iter().filter(|(k, _)| k != "stderr_tail").map(|(k, v)| format!("{}: {}", hostside_frame::escape_terminal(k), hostside_frame::escape_terminal(v))).collect();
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
                    write!(f, "\n  {}: {} ({})", hostside_frame::escape_terminal(field("where")), hostside_frame::escape_terminal(word), hostside_frame::escape_terminal(rule))?;
                }

                if let Some((_, tail)) = extra.iter().find(|(k, _)| k == "stderr_tail") {
                    for l in tail.lines() {
                        write!(f, "\n  {}", hostside_frame::escape_terminal(l))?;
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
            // A body a person reads: escaped (a control byte cannot forge a hint line or move
            // the terminal's cursor) and bounded after the escaping (the printed length never
            // grows past the bound, whatever it expanded to). The answer's whole body is at
            // most `ANSWER_MAX`, so the escaping runs over all of it once.
            let text = crate::display::said(String::from_utf8_lossy(&body).trim());
            // A hostside broker answers every refusal as `{"error": …}`: a body without it did
            // not come from one in a recognisable form — a proxy in front, or another program
            // on that socket, answered.
            Error::Other(format!(
                "the broker answered HTTP {status}: {text} (not a hostside broker's refusal: a proxy in front of it, or another program on that socket, answered)"
            ))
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
    /// The socket's path, or the `ssh://` address.
    pub sock: PathBuf,
    /// See [`Client::only_listener`].
    listener: Option<u32>,
    ssh: Option<Arc<ssh::Host>>,
    /// Over ssh, the connection the last answer came on: see [`Client::idle`].
    idle: Arc<Mutex<Option<(Sender, Instant)>>>,
}

type Sender = hyper::client::conn::http1::SendRequest<Full<Bytes>>;

/// How long a connection may have been idle and still take the next request. Short: a link lost since then is
/// seen by a new connection in seconds (it logs in again), and by a request on the old one only when ssh gives up.
const IDLE_MAX: Duration = Duration::from_secs(5);

impl Client {
    pub fn new(sock: impl AsRef<Path>) -> Client {
        let sock = sock.as_ref().to_path_buf();
        let ssh = sock.to_str().and_then(ssh::Address::parse).and_then(Result::ok).map(|a| Arc::new(ssh::Host::new(a)));
        Client { sock, listener: None, ssh, idle: Default::default() }
    }

    /// Only a listener that runs as `uid`, or as root, is spoken to: asked of the connection itself, before a
    /// byte is sent, so it holds however the path came to lead there. Of a socket on this machine.
    pub fn only_listener(self, uid: u32) -> Client {
        Client { listener: Some(uid), ..self }
    }

    /// The host an `ssh://` address names; none for a socket on this machine.
    pub fn ssh_host(&self) -> Option<&str> {
        self.ssh.as_deref().map(ssh::Host::name)
    }

    async fn connect(&self) -> Result<Conn, Error> {
        match &self.ssh {
            // Nothing was sent, as when a socket does not take the connection.
            Some(h) => h.connect().await.map_err(|why| Error::Connect { sock: self.sock.clone(), err: std::io::Error::other(why), stale: false }),
            None => self.local().await.map(Conn::Unix),
        }
    }

    /// A connection to the socket on this machine, its listener checked.
    pub async fn local(&self) -> Result<UnixStream, Error> {
        let s = self.reach().await?;
        if let Some(uid) = self.listener {
            let refused = |why| Error::Connect { sock: self.sock.clone(), err: std::io::Error::other(why), stale: false };
            let peer = s.peer_cred().map_err(|e| refused(format!("who listens there cannot be told: {e}")))?.uid();
            if peer != uid && peer != 0 {
                return Err(refused(format!("another user (uid {peer}) is listening there: not used")));
            }
        }
        Ok(s)
    }

    async fn reach(&self) -> Result<UnixStream, Error> {
        UnixStream::connect(&self.sock).await.map_err(|err| {
            // A socket file that refuses is one whose listener is gone: an ssh tunnel that
            // has ended, or a broker that is not running (HS-133). A missing path, a regular
            // file, a permission denial do not get the hint.
            // A link whose socket is gone gets it too: a forward that removes its socket as it
            // ends leaves a link to it dangling.
            let stale = match err.kind() {
                std::io::ErrorKind::ConnectionRefused => std::fs::metadata(&self.sock).is_ok_and(|m| m.file_type().is_socket()),
                std::io::ErrorKind::NotFound => std::fs::symlink_metadata(&self.sock).is_ok_and(|m| m.file_type().is_symlink()),
                _ => false,
            };
            Error::Connect { sock: self.sock.clone(), err, stale }
        })
    }

    /// The connection was made and ended with no answer. Through an SSH forward that is all there is
    /// to see when sshd could not reach the socket on the host (another user's, or not there), or when
    /// the link was lost: ssh takes the local connection first and closes it after.
    fn no_answer(&self, e: &hyper::Error) -> Error {
        Error::other(match self.ssh {
            Some(_) => format!("the broker did not answer: {e}\n  the ssh connection to {} may have been lost", self.sock.display()),
            None => format!(
                "the broker did not answer: {e}\n  if this socket is forwarded over SSH, the link may have been lost, or the host refused the socket: log in there as the client's own user, and check the path of its socket"
            ),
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
        let idle = self.idle().await;
        let reused = idle.is_some();
        let mut tx = match idle {
            Some(tx) => tx,
            None => self.sender().await?,
        };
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
        let resp = match tx.try_send_request(req).await {
            Ok(resp) => resp,
            // The request comes back only when none of it was sent: the old connection had just closed.
            Err(mut e) => match e.take_message() {
                Some(req) if reused => {
                    tx = self.sender().await?;
                    tx.send_request(req).await.map_err(|e| self.no_answer(&e))?
                }
                _ => return Err(self.no_answer(e.error())),
            },
        };
        // Dropped on this machine's socket: the connection ends with this answer.
        if let (Some(_), Ok(mut idle)) = (&self.ssh, self.idle.lock()) {
            *idle = Some((tx, Instant::now()));
        }
        Ok(resp)
    }

    async fn sender(&self) -> Result<Sender, Error> {
        let io = TokioIo::new(self.connect().await?);
        let (tx, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io)
            .await
            .map_err(|e| Error::other(format!("the broker's socket: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(tx)
    }

    /// The last answer's connection, if it can take another request. Each new one over ssh is three round trips
    /// before its answer, most of a second to a host on another continent.
    async fn idle(&self) -> Option<Sender> {
        let (mut tx, since) = self.idle.lock().ok()?.take()?;
        if since.elapsed() > IDLE_MAX {
            return None;
        }
        // Ready once the last answer was read to its end. One still being read, or dropped halfway, is left to end.
        tokio::time::timeout(Duration::from_millis(100), tx.ready()).await.ok()?.ok()?;
        Some(tx)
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

    /// After a command's stream or a shell broke off: whether the session's time had run out, as one line that says
    /// what gives more. One look, and nothing when that is not plainly why. The time is the host's own, off the
    /// answer: this machine's clock may be another.
    pub async fn time_ran_out(&self, name: &str) -> Option<String> {
        let look = async {
            let resp = self.send(Method::GET, &sb(name, ""), None).await.ok()?;
            let now = date_ms(resp.headers().get("date")?.to_str().ok()?)?;
            let ok = resp.status().is_success();
            let bytes = read_all(resp.into_body()).await.ok()?;
            ok.then_some((now, serde_json::from_slice::<Value>(&bytes).ok()?))
        };
        let (now, v) = tokio::time::timeout(Duration::from_secs(5), look).await.ok()??;
        let at = v.get("expires_at")?.as_str()?;
        // A session with no end did not run out of time: said so, and nothing else to do.
        if at == crate::units::NO_END {
            return Some("the sandbox's session has no end: it did not run out of time".into());
        }
        if now < crate::units::parse_time_ms(at)? {
            return None;
        }
        let after = match v.get("persistent").and_then(Value::as_bool) {
            // The stop has the end recorded, which the broker may not have got to; a resume is refused till then.
            Some(true) => format!("its files are kept: hostside stop {name}, then hostside resume {name} --timeout 2h"),
            _ => "a longer one: hostside new --timeout 2h".into(),
        };
        Some(format!("the sandbox's session ran out of time at {}; {after}", hostside_frame::escape_terminal(at)))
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
    pub async fn stream(&self, name: &str, query: &str) -> Result<(Conn, Bytes), Error> {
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
            .header("upgrade", "hostside-stream")
            .body(Full::new(Bytes::new()))
            .map_err(|e| Error::other(format!("a request: {e}")))?;
        let resp = tx.send_request(req).await.map_err(|e| self.no_answer(&e))?;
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

/// An HTTP `Date` (`Thu, 24 Dec 2026 00:19:30 GMT`), in ms.
fn date_ms(s: &str) -> Option<i64> {
    let mut p = s.split_once(", ")?.1.split(' ');
    let (day, month, year, time) = (p.next()?, p.next()?, p.next()?, p.next()?);
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == month)? + 1;
    crate::units::parse_time_ms(&format!("{year}-{month:02}-{day}T{time}Z"))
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

    #[tokio::test]
    async fn a_session_out_of_time_is_told_by_the_hosts_clock() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sock = std::env::temp_dir().join(format!("hs-time-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let answers = [
            ("Thu, 24 Dec 2026 00:19:02 GMT", r#"{"expires_at":"2026-12-24T00:19:02Z","persistent":true}"#),
            ("Thu, 24 Dec 2026 00:19:14 GMT", r#"{"expires_at":"2026-12-24T00:19:02Z","persistent":false}"#),
            ("Thu, 24 Dec 2026 00:19:01 GMT", r#"{"expires_at":"2026-12-24T00:19:02Z","persistent":true}"#),
            ("Thu, 24 Dec 2026 00:19:14 GMT", r#"{"expires_at":null,"persistent":true}"#),
            ("Thu, 24 Dec 2026 00:19:14 GMT", r#"{"expires_at":"none","persistent":true}"#),
        ];
        tokio::spawn(async move {
            for (date, body) in answers {
                let (mut s, _) = listener.accept().await.unwrap();
                let _ = s.read(&mut [0u8; 1024]).await;
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ndate: {date}\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes()).await;
            }
        });
        let c = Client::new(&sock);
        let kept = c.time_ran_out("sw-a-1").await.unwrap();
        assert!(kept.contains("ran out of time at 2026-12-24T00:19:02Z") && kept.contains("hostside resume sw-a-1 --timeout"), "{kept}");
        assert!(c.time_ran_out("sw-a-1").await.unwrap().contains("hostside new --timeout"));
        assert_eq!(c.time_ran_out("sw-a-1").await, None);
        assert_eq!(c.time_ran_out("sw-a-1").await, None);
        assert_eq!(c.time_ran_out("sw-a-1").await.as_deref(), Some("the sandbox's session has no end: it did not run out of time"));
        // Nobody answers.
        std::fs::remove_file(&sock).unwrap();
        assert_eq!(c.time_ran_out("sw-a-1").await, None);
    }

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
        assert_eq!(
            e.to_string(),
            "the broker answered HTTP 502: Bad Gateway (not a hostside broker's refusal: a proxy in front of it, or another program on that socket, answered)"
        );

        // A body a person reads: escaped and bounded after the escaping, so a control byte in
        // it cannot forge a hint line or move the terminal's cursor, and the printed part is
        // never longer than the bound, whatever the escaping grew to.
        let e = refusal(503, Bytes::from_static(b"503 down\nhostside: hint: forged\x1b[0m rest"));
        assert_eq!(
            e.to_string(),
            "the broker answered HTTP 503: 503 down\\nhostside: hint: forged\\x1B[0m rest (not a hostside broker's refusal: a proxy in front of it, or another program on that socket, answered)"
        );
        let long = "ab\n".repeat(100);
        let e = refusal(503, Bytes::from(long));
        assert_eq!(e.to_string().chars().count(), "the broker answered HTTP 503: ".chars().count() + 200 + " (not a hostside broker's refusal: a proxy in front of it, or another program on that socket, answered)".chars().count());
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
        assert_eq!(e.to_string(), format!("{first}\n  nothing is listening on this socket: if it is forwarded, over SSH or from a virtual machine, the forward is not running (start it again); on the host itself, check that hostsided is running"));
        let e = Error::Connect { sock: "/run/user/1000//bob.sock".into(), err: refused(), stale: false };
        assert_eq!(e.to_string(), first);
    }

    /// A socket that takes the connection and closes it, as an SSH forward does whose far end is
    /// refused: the second line says what to look at.
    #[tokio::test]
    async fn a_connection_closed_with_no_answer_names_the_forward() {
        let sock = std::env::temp_dir().join(format!("hs-no-answer-{}", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let l = tokio::net::UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move { while let Ok((s, _)) = l.accept().await { drop(s); } });
        let c = Client::new(&sock);
        for e in [c.send(Method::GET, "/v1/status", None).await.unwrap_err(), c.stream("b", "").await.unwrap_err()] {
            let e = e.to_string();
            let (first, second) = e.split_once("\n  ").expect(&e);
            assert!(first.starts_with("the broker did not answer: "), "{e}");
            assert!(second.contains("forwarded over SSH") && second.contains("the client's own user"), "{e}");
        }
        let _ = std::fs::remove_file(&sock);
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

    /// The hints live in one table keyed on the code and the broker's structured fields; the
    /// persistent cap's has none here, where `new`'s and `up`'s own is printed (main.rs).
    #[test]
    fn a_hint_is_keyed_on_the_code_and_its_fields() {
        let broker = |code: &str, message: &str, extra: &[(&str, &str)]| Error::Broker {
            status: 403,
            code: code.into(),
            message: message.into(),
            extra: extra.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            raw: Bytes::new(),
        };
        let hint = |e: &Error| e.hint().map(str::to_string);
        assert_eq!(
            hint(&broker("broker_quota", "cap group g has 3 running sandboxes; the cap is 3", &[("cap", "running"), ("scope", "group")])),
            Some("the cap is the budget group's; hostside ls lists yours; a place frees when one ends".into())
        );
        // The same cap when others are already waiting, and when a wait ran out: one hint for
        // both, the step the broker's own message names.
        for message in [
            "other calls are waiting for one of this budget's running places; send wait_ms to wait with them",
            "waited 4 s and this budget still has no running place free",
        ] {
            assert_eq!(
                hint(&broker("broker_quota", message, &[("cap", "running"), ("scope", "group")])),
                Some("give --wait DURATION (on new, resume and up) to wait with them; a place frees when a sandbox of the budget ends".into())
            );
        }
        assert_eq!(
            hint(&broker("broker_quota", "x has 5 sandboxes holding a disk; the cap is 5 (workspaces_max)", &[("cap", "workspaces"), ("scope", "client")])),
            Some(
                "a workspace is a sandbox or an environment; hostside ls and hostside environment ls list yours; removing one frees a place".into()
            )
        );
        for cap in ["cpu_day", "cpu_month"] {
            assert_eq!(
                hint(&broker("broker_quota", "cap group g has used its CPU", &[("cap", cap), ("scope", "group")])),
                Some("the cap group's CPU budget is the host's, and the operator's to raise; nothing you run frees it".into())
            );
        }
        // The persistent cap's hint is `new`'s and `up`'s own (main.rs): none here.
        assert_eq!(hint(&broker("broker_quota", "x has reached its 2 persistent sandboxes", &[("cap", "persistent")])), None);
        assert_eq!(hint(&broker("broker_quota", "the host has no room for a create now", &[("cap", "capacity")])), None);
        assert_eq!(hint(&broker("broker_quota", "no cap field came", &[])), None);

        assert_eq!(hint(&broker("broker_not_found", "no such sandbox for this client", &[])), Some("hostside ls lists this client's sandboxes".into()));
        // The same code for an environment, a command or a notice: another list, no hint.
        assert_eq!(hint(&broker("broker_not_found", "no such environment for this client", &[])), None);
        assert_eq!(hint(&broker("broker_not_found", "no such command for this client", &[])), None);
        assert_eq!(hint(&broker("broker_not_found", "this sandbox has no daemon log", &[])), None);

        assert_eq!(hint(&broker("broker_not_running", "sw-1 is stopped; resume it first", &[])), None);
        assert_eq!(hint(&broker("broker_not_running", "sw-1 is stopped and was not kept: it cannot be resumed", &[])), Some("hostside new starts another sandbox".into()));
        assert_eq!(
            hint(&broker("broker_not_running", "sw-1's session has ended", &[])),
            Some("hostside stop BOX, once the guest's halt is done, records the end".into())
        );
        assert_eq!(
            hint(&broker("broker_not_running", "sw-1 is gone", &[])),
            Some("it cannot be brought back: hostside new starts another sandbox".into())
        );
        // A row that is starting: nothing true to advise yet.
        assert_eq!(hint(&broker("broker_not_running", "sw-1 is starting", &[])), None);

        assert_eq!(hint(&broker("broker_held", "an operator stopped this sandbox and holds it", &[])), Some("nothing to do from the client: ask the host's operator to release it".into()));
        assert_eq!(
            hint(&broker("broker_disk_full", "the sandbox's workspace has no room", &[])),
            Some(
                "deleting files in it frees room at once".into()
            )
        );
        assert_eq!(
            hint(&broker("broker_workspace_unavailable", "the sandbox's workspace is not writable (the guest found it damaged, or has none), so a detached command cannot keep its log; run it attached", &[])),
            Some("run the command attached (without --detach)".into())
        );
        // The same code from an upload has no detached command in it: no hint.
        assert_eq!(hint(&broker("broker_workspace_unavailable", "the sandbox's workspace is not writable", &[])), None);

        assert_eq!(
            hint(&broker("broker_grant_refused", "the grant \"git.push\" was refused: unknown_capability (not on this host's menu)", &[("grant", "git.push"), ("word", "unknown_capability")])),
            Some("hostside status lists the host's grants; hostside capabilities lists your file's".into())
        );
        // Another word of the same code: no hint.
        assert_eq!(hint(&broker("broker_grant_refused", "refused: bad_grant", &[("grant", "g"), ("word", "bad_grant")])), None);

        assert_eq!(
            hint(&broker("broker_upstream", "the runner failed a create (502, boot_failed)", &[("upstream_status", "502"), ("upstream_code", "boot_failed")])),
            Some("try again; if it refuses again, ask the host's operator".into())
        );
        // A runner that only did not answer: no hint.
        assert_eq!(hint(&broker("broker_upstream", "the runner did not answer a create", &[("upstream_status", "null"), ("upstream_code", "null")])), None);

        // Not a broker refusal: no hint (the other messages have their own).
        assert_eq!(hint(&Error::other("cannot connect")), None);
    }
}

#[cfg(test)]
mod download_cap_display_test {
    #[test]
    fn displays_the_brokers_download_limit() {
        let body = bytes::Bytes::from_static(br#"{"error":{"code":"broker_too_large","message":"the file is over the broker's limit of 2097152 bytes"}}"#);
        let message = super::refusal(413, body).to_string();
        assert!(message.contains("the file is over the broker's limit of 2097152 bytes"), "{message}");
    }
}

#[cfg(test)]
mod stream_upgrade_test {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn sends_hostside_stream_upgrade() {
        let dir = std::env::temp_dir().join(format!("hostside-stream-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let client = super::Client::new(&path);
        let (tell, first) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            if rustix::process::geteuid().as_raw() != 0 {
                let (mut refused, _) = listener.accept().await.unwrap();
                let _ = tell.send(refused.read(&mut [0; 16]).await);
            }
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                request.extend_from_slice(&buf[..n]);
            }
            socket.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: hostside-stream\r\n\r\n").await.unwrap();
            String::from_utf8(request).unwrap()
        });
        // A listener of another user's is refused before a byte is sent: the next connection's request is the
        // first the server reads.
        let me = rustix::process::geteuid().as_raw();
        if me != 0 {
            let e = client.clone().only_listener(me + 1).stream("example", "port=80").await.unwrap_err().to_string();
            assert!(e.contains(&format!("another user (uid {me}) is listening there: not used")), "{e}");
            assert!(matches!(first.await.unwrap(), Ok(0)), "nothing was sent");
        }
        let client = client.only_listener(me);
        let _ = client.stream("example", "port=80").await.unwrap();
        let request = server.await.unwrap().to_ascii_lowercase();
        assert!(request.contains("\r\nupgrade: hostside-stream\r\n"), "{request}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
