//! A code host for the tests, on the loopback: the three things of GitHub's
//! that the gateway talks to.
//!
//! - `POST /app/installations/{id}/access_tokens`: a token, fresh each time,
//!   remembered with the repository and the permissions it was asked for.
//! - `/repos/{owner}/{repo}/…`: an API that wants a `Bearer` token it issued
//!   for that repository, and says back what it was asked. `/static/…` wants
//!   nothing and says the same (an API with a credential that does not change).
//!   `GET /repos/{owner}/{repo}/pulls/{number}` answers the pull request a
//!   test put there (`Hub::pull`), or `404`.
//! - `/{owner}/{repo}.git/…`: Git's smart HTTP, answered by the real `git
//!   http-backend` over bare repositories in a directory, and only for
//!   `Basic x-access-token:<a token issued for that repository>` with the
//!   permission the service needs.
//!
//! Everything it is ever sent is kept, connections and requests both, so a
//! test can say "nothing reached the code host" and mean it.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

type Answer = Response<BoxBody<Bytes, Infallible>>;

/// One request, as it arrived.
#[derive(Debug, Clone)]
pub struct Seen {
    /// Which connection it came on, counted from 0.
    pub conn: usize,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    /// Every header in the order it came, names lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// The headers' names, sorted, one for each time it was sent.
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        names
    }

    pub fn target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{q}", self.path),
            None => self.path.clone(),
        }
    }

    pub fn is_mint(&self) -> bool {
        self.path.starts_with("/app/installations/")
    }
}

/// A token the mint gave out, and what it was asked for.
#[derive(Debug, Clone)]
pub struct Issued {
    pub token: String,
    /// The App JWT used for the mint that issued it.
    pub jwt: String,
    pub installation: u64,
    pub repo: String,
    pub permissions: Value,
}

impl Issued {
    /// The token as Git over HTTP carries it.
    pub fn basic(&self) -> String {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{}", self.token)))
    }
}

/// How the mint answers.
#[derive(Debug, Clone, Default)]
pub enum Mint {
    #[default]
    Grants,
    /// This status and this body.
    Fails(u16, String),
    /// `201`, and a body that is not JSON.
    Garbage,
}

#[derive(Debug, Default)]
pub struct Knobs {
    pub mint: Mint,
    /// The n-th token issued (from 1) is answered `401` this many more times.
    pub reject: HashMap<usize, usize>,
    /// The n-th token issued (from 1) is answered with this status this many
    /// more times, as by a code host that has made the token and does not
    /// know it everywhere yet: `404` and `Repository not found.` in plain
    /// text, as Git's endpoint says it, or `403` as the API does.
    pub unknown: HashMap<usize, (u16, usize)>,
    /// Every request but a mint is answered with this status and `Location`.
    pub redirect: Option<(u16, String)>,
    /// Every request but a mint waits this long for its answer's head.
    pub stall: Option<Duration>,
    /// Every request but a mint waits for this gate to be opened, and a test never
    /// opens it while it is watching a call: a call that ends while the gate is shut
    /// was ended by the gateway, and by nothing this hub said.
    pub api_gate: Option<Arc<tokio::sync::Notify>>,
    /// A mint waits this long for its answer.
    pub stall_mint: Option<Duration>,
    /// Hold mint replies until a test releases one permit.
    pub mint_gate: Option<Arc<tokio::sync::Notify>>,
    /// Hold upload-pack replies until released.
    pub upload_gate: Option<Arc<tokio::sync::Notify>>,
    /// A Git answer's body goes out in pieces of this size, this far apart.
    pub trickle: Option<(usize, Duration)>,
    /// An API answer carries this many more bytes, and says its length.
    pub pad: usize,
    /// A pull request is answered for with this status and body, whatever
    /// was put there. A redirect names somewhere to go: this hub, at a path
    /// it would answer and record.
    pub pull_says: Option<(u16, String)>,
}

struct State {
    port: u16,
    salt: String,
    git_root: Option<PathBuf>,
    installations: BTreeMap<String, u64>,
    conns: AtomicUsize,
    seen: Mutex<Vec<Seen>>,
    issued: Mutex<Vec<Issued>>,
    jwts: Mutex<Vec<String>>,
    knobs: Mutex<Knobs>,
    /// The pull requests there are, by `owner/repo` (lowercase) and number.
    pulls: Mutex<HashMap<(String, u64), Value>>,
}

pub struct Hub {
    pub port: u16,
    state: Arc<State>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn full(status: u16, content_type: &str, body: impl Into<Bytes>) -> Answer {
    let mut r = Response::new(Full::new(body.into()).boxed());
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    r.headers_mut().insert("content-type", content_type.parse().unwrap());
    r
}

/// What Git's endpoint says of a repository a token cannot reach, a token it
/// does not know yet among them.
pub const NOT_KNOWN_YET: &str = "Repository not found.";

fn says(status: u16, message: &str) -> Answer {
    full(status, "application/json", json!({ "message": message }).to_string())
}

/// A time as GitHub writes one: `2026-12-02T11:00:00Z`.
pub fn rfc3339(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// A body that arrives in pieces, from the task that reads a child's output.
struct Piped(tokio::sync::mpsc::Receiver<Bytes>);

impl Body for Piped {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|piece| piece.map(|b| Ok(Frame::data(b))))
    }
}

impl State {
    fn mint(&self, seen: &Seen, id: &str) -> Answer {
        let jwt = seen.header("authorization").and_then(|v| v.strip_prefix("Bearer ")).filter(|j| j.matches('.').count() == 2);
        let Some(jwt) = jwt else {
            return says(401, "A JSON web token could not be decoded");
        };
        self.jwts.lock().unwrap().push(jwt.to_string());
        match self.knobs.lock().unwrap().mint.clone() {
            Mint::Grants => {}
            Mint::Fails(status, body) => return full(status, "application/json", body),
            Mint::Garbage => return full(201, "application/json", format!("{{\"token\": \"{}\", \"expires_at\": ", self.garbage_token())),
        }
        let ask: Value = serde_json::from_slice(&seen.body).unwrap_or(Value::Null);
        let (Ok(installation), Some(repo)) = (id.parse::<u64>(), ask["repositories"][0].as_str()) else {
            return says(422, "Validation Failed");
        };
        let mut issued = self.issued.lock().unwrap();
        let token = format!("tok-{}-{}", issued.len() + 1, self.salt);
        issued.push(Issued { token: token.clone(), jwt: jwt.to_string(), installation, repo: repo.to_string(), permissions: ask["permissions"].clone() });
        let answer = json!({
            "token": token,
            "expires_at": rfc3339(now() + 3600),
            "permissions": ask["permissions"],
            "repository_selection": "selected",
            "repositories": [{ "name": repo }],
        });
        full(201, "application/json", answer.to_string())
    }

    fn garbage_token(&self) -> String {
        format!("tok-garbage-{}", self.salt)
    }

    /// The token a request carries, by how many were issued before it (from 1).
    fn ordinal(&self, token: &str) -> Option<usize> {
        self.issued.lock().unwrap().iter().position(|i| i.token == token).map(|i| i + 1)
    }

    /// Whether a token was issued for this repository of this owner, with a
    /// permission that is at least `level`.
    fn holds(&self, token: &str, owner: &str, repo: &str, permission: &str, level: &str) -> Result<(), (u16, &'static str)> {
        let issued = self.issued.lock().unwrap();
        let Some(i) = issued.iter().find(|i| i.token == token) else {
            return Err((401, "Bad credentials"));
        };
        let installation = self.installations.get(&owner.to_ascii_lowercase()).copied();
        let has = i.permissions[permission].as_str();
        let enough = has == Some("write") || (level == "read" && has == Some("read"));
        if installation != Some(i.installation) || !i.repo.eq_ignore_ascii_case(repo) || !enough {
            return Err((403, "Resource not accessible by integration"));
        }
        Ok(())
    }

    async fn answer(self: Arc<State>, conn: usize, req: Request<Incoming>) -> Result<Answer, Infallible> {
        let (head, body) = req.into_parts();
        let body = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
        let seen = Seen {
            conn,
            method: head.method.to_string(),
            path: head.uri.path().to_string(),
            query: head.uri.query().map(str::to_string),
            headers: head.headers.iter().map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).to_string())).collect(),
            body: body.to_vec(),
        };
        self.seen.lock().unwrap().push(seen.clone());
        let path = seen.path.clone();
        if let Some(id) = path.strip_prefix("/app/installations/").and_then(|r| r.strip_suffix("/access_tokens")) {
            let (wait, gate) = {
                let knobs = self.knobs.lock().unwrap();
                (knobs.stall_mint, knobs.mint_gate.clone())
            };
            if let Some(gate) = gate { gate.notified().await; }
            if let Some(wait) = wait {
                tokio::time::sleep(wait).await;
            }
            return Ok(self.mint(&seen, id));
        }

        let (stall, redirect, gate, api_gate) = {
            let knobs = self.knobs.lock().unwrap();
            (knobs.stall, knobs.redirect.clone(), knobs.upload_gate.clone(), knobs.api_gate.clone())
        };
        if let Some(gate) = api_gate {
            gate.notified().await;
        }
        if seen.method == "POST" && path.ends_with("/git-upload-pack") {
            if let Some(gate) = gate { gate.notified().await; }
        }
        if let Some(wait) = stall {
            tokio::time::sleep(wait).await;
        }
        if let Some((status, location)) = redirect {
            let mut r = says(status, "Moved");
            r.headers_mut().insert("location", location.parse().unwrap());
            return Ok(r);
        }

        let authorization = seen.header("authorization").unwrap_or("");
        let bearer = authorization.strip_prefix("Bearer ").map(str::to_string);
        let basic = authorization
            .strip_prefix("Basic ")
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
            .and_then(|raw| String::from_utf8(raw).ok())
            .and_then(|line| line.strip_prefix("x-access-token:").map(str::to_string));
        if let Some(n) = bearer.as_deref().or(basic.as_deref()).and_then(|t| self.ordinal(t)) {
            let mut knobs = self.knobs.lock().unwrap();
            if let Some(left) = knobs.reject.get_mut(&n).filter(|left| **left > 0) {
                *left -= 1;
                return Ok(says(401, "Bad credentials"));
            }
            if let Some((status, left)) = knobs.unknown.get_mut(&n).filter(|(_, left)| *left > 0) {
                *left -= 1;
                return Ok(match *status {
                    404 => full(404, "text/plain", NOT_KNOWN_YET),
                    status => says(status, "Resource not accessible by integration"),
                });
            }
        }

        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        if segs[0] == "static" {
            return Ok(self.api(&seen));
        }
        if segs[0] == "repos" && segs.len() >= 3 {
            let Some(token) = bearer else { return Ok(says(401, "Requires authentication")) };
            // What a token may do here is by the collection's name: its permission. A
            // pull request's own comments are under `issues/{number}`, and are a pull
            // request's. Reading takes `read`; anything else takes `write`.
            let permission = match (segs.get(3), segs.len()) {
                (Some(&"pulls"), _) | (Some(&"issues"), 5..) => "pull_requests",
                (Some(&"issues"), _) => "issues",
                _ => "contents",
            };
            let level = if matches!(seen.method.as_str(), "GET" | "HEAD") { "read" } else { "write" };
            if let Err((status, message)) = self.holds(&token, segs[1], segs[2], permission, level) {
                return Ok(says(status, message));
            }
            if let ("GET", [_, owner, repo, "pulls", number]) = (seen.method.as_str(), segs.as_slice()) {
                return Ok(self.pull(owner, repo, number));
            }
            return Ok(self.api(&seen));
        }
        if segs.len() >= 3 && segs[1].ends_with(".git") {
            return Ok(self.git(&seen, segs[0], segs[1].strip_suffix(".git").unwrap_or(segs[1]), basic).await);
        }
        Ok(says(404, "Not Found"))
    }

    /// One pull request, as GitHub describes one, if a test put it there.
    fn pull(&self, owner: &str, repo: &str, number: &str) -> Answer {
        if let Some((status, body)) = self.knobs.lock().unwrap().pull_says.clone() {
            let mut r = full(status, "application/json", body);
            if (300..400).contains(&status) {
                r.headers_mut().insert("location", format!("/repos/{owner}/{repo}/pulls/{number}/moved").parse().unwrap());
            }
            return r;
        }
        let key = (format!("{owner}/{repo}").to_ascii_lowercase(), number.parse::<u64>().unwrap_or(0));
        match self.pulls.lock().unwrap().get(&key) {
            Some(pr) => full(200, "application/json", pr.to_string()),
            None => says(404, "Not Found"),
        }
    }

    /// An API's answer: what it was asked, and three headers a caller must
    /// not get as they are (a cookie, and two that claim to be the gateway's).
    fn api(&self, seen: &Seen) -> Answer {
        let pad = self.knobs.lock().unwrap().pad;
        let mut r = full(200, "application/json", json!({ "ok": true, "method": seen.method, "target": seen.target(), "pad": "p".repeat(pad) }).to_string());
        let h = r.headers_mut();
        h.insert("set-cookie", "hub=1".parse().unwrap());
        h.insert("capability-refusal", "quota".parse().unwrap());
        h.insert("capability_client", "someone-else".parse().unwrap());
        h.insert("x-hub", "1".parse().unwrap());
        // What an upstream that echoes its request would send: the credential, under whatever name.
        h.insert("authorization", "Bearer echoed".parse().unwrap());
        h.insert("proxy-authorization", "Basic echoed".parse().unwrap());
        if let Some(key) = seen.header("x-api-key") {
            h.insert("x-api-key", key.parse().unwrap());
        }
        r
    }

    /// Git's smart HTTP, by `git http-backend` as a CGI.
    async fn git(&self, seen: &Seen, owner: &str, repo: &str, token: Option<String>) -> Answer {
        let Some(root) = &self.git_root else { return says(501, "no git here") };
        let service = match (seen.method.as_str(), seen.path.rsplit('/').next().unwrap_or("")) {
            ("GET", "refs") => seen.query.as_deref().and_then(|q| q.strip_prefix("service=")).unwrap_or("").to_string(),
            ("POST", last) => last.to_string(),
            _ => String::new(),
        };
        let level = if service == "git-receive-pack" { "write" } else { "read" };
        let unauthorized = || {
            let mut r = says(401, "Requires authentication");
            r.headers_mut().insert("www-authenticate", "Basic realm=\"hub\"".parse().unwrap());
            r
        };
        let Some(token) = token else { return unauthorized() };
        match self.holds(&token, owner, repo, "contents", level) {
            Ok(()) => {}
            Err((401, _)) => return unauthorized(),
            Err((status, message)) => return says(status, message),
        }

        let mut cmd = tokio::process::Command::new("git");
        cmd.arg("http-backend")
            .env("GIT_PROJECT_ROOT", root)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("REQUEST_METHOD", &seen.method)
            .env("PATH_INFO", &seen.path)
            .env("QUERY_STRING", seen.query.as_deref().unwrap_or(""))
            .env("CONTENT_TYPE", seen.header("content-type").unwrap_or(""))
            .env("CONTENT_LENGTH", seen.body.len().to_string())
            .env("REMOTE_USER", "hub")
            .env("REMOTE_ADDR", Ipv4Addr::LOCALHOST.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // What a real server would hand on of the request, so that a header the
        // gateway let through would be acted on here as it would be there.
        if let Some(v) = seen.header("content-encoding") {
            cmd.env("HTTP_CONTENT_ENCODING", v);
        }
        if let Some(v) = seen.header("git-protocol") {
            cmd.env("GIT_PROTOCOL", v);
        }
        let Ok(mut child) = cmd.spawn() else { return says(500, "git http-backend did not start") };
        let (mut stdin, mut stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let body = seen.body.clone();
        tokio::spawn(async move {
            let _ = stdin.write_all(&body).await;
        });

        // The CGI's own head, then its body as it comes.
        let mut got = Vec::new();
        let mut buf = vec![0u8; 64 << 10];
        let split = loop {
            if let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break at;
            }
            match stdout.read(&mut buf).await {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => return says(500, "git http-backend said nothing"),
            }
        };
        let head = String::from_utf8_lossy(&got[..split]).to_string();
        let first = Bytes::copy_from_slice(&got[split + 4..]);
        let trickle = self.knobs.lock().unwrap().trickle;
        let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(4);
        tokio::spawn(async move {
            let _child = child;
            let mut next = Some(first);
            loop {
                let Some(piece) = next.take() else { break };
                match trickle {
                    None => {
                        if !piece.is_empty() && tx.send(piece).await.is_err() {
                            return;
                        }
                    }
                    Some((size, every)) => {
                        for part in piece.chunks(size) {
                            if tx.send(Bytes::copy_from_slice(part)).await.is_err() {
                                return;
                            }
                            tokio::time::sleep(every).await;
                        }
                    }
                }
                match stdout.read(&mut buf).await {
                    Ok(n) if n > 0 => next = Some(Bytes::copy_from_slice(&buf[..n])),
                    _ => break,
                }
            }
        });
        let mut r = Response::new(Piped(rx).boxed());
        for line in head.split("\r\n") {
            let Some((name, value)) = line.split_once(':') else { continue };
            let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
            if name == "status" {
                *r.status_mut() = value.split(' ').next().and_then(|s| s.parse::<u16>().ok()).and_then(|s| StatusCode::from_u16(s).ok()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            } else if let (Ok(name), Ok(value)) = (hyper::header::HeaderName::from_bytes(name.as_bytes()), value.parse()) {
                r.headers_mut().insert(name, value);
            }
        }
        r
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(state: Arc<State>, conn: usize, io: S) {
    let service = service_fn(move |req| Arc::clone(&state).answer(conn, req));
    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(io), service).await;
}

impl Hub {
    /// `git_root`: where the bare repositories are, as `<owner>/<repo>.git`.
    /// `installations`: each owner's installation id, as the gateway's config has it.
    pub async fn start(tls: Option<Arc<rustls::ServerConfig>>, git_root: Option<PathBuf>, installations: &[(&str, u64)]) -> Hub {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let salt = format!("{:08x}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().subsec_nanos() ^ (u32::from(port) << 16));
        let state = Arc::new(State {
            port,
            salt,
            git_root,
            installations: installations.iter().map(|(o, i)| (o.to_string(), *i)).collect(),
            conns: AtomicUsize::new(0),
            seen: Mutex::default(),
            issued: Mutex::default(),
            jwts: Mutex::default(),
            knobs: Mutex::default(),
            pulls: Mutex::default(),
        });
        let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let conn = shared.conns.fetch_add(1, Ordering::SeqCst);
                let (state, acceptor) = (Arc::clone(&shared), acceptor.clone());
                tokio::spawn(async move {
                    match acceptor {
                        Some(a) => {
                            if let Ok(s) = a.accept(stream).await {
                                serve(state, conn, s).await;
                            }
                        }
                        None => serve(state, conn, stream).await,
                    }
                });
            }
        });
        Hub { port, state, task }
    }

    pub fn authority(&self) -> String {
        format!("{}:{}", Ipv4Addr::LOCALHOST, self.state.port)
    }

    pub fn knob(&self, set: impl FnOnce(&mut Knobs)) {
        set(&mut self.state.knobs.lock().unwrap());
    }

    /// Puts a pull request in `repo` (`owner/repo`): its head a branch `head`
    /// of the repository with the id `head_repo`, or of one that is gone;
    /// its base `main` of the repository with the id `base_repo`.
    pub fn pull(&self, repo: &str, number: u64, head: &str, head_repo: Option<u64>, base_repo: u64) {
        let pr = json!({
            "number": number,
            "state": "open",
            "title": "a title somebody wrote",
            "body": "a body somebody wrote",
            "user": { "login": "somebody" },
            "head": { "ref": head, "sha": "1".repeat(40), "repo": head_repo.map(|id| json!({ "id": id })) },
            "base": { "ref": "main", "sha": "2".repeat(40), "repo": { "id": base_repo, "full_name": repo } },
        });
        self.state.pulls.lock().unwrap().insert((repo.to_ascii_lowercase(), number), pr);
    }

    /// Every connection ever accepted.
    pub fn conns(&self) -> usize {
        self.state.conns.load(Ordering::SeqCst)
    }

    /// Every request ever received, mints and all.
    pub fn seen(&self) -> Vec<Seen> {
        self.state.seen.lock().unwrap().clone()
    }

    /// The requests that asked the mint for a token.
    pub fn mints(&self) -> Vec<Seen> {
        self.seen().into_iter().filter(Seen::is_mint).collect()
    }

    /// The requests that were not a mint: what a capability's call became.
    pub fn calls(&self) -> Vec<Seen> {
        self.seen().into_iter().filter(|s| !s.is_mint()).collect()
    }

    pub fn issued(&self) -> Vec<Issued> {
        self.state.issued.lock().unwrap().clone()
    }

    /// Every JWT the mint was shown.
    pub fn jwts(&self) -> Vec<String> {
        self.state.jwts.lock().unwrap().clone()
    }

    /// The token-shaped string in the mint's answer when it answers garbage.
    pub fn garbage_token(&self) -> String {
        self.state.garbage_token()
    }
}
