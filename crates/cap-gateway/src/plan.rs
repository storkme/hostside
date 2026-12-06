//! What each kind of capability makes of a call (proposal 0005, `R-18`,
//! `R-19`): whether the call is one the menu's entry and the grant's scope
//! admit, and if so the request that leaves the gateway for it.
//!
//! A [`Plan`] is built from the pieces of the caller's request that were
//! judged, never from the request as it came: the path is rebuilt from
//! segments that passed, the headers are the ones this kind sends on, and
//! the credential is the gateway's, attached at the last moment
//! ([`send`]). Nothing here touches a network: a refusal costs the upstream
//! nothing, and a push is judged whole before its upstream hears of it.
//!
//! - **`backend`**: a tool on a Unix socket. The caller's headers go on,
//!   minus the ones that claim or steer; the caller's identity is stamped on.
//! - **`http_route`**: one operation of an HTTP API. The path matches a
//!   template segment for segment; only the menu's `allow_headers` go on.
//!   Two rules a menu entry may add (proposal 0006): what its body may say
//!   (`crate::body`), judged by the caller of this module once the body is
//!   read whole; and whose pull request it names (`crate::pull`), which is
//!   the one thing here that asks the upstream before the call is sent
//!   ([`pull_head`]). Both are held to the calling grant's own head prefix.
//! - **`git_fetch`, `git_push`**: Git's two smart-HTTP exchanges with one
//!   repository, and nothing else of the code host. Every header is written
//!   here (`H-18`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING, USER_AGENT};
use hyper::{Method, StatusCode};
use tokio::sync::watch;

use crate::backend::{self, Forwarded, Outgoing, Refusal, ReqBody};
use crate::body::BodyRules;
use crate::config::{Capability, Grant, Upstream};
use crate::github::Token;
use crate::gitpkt::PushPolicy;
use crate::net::{AppUp, Credential, HttpUp, Net};
use crate::outbound::{self, ConnectError};
use crate::path;
use crate::pull::{self, Pull};
use crate::route::Template;
use crate::scope::{self, Rules};
use crate::table::cancelled;

const fn refusal(word: &'static str, status: StatusCode, message: &'static str) -> Refusal {
    Refusal { word, status, message: std::borrow::Cow::Borrowed(message) }
}

const METHOD: Refusal = refusal("bad_request", StatusCode::METHOD_NOT_ALLOWED, "this capability does not take that method");
const OUTSIDE: Refusal = refusal("scope", StatusCode::FORBIDDEN, "that path is outside this capability; use a path it covers (see GET /_grants), no other path will work");
const QUERY: Refusal = refusal("bad_request", StatusCode::BAD_REQUEST, "this capability does not take that query");
const NOT_YOURS: Refusal = refusal("scope", StatusCode::FORBIDDEN, "that is outside what this grant reaches; ask for what the grant lists at GET /_grants, nothing else will work");
/// One message for every way a pull request is not the caller's: a number
/// that is not a number, one that names nothing, another branch's, another
/// grant's, a fork's. Which of them it was is not the caller's to learn of
/// a pull request that is not its own. Nor does the day's count say: `serve`
/// takes a unit before any of them is judged but the number's form. (How
/// long the refusal took still can: one made on a remembered head asks
/// nobody.)
pub const NOT_OWN: Refusal = refusal("scope", StatusCode::FORBIDDEN, "that is not a pull request made from one of this capability's own branches; only those can be used here, and no other way of asking will work");
const NO_INSTALLATION: Refusal = refusal("scope", StatusCode::FORBIDDEN, "the gateway acts for no such owner; it has no installation for that owner, and nothing the caller does will change that (the operator must install the App there)");
const NOT_GIT: Refusal = refusal("bad_request", StatusCode::NOT_FOUND, "a git capability takes /<owner>/<repo>/info/refs and its one service, and nothing else");
const GIT_HEADER: Refusal = refusal("bad_request", StatusCode::BAD_REQUEST, "a git call carries no Content-Encoding, no Git-Protocol and no method override");
const NO_BODY: Refusal = refusal("bad_request", StatusCode::BAD_REQUEST, "a GET or a HEAD is asked with no body");
const GIT_BODY: Refusal = refusal("bad_request", StatusCode::BAD_REQUEST, "a ref advertisement is asked for with no body");
const GIT_TYPE: Refusal = refusal("bad_request", StatusCode::UNSUPPORTED_MEDIA_TYPE, "the Content-Type is not this service's request type");

/// Where a call goes, and whose credential goes with it.
pub enum Dest {
    Unix { socket: PathBuf, timeout: Duration },
    Http(Arc<HttpUp>),
    App {
        up: Arc<AppUp>,
        /// Git over HTTP (`git_base`, Basic) or the API (`api_base`, Bearer).
        git: bool,
        installation: u64,
        /// The one repository the token is for.
        repo: String,
        permissions: BTreeMap<String, String>,
    },
}

pub struct Plan {
    pub dest: Dest,
    pub path_and_query: String,
    /// What goes on besides `Host`, `Content-Length` and the credential.
    pub headers: HeaderMap,
    /// The body is read whole before anything is connected to, whatever
    /// its framing: so that it can be judged, or sent again.
    pub whole: bool,
    /// The body is a push, to be judged against this before it is sent.
    pub push: Option<PushPolicy>,
    /// What the body may say, to be judged before it is sent (`R-23`).
    pub body: BodyRules,
    /// The pull request the call names, to be shown the caller's own
    /// before it is sent (`R-22`).
    pub pull: Option<Pull>,
    /// What the audit keeps of the call: a path or a repository, no query.
    pub target: String,
}

/// What a caller asked, as far as a kind's rules read it.
pub struct Asked<'a> {
    pub method: &'a Method,
    /// The path after `/call/<cap>`, in the plain form.
    pub rest: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a HeaderMap,
}

fn with_query(mut path: String, query: Option<&str>) -> String {
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        path.push('?');
        path.push_str(q);
    }
    path
}

/// Whether a query holds a raw `;`. Some servers part a query at `;` as at
/// `&` (Rack before 3.0, Python's `parse_qs` before 3.10): to those,
/// `state=open;admin=1` is two keys, where `path::query_allowed` read one
/// listed key and its value. A call that leaves with a credential is
/// refused it, so that the keys the menu lists are the keys its upstream
/// reads; a `;` that belongs to a value is written `%3B`.
fn second_separator(query: Option<&str>) -> bool {
    query.is_some_and(|q| q.contains(';'))
}

/// Whether a request's own framing says a body follows its head.
fn framed_body(headers: &HeaderMap) -> bool {
    headers.contains_key(TRANSFER_ENCODING) || headers.get_all(CONTENT_LENGTH).iter().any(|v| v.as_bytes() != b"0")
}

/// Judges a call against its capability and its grant, and builds what
/// would be sent. `stamps` are the gateway's own headers for a tool.
pub fn plan(net: &Net, upstreams: &BTreeMap<String, Upstream>, entry: &Capability, grant: &Grant, asked: &Asked<'_>, stamps: &[(&'static str, String)]) -> Result<Plan, Refusal> {
    match entry {
        Capability::Backend { upstream, methods, allow_prefixes, allow_query, allow_query_keys, .. } => {
            if !methods.iter().any(|m| m == asked.method.as_str()) {
                return Err(METHOD);
            }
            if !path::prefix_allows(allow_prefixes, asked.rest) {
                return Err(OUTSIDE);
            }
            if !path::query_allowed(asked.query, *allow_query, allow_query_keys) {
                return Err(QUERY);
            }
            let Some(Upstream::Unix { socket, timeout_secs }) = upstreams.get(upstream) else {
                return Err(backend::UPSTREAM_ERROR);
            };
            let path = if asked.rest.is_empty() { "/".to_string() } else { asked.rest.to_string() };
            Ok(Plan {
                dest: Dest::Unix { socket: socket.clone(), timeout: Duration::from_secs(*timeout_secs) },
                path_and_query: with_query(path, asked.query),
                headers: backend::tool_headers(asked.headers, stamps)?,
                whole: false,
                push: None,
                body: BodyRules::default(),
                pull: None,
                target: asked.rest.to_string(),
            })
        }
        Capability::HttpRoute { upstream, methods, path_template, github_owner_placeholder, github_repo_placeholder, permissions, allow_headers, allow_query_keys, .. } => {
            if !methods.iter().any(|m| m == asked.method.as_str()) {
                return Err(METHOD);
            }
            // A body on a GET means nothing to an API that is what it seems, and
            // something to one that is not: nothing rides along with the credential
            // that the method does not call for.
            if matches!(*asked.method, Method::GET | Method::HEAD) && framed_body(asked.headers) {
                return Err(NO_BODY);
            }
            let template = Template::parse(path_template).map_err(|_| backend::UPSTREAM_ERROR)?;
            let bound = template.matches(asked.rest).ok_or(OUTSIDE)?;
            if !path::query_allowed(asked.query, false, allow_query_keys) || second_separator(asked.query) {
                return Err(QUERY);
            }
            let value = |name: &Option<String>| name.as_ref().and_then(|n| bound.iter().find(|(k, _)| k == n)).map(|(_, v)| *v);
            let Rules::Route { repos, placeholders, head_prefix } = &grant.rules else {
                return Err(NOT_YOURS);
            };
            // The head branches that are this grant's own: the capability's prefix,
            // or the grant's narrower one. A capability that has a prefix gives every
            // grant one when it is registered (`scope::route_rules`); a grant held
            // without is not obeyed as if the rule were not there.
            if entry.head_prefix().is_some() != head_prefix.is_some() {
                return Err(NOT_YOURS);
            }
            for (name, allowed) in placeholders {
                if !bound.iter().any(|(k, v)| k == name && allowed.iter().any(|a| a == v)) {
                    return Err(NOT_YOURS);
                }
            }
            let mut headers = HeaderMap::new();
            for name in allow_headers {
                let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else { continue };
                for v in asked.headers.get_all(&name) {
                    headers.append(name.clone(), v.clone());
                }
            }
            headers.insert(USER_AGENT, HeaderValue::from_static("sb-cap"));
            // A body under rules is judged as JSON, so it leaves as JSON: the type
            // is the gateway's word and not the caller's, or a caller could have an
            // upstream read as a form what was judged as an object.
            let body = entry.body_rules(head_prefix.as_deref());
            if body.any() {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            }
            let mut pull = None;
            let (dest, prefix) = if let Some(up) = net.http.get(upstream) {
                // No call to this upstream names a repository, so a grant that lists
                // some cannot be held to them. Such a grant is refused when it is
                // registered (`scope::route_rules`); one that got here is not obeyed in part.
                // Nor can whose pull request it is be asked of an upstream that is not
                // GitHub's: `--check-config` refuses the rule there.
                if repos.is_some() || head_prefix.is_some() {
                    return Err(NOT_YOURS);
                }
                (Dest::Http(Arc::clone(up)), up.target.base().prefix.clone())
            } else if let Some(up) = net.apps.get(upstream) {
                // The repository a token is minted for is the one the path names,
                // and the grant must reach it. A name the API might read two ways
                // (`repo.git`) is not taken.
                let (Some(owner), Some(repo)) = (value(github_owner_placeholder), value(github_repo_placeholder)) else {
                    return Err(NOT_YOURS);
                };
                if repo.to_ascii_lowercase().ends_with(".git") {
                    return Err(refusal("bad_request", StatusCode::BAD_REQUEST, "name the repository without .git"));
                }
                let (Some(owner), Some(repo)) = (scope::owner_name(owner), scope::repo_name(repo)) else {
                    return Err(NOT_YOURS);
                };
                if !repos.as_ref().is_some_and(|r| r.allows(&owner, &repo)) {
                    return Err(NOT_YOURS);
                }
                let installation = *up.installations.get(&owner).ok_or(NO_INSTALLATION)?;
                let prefix = up.app.api.base().prefix.clone();
                // The ownership rule: the number's form here, where nothing is asked of
                // anyone; whose it is, once the call has passed everything else.
                if let (Some(placeholder), Some(head_prefix)) = (entry.pull_placeholder(), head_prefix) {
                    let number = bound.iter().find(|(k, _)| *k == placeholder).and_then(|(_, v)| pull::number(v)).ok_or(NOT_OWN)?;
                    pull = Some(Pull {
                        upstream: upstream.clone(),
                        repo: format!("{owner}/{repo}"),
                        number,
                        prefix: head_prefix.clone(),
                        // The path and nothing more: no query, the caller's or any other.
                        path: format!("{prefix}/repos/{owner}/{repo}/pulls/{number}"),
                    });
                }
                (Dest::App { up: Arc::clone(up), git: false, installation, repo, permissions: permissions.clone() }, prefix)
            } else {
                return Err(backend::UPSTREAM_ERROR);
            };
            Ok(Plan {
                dest,
                path_and_query: with_query(format!("{prefix}{}", asked.rest), asked.query),
                headers,
                whole: true,
                push: None,
                body,
                pull,
                target: asked.rest.to_string(),
            })
        }
        Capability::GitPush { upstream, permissions, .. } => git(net, upstream, permissions, grant, asked, true),
        Capability::GitFetch { upstream, permissions, .. } => git(net, upstream, permissions, grant, asked, false),
    }
}

/// Git's smart HTTP, one repository, one service: the advertisement
/// (`GET …/info/refs?service=<service>`) and the exchange (`POST …/<service>`).
fn git(net: &Net, upstream: &str, permissions: &BTreeMap<String, String>, grant: &Grant, asked: &Asked<'_>, push: bool) -> Result<Plan, Refusal> {
    let service = if push { "git-receive-pack" } else { "git-upload-pack" };
    let mut segs = asked.rest.strip_prefix('/').ok_or(NOT_GIT)?.split('/');
    let (Some(owner), Some(repo)) = (segs.next(), segs.next()) else { return Err(NOT_GIT) };
    let tail: Vec<&str> = segs.collect();
    let advertisement = match (asked.method, tail.as_slice()) {
        (&Method::GET, ["info", "refs"]) => true,
        (&Method::POST, [s]) if *s == service => false,
        (_, ["info", "refs"]) => return Err(METHOD),
        (_, [s]) if *s == service => return Err(METHOD),
        _ => return Err(NOT_GIT),
    };
    let query = asked.query.unwrap_or("");
    if advertisement && query != format!("service={service}") || !advertisement && !query.is_empty() {
        return Err(QUERY);
    }
    // No encoding the gateway would have to undo to read a push, no protocol
    // but the one whose bytes it judges (v0), and no way to make a GET a POST.
    for name in asked.headers.keys() {
        let n = name.as_str();
        if name == CONTENT_ENCODING || n == "git-protocol" || n.starts_with("x-http-method") || n == "x-method-override" {
            return Err(GIT_HEADER);
        }
    }
    // An advertisement is asked for with a GET and nothing after it. A body
    // there has no reader at a Git host, and would leave here unjudged, on
    // the connection that carries the credential.
    if advertisement && framed_body(asked.headers) {
        return Err(GIT_BODY);
    }
    let request_type = format!("application/x-{service}-request");
    if !advertisement && asked.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) != Some(request_type.as_str()) {
        return Err(GIT_TYPE);
    }
    let (Some(owner), Some(repo)) = (scope::owner_name(owner), scope::repo_name(repo)) else {
        return Err(NOT_GIT);
    };
    let Rules::Git { repos, push: policy } = &grant.rules else {
        return Err(NOT_YOURS);
    };
    if !repos.allows(&owner, &repo) {
        return Err(NOT_YOURS);
    }
    // A push is sent on judged or not at all: a grant that brought no
    // policy to judge one by is no grant to push.
    let policy = match (push && !advertisement, policy) {
        (true, None) => return Err(NOT_YOURS),
        (true, Some(p)) => Some(p.clone()),
        (false, _) => None,
    };
    let up = net.apps.get(upstream).ok_or(backend::UPSTREAM_ERROR)?;
    let installation = *up.installations.get(&owner).ok_or(NO_INSTALLATION)?;

    // Every header is the gateway's own: the two a server needs to answer,
    // and a client's name a Git host takes for Git.
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static("git/2.43.0"));
    let tail = if advertisement {
        headers.insert(ACCEPT, HeaderValue::from_static("*/*"));
        format!("info/refs?service={service}")
    } else {
        headers.insert(CONTENT_TYPE, HeaderValue::from_str(&request_type).map_err(|_| backend::UPSTREAM_ERROR)?);
        headers.insert(ACCEPT, HeaderValue::from_str(&format!("application/x-{service}-result")).map_err(|_| backend::UPSTREAM_ERROR)?);
        service.to_string()
    };
    let prefix = &up.git.base().prefix;
    Ok(Plan {
        path_and_query: format!("{prefix}/{owner}/{repo}.git/{tail}"),
        headers,
        whole: true,
        push: policy,
        body: BodyRules::default(),
        pull: None,
        target: format!("{owner}/{repo}"),
        dest: Dest::App { up: Arc::clone(up), git: true, installation, repo, permissions: permissions.clone() },
    })
}

/// A request's body as it is sent.
pub enum Payload {
    /// Read whole already: it can be sent a second time.
    Whole(Bytes),
    /// Passed on as it arrives, once.
    Stream { body: ReqBody, length: u64, exceeded: Arc<AtomicBool> },
}

fn unreachable_upstream(e: ConnectError) -> Refusal {
    match e {
        ConnectError::Timeout => backend::UPSTREAM_TIMEOUT,
        _ => backend::UPSTREAM_ERROR,
    }
}

async fn connect(target: &outbound::Target, net: &Net, cancel: &mut watch::Receiver<bool>) -> Result<outbound::BoxIo, Refusal> {
    tokio::select! {
        _ = cancelled(cancel) => Err(backend::REVOKED),
        r = outbound::connect(target, &net.own) => r.map_err(|e| {
            // The word alone: which upstream, which name and which address are not for a log.
            tracing::warn!(reason = e.word(), "an upstream could not be connected to");
            unreachable_upstream(e)
        }),
    }
}

/// A token for one repository with a capability's permissions, minted or
/// held. The wait for a mint ends with the grant.
async fn app_token(net: &Net, up: &AppUp, installation: u64, repo: &str, permissions: &BTreeMap<String, String>, cancel: &mut watch::Receiver<bool>) -> Result<Token, Refusal> {
    tokio::select! {
        _ = cancelled(cancel) => Err(backend::REVOKED),
        t = net.minter.token(&up.app, &net.own, installation, repo, permissions) => t.map_err(|e| {
            tracing::warn!(reason = e.word(), "a token could not be minted");
            backend::UPSTREAM_ERROR
        }),
    }
}

/// Reads an answer's body whole, to a bound: for the gateway's own question
/// (`pull_head`), never for a caller's call. Over the bound, or broken, is
/// the upstream's failure.
async fn whole_answer(fwd: Forwarded, max: usize, within: Duration, cancel: &mut watch::Receiver<bool>) -> Result<Bytes, Refusal> {
    let Forwarded { response, conn: _conn } = fwd;
    let declared = response.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());
    if declared.is_some_and(|n| n > max as u64) {
        return Err(backend::UPSTREAM_ERROR);
    }
    let mut body = response.into_body();
    let end = tokio::time::Instant::now() + within;
    let mut got = bytes::BytesMut::new();
    loop {
        let frame = tokio::select! {
            _ = cancelled(cancel) => return Err(backend::REVOKED),
            f = tokio::time::timeout_at(end, body.frame()) => f.map_err(|_| backend::UPSTREAM_TIMEOUT)?,
        };
        let Some(frame) = frame else { return Ok(got.freeze()) };
        // Trailers are not carried.
        let Ok(data) = frame.map_err(|_| backend::UPSTREAM_ERROR)?.into_data() else { continue };
        if got.len() + data.len() > max {
            return Err(backend::UPSTREAM_ERROR);
        }
        got.extend_from_slice(&data);
    }
}

/// Asks the code host about the pull request a planned call names (`R-22`):
/// `GET /repos/{owner}/{repo}/pulls/{number}`, with the token the call
/// itself would carry (the capability's own, for the call's one repository),
/// the gateway's own headers and none of the caller's, and no query.
///
/// `Ok(Some(head))`: a `200` that describes one of the repository's own
/// pull requests, and its head branch (`pull::own_head`). Whether that
/// branch is the caller's is the caller of this function's to judge.
/// `Ok(None)`: a `404`, or a `200` that describes a fork's, or one whose
/// repository is gone. A `200` that is not an answer to judge (not the JSON
/// expected, a field missing or of another type, another pull request's
/// number, over the bound), any other answer, a redirect among them (none is
/// followed), or none, is the upstream's failure. A `401` is treated as
/// [`send`] treats one: the token is forgotten and the question asked once
/// more.
///
/// The answer is read here and goes no further: nothing of it reaches the
/// caller, the audit or a log.
pub async fn pull_head(net: &Net, plan: &Plan, cancel: &mut watch::Receiver<bool>) -> Result<Option<String>, Refusal> {
    let (Some(pull), Dest::App { up, installation, repo, permissions, .. }) = (&plan.pull, &plan.dest) else {
        // A plan with a pull request to ask about and nobody to ask is not sent on unasked.
        return Err(backend::UPSTREAM_ERROR);
    };
    let target = &up.app.api;
    for attempt in 0..2 {
        let token = app_token(net, up, *installation, repo, permissions, cancel).await?;
        let credential = Credential::bearer(&token).ok_or(backend::UPSTREAM_ERROR)?;
        drop(token);
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static("sb-cap"));
        headers.insert(ACCEPT, HeaderValue::from_static("application/vnd.github+json"));
        headers.insert(credential.name, credential.value);
        let io = connect(target, net, cancel).await?;
        let question = Outgoing {
            method: Method::GET,
            headers,
            host: HeaderValue::from_str(&target.base().authority()).map_err(|_| backend::UPSTREAM_ERROR)?,
            body: Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
            length: 0,
            path_and_query: pull.path.clone(),
            exceeded: Arc::new(AtomicBool::new(false)),
        };
        let fwd = backend::exchange(io, up.timeout, question, cancel).await?;
        match fwd.response.status() {
            StatusCode::UNAUTHORIZED => {
                net.minter.evict(&up.app.name, *installation, repo, permissions);
                if attempt == 0 {
                    continue;
                }
                return Err(backend::UPSTREAM_ERROR);
            }
            StatusCode::OK => {
                let answer = whole_answer(fwd, pull::ANSWER_MAX, up.timeout, cancel).await?;
                return match pull::own_head(&answer, pull.number, &pull.repo) {
                    pull::Judged::Own(head) => Ok(Some(head)),
                    pull::Judged::NotOwn => Ok(None),
                    pull::Judged::Unreadable => Err(backend::UPSTREAM_ERROR),
                };
            }
            StatusCode::NOT_FOUND => return Ok(None),
            _ => return Err(backend::UPSTREAM_ERROR),
        }
    }
    Err(backend::UPSTREAM_ERROR)
}

/// Sends a planned call and waits for its answer's head. The credential is
/// attached here and nowhere earlier. A GitHub App token that the upstream
/// answers `401` to is forgotten, and the call made once more with a fresh
/// one (every call to such an upstream has its body whole, so it can be).
pub async fn send(net: &Net, plan: &Plan, method: &Method, payload: Payload, cancel: &mut watch::Receiver<bool>) -> Result<Forwarded, Refusal> {
    let (whole, mut stream) = match payload {
        Payload::Whole(b) => (Some(b), None),
        Payload::Stream { body, length, exceeded } => (None, Some((body, length, exceeded))),
    };
    let mut outgoing = |headers: HeaderMap, host: String| -> Result<Outgoing, Refusal> {
        let (body, length, exceeded) = match (&whole, stream.take()) {
            (Some(b), _) => (Full::new(b.clone()).map_err(|e| match e {}).boxed(), b.len() as u64, Arc::new(AtomicBool::new(false))),
            (None, Some(s)) => s,
            (None, None) => return Err(backend::UPSTREAM_ERROR),
        };
        Ok(Outgoing {
            method: method.clone(),
            headers,
            host: HeaderValue::from_str(&host).map_err(|_| backend::UPSTREAM_ERROR)?,
            body,
            length,
            path_and_query: plan.path_and_query.clone(),
            exceeded,
        })
    };
    match &plan.dest {
        Dest::Unix { socket, timeout } => {
            let io = backend::connect_unix(socket, cancel).await?;
            backend::exchange(io, *timeout, outgoing(plan.headers.clone(), "sb-cap".into())?, cancel).await
        }
        Dest::Http(up) => {
            let mut headers = plan.headers.clone();
            if let Some(c) = up.credential() {
                headers.insert(c.name.clone(), c.value.clone());
            }
            let io = connect(&up.target, net, cancel).await?;
            backend::exchange(io, up.timeout, outgoing(headers, up.target.base().authority())?, cancel).await
        }
        Dest::App { up, git, installation, repo, permissions } => {
            let target = if *git { &up.git } else { &up.app.api };
            for attempt in 0..2 {
                let token = app_token(net, up, *installation, repo, permissions, cancel).await?;
                let credential = if *git { Credential::git(&token) } else { Credential::bearer(&token) }.ok_or(backend::UPSTREAM_ERROR)?;
                drop(token);
                let mut headers = plan.headers.clone();
                headers.insert(credential.name, credential.value);
                let io = connect(target, net, cancel).await?;
                let fwd = backend::exchange(io, up.timeout, outgoing(headers, target.base().authority())?, cancel).await?;
                // A token the upstream will not take is forgotten either way: the first
                // time the call is made again with a fresh one, the second time the
                // 401 is the caller's answer and the next call mints anew.
                if fwd.response.status() == StatusCode::UNAUTHORIZED {
                    net.minter.evict(&up.app.name, *installation, repo, permissions);
                    if attempt == 0 && whole.is_some() {
                        continue;
                    }
                }
                return Ok(fwd);
            }
            Err(backend::UPSTREAM_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::scope::RepoSet;
    use serde_json::json;

    const MENU: &str = r#"
db_path = "/var/lib/sb-cap/audit.db"
[listen]
front_sock = "/run/sb-cap/front.sock"
register_sock = "/run/sb-cap/register.sock"
[upstreams.api]
kind = "http"
base = "http://127.0.0.1:9"
allow_private = true
[upstreams.hub]
kind = "github_app"
app_id = 1
installations = { "example-org" = 7 }
private_key_file = "/etc/sb-cap/keys/app.pem"
[capabilities."api.items"]
kind = "http_route"
upstream = "api"
methods = ["GET"]
path_template = "/items/{id}"
allow_query_keys = ["q"]
ceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }
[capabilities."hub.push"]
kind = "git_push"
upstream = "hub"
permissions = { contents = "write" }
branch_prefix = "bot/"
ceiling = { per_day = 1, concurrent = 1, pack_max_bytes = 1, response_max_bytes = 1 }
[capabilities."hub.fetch"]
kind = "git_fetch"
upstream = "hub"
permissions = { contents = "read" }
ceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }
"#;

    /// The menu, and its upstreams as they run: the static one alone, so
    /// that no key is read. A call for the App's upstream that passes
    /// every rule here ends as `UPSTREAM_ERROR`, which is how these tests
    /// know it passed.
    fn rig() -> (Config, Net) {
        let cfg = Config::parse(MENU).unwrap();
        let http = cfg.upstreams.iter().filter(|(_, u)| matches!(u, Upstream::Http { .. })).map(|(n, u)| (n.clone(), u.clone())).collect();
        let net = Net::build(&http).unwrap();
        (cfg, net)
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs.iter().map(|(n, v)| (HeaderName::from_static(n), HeaderValue::from_static(v))).collect()
    }

    fn word(r: Result<Plan, Refusal>) -> Option<Refusal> {
        r.err()
    }

    #[test]
    fn a_push_is_planned_with_a_policy_to_judge_it_by_or_not_at_all() {
        let (cfg, net) = rig();
        let entry = &cfg.capabilities["hub.push"];
        let mut grant = entry.judge(&json!({"scope": {"repos": ["example-org/one"]}})).unwrap();
        let typed = headers(&[("content-type", "application/x-git-receive-pack-request")]);
        let post = Asked { method: &Method::POST, rest: "/example-org/one/git-receive-pack", query: None, headers: &typed };
        assert_eq!(word(plan(&net, &cfg.upstreams, entry, &grant, &post, &[])), Some(backend::UPSTREAM_ERROR), "with its policy, a push gets as far as its upstream");

        grant.rules = Rules::Git { repos: RepoSet::parse(&["example-org/one"]).unwrap(), push: None };
        assert_eq!(word(plan(&net, &cfg.upstreams, entry, &grant, &post, &[])), Some(NOT_YOURS), "without one it is not sent on unjudged");
        // The advertisement judges nothing, and needs no policy.
        let none = HeaderMap::new();
        let get = Asked { method: &Method::GET, rest: "/example-org/one/info/refs", query: Some("service=git-receive-pack"), headers: &none };
        assert_eq!(word(plan(&net, &cfg.upstreams, entry, &grant, &get, &[])), Some(backend::UPSTREAM_ERROR));
    }

    #[test]
    fn an_advertisement_is_asked_for_with_no_body_and_no_method_but_its_own() {
        let (cfg, net) = rig();
        let entry = &cfg.capabilities["hub.fetch"];
        let grant = entry.judge(&json!({"scope": {"repos": ["example-org/one"]}})).unwrap();
        let ask = |h: &HeaderMap| {
            let get = Asked { method: &Method::GET, rest: "/example-org/one/info/refs", query: Some("service=git-upload-pack"), headers: h };
            word(plan(&net, &cfg.upstreams, entry, &grant, &get, &[]))
        };
        assert_eq!(ask(&headers(&[])), Some(backend::UPSTREAM_ERROR));
        assert_eq!(ask(&headers(&[("content-length", "0")])), Some(backend::UPSTREAM_ERROR));
        for framed in [("content-length", "1"), ("content-length", "00"), ("transfer-encoding", "chunked")] {
            assert_eq!(ask(&headers(&[framed])), Some(GIT_BODY), "{framed:?}");
        }
        for over in ["x-http-method-override", "x-http-method", "x-method-override"] {
            assert_eq!(ask(&headers(&[(over, "POST")])), Some(GIT_HEADER), "{over}");
        }
    }

    #[test]
    fn a_route_to_a_static_upstream_obeys_no_repository_list_in_part() {
        let (cfg, net) = rig();
        let entry = &cfg.capabilities["api.items"];
        let mut grant = entry.judge(&json!({})).unwrap();
        let none = headers(&[]);
        let asked = Asked { method: &Method::GET, rest: "/items/7", query: Some("q=1"), headers: &none };
        let Ok(planned) = plan(&net, &cfg.upstreams, entry, &grant, &asked, &[]) else { panic!("refused") };
        assert_eq!(planned.path_and_query, "/items/7?q=1");
        // A grant cannot be registered so (`scope::route_rules`). If one were held, it is not half obeyed.
        grant.rules = Rules::Route { repos: RepoSet::parse(&["example-org/one"]), placeholders: BTreeMap::new(), head_prefix: None };
        assert_eq!(word(plan(&net, &cfg.upstreams, entry, &grant, &asked, &[])), Some(NOT_YOURS));
    }

    #[test]
    fn a_routes_query_is_parted_where_its_upstream_may_part_it() {
        let (cfg, net) = rig();
        let entry = &cfg.capabilities["api.items"];
        let grant = entry.judge(&json!({})).unwrap();
        let none = HeaderMap::new();
        let ask = |q: &str| word(plan(&net, &cfg.upstreams, entry, &grant, &Asked { method: &Method::GET, rest: "/items/7", query: Some(q), headers: &none }, &[]));
        for ok in ["q=1", "q=1&q=2", "q=a%3Bb", "q"] {
            assert_eq!(ask(ok), None, "{ok}");
        }
        for bad in ["q=1;admin=1", "q=1;q=2", "q=1;", ";q=1", "q=1&x=2", "q;admin"] {
            assert_eq!(ask(bad), Some(QUERY), "{bad}");
        }
    }
}
