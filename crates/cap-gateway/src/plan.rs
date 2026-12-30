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
//! - **`http_api`**: every path under a prefix of an HTTP API. `backend`'s
//!   matching of paths and query, `http_route`'s headers and credential, and no
//!   identity stamps.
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
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER, TRANSFER_ENCODING, USER_AGENT};
use hyper::{Method, Response, StatusCode};
use tokio::sync::watch;

use crate::backend::{self, Forwarded, Outgoing, Refusal, ReqBody};
use crate::body::BodyRules;
use crate::config::{Capability, Grant, Upstream};
use crate::github::{Again, Born, Token};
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
/// How the message for a query the capability does not take begins when it
/// names the key ([`query_refusal`]): how [`is_query_refusal`] knows one,
/// so the wording of the one cannot drift from the other.
const QUERY_KEY_MESSAGE: &str = "this capability does not take the query key";

/// The refusal for the fault [`path::query_refused`] found: the key named
/// when it is a plain name ([`path::plain_name`], the rule
/// `serve::not_granted` names a capability by), today's sentence for
/// anything else — a raw `;`, a key that is odd, encoded, empty or long, a
/// query no key of which is listed. Never a value, and nothing of the
/// operator's menu: the caller sees the one key it used, and no other word
/// of what the capability takes.
fn query_refusal(fault: path::QueryFault<'_>) -> Refusal {
    let path::QueryFault::Key(key) = fault else { return QUERY };
    if !path::plain_name(key) {
        return QUERY;
    }
    let mut r = QUERY;
    r.message = format!("{QUERY_KEY_MESSAGE} \"{key}\"").into();
    r
}

/// Whether a refusal is the one a call gets for its query, however
/// [`query_refusal`] built its message: the constant sentence, or a key
/// named by the rule. A git capability's query is refused with the same
/// constant and has no such setting; whoever asks judges the kind beside
/// this.
pub fn is_query_refusal(r: &Refusal) -> bool {
    *r == QUERY || (r.word == QUERY.word && r.status == QUERY.status && r.message.starts_with(QUERY_KEY_MESSAGE))
}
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
    OwnUnix { directory: PathBuf, gateway_uid: u32, socket: PathBuf, timeout: Duration, capability: String, client: String, sandbox: String },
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

/// The caller's headers that go on, and the `user-agent` the upstream is called
/// with: no other header of the caller's leaves.
fn listed_headers(allow_headers: &[String], asked: &HeaderMap, agent: &HeaderValue) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for name in allow_headers {
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else { continue };
        for v in asked.get_all(&name) {
            headers.append(name.clone(), v.clone());
        }
    }
    headers.insert(USER_AGENT, agent.clone());
    headers
}

fn with_query(mut path: String, query: Option<&str>) -> String {
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        path.push('?');
        path.push_str(q);
    }
    path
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
            if let Some(fault) = path::query_refused(asked.query, *allow_query, allow_query_keys) {
                return Err(query_refusal(fault));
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
        Capability::HttpApi { upstream, methods, allow_prefixes, allow_query, allow_query_keys, allow_headers, .. } => {
            if !methods.iter().any(|m| m == asked.method.as_str()) {
                return Err(METHOD);
            }
            if matches!(*asked.method, Method::GET | Method::HEAD) && framed_body(asked.headers) {
                return Err(NO_BODY);
            }
            if !path::prefix_allows(allow_prefixes, asked.rest) {
                return Err(OUTSIDE);
            }
            if let Some(fault) = path::query_refused(asked.query, *allow_query, allow_query_keys) {
                return Err(query_refusal(fault));
            }
            // No placeholder, repository or head prefix is ever held: a grant that has
            // any is not obeyed in part (it is refused when it is registered).
            if !matches!(&grant.rules, Rules::Route { repos: None, placeholders, head_prefix: None } if placeholders.is_empty()) {
                return Err(NOT_YOURS);
            }
            let Some(up) = net.http.get(upstream) else {
                return Err(backend::UPSTREAM_ERROR);
            };
            let path = if asked.rest.is_empty() { "/" } else { asked.rest };
            Ok(Plan {
                dest: Dest::Http(Arc::clone(up)),
                path_and_query: with_query(format!("{}{path}", up.target.base().prefix), asked.query),
                headers: listed_headers(allow_headers, asked.headers, &up.user_agent),
                whole: true,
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
            if let Some(fault) = path::query_refused(asked.query, false, allow_query_keys) {
                return Err(query_refusal(fault));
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
            let agent = net.http.get(upstream).map_or(HeaderValue::from_static("hostside-gateway"), |up| up.user_agent.clone());
            let mut headers = listed_headers(allow_headers, asked.headers, &agent);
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
        biased;
        _ = cancelled(cancel) => Err(backend::REVOKED),
        r = outbound::connect(target, &net.own) => r.map_err(|e| {
            // The word alone: which upstream, which name and which address are not for a log.
            tracing::warn!(reason = e.word(), "an upstream could not be connected to");
            unreachable_upstream(e)
        }),
    }
}

/// A token for one repository with a capability's permissions, minted or
/// held, and when it was minted. The wait for a mint ends with the grant.
/// A mint that fails any way — the code host refusing the ask, an answer that
/// cannot be read, a key that cannot sign — is the caller's `key_failed`
/// (502): the key behind the capability could not be used, and only its
/// holder can mend that, so retrying will not help. Which way it failed is
/// the log's alone (`G-9`: nothing of the key, the app, the installation or
/// the ask reaches the caller).
async fn app_token(net: &Net, up: &AppUp, installation: u64, repo: &str, permissions: &BTreeMap<String, String>, cancel: &mut watch::Receiver<bool>) -> Result<(Token, Born), Refusal> {
    tokio::select! {
        biased;
        _ = cancelled(cancel) => Err(backend::REVOKED),
        t = net.minter.token_born(&up.app, &net.own, installation, repo, permissions) => t.map_err(|e| {
            tracing::warn!(reason = e.word(), "a token could not be minted");
            backend::KEY_FAILED
        }),
    }
}

/// Whether an answer says its caller is asking too much (GitHub's two ways
/// of saying so). Such a `403` is not one to a token GitHub does not know
/// yet, and asking again at once is what it asks not to be done.
fn held_back(headers: &HeaderMap) -> bool {
    // Every value of either header: one that says so is enough, whichever place it is in.
    headers.get_all(RETRY_AFTER).iter().next().is_some() || headers.get_all("x-ratelimit-remaining").iter().any(|v| v.as_bytes() == b"0")
}

/// What is to be done with a `401`, a `403` or a `404` from a GitHub App's
/// upstream: asked for again with the same token after a wait, or taken for
/// what it says.
///
/// GitHub does not honour a token it has just made everywhere at once. For
/// the token's first seconds a call that carries it may be answered as if
/// there were no such token (`401`), or as if the token could not reach
/// its repository, which on the API is a `403` or a `404` and on Git's
/// endpoint a `404`. So such an answer to a token that is new by the
/// minter's clock (`Minter::again`) is not yet the caller's: the same call
/// is made again with the same token, after one wait and then after one
/// more, and what is answered once the token is no longer new, or the third
/// time, is. The token is kept in hand through the wait and for the repeat,
/// so that nothing that happens to the cache meanwhile (another caller's
/// eviction, a reload, the oldest entry pushed out) can make the repeat a
/// mint: nothing is forgotten and nothing minted for a repeat. An answer to
/// a token that is not new means what it says ([`Again::Old`]), and so does
/// one that says the caller asks too much, however new the token.
///
/// This only judges. A repeat that is made is told by [`made_again`], when
/// its wait is over.
fn again(net: &Net, answer: &Response<Incoming>, born: Born, made_again: usize) -> Again {
    if held_back(answer.headers()) {
        return Again::Old;
    }
    net.minter.again(born, made_again)
}

/// A call or a question is made again, its wait over: counted, and told to
/// the log, with the status, and which repeat this is of a call or of a
/// question: no upstream's or capability's name, no repository, nothing a
/// caller sent, nothing of the token (`G-9`). Which call it was is in the
/// audit, by the time. One whose wait was cut short (the grant ended) is
/// neither counted nor told.
fn made_again(net: &Net, what: &'static str, status: StatusCode, repeats: &mut usize) {
    *repeats += 1;
    net.minter.made_again();
    tracing::info!(what, status = status.as_u16(), attempt = *repeats, "a token minted a moment ago was refused: asked again with the same token after a wait");
}

/// The wait before a call is made again. It ends with the grant.
async fn pause(wait: Duration, cancel: &mut watch::Receiver<bool>) -> Result<(), Refusal> {
    tokio::select! {
        biased;
        _ = cancelled(cancel) => Err(backend::REVOKED),
        _ = tokio::time::sleep(wait) => Ok(()),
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
            biased;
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
/// followed), or none, is the upstream's failure. A `401`, a `403` or a
/// `404` to a token minted a moment ago is treated as [`send`] treats one:
/// the question is asked again with the same token ([`again`]), twice at
/// most, and the last answer is judged as above. A `401` that is the last
/// answer is the upstream's failure, and its token is forgotten (if it is
/// still the one held). To a token that is not new, the `401` forgets the
/// token and the question is asked once more with another; that one is new,
/// and is asked again in its turn if the question has repeats left (they are
/// two for the question, however they are spent). So a question is at most
/// four requests and one mint after the first.
///
/// The answer is read here and goes no further: nothing of it reaches the
/// caller, the audit or a log.
pub async fn pull_head(net: &Net, plan: &Plan, cancel: &mut watch::Receiver<bool>) -> Result<Option<String>, Refusal> {
    let (Some(pull), Dest::App { up, installation, repo, permissions, .. }) = (&plan.pull, &plan.dest) else {
        // A plan with a pull request to ask about and nobody to ask is not sent on unasked.
        return Err(backend::UPSTREAM_ERROR);
    };
    let target = &up.app.api;
    let (mut refused, mut repeats) = (false, 0);
    // The token of a repeat: kept from one request to the next, and let go of when the loop ends.
    let mut kept: Option<(Token, Born)> = None;
    loop {
        let (token, born) = match kept.take() {
            Some(held) => held,
            None => app_token(net, up, *installation, repo, permissions, cancel).await?,
        };
        let credential = Credential::bearer(&token).ok_or(backend::UPSTREAM_ERROR)?;
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static("hostside-gateway"));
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
        let status = fwd.response.status();
        match status {
            StatusCode::OK => {
                let answer = whole_answer(fwd, pull::ANSWER_MAX, up.timeout, cancel).await?;
                return match pull::own_head(&answer, pull.number, &pull.repo) {
                    pull::Judged::Own(head) => Ok(Some(head)),
                    pull::Judged::NotOwn => Ok(None),
                    pull::Judged::Unreadable => Err(backend::UPSTREAM_ERROR),
                };
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                let judged = again(net, &fwd.response, born, repeats);
                // The answer that is not the last is let go of before the wait, its connection with it.
                drop(fwd);
                match (judged, status) {
                    (Again::After(wait), _) => {
                        pause(wait, cancel).await?;
                        made_again(net, "question", status, &mut repeats);
                        kept = Some((token, born));
                    }
                    (_, StatusCode::NOT_FOUND) => return Ok(None),
                    (_, StatusCode::FORBIDDEN) => return Err(backend::UPSTREAM_ERROR),
                    // A token the upstream will not take is forgotten. One that was not
                    // new has the question asked once more, with another.
                    (judged, _) => {
                        net.minter.evict(&up.app.name, *installation, repo, permissions, &token);
                        if judged != Again::Old || refused {
                            return Err(backend::UPSTREAM_ERROR);
                        }
                        refused = true;
                    }
                }
            }
            _ => return Err(backend::UPSTREAM_ERROR),
        }
    }
}

/// Sends a planned call and waits for its answer's head. The credential is
/// attached here and nowhere earlier. A GitHub App token that the upstream
/// answers `401` to is forgotten, and the call made once more with a fresh
/// one (every call to such an upstream has its body whole, so it can be).
/// But a `401`, a `403` or a `404` to a token minted a moment ago has the
/// call made again with the same token, twice at most ([`again`]); a `401`
/// that is the last answer to such a token is the caller's, and the token
/// is forgotten then. A `401` to a token that is not new forgets it and has
/// the call made once more with a fresh one, which is new, and is asked again
/// in its turn while the call has repeats left (two for the call, however
/// they are spent). So one call is at most four requests to its upstream,
/// at most one mint after the first, and waits three seconds at most
/// between them.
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
            backend::exchange(io, *timeout, outgoing(plan.headers.clone(), "hostside-gateway".into())?, cancel).await
        }
        Dest::OwnUnix { directory, gateway_uid, socket, timeout, capability, client, sandbox } => {
            let io = backend::connect_own_unix(directory, *gateway_uid, socket, capability, client, sandbox, cancel).await?;
            backend::exchange(io, *timeout, outgoing(plan.headers.clone(), "hostside-gateway".into())?, cancel).await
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
            let (mut refused, mut repeats) = (false, 0);
            // The token of a repeat: kept from one request to the next, and let go of when the loop ends.
            let mut kept: Option<(Token, Born)> = None;
            loop {
                let (token, born) = match kept.take() {
                    Some(held) => held,
                    None => app_token(net, up, *installation, repo, permissions, cancel).await?,
                };
                let credential = if *git { Credential::git(&token) } else { Credential::bearer(&token) }.ok_or(backend::UPSTREAM_ERROR)?;
                let mut headers = plan.headers.clone();
                headers.insert(credential.name, credential.value);
                let io = connect(target, net, cancel).await?;
                let fwd = backend::exchange(io, up.timeout, outgoing(headers, target.base().authority())?, cancel).await?;
                let status = fwd.response.status();
                // A body that was passed on as it came cannot be sent a second time: its
                // answer is the caller's whatever the token's age.
                let judged = match status {
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND if whole.is_some() => again(net, &fwd.response, born, repeats),
                    _ => Again::Old,
                };
                if let Again::After(wait) = judged {
                    // The answer that is not the caller's is let go of before the wait, its connection with it.
                    drop(fwd);
                    pause(wait, cancel).await?;
                    made_again(net, "call", status, &mut repeats);
                    kept = Some((token, born));
                    continue;
                }
                // A token the upstream will not take is forgotten either way. One that was
                // not new: the first time the call is made again with a fresh one, the
                // second time the 401 is the caller's answer and the next call mints anew.
                // One that was new has been asked with as often as it may be.
                if status == StatusCode::UNAUTHORIZED {
                    net.minter.evict(&up.app.name, *installation, repo, permissions, &token);
                    if judged == Again::Old && !refused && whole.is_some() {
                        refused = true;
                        continue;
                    }
                }
                return Ok(fwd);
            }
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
db_path = "/var/lib/hostside-gateway/audit.db"
[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
[upstreams.tool]
kind = "unix"
socket = "/var/run/hostside-gateway/tool.sock"
[upstreams.api]
kind = "http"
base = "http://127.0.0.1:9"
allow_private = true
[upstreams.hub]
kind = "github_app"
app_id = 1
installations = { "example-org" = 7 }
private_key_file = "/etc/hostside-gateway/keys/app.pem"
[capabilities."tool.echo"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/echo"]
allow_query_keys = ["q"]
ceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }
[capabilities."api.items"]
kind = "http_route"
upstream = "api"
methods = ["GET"]
path_template = "/items/{id}"
allow_query_keys = ["q"]
ceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }
[capabilities."api.all"]
kind = "http_api"
upstream = "api"
methods = ["GET", "POST"]
allow_prefixes = ["/v1", "/open/x"]
allow_query_keys = ["q"]
allow_headers = ["accept"]
ceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }
[capabilities."api.any"]
kind = "http_api"
upstream = "api"
methods = ["GET"]
allow_prefixes = ["/"]
allow_query = true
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

    /// The key a query refusal names, when its message names one at all.
    fn named_key(r: Option<Refusal>) -> Option<String> {
        r.expect("refused")
            .message
            .strip_prefix("this capability does not take the query key \"")
            .map(|rest| rest.trim_end_matches('"').to_string())
    }

    /// A query the capability does not take: `word` and status are what they were,
    /// the key is named when it is a plain name, and the sentence is today's for
    /// anything else. One kind each: `backend`, `http_api`, `http_route`.
    #[test]
    fn a_refused_query_names_a_plain_key_and_never_a_value_or_an_odd_one() {
        let (cfg, net) = rig();
        let none = HeaderMap::new();
        let get = |entry: &Capability, grant: &Grant, rest: &str, q: Option<&str>| {
            word(plan(&net, &cfg.upstreams, entry, grant, &Asked { method: &Method::GET, rest, query: q, headers: &none }, &[]))
        };
        for (name, rest) in [("tool.echo", "/echo"), ("api.all", "/v1/a"), ("api.items", "/items/7")] {
            let entry = &cfg.capabilities[name];
            let grant = entry.judge(&json!({})).unwrap();
            // A plain key is named: word and status stay as they were.
            let r = get(entry, &grant, rest, Some("admin=1")).unwrap();
            assert_eq!((r.word, r.status.as_u16()), (QUERY.word, QUERY.status.as_u16()), "{name}");
            assert_eq!(r.message, "this capability does not take the query key \"admin\"", "{name}");
            // The value is never in the message: the key alone.
            let r = get(entry, &grant, rest, Some("admin=top-secret&x=1")).unwrap();
            assert_eq!(named_key(Some(r.clone())), Some("admin".to_string()), "{name}");
            assert!(!r.message.contains("top-secret"), "{name}: {}", r.message);
            // An odd key, a long one, one with a control byte or a non-ASCII one, an
            // encoded one, an empty one, and a raw `;`: the sentence is today's, and
            // nothing of the caller's is named.
            let long = "a".repeat(65);
            for odd in ["q!x=1", long.as_str(), "q\u{7f}=1", "café=1", "st%61te=1", "=1", "q=1;admin=1"] {
                let r = get(entry, &grant, rest, Some(odd)).unwrap();
                assert_eq!(r.message, QUERY.message, "{name}: {odd:?}");
                assert!(r.message.is_ascii(), "{name}: {odd:?}");
            }
            // An empty query is no query at all: it is never refused.
            assert_eq!(get(entry, &grant, rest, Some("")), None, "{name}");
        }
        // Any query when the menu says so, still: none of this refuses one.
        let entry = &cfg.capabilities["api.any"];
        let grant = entry.judge(&json!({})).unwrap();
        assert_eq!(get(entry, &grant, "/", Some("anything=!;x=%00")), None);
    }

    #[test]
    fn is_query_refusal_knows_its_own_by_either_message() {
        assert!(is_query_refusal(&QUERY));
        let mut r = QUERY.clone();
        r.message = "this capability does not take the query key \"beta\"".into();
        assert!(is_query_refusal(&r));
        for other in [METHOD, OUTSIDE, GIT_HEADER, NO_BODY] {
            assert!(!is_query_refusal(&other));
        }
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
    fn an_http_api_sends_what_is_under_a_prefix_with_the_listed_headers_and_no_stamps() {
        let (cfg, net) = rig();
        let entry = &cfg.capabilities["api.all"];
        let grant = entry.judge(&json!({})).unwrap();
        let guest = headers(&[("accept", "text/plain"), ("content-type", "application/json"), ("authorization", "Bearer x"), ("x-other", "1")]);
        let stamps = [("capability-client", "agent-a".to_string())];
        let ask = |method: &Method, rest: &'static str, query: Option<&'static str>, h: &HeaderMap| plan(&net, &cfg.upstreams, entry, &grant, &Asked { method, rest, query, headers: h }, &stamps);
        let Ok(p) = ask(&Method::GET, "/v1/a/b", Some("q=1"), &guest) else { panic!("refused") };
        assert_eq!(p.path_and_query, "/v1/a/b?q=1");
        assert_eq!(p.target, "/v1/a/b");
        let names: Vec<&str> = p.headers.keys().map(|n| n.as_str()).collect();
        assert_eq!(p.headers.len(), 2, "{names:?}");
        assert_eq!(p.headers["accept"], "text/plain");
        assert_eq!(p.headers["user-agent"], "hostside-gateway");
        assert!(p.whole && p.push.is_none() && p.pull.is_none() && !p.body.any());
        // A prefix is whole segments; `/open/x` is two.
        assert!(ask(&Method::GET, "/v1", None, &guest).is_ok());
        assert!(ask(&Method::GET, "/open/x/y", None, &guest).is_ok());
        for outside in ["/v10", "/v1x/a", "/open", "/open/xy", "/other", "", "/"] {
            assert_eq!(word(ask(&Method::GET, outside, None, &guest)), Some(OUTSIDE), "{outside}");
        }
        assert_eq!(word(ask(&Method::DELETE, "/v1/a", None, &guest)), Some(METHOD));
        assert_eq!(named_key(ask(&Method::GET, "/v1/a", Some("admin=1"), &guest).err()), Some("admin".to_string()), "the key is named where it is a plain name");
        assert_eq!(word(ask(&Method::GET, "/v1/a", Some("q=1;q=2"), &guest)), Some(QUERY), "a raw ; is not named");
        assert_eq!(word(ask(&Method::GET, "/v1/a", None, &headers(&[("content-length", "3")]))), Some(NO_BODY));
        assert_eq!(word(ask(&Method::GET, "/v1/a", None, &headers(&[("transfer-encoding", "chunked")]))), Some(NO_BODY));
        // A body on another method goes on unjudged.
        assert!(ask(&Method::POST, "/v1/a", None, &headers(&[("content-length", "3")])).is_ok());

        // A prefix of "/" is every path, any query when the menu says so; an empty rest is "/".
        let entry = &cfg.capabilities["api.any"];
        let grant = entry.judge(&json!({})).unwrap();
        let ask = |rest: &'static str, query: Option<&'static str>| plan(&net, &cfg.upstreams, entry, &grant, &Asked { method: &Method::GET, rest, query, headers: &guest }, &stamps);
        let Ok(p) = ask("", Some("a=1&b=2")) else { panic!("refused") };
        assert_eq!(p.path_and_query, "/?a=1&b=2");
        assert_eq!(p.headers.len(), 1, "no header of the caller's is listed");
        assert!(ask("/any/thing", None).is_ok());
    }

    #[test]
    fn an_http_api_that_is_held_with_a_scope_is_not_obeyed_in_part() {
        let (cfg, net) = rig();
        let entry = &cfg.capabilities["api.all"];
        let mut grant = entry.judge(&json!({})).unwrap();
        let none = headers(&[]);
        let asked = Asked { method: &Method::GET, rest: "/v1/a", query: None, headers: &none };
        assert!(plan(&net, &cfg.upstreams, entry, &grant, &asked, &[]).is_ok());
        grant.rules = Rules::Route { repos: RepoSet::parse(&["example-org/one"]), placeholders: BTreeMap::new(), head_prefix: None };
        assert_eq!(word(plan(&net, &cfg.upstreams, entry, &grant, &asked, &[])), Some(NOT_YOURS));
        grant.rules = Rules::Free;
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
        for bad in ["q=1;admin=1", "q=1;q=2", "q=1;", ";q=1", "q;admin"] {
            assert_eq!(ask(bad), Some(QUERY), "{bad}: a raw ; is not named");
        }
        assert_eq!(named_key(ask("q=1&x=2")), Some("x".to_string()), "the key of the pair that is not listed");
    }

    // ------------------------------------------------------------------ a token the code host does not know yet

    use crate::github::tests::{granted, mock, pem_of, reply, Mock, Reply, IN_AN_HOUR, KEY_ONE, T0};
    use crate::github::{Minter, NEW_FOR_SECS};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const HUB: &str = r#"
db_path = "/var/lib/hostside-gateway/audit.db"
[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
[upstreams.hub]
kind = "github_app"
app_id = 1
installations = { "example-org" = 7 }
private_key_file = "@KEY@"
api_base = "http://127.0.0.1:@PORT@"
git_base = "http://127.0.0.1:@PORT@"
allow_private = true
timeout_secs = 10
[capabilities."hub.push"]
kind = "git_push"
upstream = "hub"
permissions = { contents = "write" }
branch_prefix = "bot/"
ceiling = { per_day = 1, concurrent = 1, pack_max_bytes = 1, response_max_bytes = 1 }
[capabilities."hub.open"]
kind = "http_route"
upstream = "hub"
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = { pull_requests = "write" }
ceiling = { per_day = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }
[capabilities."hub.read"]
kind = "http_route"
upstream = "hub"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "read" }
ceiling = { per_day = 1, per_minute = 1, concurrent = 1, body_max_bytes = 1, response_max_bytes = 1 }
"#;

    /// A test's two waits: the calls are made again as a serving gateway
    /// makes them, and no test waits a second for it.
    const SOON: [Duration; 2] = [Duration::from_millis(1), Duration::from_millis(2)];

    fn is_mint(path: &str) -> bool {
        path.ends_with("/access_tokens")
    }

    /// A code host: a mint that grants `tok-1`, `tok-2` and so on, and for
    /// every other request what `answer` says, which is told how many such
    /// requests came before this one.
    async fn code_host(answer: impl Fn(usize) -> Reply + Send + Sync + 'static) -> Mock {
        let (mints, calls) = (AtomicUsize::new(0), AtomicUsize::new(0));
        mock(move |_, call| {
            if is_mint(&call.path) {
                granted(&format!("tok-{}", mints.fetch_add(1, Ordering::SeqCst) + 1), IN_AN_HOUR)
            } else {
                answer(calls.fetch_add(1, Ordering::SeqCst))
            }
        })
        .await
    }

    /// The credential of each request the code host got that was no mint, in order.
    fn carried(hub: &Mock) -> Vec<String> {
        (0..hub.hits()).map(|i| hub.call(i)).filter(|c| !is_mint(&c.path)).map(|c| c.header("authorization").to_string()).collect()
    }

    fn mints(hub: &Mock) -> usize {
        (0..hub.hits()).filter(|i| is_mint(&hub.call(*i).path)).count()
    }

    /// How Git over HTTP carries the `n`-th token minted, and how the API does.
    fn basic(n: usize) -> String {
        format!("Basic {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, format!("x-access-token:tok-{n}")))
    }

    fn bearer(n: usize) -> String {
        format!("Bearer tok-{n}")
    }

    /// The menu above against a code host, as it runs: the App's key read
    /// from a file, and a minter whose clock (`now`) and waits are the test's.
    struct Fresh {
        cfg: Config,
        net: Net,
        /// Kept, so the grant is not gone: a call ends when its sender does.
        grant: watch::Sender<bool>,
        _dir: tempfile::TempDir,
    }

    impl Fresh {
        fn new(hub: &Mock, now: &Arc<AtomicU64>, waits: &[Duration]) -> Fresh {
            let dir = tempfile::tempdir().unwrap();
            let key = dir.path().join("app.pem");
            std::fs::write(&key, pem_of(KEY_ONE)).unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
            let cfg = Config::parse(&HUB.replace("@KEY@", key.to_str().unwrap()).replace("@PORT@", &hub.port.to_string())).unwrap_or_else(|e| panic!("{e:?}"));
            let mut net = Net::build(&cfg.upstreams).unwrap_or_else(|e| panic!("{e:?}"));
            let clock = Arc::clone(now);
            net.minter = Minter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst)));
            net.minter.set_new_waits(waits);
            Fresh { cfg, net, grant: watch::channel(false).0, _dir: dir }
        }

        fn planned(&self, cap: &str, method: &Method, rest: &str, query: Option<&str>) -> Plan {
            let entry = &self.cfg.capabilities[cap];
            let grant = entry.judge(&json!({"scope": {"repos": ["example-org/one"]}})).unwrap();
            let none = HeaderMap::new();
            plan(&self.net, &self.cfg.upstreams, entry, &grant, &Asked { method, rest, query, headers: &none }, &[]).unwrap_or_else(|r| panic!("refused: {r:?}"))
        }

        /// What a push asks first, as in the fault this is for: the refs of
        /// the repository, with the token that may write to it.
        async fn advertisement(&self) -> Result<(u16, String), Refusal> {
            let planned = self.planned("hub.push", &Method::GET, "/example-org/one/info/refs", Some("service=git-receive-pack"));
            answer(send(&self.net, &planned, &Method::GET, Payload::Whole(Bytes::new()), &mut self.grant.subscribe()).await).await
        }

        /// A pull request opened, with a body that was read whole.
        async fn open(&self, body: &'static [u8]) -> Result<(u16, String), Refusal> {
            let planned = self.planned("hub.open", &Method::POST, "/repos/example-org/one/pulls", None);
            answer(send(&self.net, &planned, &Method::POST, Payload::Whole(Bytes::from_static(body)), &mut self.grant.subscribe()).await).await
        }

        /// The gateway's own question about pull request 7.
        async fn question(&self) -> Result<Option<String>, Refusal> {
            let planned = self.planned("hub.read", &Method::GET, "/repos/example-org/one/pulls/7", None);
            pull_head(&self.net, &planned, &mut self.grant.subscribe()).await
        }

        /// Mints, mints that failed, and calls made again for a new token.
        fn counts(&self) -> (u64, u64, u64) {
            let (minted, failed) = self.net.minter.counts();
            (minted, failed, self.net.minter.repeats())
        }
    }

    /// An answer as its caller would get it: the status and the body.
    async fn answer(sent: Result<Forwarded, Refusal>) -> Result<(u16, String), Refusal> {
        let Forwarded { response, conn: _conn } = sent?;
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.map_err(|_| backend::UPSTREAM_ERROR)?.to_bytes();
        Ok((status, String::from_utf8_lossy(&body).to_string()))
    }

    const NOT_FOUND: &str = "Repository not found.";

    /// An answer with one more header.
    fn with(header: (&'static str, &'static str), mut answer: Reply) -> Reply {
        answer.header = Some(header);
        answer
    }

    fn ok<T>(value: T) -> Result<T, Refusal> {
        Ok(value)
    }

    #[tokio::test]
    async fn a_403_or_a_404_to_a_new_token_is_asked_again_with_the_same_token_and_no_other_is_minted() {
        // The fault: a push's first request, in the moment its token was minted, answered 404.
        let hub = code_host(|n| if n == 0 { reply(404, NOT_FOUND) } else { reply(200, "the refs") }).await;
        let now = Arc::new(AtomicU64::new(T0));
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.advertisement().await, ok((200, "the refs".to_string())));
        assert_eq!(carried(&hub), [basic(1), basic(1)]);
        assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 1)));
        let asked: Vec<String> = (0..hub.hits()).map(|i| hub.call(i).path).filter(|p| !is_mint(p)).collect();
        assert_eq!(asked, vec!["/example-org/one.git/info/refs?service=git-receive-pack"; 2]);

        // The same of the API, which answers 403 where the token's permissions are not known
        // yet: twice refused, and the third answer is the caller's. The body goes each time.
        let hub = code_host(|n| if n < 2 { reply(403, "Resource not accessible by integration") } else { reply(201, "opened") }).await;
        let t = Fresh::new(&hub, &now, &SOON);
        let body = br#"{"title":"sent three times, the same"}"#;
        assert_eq!(t.open(body).await, ok((201, "opened".to_string())));
        assert_eq!(carried(&hub), [bearer(1), bearer(1), bearer(1)]);
        assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 2)));
        let bodies: Vec<Bytes> = (0..hub.hits()).map(|i| hub.call(i)).filter(|c| !is_mint(&c.path)).map(|c| c.body).collect();
        assert_eq!(bodies, vec![Bytes::from_static(body); 3]);
    }

    #[tokio::test]
    async fn a_new_token_refused_every_time_is_the_callers_answer_after_three_requests() {
        for refusing in [404u16, 403] {
            let hub = code_host(move |_| reply(refusing, NOT_FOUND)).await;
            let now = Arc::new(AtomicU64::new(T0));
            let t = Fresh::new(&hub, &now, &SOON);
            // The code host's own answer, status and body, as it came the third time.
            assert_eq!(t.advertisement().await, ok((refusing, NOT_FOUND.to_string())), "{refusing}");
            assert_eq!(carried(&hub), [basic(1), basic(1), basic(1)], "{refusing}");
            assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 2)), "nothing forgotten, nothing minted: {refusing}");
        }
    }

    #[tokio::test]
    async fn a_token_that_is_not_new_is_refused_once_and_its_answer_passed_on() {
        // The first call mints, at T0, and is answered. After it every answer is 404; the code
        // host's third request is where the token's fifth second ends.
        let now = Arc::new(AtomicU64::new(T0));
        let clock = Arc::clone(&now);
        let hub = code_host(move |n| {
            if n == 2 {
                clock.store(T0 + NEW_FOR_SECS, Ordering::SeqCst);
            }
            if n == 0 { reply(200, "the refs") } else { reply(404, NOT_FOUND) }
        })
        .await;
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.advertisement().await, ok((200, "the refs".to_string())));
        assert_eq!(carried(&hub).len(), 1);

        // In its fifth second the token is new: refused, the call is made again. The answer to
        // that comes when the token is new no longer, and is the caller's: no third request.
        now.store(T0 + NEW_FOR_SECS - 1, Ordering::SeqCst);
        assert_eq!(t.advertisement().await, ok((404, NOT_FOUND.to_string())));
        assert_eq!(carried(&hub).len(), 3, "one request, and one more");
        assert_eq!(now.load(Ordering::SeqCst), T0 + NEW_FOR_SECS);

        // From then on a 403 or a 404 is passed on at once, as it always was.
        for at in [T0 + NEW_FOR_SECS, T0 + 60, T0 + 3000] {
            now.store(at, Ordering::SeqCst);
            let before = carried(&hub).len();
            assert_eq!(t.advertisement().await, ok((404, NOT_FOUND.to_string())));
            assert_eq!(carried(&hub).len(), before + 1, "{at}");
        }
        assert_eq!(carried(&hub), vec![basic(1); 6]);
        assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 1)));
    }

    #[tokio::test]
    async fn an_answer_that_says_the_caller_asks_too_much_is_not_asked_for_again() {
        for header in [("retry-after", "60"), ("x-ratelimit-remaining", "0")] {
            let hub = code_host(move |_| with(header, reply(403, "slow down"))).await;
            let now = Arc::new(AtomicU64::new(T0));
            let t = Fresh::new(&hub, &now, &SOON);
            assert_eq!(t.open(b"{}").await, ok((403, "slow down".to_string())), "{header:?}");
            assert_eq!((carried(&hub), t.counts()), (vec![bearer(1)], (1, 0, 0)), "{header:?}");
        }
        // Requests left over are no such word: that 403 is a new token's.
        let hub = code_host(|n| if n == 0 { with(("x-ratelimit-remaining", "4999"), reply(403, "not yet")) } else { reply(201, "opened") }).await;
        let now = Arc::new(AtomicU64::new(T0));
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.open(b"{}").await, ok((201, "opened".to_string())));
        assert_eq!((carried(&hub), t.counts()), (vec![bearer(1); 2], (1, 0, 1)));

        for header in [("retry-after", "60"), ("x-ratelimit-remaining", "0")] {
            // A 401 that says so is what it was before a new token was asked again: the token
            // forgotten, another minted, the call made once more, and no wait for a new token's
            // sake. Both answers are the same, and the second is the caller's.
            let hub = code_host(move |_| with(header, reply(401, "slow down"))).await;
            let t = Fresh::new(&hub, &now, &SOON);
            assert_eq!(t.open(b"{}").await, ok((401, "slow down".to_string())), "{header:?}");
            assert_eq!((carried(&hub), mints(&hub), t.counts()), (vec![bearer(1), bearer(2)], 2, (2, 0, 0)), "{header:?}");
            // The gateway's own question is told the same of all three.
            let hub = code_host(move |_| with(header, reply(401, "slow down"))).await;
            let t = Fresh::new(&hub, &now, &SOON);
            assert_eq!(t.question().await, Err(backend::UPSTREAM_ERROR), "{header:?}");
            assert_eq!((carried(&hub), mints(&hub), t.counts()), (vec![bearer(1), bearer(2)], 2, (2, 0, 0)), "{header:?}");
            for (refusing, judged) in [(404u16, Ok(None)), (403, Err(backend::UPSTREAM_ERROR))] {
                let hub = code_host(move |_| with(header, reply(refusing, "slow down"))).await;
                let t = Fresh::new(&hub, &now, &SOON);
                assert_eq!(t.question().await, judged, "{header:?} {refusing}");
                assert_eq!((carried(&hub), t.counts()), (vec![bearer(1)], (1, 0, 0)), "passed on at once: {header:?} {refusing}");
            }
        }
    }

    #[tokio::test]
    async fn a_body_passed_on_as_it_came_is_not_sent_twice() {
        let hub = code_host(|_| reply(404, NOT_FOUND)).await;
        let now = Arc::new(AtomicU64::new(T0));
        let t = Fresh::new(&hub, &now, &SOON);
        let planned = t.planned("hub.open", &Method::POST, "/repos/example-org/one/pulls", None);
        let body: ReqBody = Full::new(Bytes::from_static(b"{}")).map_err(|e| match e {}).boxed();
        let stream = Payload::Stream { body, length: 2, exceeded: Arc::new(AtomicBool::new(false)) };
        let got = answer(send(&t.net, &planned, &Method::POST, stream, &mut t.grant.subscribe()).await).await;
        // The token is new and the answer a 404: with nothing to send again, it is the caller's.
        assert_eq!(got, ok((404, NOT_FOUND.to_string())));
        assert_eq!((carried(&hub), t.counts()), (vec![bearer(1)], (1, 0, 0)));
    }

    #[tokio::test]
    async fn the_wait_before_a_call_is_made_again_ends_with_the_grant_and_a_call_not_made_is_not_counted() {
        // The built-in waits (one second, then two: `set_new_waits` cannot make them longer).
        // The grant ends 300 ms into the first, long after the answer is in and the call is in its
        // wait, and long before the wait would end. A wait that did not end with the grant would
        // end a second after it began, with the call made again and counted; one counted before
        // the wait would show a repeat.
        let hub = code_host(|_| reply(404, NOT_FOUND)).await;
        let now = Arc::new(AtomicU64::new(T0));
        let t = Fresh::new(&hub, &now, &crate::github::NEW_WAITS);
        let began = std::time::Instant::now();
        let gone = async {
            while hub.hits() < 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            t.grant.send_replace(true);
        };
        let (got, ()) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(t.advertisement(), gone) }).await.expect("the wait went on after the grant had gone");
        assert_eq!(got, Err(backend::REVOKED));
        assert!(began.elapsed() < Duration::from_millis(900), "the wait ran its course: {:?}", began.elapsed());
        assert_eq!(carried(&hub), [basic(1)], "the call was not made again");
        assert_eq!(t.counts(), (1, 0, 0), "and what was not made is not counted");

        // And the question's wait, the same.
        let t = Fresh::new(&hub, &now, &crate::github::NEW_WAITS);
        let before = hub.hits();
        let began = std::time::Instant::now();
        let gone = async {
            while hub.hits() < before + 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            t.grant.send_replace(true);
        };
        let (got, ()) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(t.question(), gone) }).await.expect("the wait went on after the grant had gone");
        assert_eq!(got, Err(backend::REVOKED));
        assert!(began.elapsed() < Duration::from_millis(900), "the wait ran its course: {:?}", began.elapsed());
        assert_eq!(carried(&hub), [basic(1), bearer(2)]);
        assert_eq!(t.counts(), (1, 0, 0));
    }

    /// The tokens of a repeat are the one in hand: whatever becomes of the cache during the wait
    /// (a reload, another caller's eviction, the oldest entry pushed out) is not a mint.
    #[tokio::test]
    async fn a_repeat_goes_out_with_the_token_in_hand_whatever_became_of_the_cache_during_the_wait() {
        let long = Duration::from_millis(400);
        for question in [false, true] {
            let hub = code_host(move |n| if n <= 1 { reply(404, NOT_FOUND) } else { reply(200, if question { own_pull() } else { "the refs".to_string() }) }).await;
            let now = Arc::new(AtomicU64::new(T0));
            let t = Fresh::new(&hub, &now, &[long, long]);
            let emptied = async {
                // The token is in the cache from the mint on; the first wait begins with the first answer.
                while hub.hits() < 2 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                t.net.minter.flush();
                // The second wait: the cache emptied once more.
                while hub.hits() < 3 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                t.net.minter.flush();
            };
            if question {
                let (got, ()) = tokio::join!(t.question(), emptied);
                assert_eq!(got, ok(Some("bot/own".to_string())));
            } else {
                let (got, ()) = tokio::join!(t.advertisement(), emptied);
                assert_eq!(got, ok((200, "the refs".to_string())));
            }
            let token = if question { bearer(1) } else { basic(1) };
            assert_eq!(carried(&hub), vec![token; 3], "{question}");
            assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 2)), "nothing was minted for a repeat: {question}");
        }
    }

    #[test]
    fn an_answer_that_says_slow_down_says_it_in_any_of_its_headers() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.append(*name, HeaderValue::from_static(value));
            }
            headers
        };
        assert!(!held_back(&h(&[])));
        assert!(!held_back(&h(&[("x-ratelimit-remaining", "4999")])));
        assert!(held_back(&h(&[("x-ratelimit-remaining", "0")])));
        assert!(held_back(&h(&[("x-ratelimit-remaining", "4999"), ("x-ratelimit-remaining", "0")])));
        assert!(held_back(&h(&[("x-ratelimit-remaining", "0"), ("x-ratelimit-remaining", "4999")])));
        assert!(held_back(&h(&[("retry-after", "60")])));
        assert!(held_back(&h(&[("x-ratelimit-remaining", "4999"), ("retry-after", "1")])));
    }

    #[tokio::test]
    async fn a_401_to_a_new_token_is_asked_again_with_the_same_token_and_the_token_kept() {
        // "No such token", of one minted a moment ago: the code host has not caught up. The
        // same token again, and it is known. Nothing forgotten, nothing minted.
        let hub = code_host(|n| if n == 0 { reply(401, "Bad credentials") } else { reply(200, "the refs") }).await;
        let now = Arc::new(AtomicU64::new(T0));
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.advertisement().await, ok((200, "the refs".to_string())));
        assert_eq!(carried(&hub), [basic(1), basic(1)]);
        assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 1)));
        // It is the token held: the next call carries it.
        assert_eq!(t.advertisement().await, ok((200, "the refs".to_string())));
        assert_eq!((carried(&hub).last().cloned(), mints(&hub)), (Some(basic(1)), 1));

        // Refused every time: the third 401 is the caller's answer, and the token is
        // forgotten then and not before. No other was minted for this call.
        let hub = code_host(|_| reply(401, "Bad credentials")).await;
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.advertisement().await, ok((401, "Bad credentials".to_string())));
        assert_eq!(carried(&hub), [basic(1), basic(1), basic(1)]);
        assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 2)));
        // The next call mints its own.
        assert_eq!(t.advertisement().await.map(|(status, _)| status), ok(401));
        assert_eq!(carried(&hub), [basic(1), basic(1), basic(1), basic(2), basic(2), basic(2)]);
        assert_eq!((mints(&hub), t.counts()), (2, (2, 0, 4)));

        // The three answers a new token may get are one fault, and share the two repeats.
        let hub = code_host(|n| reply([404, 401, 403, 200][n.min(3)], NOT_FOUND)).await;
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.open(b"{}").await, ok((403, NOT_FOUND.to_string())));
        assert_eq!(carried(&hub), [bearer(1), bearer(1), bearer(1)]);
        assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 2)));
    }

    #[tokio::test]
    async fn a_401_to_a_token_that_is_not_new_forgets_it_and_the_call_is_made_once_more_as_it_always_was() {
        // The first call mints, at T0, and is answered. Five seconds on the token is refused:
        // forgotten, another minted, the call made once more with that.
        let hub = code_host(|n| reply([200, 401, 200][n.min(2)], "the refs")).await;
        let now = Arc::new(AtomicU64::new(T0));
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.advertisement().await, ok((200, "the refs".to_string())));
        now.store(T0 + NEW_FOR_SECS, Ordering::SeqCst);
        assert_eq!(t.advertisement().await, ok((200, "the refs".to_string())));
        assert_eq!(carried(&hub), [basic(1), basic(1), basic(2)]);
        assert_eq!((mints(&hub), t.counts()), (2, (2, 0, 0)), "nothing was asked again of a new token");

        // The most one call can ask, four requests: the token that was not new, and the one
        // minted in its place, which is new, three times. Its last 401 is the caller's.
        let hub = code_host(|n| reply(if n == 0 { 200 } else { 401 }, "Bad credentials")).await;
        now.store(T0, Ordering::SeqCst);
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.advertisement().await.map(|(status, _)| status), ok(200));
        now.store(T0 + NEW_FOR_SECS, Ordering::SeqCst);
        assert_eq!(t.advertisement().await, ok((401, "Bad credentials".to_string())));
        assert_eq!(carried(&hub), [basic(1), basic(1), basic(2), basic(2), basic(2)]);
        assert_eq!((mints(&hub), t.counts()), (2, (2, 0, 2)));
        // The second token was forgotten too. One that is refused when it is no longer new
        // has one successor and no more: two requests, as it always was.
        let before = carried(&hub).len();
        let aging = Arc::clone(&now);
        let hub2 = code_host(move |n| {
            // The successor's answer comes when it, too, is five seconds old.
            if n == 2 {
                aging.store(T0 + 3 * NEW_FOR_SECS, Ordering::SeqCst);
            }
            reply(if n == 0 { 200 } else { 401 }, "Bad credentials")
        })
        .await;
        now.store(T0, Ordering::SeqCst);
        let t = Fresh::new(&hub2, &now, &SOON);
        assert_eq!(t.advertisement().await.map(|(status, _)| status), ok(200));
        now.store(T0 + NEW_FOR_SECS, Ordering::SeqCst);
        assert_eq!(t.advertisement().await, ok((401, "Bad credentials".to_string())));
        assert_eq!(carried(&hub2), [basic(1), basic(1), basic(2)]);
        assert_eq!((mints(&hub2), t.counts(), carried(&hub).len()), (2, (2, 0, 0), before));
    }

    /// GitHub's account of pull request 7 of `example-org/one`, made in the repository itself.
    fn own_pull() -> String {
        json!({
            "number": 7,
            "head": { "ref": "bot/own", "repo": { "id": 5 } },
            "base": { "ref": "main", "repo": { "id": 5, "full_name": "example-org/one" } },
        })
        .to_string()
    }

    #[tokio::test]
    async fn the_question_about_a_pull_request_is_asked_again_of_a_new_token_too() {
        // A 404, which from a token the code host knows would mean "no such pull request", and
        // then the pull request: the head branch is learned, with one token and no other.
        let hub = code_host(|n| if n == 0 { reply(404, "Not Found") } else { reply(200, own_pull()) }).await;
        let now = Arc::new(AtomicU64::new(T0));
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.question().await, ok(Some("bot/own".to_string())));
        assert_eq!(carried(&hub), [bearer(1), bearer(1)]);
        assert_eq!((mints(&hub), t.counts()), (1, (1, 0, 1)));
        let asked: Vec<String> = (0..hub.hits()).map(|i| hub.call(i).path).filter(|p| !is_mint(p)).collect();
        assert_eq!(asked, vec!["/repos/example-org/one/pulls/7"; 2]);

        // A 403 then the pull request, the same.
        let hub = code_host(|n| if n == 0 { reply(403, "Resource not accessible by integration") } else { reply(200, own_pull()) }).await;
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.question().await, ok(Some("bot/own".to_string())));
        assert_eq!(carried(&hub), [bearer(1), bearer(1)]);

        // Every time: the third answer is judged as one always was. A 404 is "not the
        // caller's own", a 403 the upstream's failure.
        for (refusing, judged) in [(404u16, Ok(None)), (403, Err(backend::UPSTREAM_ERROR))] {
            let hub = code_host(move |_| reply(refusing, "Not Found")).await;
            let t = Fresh::new(&hub, &now, &SOON);
            assert_eq!(t.question().await, judged, "{refusing}");
            assert_eq!((carried(&hub), t.counts()), (vec![bearer(1); 3], (1, 0, 2)), "{refusing}");
            // And of a token that is not new, asked once.
            now.store(T0 + NEW_FOR_SECS, Ordering::SeqCst);
            assert_eq!(t.question().await, judged, "{refusing}");
            assert_eq!((carried(&hub), t.counts()), (vec![bearer(1); 4], (1, 0, 2)), "{refusing}");
            now.store(T0, Ordering::SeqCst);
        }

        // A 401 to a new token: asked again with the same token, and the pull request learned.
        let hub = code_host(|n| if n == 0 { reply(401, "Bad credentials") } else { reply(200, own_pull()) }).await;
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.question().await, ok(Some("bot/own".to_string())));
        assert_eq!((carried(&hub), mints(&hub), t.counts()), (vec![bearer(1); 2], 1, (1, 0, 1)));
        // Every time: the upstream's failure after three questions, and the token forgotten then.
        let hub = code_host(|_| reply(401, "Bad credentials")).await;
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.question().await, Err(backend::UPSTREAM_ERROR));
        assert_eq!((carried(&hub), mints(&hub), t.counts()), (vec![bearer(1); 3], 1, (1, 0, 2)));
        // The token was forgotten then: the next question mints its own, and is refused as long.
        assert_eq!(t.question().await, Err(backend::UPSTREAM_ERROR));
        assert_eq!((carried(&hub), mints(&hub), t.counts()), ([vec![bearer(1); 3], vec![bearer(2); 3]].concat(), 2, (2, 0, 4)));
        // To a token that is not new, as it always was: forgotten, and asked once more with another.
        let hub = code_host(|n| if n == 1 { reply(401, "Bad credentials") } else { reply(200, own_pull()) }).await;
        let t = Fresh::new(&hub, &now, &SOON);
        assert_eq!(t.question().await, ok(Some("bot/own".to_string())));
        now.store(T0 + NEW_FOR_SECS, Ordering::SeqCst);
        assert_eq!(t.question().await, ok(Some("bot/own".to_string())));
        assert_eq!((carried(&hub), mints(&hub), t.counts()), (vec![bearer(1), bearer(1), bearer(2)], 2, (2, 0, 0)));
    }
}
