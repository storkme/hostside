//! One call, judged (docs/cap.md, *A call*; proposal 0005, `R-16`).
//!
//! The order is fixed, and each step refuses before the next is looked at:
//!
//! 1. **Who.** On `front.sock`, the uid the kernel reports for the
//!    connection, looked up in the slot table for this request. On an
//!    client's socket, the client that socket was bound for. Nothing the
//!    caller sent is read for this.
//! 2. **No claim to be the gateway.** A `Capability-*` header from a caller
//!    is refused, not ignored: a guest's front strips them, so one that
//!    arrives means something upstream of here is not what it should be.
//! 3. **The path**, in the one plain form (`crate::path`).
//! 4. **The grant**, then **what its supplier defines**. Every grant says
//!    who supplied its capability, as the `set` that made it said (HS-206):
//!    a name of the slot's `own_grants` is the client's capability in that
//!    sandbox, looked up in the slot's own set alone (proposal 0013,
//!    `crate::own`), and nothing of the menu's of that name is looked at
//!    (proposal 0016, `R-88`); a key of its `grants` is looked up in the menu
//!    alone. Neither is worked out from the name. A client's capability goes
//!    by its own set's upstreams and keys. A host caller's grants are the
//!    menu's.
//! 5. **What this kind of capability takes**: method, path, query, and for
//!    the kinds whose scope the gateway enforces, the scope (`crate::plan`).
//!    Then the size.
//! 6. **The limits**: in flight and this minute.
//! 7. **The body**, where it must be read whole: a push is judged ref by
//!    ref before anything is connected to (`crate::gitpkt`), and a route's
//!    body against its rules (`crate::body`).
//! 8. **Today's count.**
//! 9. **Whose pull request**, for a route under the ownership rule: the one
//!    question the gateway asks of an upstream on its own account
//!    (`crate::pull`). It comes after the day's count because it costs the
//!    upstream a request, and a request the gateway makes for a caller is a
//!    call of that caller's. A read that is judged on what is remembered,
//!    with nobody asked, is judged here too, after the day's count: what a
//!    refusal costs must not say which kind of pull request it was.
//! 10. Only then what is behind the capability, with the gateway's
//!     credential where it has one.
//!
//! Every refusal the gateway makes itself carries `Capability-Refusal:
//! <word>` and a small JSON body, so a caller can tell the gateway's no
//! from a tool's own answer; a tool's `Capability-*` response headers are
//! stripped, so it cannot forge one.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{HeaderName, HeaderValue, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use tokio::net::UnixStream;

use crate::backend::{self, AbortOnDrop, BoxError, Refusal};
use crate::config::{Capability, Upstream};
use crate::gitpkt::{self, PushError};
use crate::metrics::Metrics;
use crate::net::Net;
use crate::own::{self, OwnSet, Supplier};
use crate::path::{self, PathError};
use crate::plan::{self, Asked, Payload};
use crate::pull;
use crate::quota::{Denied, Permit, Quotas};
use crate::store::{self, AuditRow, Store};
use crate::table::{cancelled, Held, Holds, Menu, Principal, SlotTable, OTHERS};

pub type RespBody = BoxBody<Bytes, BoxError>;

/// The bounds on a request's head, as the capability front sets its own.
const HEADERS_MAX: usize = 64;
const HEADER_BUF_MAX: usize = 16 << 10;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// The most connections one uid may hold on `front.sock`: a front has 16
/// calls in flight at most, so this is room, and a front that was taken
/// cannot crowd the others out.
pub const CONNS_PER_UID: u32 = 64;

/// The most connections `front.sock` serves at once, all callers together.
pub const FRONT_CONNS: usize = 1024;
/// Of those, the room kept back for a uid holding fewer than
/// [`FRONT_RESERVE_PER_UID`]: a few fronts each at their 64 cannot take every
/// connection and shut the other guests out.
pub const FRONT_RESERVE: usize = 256;
pub const FRONT_RESERVE_PER_UID: u32 = 4;
/// The most connections one client on the host may hold, and all of them
/// together: a host client's socket keeps its connections alive, so without a
/// bound one client could take the process's descriptors from every guest.
pub const HOST_CONNS_PER_CLIENT: usize = 64;
pub const HOST_CONNS: usize = 256;
/// The methods an audit row keeps by name; any other is kept as `(other)`.
/// A method is a token of the caller's, of any length the head allows, and a
/// row must not be the caller's to fill.
const AUDIT_METHODS: [&str; 6] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];

/// A call refused for its query is said in the log at most once every
/// [`QUERY_LINE_EVERY`], as [`crate::store::Lost`] says what it did not keep:
/// the first at once, the rest counted, the next line saying how many. A
/// guest can repeat a refused call at will, so a line for each would be the
/// guest's to write the log with.
const QUERY_LINE_EVERY: Duration = Duration::from_secs(10);
const QUERY_LINE: &str = "a call was refused for a query the capability does not take";

/// That line's counter, one to a gateway.
#[derive(Default)]
struct QueryRefusals {
    total: AtomicU64,
    /// How many since the last line, and when that line was written.
    unsaid: Mutex<(u64, Option<Instant>)>,
}

impl QueryRefusals {
    /// Whether a line is due is decided under the lock; the line is written
    /// once the lock is let go, so a log that is slow to take it holds up
    /// the one call that writes it and no other (`store::Lost::one`).
    fn one(&self, who: &Who, supplier: Supplier, cap: &str) {
        let total = self.total.fetch_add(1, Ordering::Relaxed) + 1;
        let due = {
            let mut unsaid = self.unsaid.lock().unwrap_or_else(|e| e.into_inner());
            unsaid.0 += 1;
            if unsaid.1.is_none_or(|at| at.elapsed() >= QUERY_LINE_EVERY) {
                let refused = unsaid.0;
                *unsaid = (0, Some(Instant::now()));
                Some(refused)
            } else {
                None
            }
        };
        if let Some(refused) = due {
            tracing::warn!(client = who.client(), capability = cap, supplier = supplier.word(), setting = "allow_query_keys", refused, total, "{QUERY_LINE}");
        }
    }
}

fn audit_method(method: &Method) -> String {
    let m = method.as_str();
    if AUDIT_METHODS.contains(&m) { m.to_string() } else { "(other)".to_string() }
}
/// Forgets what is remembered of a pull request when a lookup for it ends in
/// anything but "its own", including its future being dropped.
struct ForgetUnlessLearned<'a> {
    gw: &'a Gateway,
    pull: &'a pull::Pull,
    ticket: pull::Ticket,
    armed: bool,
}

impl Drop for ForgetUnlessLearned<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.gw.pulls.forget_at(self.pull, self.ticket);
        }
    }
}

/// The most memory held for request bodies that are read whole before they
/// are sent on (those with no `Content-Length`): each takes its
/// capability's `body_max_bytes` of this for as long as its call lasts.
pub const BUFFER_BUDGET: u64 = 64 << 20;
/// The most of that room one caller (a sandbox, or a client on the host) may
/// hold at once: a quarter, which is one body of the largest size a menu may
/// allow. A caller that starts uploads and stalls them holds its own share
/// and no more, so it cannot have every other caller's body refused.
pub const BUFFER_PER_CALLER: u64 = BUFFER_BUDGET / 4;

/// A client on the host: its name, and what config grants it.
pub struct HostCaller {
    pub name: String,
    pub grants: BTreeMap<String, Arc<Held>>,
}

/// Where a connection came in, which is who it is.
#[derive(Clone)]
pub enum Caller {
    /// `front.sock`, by the peer's uid.
    Front(u32),
    /// A client's own socket, its peer's uid checked at the accept.
    Host(Arc<HostCaller>),
}

pub struct Gateway {
    pub menu: Menu,
    pub upstreams: BTreeMap<String, Upstream>,
    /// The upstreams reached over a network, and their credentials.
    pub net: Net,
    pub table: SlotTable,
    pub quotas: Arc<Quotas>,
    pub store: Store,
    pub metrics: Metrics,
    /// The head branches of the pull requests already asked about (`R-22`).
    pub pulls: pull::Memo,
    /// How many connections each uid holds on `front.sock`: raised where it is
    /// checked ([`Gateway::front_room`]), and lowered when one of them ends
    /// ([`ConnGuard`]).
    conns: Arc<Mutex<HashMap<u32, u32>>>,
    /// Room for request bodies read whole before they are sent on, in KiB.
    buffers: Arc<tokio::sync::Semaphore>,
    /// How much of that room each caller holds now, in KiB, by its quota key.
    buffers_held: Mutex<HashMap<String, u32>>,
    /// Room for connections on `front.sock`, all callers together, and the
    /// room kept back for a uid that holds few (`FRONT_RESERVE`).
    pub(crate) front_conns: Arc<tokio::sync::Semaphore>,
    pub(crate) front_reserve: Arc<tokio::sync::Semaphore>,
    /// Room for connections on the host clients' sockets, all clients together.
    pub(crate) host_conns: Arc<tokio::sync::Semaphore>,
    /// Ends every connection's task: the gateway's own end (`crate::Running`).
    pub(crate) stop: tokio::sync::watch::Sender<bool>,
    /// The line for calls refused for their query ([`QueryRefusals`]).
    query_refusals: QueryRefusals,
}

impl Gateway {
    pub fn new(menu: Menu, upstreams: BTreeMap<String, Upstream>, net: Net, store: Store) -> Arc<Gateway> {
        Gateway::with_own(menu, upstreams, net, store, own::Setting::default())
    }

    /// Every connection's watchdog ends: the gateway is stopping ([`crate::Running`]'s end).
    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    /// As [`Gateway::new`], with what the slots' own parts are judged and reached
    /// by (proposal 0013): the host's own address list, and the operator's
    /// `[own] allow_private`.
    pub fn with_own(menu: Menu, upstreams: BTreeMap<String, Upstream>, net: Net, store: Store, own: own::Setting) -> Arc<Gateway> {
        Arc::new(Gateway {
            menu,
            upstreams,
            net,
            table: SlotTable::with_own(own),
            quotas: Quotas::new(),
            store,
            metrics: Metrics::default(),
            pulls: pull::Memo::default(),
            conns: Arc::new(Mutex::new(HashMap::new())),
            buffers: Arc::new(tokio::sync::Semaphore::new((BUFFER_BUDGET >> 10) as usize)),
            buffers_held: Mutex::new(HashMap::new()),
            front_conns: Arc::new(tokio::sync::Semaphore::new(FRONT_CONNS - FRONT_RESERVE)),
            front_reserve: Arc::new(tokio::sync::Semaphore::new(FRONT_RESERVE)),
            host_conns: Arc::new(tokio::sync::Semaphore::new(HOST_CONNS)),
            stop: tokio::sync::watch::channel(false).0,
            query_refusals: QueryRefusals::default(),
        })
    }
}

/// Who a request is from, once looked up.
#[derive(Clone)]
enum Who {
    Vm {
        uid: u32,
        principal: Arc<Principal>,
        /// The sandbox's own capabilities (proposal 0013), where it holds any.
        own: Option<Arc<OwnSet>>,
    },
    Host(Arc<HostCaller>),
}

impl Who {
    fn kind(&self) -> &'static str {
        match self {
            Who::Vm { .. } => "vm",
            Who::Host(_) => "host",
        }
    }

    fn client(&self) -> &str {
        match self {
            Who::Vm { principal, .. } => &principal.client,
            Who::Host(a) => &a.name,
        }
    }

    fn sandbox(&self) -> &str {
        match self {
            Who::Vm { principal, .. } => &principal.sandbox,
            Who::Host(_) => "",
        }
    }

    fn session(&self) -> &str {
        match self {
            Who::Vm { principal, .. } => &principal.session,
            Who::Host(_) => "",
        }
    }

    /// Whose day a call is counted in, and whose series it is in the metrics:
    /// the client's. A client on the host is another namespace than the
    /// broker's clients (the two are configured in different files, and may
    /// share a name), so its account is marked: `:` is in no client's name.
    fn account(&self) -> String {
        match self {
            Who::Vm { principal, .. } => principal.client.clone(),
            Who::Host(a) => format!("host:{}", a.name),
        }
    }

    /// Whose in-flight and per-minute counts a call is held against.
    fn quota_key(&self) -> String {
        match self {
            Who::Vm { principal, .. } => format!("vm/{}", principal.sandbox),
            Who::Host(a) => format!("host/{}", a.name),
        }
    }
}

fn refusal(word: &'static str, status: StatusCode, message: &'static str) -> Refusal {
    Refusal { word, status, message: message.into() }
}

/// `not_granted`, naming the capability the caller asked for. `cap` is a name
/// the caller sent, so it is echoed only when it is a plain name
/// (`path::plain_name`, the rule a query key is named by too); the
/// gateway does not know what the sandbox's creator intends, so it offers no
/// alternative.
fn not_granted(cap: &str, host_caller: bool) -> Refusal {
    let which = if path::plain_name(cap) { format!("the capability {cap}") } else { "that capability".to_string() };
    let mut r = refusal("not_granted", StatusCode::FORBIDDEN, "");
    // A host client is not a sandbox, and its grants are not a sandbox creator's.
    r.message = if host_caller {
        format!("this caller does not hold {which} now: its grants are listed at GET /_grants, so retrying will not help unless its grants change")
    } else {
        format!("this sandbox does not hold {which} now: its grants are set by whoever made the sandbox and are listed at GET /_grants, so retrying will not help unless its grants change")
    }
    .into();
    r
}

fn refuse(r: Refusal) -> Response<RespBody> {
    let body = json!({ "error": r.word, "message": r.message.as_ref() }).to_string();
    let mut resp = Response::new(Full::new(Bytes::from(body)).map_err(|e| match e {}).boxed());
    *resp.status_mut() = r.status;
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut().insert(HeaderName::from_static("capability-refusal"), HeaderValue::from_static(r.word));
    resp
}

fn json_ok(v: Value) -> Response<RespBody> {
    let mut resp = Response::new(Full::new(Bytes::from(v.to_string())).map_err(|e| match e {}).boxed());
    resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

impl Gateway {
    /// Room for one more connection of `uid` on `front.sock`: the gateway's
    /// permit, from the shared room or, for a uid that holds few, from the room
    /// kept back; and the uid's count, raised by one. Both are taken together,
    /// under the one lock and before the connection's task exists, or neither
    /// is (`SEC-QUOTA-04`): counted where it is checked, a uid that bursts
    /// connections before any of their tasks runs is refused at its
    /// [`FRONT_RESERVE_PER_UID`] like any other, and cannot take the whole of
    /// the kept-back room. A uid at [`CONNS_PER_UID`] is refused whatever room
    /// is left. Both are given back when the returned pair is dropped.
    pub(crate) fn front_room(&self, uid: u32) -> Option<(tokio::sync::OwnedSemaphorePermit, ConnGuard)> {
        let mut conns = self.conns.lock().unwrap();
        let held = conns.get(&uid).copied().unwrap_or(0);
        if held >= CONNS_PER_UID {
            return None;
        }
        let permit = match Arc::clone(&self.front_conns).try_acquire_owned() {
            Ok(p) => p,
            // The shared room is full: the room kept back is for a uid that holds few.
            Err(_) if held < FRONT_RESERVE_PER_UID => Arc::clone(&self.front_reserve).try_acquire_owned().ok()?,
            Err(_) => return None,
        };
        *conns.entry(uid).or_default() += 1;
        Some((permit, ConnGuard { conns: Arc::clone(&self.conns), uid }))
    }

    /// Counts one call under `key`, with who supplied it (none for [`OTHERS`]).
    fn count(&self, who: &Who, key: &str, supplier: Option<Supplier>, refused: Option<&'static str>) {
        if let Who::Vm { uid, principal, .. } = &who {
            self.table.count(*uid, principal, key, supplier, refused);
        }
        self.metrics.count(&who.account(), key, supplier, refused.unwrap_or("granted"));
    }

    /// A refusal: counted, kept in the audit, and answered. `counted` is
    /// whether the call had taken a unit of its day: then its row is never
    /// the minute's limit on refusal rows to drop (`Store::audit_counted`),
    /// since its upstream may have carried it out.
    #[allow(clippy::too_many_arguments)]
    fn refused(&self, who: &Who, key: &str, supplier: Option<Supplier>, method: &Method, target: &str, r: Refusal, started: Instant, req_bytes: u64, counted: bool) -> Response<RespBody> {
        self.count(who, key, supplier, Some(r.word));
        let keep = if counted { Store::audit_counted } else { Store::audit };
        keep(&self.store, AuditRow {
            ts_ms: store::now_ms(),
            caller: who.kind(),
            client: who.client().to_string(),
            sandbox: who.sandbox().to_string(),
            session: who.session().to_string(),
            capability: key.to_string(),
            supplier,
            method: audit_method(method),
            target: target.to_string(),
            outcome: format!("refused:{}", r.word),
            end: "refused",
            status: r.status.as_u16(),
            duration_ms: started.elapsed().as_millis() as u64,
            req_bytes,
            resp_bytes: 0,
        });
        refuse(r)
    }

    async fn grants_page(&self, who: &Who, holds: &[(String, Arc<Held>)]) -> Response<RespBody> {
        let used = self.store.used_today(&who.account()).await;
        let mut caps = serde_json::Map::new();
        let own = match who {
            Who::Vm { own, .. } => own.as_deref(),
            Who::Host(_) => None,
        };
        // Each grant as its supplier defines it, by the supplier its grant was made with
        // (HS-206). The sandbox's own capabilities (proposal 0013) show as a menu's do, by the
        // same words, with who supplied each (proposal 0016, `R-87`); a call of their own takes
        // no unit of a day, so there is no count to show. Only what is granted: a capability
        // held and not granted is not shown, by name or by anything of its definition (`R-87`,
        // `R-90`).
        for (name, held) in holds {
            match held.supplier {
                Supplier::Client => {
                    let Some((entry, _)) = own.and_then(|o| o.lookup(name)) else { continue };
                    caps.insert(name.clone(), capability_json(entry, name, held, Supplier::Client, None));
                }
                Supplier::Host => {
                    let Some(entry) = self.menu.get(name) else { continue };
                    caps.insert(name.clone(), capability_json(entry, name, held, Supplier::Host, Some(used.get(name).copied().unwrap_or(0))));
                }
            }
        }
        let mut page = json!({ "caller": who.kind(), "client": who.client(), "capabilities": caps });
        if let Who::Vm { principal, .. } = &who {
            page["sandbox"] = json!(principal.sandbox);
            page["session"] = json!(principal.session);
        }
        json_ok(page)
    }
}

/// One capability of `GET /_grants`: what a menu's entry says of itself, as its
/// kind shows it, and who supplied it. `used_today` is `None` for one that counts no day.
fn capability_json(entry: &Capability, name: &str, held: &Held, supplier: Supplier, used_today: Option<u64>) -> Value {
    let mut cap = json!({
        "kind": entry.kind().name(),
        "supplier": supplier.word(),
        "description": entry.description(),
        "call": format!("/call/{name}"),
        "limits": held.grant.limits,
        "scope": held.grant.scope,
    });
    if let Some(n) = used_today {
        cap["used_today"] = json!(n);
    }
    match entry {
        Capability::Backend { methods, allow_prefixes, allow_query, allow_query_keys, .. } => {
            cap["methods"] = json!(methods);
            cap["paths"] = json!(allow_prefixes);
            cap["query"] = if *allow_query { json!(true) } else if allow_query_keys.is_empty() { json!(false) } else { json!(allow_query_keys) };
        }
        Capability::HttpApi { methods, allow_prefixes, allow_query, allow_query_keys, allow_headers, .. } => {
            cap["methods"] = json!(methods);
            cap["paths"] = json!(allow_prefixes);
            cap["headers"] = json!(allow_headers);
            cap["query"] = if *allow_query { json!(true) } else if allow_query_keys.is_empty() { json!(false) } else { json!(allow_query_keys) };
        }
        Capability::HttpRoute {
            methods,
            path_template,
            allow_headers,
            allow_query_keys,
            github_pull_placeholder,
            github_pull_head_key,
            body_keys,
            no_mentions,
            body_values,
            body_require,
            ..
        } => {
            cap["methods"] = json!(methods);
            cap["path"] = json!(path_template);
            cap["headers"] = json!(allow_headers);
            cap["query"] = if allow_query_keys.is_empty() { json!(false) } else { json!(allow_query_keys) };
            // The rules a call is held to beyond its path, by the menu's own
            // names for them, each only where it is set: a caller can see why
            // a pull request is not its own, and what a body may say. The head
            // prefix is this grant's: the capability's, or its own narrower one.
            if let crate::scope::Rules::Route { head_prefix: Some(prefix), .. } = &held.grant.rules {
                cap["github_pull_head_prefix"] = json!(prefix);
            }
            if let Some(placeholder) = github_pull_placeholder {
                cap["github_pull_placeholder"] = json!(placeholder);
            }
            if let Some(key) = github_pull_head_key {
                cap["github_pull_head_key"] = json!(key);
            }
            if let Some(keys) = body_keys {
                cap["body_keys"] = json!(keys);
            }
            if let Some(keys) = no_mentions {
                cap["no_mentions"] = json!(keys);
            }
            if !body_values.is_empty() {
                cap["body_values"] = json!(body_values);
            }
            if let Some(keys) = body_require {
                cap["body_require"] = json!(keys);
            }
        }
        Capability::GitPush { .. } | Capability::GitFetch { .. } => {
            cap["remote"] = json!("cap::github/<owner>/<repo>");
            if let crate::scope::Rules::Git { push: Some(p), .. } = &held.grant.rules {
                cap["push"] = json!({
                    "branch_prefix": p.branch_prefix,
                    "allow_tags": p.allow_tags,
                    "tag_prefix": p.tag_prefix,
                    "allow_delete": p.allow_delete,
                    "allow_update_existing": p.allow_update_existing,
                    "protected_refs": p.protected_refs,
                });
            }
        }
    }
    cap
}

/// Judges one request and answers it.
pub async fn handle(gw: Arc<Gateway>, caller: Caller, req: Request<Incoming>, kill: Arc<tokio::sync::watch::Sender<bool>>) -> Response<RespBody> {
    let started = Instant::now();
    let started_tokio = tokio::time::Instant::now();
    let method = req.method().clone();

    // 1. Who.
    let (who, holds): (Who, Holds) = match caller {
        Caller::Front(uid) => match gw.table.held_by(uid) {
            Some(held) => (Who::Vm { uid, principal: held.principal, own: held.own }, held.grants),
            None => {
                gw.metrics.unknown_callers.fetch_add(1, Ordering::Relaxed);
                return refuse(refusal("not_granted", StatusCode::FORBIDDEN, "no sandbox is registered for this connection"));
            }
        },
        Caller::Host(client) => {
            let holds = client.grants.iter().map(|(n, h)| (n.clone(), Arc::clone(h))).collect();
            (Who::Host(client), holds)
        }
    };
    let early = |r: Refusal| gw.refused(&who, OTHERS, None, &method, "", r, started, 0, false);

    if req.version() != Version::HTTP_11 {
        return early(refusal("bad_request", StatusCode::BAD_REQUEST, "HTTP/1.1 only"));
    }
    // 2. No claim to be the gateway.
    if req.headers().keys().any(backend::is_capability_header) {
        return early(match who {
            Who::Vm { .. } => refusal("other", StatusCode::INTERNAL_SERVER_ERROR, "a Capability-* header reached the gateway from a guest's front"),
            Who::Host(_) => refusal("bad_request", StatusCode::BAD_REQUEST, "Capability-* headers are the gateway's to set"),
        });
    }

    // 3. The path.
    let uri = req.uri().clone();
    if uri.path() == "/_grants" {
        if method != Method::GET {
            return early(refusal("bad_request", StatusCode::METHOD_NOT_ALLOWED, "GET /_grants"));
        }
        return gw.grants_page(&who, &holds).await;
    }
    let call = match path::parse_call(uri.path()) {
        Ok(call) => call,
        Err(PathError::Bad) => {
            return early(refusal("bad_request", StatusCode::BAD_REQUEST, "the path is not plain: no %, no \\, no empty, . or .. segment"));
        }
        Err(PathError::NotACall) => return early(refusal("bad_request", StatusCode::NOT_FOUND, "calls are /call/<capability>/…; GET /_grants lists what you hold")),
    };

    // 4. The grant, then what its supplier defines. The caller's grant of the name says who
    // supplied the capability (HS-206): the slot's own part for a name its `set` sent in
    // `own_grants`, the menu for a key of its `grants`; a host caller's grants are the menu's.
    // The capability is looked up with that supplier alone, never by its name in the other
    // (proposal 0016, `R-88`), and that supplier is the one every count and row of the call
    // carries (`R-103`, `R-104`). A name not granted is refused, counted against the part's
    // capability where the part has the name (held and not granted, `R-90`), else the menu's.
    // What the set holds is behind wrappers that print nothing of it (a client's
    // definition, `H-60`): the menu's types are taken here, by the deref, at the
    // point of use, and are stored and formatted nowhere.
    let cap = call.cap;
    let host_caller = matches!(who, Who::Host(_));
    let own_set = match &who {
        Who::Vm { own, .. } => own.as_deref(),
        Who::Host(_) => None,
    };
    let granted = holds.iter().find(|(n, _)| n == cap).map(|(_, h)| Arc::clone(h));
    let (entry, held, net, upstreams, supplier): (&Capability, Arc<Held>, &Net, &BTreeMap<String, Upstream>, Supplier) = match granted {
        Some(held) if held.supplier == Supplier::Client => {
            // The `set` that made the grant found the name in this part; a part without it
            // grants nothing of the menu's in its place.
            let Some((entry, set)) = own_set.and_then(|set| set.lookup(cap).map(|(entry, _)| (entry, set))) else {
                return gw.refused(&who, cap, Some(Supplier::Client), &method, "", not_granted(cap, host_caller), started, 0, false);
            };
            (entry, held, &set.net, &set.upstreams, Supplier::Client)
        }
        Some(held) => {
            let Some(entry) = gw.menu.get(cap) else { return early(not_granted(cap, host_caller)) };
            (entry, held, &gw.net, &gw.upstreams, Supplier::Host)
        }
        None => {
            let supplier = if own_set.is_some_and(|set| set.lookup(cap).is_some()) {
                Supplier::Client
            } else if gw.menu.contains_key(cap) {
                Supplier::Host
            } else {
                return early(not_granted(cap, host_caller));
            };
            return gw.refused(&who, cap, Some(supplier), &method, "", not_granted(cap, host_caller), started, 0, false);
        }
    };
    let is_own = supplier == Supplier::Client;

    // 5. What this kind of capability takes, then the size.
    let mut stamps: Vec<(&'static str, String)> = vec![
        ("capability-client", who.client().to_string()),
        ("capability-caller", who.kind().to_string()),
        ("capability-name", cap.to_string()),
    ];
    if let Who::Vm { principal, .. } = &who {
        stamps.push(("capability-sandbox", principal.sandbox.clone()));
        stamps.push(("capability-session", principal.session.clone()));
    }
    if let Some(scope) = &held.grant.scope_header {
        stamps.push(("capability-scope", scope.clone()));
    }
    let asked = Asked { method: &method, rest: call.rest, query: uri.query(), headers: req.headers() };
    let mut planned = match plan::plan(net, upstreams, entry, &held.grant, &asked, &stamps) {
        Ok(p) => p,
        Err(r) => {
            // A query the capability does not take: one line for the operator's
            // log, naming the client, the capability and the setting, and never
            // the key — the guest chose the key, so it is the caller's to know.
            // Only a kind that has the setting (a git capability's query has
            // none to mend); a client's capability has its definition from the
            // client, and the line says so.
            if plan::is_query_refusal(&r)
                && matches!(entry, Capability::Backend { .. } | Capability::HttpApi { .. } | Capability::HttpRoute { .. })
            {
                gw.query_refusals.one(&who, supplier, cap);
            }
            return gw.refused(&who, cap, Some(supplier), &method, call.rest, r, started, 0, false);
        }
    };
    if is_own {
        if let plan::Dest::Unix { socket, timeout } = &planned.dest {
            let Who::Vm { principal, own: Some(set), .. } = &who else {
                return gw.refused(&who, cap, Some(supplier), &method, call.rest, backend::UPSTREAM_ERROR, started, 0, false);
            };
            let Some((directory, gateway_uid)) = &set.socket_dir else {
                return gw.refused(&who, cap, Some(supplier), &method, call.rest, backend::UPSTREAM_ERROR, started, 0, false);
            };
            planned.dest = plan::Dest::OwnUnix {
                directory: directory.clone(), gateway_uid: *gateway_uid, socket: socket.clone(), timeout: *timeout,
                capability: cap.to_string(), sandbox: principal.sandbox.clone(),
            };
        }
    }
    // From here the audit's target is the plan's: a path, or a repository.
    let target = planned.target.clone();
    let no = |r: Refusal| gw.refused(&who, cap, Some(supplier), &method, &target, r, started, 0, false);
    let limits = held.grant.limits;
    let sources = held.grant.sources;
    let with_limit = |mut r: Refusal, n: u64, unit: &str, source: crate::config::LimitSource| {
        r.message = format!("{} ({n} {unit}: {})", r.message, source.words()).into();
        r
    };
    if req.body().size_hint().lower() > limits.body_max_bytes {
        return no(with_limit(backend::TOO_LARGE, limits.body_max_bytes, "bytes", sources.body));
    }

    // 6. The limits: in flight and this minute. (Today's is taken last of
    // all, below: the day counts calls that were sent on, so a caller's
    // refused requests cannot spend what its client's other sandboxes share.)
    // The windows are kept by caller and capability across a stop and a resume. A client's
    // capability is another than the menu's of its name (`R-88`), so it has windows of its
    // own: when a name changes supplier at a resume, one's calls never count against the other's.
    // (`:` is in no name.)
    let window = if is_own { format!("client:{cap}") } else { cap.to_string() };
    let permit = match gw.quotas.admit(&who.quota_key(), &window, limits.concurrent, limits.per_minute, started) {
        Ok(p) => p,
        Err(Denied::Concurrency) => return no(with_limit(refusal("concurrency", StatusCode::TOO_MANY_REQUESTS, "too many of this capability's calls are in flight"), u64::from(limits.concurrent), "at once", sources.concurrent)),
        Err(Denied::RateLimit) => return no(with_limit(refusal("rate_limit", StatusCode::TOO_MANY_REQUESTS, "this capability's calls per minute are used up"), limits.per_minute.unwrap_or_default(), "a minute", sources.per_minute)),
    };

    // 7. The body.
    let mut cancel = held.cancel.subscribe();
    // The ceiling's `max_secs`, as the grant was judged: the menu's table for the menu's
    // capability, the own table's for a client's (`config.rs`), so the deadline and every
    // other limit come from one judgement, not two tables.
    let deadline = started_tokio + Duration::from_secs(limits.max_secs);
    let (_, incoming) = req.into_parts();
    let sent = Arc::new(AtomicU64::new(0));

    // A body that says its length, on its way to a tool, is passed on as it
    // arrives: it was judged against the limit above, and can be no longer
    // than it said. Every other body is read whole first: one that does not
    // say its length (chunked), so that a body over the limit is refused
    // before a tool has seen a byte of it; and every body that leaves with a
    // credential of the gateway's, so that a push is judged before its
    // upstream is connected to, and a call can be made again with a fresh token.
    let mut budget = None;
    let payload = match incoming.size_hint().exact() {
        Some(n) if !planned.whole => {
            let exceeded = Arc::new(AtomicBool::new(false));
            Payload::Stream { body: backend::limited(incoming, limits.body_max_bytes, Arc::clone(&sent), Arc::clone(&exceeded)), length: n, exceeded }
        }
        Some(0) => Payload::Whole(Bytes::new()),
        _ => {
            // The room it takes: what it says it is, or all it may be.
            let room = incoming.size_hint().exact().unwrap_or(limits.body_max_bytes).min(limits.body_max_bytes);
            let kib = u32::try_from(room.div_ceil(1024)).unwrap_or(u32::MAX).max(1);
            let held_budget = match BodyRoom::take(&gw, who.quota_key(), kib) {
                Ok(room) => room,
                Err(NoRoom::Caller) => {
                    return no(refusal("concurrency", StatusCode::TOO_MANY_REQUESTS, "this caller is holding too many request bodies; try again"));
                }
                Err(NoRoom::Gateway) => {
                    return no(refusal("concurrency", StatusCode::TOO_MANY_REQUESTS, "the gateway is holding too many request bodies; try again"));
                }
            };
            budget = Some(held_budget);
            let mut incoming = incoming;
            // Held as it arrives, and joined once at its exact size: a buffer
            // grown by doubling would hold up to twice what it is charged.
            let mut chunks: Vec<Bytes> = Vec::new();
            let mut got: u64 = 0;
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = cancelled(&mut cancel) => return no(backend::REVOKED),
                    f = tokio::time::timeout_at(deadline, incoming.frame()) => f,
                };
                match frame {
                    Err(_) => return no(with_limit(refusal("bad_request", StatusCode::REQUEST_TIMEOUT, "the request body did not arrive in time"), limits.max_secs, "seconds", sources.time)),
                    Ok(None) => break,
                    Ok(Some(Err(_))) => return no(refusal("bad_request", StatusCode::BAD_REQUEST, "the request body did not arrive whole")),
                    Ok(Some(Ok(frame))) => {
                        let Ok(data) = frame.into_data() else { continue };
                        got += data.len() as u64;
                        if got > limits.body_max_bytes {
                            return no(with_limit(backend::TOO_LARGE, limits.body_max_bytes, "bytes", sources.body));
                        }
                        chunks.push(data);
                    }
                }
            }
            let whole = match chunks.len() {
                0 => Bytes::new(),
                1 => chunks.pop().unwrap_or_default(),
                _ => {
                    let mut joined = bytes::BytesMut::with_capacity(got as usize);
                    for c in chunks.drain(..) {
                        joined.extend_from_slice(&c);
                    }
                    joined.freeze()
                }
            };
            // What it turned out to be is what it holds from here on: a small body
            // that did not say its length gives the rest of its room back.
            let unused = kib.saturating_sub(u32::try_from((whole.len() as u64).div_ceil(1024)).unwrap_or(u32::MAX).max(1));
            if let Some(room) = budget.as_mut() {
                room.give_back(unused);
            }
            sent.store(whole.len() as u64, Ordering::Relaxed);
            Payload::Whole(whole)
        }
    };
    let refused_after = |r: Refusal| gw.refused(&who, cap, Some(supplier), &method, &target, r, started, sent.load(Ordering::Relaxed), false);
    // A refusal of a call that has taken a unit of its day: its row is kept
    // whatever its caller's other refusals this minute.
    let refused_counted = |r: Refusal| gw.refused(&who, cap, Some(supplier), &method, &target, r, started, sent.load(Ordering::Relaxed), true);

    // A push: every ref it names, judged before its upstream hears of it.
    if let Some(policy) = &planned.push {
        // A push is read whole, always (`Plan::whole`). One that was not could
        // not be judged, and what is not judged is not sent.
        let Payload::Whole(body) = &payload else {
            return refused_after(refusal("other", StatusCode::INTERNAL_SERVER_ERROR, "a push was not read whole"));
        };
        let judged = gitpkt::parse_push(body).and_then(|commands| gitpkt::judge_push(&commands, policy));
        match judged {
            Ok(()) => {}
            Err(PushError::Malformed(reason)) => {
                let mut r = refusal("bad_request", StatusCode::BAD_REQUEST, "");
                r.message = gitpkt::malformed_advice(reason).into();
                return refused_after(r);
            }
            Err(PushError::Refused(why)) => {
                let mut r = refusal("scope", StatusCode::FORBIDDEN, "");
                r.message = gitpkt::advice(why, policy, matches!(who, Who::Host(_))).into();
                return refused_after(r);
            }
        }
    }

    // A route's body, against what the menu says one may say: as a push is,
    // before its upstream hears of it, and sent on as it came or not at all.
    if planned.body.any() {
        let Payload::Whole(body) = &payload else {
            return refused_after(refusal("other", StatusCode::INTERNAL_SERVER_ERROR, "a body under rules was not read whole"));
        };
        if let Err(r) = planned.body.judge(body) {
            return refused_after(r);
        }
    }

    // Today's count, taken once everything the gateway can judge without
    // asking anyone has passed, but for one thing: whose pull request a call
    // names is judged after it (below), also where the head branch is
    // remembered and nobody is asked. A refusal for a pull request that is
    // not the caller's spends a unit whichever kind it was, so the day's count
    // cannot tell one the gateway remembers (the repository's own, from
    // another branch) from one it does not (a fork's, a plain issue, nothing).
    let writes = method != Method::GET && method != Method::HEAD;
    // A capability of the sandbox's own takes no unit of a day (proposal 0013, `NG-71`): the
    // store is not asked, and nothing of it is written there.
    if !is_own && !gw.store.take(&who.account(), cap, limits.per_day.unwrap_or(u64::MAX)).await {
        return refused_after(refusal("quota", StatusCode::TOO_MANY_REQUESTS, "this capability's calls for today are used up (the count starts again at 00:00 UTC) or could not be counted just now"));
    }

    // From here the call is one the gateway set out to send: however it ends,
    // even with its caller gone before an answer came, it is counted and kept
    // in the audit. The guard does that if nothing after it does.
    let mut pending = Pending {
        gw: Arc::clone(&gw),
        who: who.clone(),
        cap: cap.to_string(),
        supplier,
        row: Some(AuditRow {
            ts_ms: store::now_ms(),
            caller: who.kind(),
            client: who.client().to_string(),
            sandbox: who.sandbox().to_string(),
            session: who.session().to_string(),
            capability: cap.to_string(),
            supplier: Some(supplier),
            method: audit_method(&method),
            target: target.clone(),
            outcome: "granted".into(),
            end: "error",
            status: 0,
            duration_ms: 0,
            req_bytes: 0,
            resp_bytes: 0,
        }),
        started,
        sent: Arc::clone(&sent),
    };

    // 9 and 10. Whose pull request, where the capability asks; then what is
    // behind the capability. Both within the exchange's time: the wait for an
    // answer's head (and a second one after a 401, and each wait and answer
    // more for a token minted a moment ago) is inside it too. The
    // question is part of this call and no call of its own: it has no row in
    // the audit and no count but this call's, and if it ends the call, the
    // call's own row says so (`refused:scope` for a pull request that is not
    // the caller's).
    let asked_and_sent = async {
        if let Some(pull) = &planned.pull {
            // The head branch is a fact, asked once an hour for a read; a call that
            // writes always asks, and what it learns replaces what was remembered
            // (or is forgotten, if the pull request is no longer the repository's
            // own). Whether it is this caller's is judged every time, against this
            // grant's own prefix. A pull request another grant was admitted to is
            // not thereby this one's.
            let remembered = if writes { None } else { gw.pulls.head(pull, std::time::Instant::now()) };
            let head = match remembered {
                Some(head) => head,
                None => {
                    // The lookup that started last wins (`Memo`). Unless it ends in "its
                    // own", whatever way it ends (not its own, unreadable, failed, timed
                    // out, revoked: the guard is dropped with this future), what was
                    // remembered of the pull request is forgotten.
                    let ticket = gw.pulls.begin(std::time::Instant::now());
                    let mut guard = ForgetUnlessLearned { gw: &gw, pull, ticket, armed: true };
                    let head = plan::pull_head(net, &planned, &mut cancel).await?.ok_or(plan::NOT_OWN)?;
                    gw.pulls.learn(pull, &head, ticket);
                    guard.armed = false;
                    head
                }
            };
            if !pull.admits(&head) {
                return Err(plan::NOT_OWN);
            }
        }
        plan::send(net, &planned, &method, payload, &mut cancel).await
    };
    let fwd = match tokio::time::timeout_at(deadline, asked_and_sent).await {
        Ok(Ok(f)) => f,
        Ok(Err(r)) => {
            pending.disarm();
            let r = if r == backend::TOO_LARGE { with_limit(r, limits.body_max_bytes, "bytes", sources.body) } else { r };
            return refused_counted(r);
        }
        Err(_) => {
            pending.disarm();
            return refused_counted(with_limit(refusal("upstream_timeout", StatusCode::GATEWAY_TIMEOUT, "no answer within the exchange's time"), limits.max_secs, "seconds", sources.time));
        }
    };
    // The request's body has been sent: the room it was read into is free.
    drop(budget);
    // A HEAD, a 204 and a 304 carry no body, whatever their length says.
    let bodiless = method == Method::HEAD || fwd.response.status() == StatusCode::NO_CONTENT || fwd.response.status() == StatusCode::NOT_MODIFIED;
    let declared = fwd.response.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());
    // The answer's size is its head's and its body's together: the headers
    // that go back to the caller are counted first, and the body has what is
    // left. A head over the limit by itself is no answer at all.
    // The gateway's own credential to an `http` upstream may go out under any header
    // name (`header_file`): an upstream that echoes its request must not hand it back.
    let credential = match &planned.dest {
        plan::Dest::Http(up) => up.credential().map(|c| c.name.clone()),
        _ => None,
    };
    let headers = backend::response_headers(fwd.response.headers(), credential.as_ref());
    let room = limits.response_max_bytes.checked_sub(backend::head_bytes(&headers));
    if room.is_none() || (!bodiless && declared.is_some_and(|n| Some(n) > room)) {
        pending.disarm();
        return refused_counted(with_limit(backend::ANSWER_TOO_LARGE, limits.response_max_bytes, "bytes", sources.response));
    }
    let room = room.unwrap_or(0);

    gw.count(&who, cap, Some(supplier), None);
    let (parts, body) = fwd.response.into_parts();
    let mut row = pending.take_row();
    row.end = "ok";
    row.status = parts.status.as_u16();
    // The answer is cut when the grant goes and at the exchange's end even if
    // its caller has stopped reading (and so stopped polling the body): the
    // watchdog ends the connection itself.
    let reason: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
    let watchdog = {
        let mut cancel = held.cancel.subscribe();
        let reason = Arc::clone(&reason);
        WatchDog(tokio::spawn(async move {
            let why = tokio::select! {
                biased;
                _ = cancelled(&mut cancel) => "revoked",
                _ = tokio::time::sleep_until(deadline) => "timeout",
            };
            *reason.lock().unwrap() = Some(why);
            let _ = kill.send(true);
        }))
    };
    let tracked = Tracked {
        inner: body,
        cancel: Box::pin(async move { cancelled(&mut cancel).await }),
        deadline: Box::pin(tokio::time::sleep_until(deadline)),
        left: room,
        sent: 0,
        end: None,
        done: Some(Done { gw: Arc::clone(&gw), row, started, req_bytes: sent }),
        reason,
        limit_details: (limits.response_max_bytes, sources.response, limits.max_secs, sources.time),
        _watchdog: watchdog,
        _conn: fwd.conn,
        _permit: permit,
    };
    let mut resp = Response::new(tracked.boxed());
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = headers;
    resp
}

/// Why a body that is read whole has no room to be read into.
enum NoRoom {
    /// This caller holds its share already.
    Caller,
    /// All callers together hold the whole of it.
    Gateway,
}

/// Room for one request body read whole: a part of the gateway's
/// [`BUFFER_BUDGET`], counted against its caller's [`BUFFER_PER_CALLER`] for
/// as long as it is held. Its drop frees both.
struct BodyRoom {
    gw: Arc<Gateway>,
    key: String,
    kib: u32,
    permit: tokio::sync::OwnedSemaphorePermit,
}

impl BodyRoom {
    fn take(gw: &Arc<Gateway>, key: String, kib: u32) -> Result<BodyRoom, NoRoom> {
        let mut held = gw.buffers_held.lock().unwrap();
        let mine = held.get(&key).copied().unwrap_or(0);
        if u64::from(mine) + u64::from(kib) > BUFFER_PER_CALLER >> 10 {
            return Err(NoRoom::Caller);
        }
        let permit = Arc::clone(&gw.buffers).try_acquire_many_owned(kib).map_err(|_| NoRoom::Gateway)?;
        held.insert(key.clone(), mine + kib);
        drop(held);
        Ok(BodyRoom { gw: Arc::clone(gw), key, kib, permit })
    }

    /// Frees `kib` of it: what a body that did not say its length turned out
    /// not to need.
    fn give_back(&mut self, kib: u32) {
        let kib = kib.min(self.kib);
        if kib == 0 {
            return;
        }
        if let Some(part) = self.permit.split(kib as usize) {
            drop(part);
        }
        self.kib -= kib;
        self.uncount(kib);
    }

    fn uncount(&self, kib: u32) {
        let mut held = self.gw.buffers_held.lock().unwrap();
        if let Some(n) = held.get_mut(&self.key) {
            *n = n.saturating_sub(kib);
            if *n == 0 {
                held.remove(&self.key);
            }
        }
    }
}

impl Drop for BodyRoom {
    fn drop(&mut self) {
        self.uncount(self.kib);
    }
}

/// A call the gateway has set out to send and not yet answered. Dropped
/// armed, it was cut short (the caller hung up while the upstream was being
/// asked): counted as granted, and its row written with `end = "error"`.
struct Pending {
    gw: Arc<Gateway>,
    who: Who,
    cap: String,
    supplier: Supplier,
    row: Option<AuditRow>,
    started: Instant,
    sent: Arc<AtomicU64>,
}

impl Pending {
    /// The call was refused after all: its refusal does the counting.
    fn disarm(&mut self) {
        self.row = None;
    }

    fn take_row(&mut self) -> AuditRow {
        self.row.take().expect("a pending call's row is taken once")
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let Some(mut row) = self.row.take() else { return };
        self.gw.count(&self.who, &self.cap, Some(self.supplier), None);
        row.duration_ms = self.started.elapsed().as_millis() as u64;
        row.req_bytes = self.sent.load(Ordering::Relaxed);
        self.gw.store.audit(row);
    }
}

/// Aborts the call's watchdog with the call.
struct WatchDog(tokio::task::JoinHandle<()>);

impl Drop for WatchDog {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Done {
    gw: Arc<Gateway>,
    row: AuditRow,
    started: Instant,
    req_bytes: Arc<AtomicU64>,
}

/// A tool's answer on its way to the caller: cut when the grant goes, when
/// the exchange runs out of time, and at the capability's size. A cut is an
/// error to the connection, never a clean end, so the caller sees a broken
/// response and not a short one. Its drop is the call's end, and writes the
/// audit's row.
struct Tracked {
    inner: Incoming,
    cancel: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    deadline: Pin<Box<tokio::time::Sleep>>,
    left: u64,
    sent: u64,
    end: Option<&'static str>,
    done: Option<Done>,
    /// Why the watchdog ended the connection, if it did.
    reason: Arc<Mutex<Option<&'static str>>>,
    limit_details: (u64, crate::config::LimitSource, u64, crate::config::LimitSource),
    _watchdog: WatchDog,
    _conn: AbortOnDrop,
    _permit: Permit,
}

impl Tracked {
    fn cut(&mut self, why: &'static str) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.end = Some(why);
        Poll::Ready(Some(Err(why.into())))
    }
}

impl Body for Tracked {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if this.end.is_some() {
            return Poll::Ready(None);
        }
        if this.cancel.as_mut().poll(cx).is_ready() {
            return this.cut("revoked");
        }
        if this.deadline.as_mut().poll(cx).is_ready() {
            return this.cut("timeout");
        }
        loop {
            match std::task::ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                None => {
                    this.end = Some("ok");
                    return Poll::Ready(None);
                }
                Some(Err(e)) => {
                    this.end = Some("error");
                    return Poll::Ready(Some(Err(e.into())));
                }
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else { continue };
                    if data.len() as u64 > this.left {
                        return this.cut("too_large");
                    }
                    this.left -= data.len() as u64;
                    this.sent += data.len() as u64;
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.end.is_some() || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        let Some(done) = self.done.take() else { return };
        let mut row = done.row;
        // Dropped unfinished: cut by the watchdog (the caller had stopped
        // reading), or the caller went away, unless there was no body to send.
        let cut = *self.reason.lock().unwrap();
        row.end = match (self.end, cut) {
            (Some("error") | None, Some(reason)) => reason,
            (end, _) => end.unwrap_or(if self.inner.is_end_stream() { "ok" } else { "error" }),
        };
        match row.end {
            "too_large" => tracing::info!(limit = self.limit_details.0, source = self.limit_details.1.words(), "response cut: too_large"),
            "timeout" => tracing::info!(limit = self.limit_details.2, source = self.limit_details.3.words(), "response cut: timeout"),
            _ => {}
        }
        row.duration_ms = done.started.elapsed().as_millis() as u64;
        row.req_bytes = done.req_bytes.load(Ordering::Relaxed);
        row.resp_bytes = self.sent;
        done.gw.store.audit(row);
    }
}

/// One connection of a uid on `front.sock`, as its count holds it: given back when the connection ends.
pub(crate) struct ConnGuard {
    conns: Arc<Mutex<HashMap<u32, u32>>>,
    uid: u32,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut conns = self.conns.lock().unwrap();
        if let Some(n) = conns.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                conns.remove(&self.uid);
            }
        }
    }
}

/// Serves one connection. On `front.sock` a connection carries one request
/// and a uid holds a bounded number of them; a client's socket keeps alive.
/// A front connection handed here directly takes its room now
/// ([`Gateway::front_room`]): the accept loop takes a connection's room before
/// it spawns the task that serves it, and hands it to [`serve_room`].
pub async fn serve_conn(gw: Arc<Gateway>, stream: UnixStream, caller: Caller) {
    let room = match &caller {
        Caller::Front(uid) => gw.front_room(*uid),
        Caller::Host(_) => None,
    };
    serve_room(gw, stream, caller, room).await
}

/// As [`serve_conn`], with a front connection's room taken already. `None`
/// for a front caller is a connection refused its room: closed unread.
pub(crate) async fn serve_room(gw: Arc<Gateway>, stream: UnixStream, caller: Caller, room: Option<(tokio::sync::OwnedSemaphorePermit, ConnGuard)>) {
    if room.is_none() && matches!(caller, Caller::Front(_)) {
        return;
    }
    // Held until the connection ends: the gateway's permit and the uid's count.
    let _room = room;
    let keep_alive = matches!(caller, Caller::Host(_));
    let mut stop = gw.stop.subscribe();
    // A call's watchdog ends this connection: an answer its caller has stopped
    // reading is not polled, so it cannot cut itself.
    let (kill, mut killed) = tokio::sync::watch::channel(false);
    let kill = Arc::new(kill);
    let service = service_fn(move |req| {
        let (gw, caller, kill) = (Arc::clone(&gw), caller.clone(), Arc::clone(&kill));
        async move { Ok::<_, Infallible>(handle(gw, caller, req, kill).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .keep_alive(keep_alive)
        .max_headers(HEADERS_MAX)
        .max_buf_size(HEADER_BUF_MAX)
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service);
    tokio::select! {
        _ = conn => {}
        _ = cancelled(&mut stop) => {}
        _ = killed.wait_for(|k| *k) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::Menu;
    use std::collections::BTreeMap;
    use tokio::io::AsyncReadExt;

    /// A gateway with nothing on its menu: only its rooms are asked of it.
    fn gateway() -> (tempfile::TempDir, Arc<Gateway>) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(&dir.path().join("audit.db"), 30).unwrap();
        let net = crate::net::Net::build(&BTreeMap::new()).unwrap();
        (dir, Gateway::new(Menu::new(), BTreeMap::new(), net, store))
    }

    fn held(gw: &Gateway, uid: u32) -> u32 {
        gw.conns.lock().unwrap().get(&uid).copied().unwrap_or(0)
    }

    /// `SEC-QUOTA-04`: a uid's count is raised where it is checked, under the one lock with the
    /// gateway's permit. A uid that bursts connections before any of their tasks runs (the accept
    /// loop takes the room and only then spawns) gets its four of the kept-back room, and no more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bursting_uid_takes_at_most_its_four_of_the_kept_back_room_and_gives_all_back() {
        let (_dir, gw) = gateway();
        let shared = FRONT_CONNS - FRONT_RESERVE;
        let (front_conns, front_reserve) = (&gw.front_conns, &gw.front_reserve);
        assert_eq!((front_conns.available_permits(), front_reserve.available_permits(), FRONT_RESERVE_PER_UID, CONNS_PER_UID), (shared, FRONT_RESERVE, 4, 64));

        // The shared room open: a uid's connections come out of it, up to its bound and not past.
        let first: Vec<_> = (0..CONNS_PER_UID).map(|_| gw.front_room(7).expect("room while the shared room is open")).collect();
        assert_eq!((front_conns.available_permits(), front_reserve.available_permits(), held(&gw, 7)), (shared - CONNS_PER_UID as usize, FRONT_RESERVE, CONNS_PER_UID));
        assert!(gw.front_room(7).is_none(), "a uid at CONNS_PER_UID is refused whatever room is left");
        assert_eq!(held(&gw, 7), CONNS_PER_UID, "a refusal counts nothing");
        drop(first);
        assert_eq!((front_conns.available_permits(), held(&gw, 7)), (shared, 0));

        // The shared room taken by everyone else: what is left is the room kept back.
        let theirs = Arc::clone(front_conns).acquire_many_owned(shared as u32).await.unwrap();
        assert_eq!(front_conns.available_permits(), 0);

        // The burst, one call after another with no task run between them: as the accept loop makes it.
        let mut burst: Vec<_> = (0..CONNS_PER_UID).filter_map(|_| gw.front_room(9)).collect();
        assert_eq!(burst.len(), FRONT_RESERVE_PER_UID as usize, "a uid holds at most FRONT_RESERVE_PER_UID of the kept-back room");
        assert_eq!((front_reserve.available_permits(), held(&gw, 9)), (FRONT_RESERVE - FRONT_RESERVE_PER_UID as usize, FRONT_RESERVE_PER_UID));

        // The same burst from tasks that race each other.
        let mut racing = Vec::new();
        for _ in 0..CONNS_PER_UID {
            let gw = Arc::clone(&gw);
            racing.push(tokio::spawn(async move { gw.front_room(11) }));
        }
        let mut raced = Vec::new();
        for r in racing {
            if let Some(room) = r.await.unwrap() {
                raced.push(room);
            }
        }
        assert_eq!(raced.len(), FRONT_RESERVE_PER_UID as usize, "tasks racing for the kept-back room");
        assert_eq!((front_reserve.available_permits(), held(&gw, 11)), (FRONT_RESERVE - 2 * FRONT_RESERVE_PER_UID as usize, FRONT_RESERVE_PER_UID));

        // Another uid's few still have theirs: the kept-back room is each uid's own four, not one pool to take.
        let another: Vec<_> = (0..FRONT_RESERVE_PER_UID).map(|_| gw.front_room(12).expect("another uid's four")).collect();
        assert!(gw.front_room(12).is_none());
        assert_eq!(front_reserve.available_permits(), FRONT_RESERVE - 3 * FRONT_RESERVE_PER_UID as usize);

        // One let go is one to take again: the count is the uid's connections now, not its most ever.
        drop(burst.pop());
        drop(raced.remove(0));
        assert_eq!((held(&gw, 9), held(&gw, 11)), (FRONT_RESERVE_PER_UID - 1, FRONT_RESERVE_PER_UID - 1));
        let again9 = gw.front_room(9).expect("back to four");
        let again11 = gw.front_room(11).expect("back to four");
        assert!(gw.front_room(9).is_none() && gw.front_room(11).is_none(), "and no further");

        // All given back: the counts are gone, and the rooms are as they were.
        drop((burst, raced, another, again9, again11));
        assert!(gw.conns.lock().unwrap().is_empty());
        assert_eq!((front_conns.available_permits(), front_reserve.available_permits()), (0, FRONT_RESERVE));
        drop(theirs);
        assert_eq!(front_conns.available_permits(), shared);

        // A connection served holds both for as long as it lasts, and neither after: as the accept
        // loop hands a room to `serve_room`, and as `serve_conn` takes one for a connection given it directly.
        for direct in [false, true] {
            let (caller_side, gateway_side) = UnixStream::pair().unwrap();
            let room = if direct { None } else { Some(gw.front_room(21).expect("room")) };
            let task = tokio::spawn({
                let gw = Arc::clone(&gw);
                async move {
                    match room {
                        Some(room) => serve_room(gw, gateway_side, Caller::Front(21), Some(room)).await,
                        None => serve_conn(gw, gateway_side, Caller::Front(21)).await,
                    }
                }
            });
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while held(&gw, 21) != 1 || front_conns.available_permits() != shared - 1 {
                assert!(tokio::time::Instant::now() < deadline, "the connection never took its room, direct={direct}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            drop(caller_side);
            tokio::time::timeout(Duration::from_secs(5), task).await.expect("the connection ended").unwrap();
            assert_eq!((held(&gw, 21), front_conns.available_permits(), front_reserve.available_permits()), (0, shared, FRONT_RESERVE), "direct={direct}");
        }

        // A front connection with no room to have is closed unserved and holds nothing: handed to
        // `serve_room` with none, or come to `serve_conn` when neither room has any.
        let theirs = Arc::clone(front_conns).acquire_many_owned(shared as u32).await.unwrap();
        let kept = Arc::clone(front_reserve).acquire_many_owned(FRONT_RESERVE as u32).await.unwrap();
        for direct in [false, true] {
            let (mut caller_side, gateway_side) = UnixStream::pair().unwrap();
            let task = tokio::spawn({
                let gw = Arc::clone(&gw);
                async move {
                    match direct {
                        false => serve_room(gw, gateway_side, Caller::Front(22), None).await,
                        true => serve_conn(gw, gateway_side, Caller::Front(22)).await,
                    }
                }
            });
            let mut byte = [0u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(5), caller_side.read(&mut byte)).await;
            assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "closed unserved, direct={direct}: {read:?}");
            task.await.unwrap();
            assert!(!gw.conns.lock().unwrap().contains_key(&22), "counted nothing, direct={direct}");
        }
        drop((theirs, kept));
        assert_eq!((front_conns.available_permits(), front_reserve.available_permits()), (shared, FRONT_RESERVE));
    }

    #[test]
    fn not_granted_names_a_plain_capability_and_never_echoes_any_other_bytes() {
        let r = not_granted("git.push", false);
        let host = not_granted("git.push", true);
        assert!(host.message.contains("this caller") && !host.message.contains("sandbox"), "{}", host.message);
        assert_eq!((r.word, r.status.as_u16()), ("not_granted", 403));
        assert!(r.message.contains("the capability git.push") && r.message.contains("GET /_grants") && r.message.contains("retrying will not help"));
        for odd in ["a b", "x\u{1b}[31m", "", &"a".repeat(65), "caf\u{e9}"] {
            let r = not_granted(odd, false);
            assert!(r.message.contains("that capability") && r.message.is_ascii() && r.message.len() < 300, "{odd:?}: {}", r.message);
            assert!(odd.is_empty() || !r.message.contains(odd), "{odd:?}");
        }
    }

    /// A writer for the log that keeps what is written to it, as `store`'s tests read a line by.
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_line_for_a_refused_query_is_the_first_at_once_then_counted() {
        let q = QueryRefusals::default();
        let who = Who::Host(Arc::new(HostCaller { name: "agent-a".to_string(), grants: BTreeMap::new() }));
        let text = |lines: &Lines| String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        // The first is a line; the next, within the window, is counted only.
        let first = Lines::default();
        let sink = first.clone();
        let log = tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish();
        tracing::subscriber::with_default(log, || {
            q.one(&who, Supplier::Host, "web.fetch");
            q.one(&who, Supplier::Host, "web.fetch");
        });
        let full = text(&first);
        let said: Vec<&str> = full.lines().collect();
        assert_eq!(said.len(), 1, "one line for two refusals within the window: {}", text(&first));
        for want in ["WARN", QUERY_LINE, "client=\"agent-a\"", "capability=\"web.fetch\"", "supplier=\"host\"", "setting=\"allow_query_keys\"", "refused=1", "total=1"] {
            assert!(said[0].contains(want), "{want}: {}", said[0]);
        }
        assert!(!said[0].contains("beta"), "the key is the caller's to know: {}", said[0]);
        // The window over, the next refusal is a line again, and says how many were unsaid:
        // the second one was counted since the first line, this one makes two.
        q.unsaid.lock().unwrap().1 = Some(Instant::now() - QUERY_LINE_EVERY - Duration::from_millis(1));
        let second = Lines::default();
        let sink = second.clone();
        let log = tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish();
        tracing::subscriber::with_default(log, || q.one(&who, Supplier::Client, "web.fetch"));
        let full = text(&second);
        let said: Vec<&str> = full.lines().collect();
        assert_eq!(said.len(), 1, "{}", text(&second));
        for want in ["supplier=\"client\"", "refused=2", "total=3"] {
            assert!(said[0].contains(want), "{want}: {}", said[0]);
        }
    }
}
