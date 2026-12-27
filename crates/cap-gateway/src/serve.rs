//! The gateway's calls (docs/cap.md, *A call*; proposal 0005, `R-16`).
//!
//! What a call goes through, in its order, is `serve/call.rs`. Here: the gateway's own state and
//! rooms, who a caller is, a refusal as it is counted, written and answered, `GET /_grants`, the
//! answer on its way to its caller, and one connection served.
//!
//! Every refusal the gateway makes itself carries `Capability-Refusal:
//! <word>` and a small JSON body, so a caller can tell the gateway's no
//! from a tool's own answer; a tool's `Capability-*` response headers are
//! stripped, so it cannot forge one.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Method, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use tokio::net::UnixStream;

use crate::backend::{AbortOnDrop, BoxError, Refusal};
use crate::config::{Capability, Upstream};
use crate::metrics::Metrics;
use crate::net::Net;
use crate::own::{self, OwnSet, Supplier};
use crate::path;
use crate::pull;
use crate::quota::{Permit, Quotas};
use crate::store::{self, AuditRow, Store};
use crate::table::{cancelled, Held, Menu, Principal, SlotTable};

mod call;
mod whose_pull;
pub use call::handle;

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
    /// Length-prefix the client since principal fields may contain separators.
    fn quota_key(&self) -> String {
        match self {
            Who::Vm { principal, .. } => format!("vm/{}:{}/{}", principal.client.len(), principal.client, principal.sandbox),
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

    /// Counts one call under `key`, with who supplied it (none for [`crate::table::OTHERS`]).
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

    #[test]
    fn sandbox_quota_follows_the_client_and_name_across_boots() {
        let key = |client: &str, session: &str| Who::Vm {
            uid: 10,
            principal: Arc::new(Principal {
                client: client.into(), sandbox: "shared".into(), session: session.into(), trusted: false,
            }),
            own: None,
        }.quota_key();
        assert_eq!(key("first", "s-1"), key("first", "s-2"));
        assert_ne!(key("first", "s-1"), key("second", "s-1"));
    }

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
