//! One call, judged and answered (docs/cap.md, *A call*).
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

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use hyper::header::{HeaderMap, CONTENT_LENGTH};
use hyper::{Method, Request, Response, StatusCode, Version};
use tokio::sync::watch;

use super::whose_pull::pull_admitted;
use super::{audit_method, not_granted, refusal, refuse, Caller, Done, Gateway, RespBody, Tracked, WatchDog, Who, BUFFER_PER_CALLER};
use crate::backend::{self, Forwarded, Refusal};
use crate::config::{Capability, LimitSource, Upstream};
use crate::gitpkt::{self, PushError};
use crate::net::Net;
use crate::own::Supplier;
use crate::path::{self, PathError};
use crate::plan::{self, Asked, Dest, Payload, Plan};
use crate::quota::{Denied, Permit};
use crate::store::{self, AuditRow};
use crate::table::{cancelled, Held, Holds, OTHERS};

/// A refusal that has been made: counted, kept in the audit, and here to be sent. (Boxed: an
/// answer is large beside what the steps return.)
type Refused = Box<Response<RespBody>>;

/// Judges one request and answers it.
pub async fn handle(gw: Arc<Gateway>, caller: Caller, req: Request<Incoming>, kill: Arc<watch::Sender<bool>>) -> Response<RespBody> {
    judged_and_answered(gw, caller, req, kill).await.unwrap_or_else(|refused| *refused)
}

/// The steps, in the order of the module's list. A step that refuses has counted the refusal and
/// written its row by the time it returns, so before anything held here is let go. What is held
/// goes in the order opposite to that it was taken in, also when the caller hangs up and this
/// future is dropped at an await: `pending` (which then writes the call's row), the body's
/// `room`, and `permit`, the call's place.
async fn judged_and_answered(gw: Arc<Gateway>, caller: Caller, req: Request<Incoming>, kill: Arc<watch::Sender<bool>>) -> Result<Response<RespBody>, Refused> {
    let started = Instant::now();
    let started_tokio = tokio::time::Instant::now();
    let method = req.method().clone();
    let (who, holds) = who_asks(&gw, caller)?;
    let asker = Asker { gw, who, method, started };
    asker.claims_nothing(&req)?;
    let uri = req.uri().clone();
    if uri.path() == "/_grants" {
        return asker.grants_page(&holds).await;
    }
    let path = asker.call_path(uri.path())?;
    let granted = asker.granted(&holds, path.cap)?;
    let asked = Asked { method: &asker.method, rest: path.rest, query: uri.query(), headers: req.headers() };
    let planned = asker.planned(&granted, &asked)?;
    let Granted { held, net, supplier, .. } = granted;
    let call = Call { asker: &asker, cap: path.cap, supplier, held, target: planned.target.clone(), sent: Arc::new(AtomicU64::new(0)) };

    call.said_size_fits(req.body())?;
    let permit = call.admitted()?;
    let mut cancel = call.held.cancel.subscribe();
    // The ceiling's `max_secs`, as the grant was judged: the menu's table for the menu's
    // capability, the own table's for a client's (`config.rs`), so the deadline and every
    // other limit come from one judgement, not two tables.
    let deadline = started_tokio + Duration::from_secs(call.held.grant.limits.max_secs);
    let mut room = None;
    let payload = call.body(req.into_body(), planned.whole, deadline, &mut cancel, &mut room).await?;
    call.push_allowed(&planned, &payload)?;
    call.body_allowed(&planned, &payload)?;
    call.day_taken().await?;

    // From here the call is one the gateway set out to send: however it ends,
    // even with its caller gone before an answer came, it is counted and kept
    // in the audit. The guard does that if nothing after it does.
    let mut pending = call.pending();
    // Within the exchange's time: the wait for an answer's head (and a second one after a 401,
    // and each wait and answer more for a token minted a moment ago) is inside it too.
    let fwd = match tokio::time::timeout_at(deadline, call.asked_and_sent(net, &planned, payload, &mut cancel)).await {
        Ok(Ok(fwd)) => fwd,
        Ok(Err(r)) => return Err(call.refuse_sent(&mut pending, call.sent_refusal(r))),
        Err(_) => return Err(call.refuse_sent(&mut pending, call.out_of_time())),
    };
    // The request's body has been sent: the room it was read into is free.
    drop(room);
    let (headers, left) = call.answer_fits(&planned, &fwd).map_err(|r| call.refuse_sent(&mut pending, r))?;
    asker.gw.count(&asker.who, call.cap, Some(supplier), None);
    Ok(call.answer(Answer { fwd, headers, left }, pending.take_row(), cancel, deadline, permit, kill))
}

/// Step 1. Who, and what they hold.
fn who_asks(gw: &Gateway, caller: Caller) -> Result<(Who, Holds), Refused> {
    match caller {
        Caller::Front(uid) => match gw.table.held_by(uid) {
            Some(held) => Ok((Who::Vm { uid, principal: held.principal, own: held.own }, held.grants)),
            None => {
                gw.metrics.unknown_callers.fetch_add(1, Ordering::Relaxed);
                Err(Box::new(refuse(refusal("not_granted", StatusCode::FORBIDDEN, "no sandbox is registered for this connection"))))
            }
        },
        Caller::Host(client) => {
            let holds = client.grants.iter().map(|(n, h)| (n.clone(), Arc::clone(h))).collect();
            Ok((Who::Host(client), holds))
        }
    }
}

/// Who is asking, how and since when: what each step before the call is planned judges by, and
/// what every refusal is counted and written with.
struct Asker {
    gw: Arc<Gateway>,
    who: Who,
    method: Method,
    started: Instant,
}

/// A grant the caller holds, and what its supplier defines under its name.
struct Granted<'a> {
    cap: &'a str,
    entry: &'a Capability,
    held: Arc<Held>,
    net: &'a Net,
    upstreams: &'a BTreeMap<String, Upstream>,
    supplier: Supplier,
}

impl Asker {
    /// A refusal of a request that has named no capability to count it under.
    fn refuse(&self, r: Refusal) -> Refused {
        Box::new(self.gw.refused(&self.who, OTHERS, None, &self.method, "", r, self.started, 0, false))
    }

    /// A refusal of a call of `cap`, before there is a plan for it.
    fn refuse_call(&self, cap: &str, supplier: Supplier, target: &str, r: Refusal) -> Refused {
        Box::new(self.gw.refused(&self.who, cap, Some(supplier), &self.method, target, r, self.started, 0, false))
    }

    /// Step 2. HTTP/1.1, and no claim to be the gateway.
    fn claims_nothing(&self, req: &Request<Incoming>) -> Result<(), Refused> {
        if req.version() != Version::HTTP_11 {
            return Err(self.refuse(refusal("bad_request", StatusCode::BAD_REQUEST, "HTTP/1.1 only")));
        }
        if req.headers().keys().any(backend::is_capability_header) {
            return Err(self.refuse(match self.who {
                Who::Vm { .. } => refusal("other", StatusCode::INTERNAL_SERVER_ERROR, "a Capability-* header reached the gateway from a guest's front"),
                Who::Host(_) => refusal("bad_request", StatusCode::BAD_REQUEST, "Capability-* headers are the gateway's to set"),
            }));
        }
        Ok(())
    }

    /// Step 3. The path, where it asks what the caller holds.
    async fn grants_page(&self, holds: &Holds) -> Result<Response<RespBody>, Refused> {
        if self.method != Method::GET {
            return Err(self.refuse(refusal("bad_request", StatusCode::METHOD_NOT_ALLOWED, "GET /_grants")));
        }
        Ok(self.gw.grants_page(&self.who, holds).await)
    }

    /// Step 3. The path, where it is a call's.
    fn call_path<'p>(&self, path: &'p str) -> Result<path::Call<'p>, Refused> {
        path::parse_call(path).map_err(|e| {
            self.refuse(match e {
                PathError::Bad => refusal("bad_request", StatusCode::BAD_REQUEST, "the path is not plain: no %, no \\, no empty, . or .. segment"),
                PathError::NotACall => refusal("bad_request", StatusCode::NOT_FOUND, "calls are /call/<capability>/…; GET /_grants lists what you hold"),
            })
        })
    }

    /// Step 4. The grant, then what its supplier defines. The caller's grant of the name says who
    /// supplied the capability (HS-206): the slot's own part for a name its `set` sent in
    /// `own_grants`, the menu for a key of its `grants`; a host caller's grants are the menu's.
    /// The capability is looked up with that supplier alone, never by its name in the other
    /// (proposal 0016, `R-88`), and that supplier is the one every count and row of the call
    /// carries (`R-103`, `R-104`). A name not granted is refused, counted against the part's
    /// capability where the part has the name (held and not granted, `R-90`), else the menu's.
    /// What the set holds is behind wrappers that print nothing of it (a client's
    /// definition, `H-60`): the menu's types are taken here, by the deref, at the
    /// point of use, and are stored and formatted nowhere.
    fn granted<'a>(&'a self, holds: &Holds, cap: &'a str) -> Result<Granted<'a>, Refused> {
        let not_held = || not_granted(cap, matches!(self.who, Who::Host(_)));
        let own_set = match &self.who {
            Who::Vm { own, .. } => own.as_deref(),
            Who::Host(_) => None,
        };
        match holds.iter().find(|(n, _)| n == cap).map(|(_, h)| Arc::clone(h)) {
            Some(held) if held.supplier == Supplier::Client => {
                // The `set` that made the grant found the name in this part; a part without it
                // grants nothing of the menu's in its place.
                let Some((entry, set)) = own_set.and_then(|set| set.lookup(cap).map(|(entry, _)| (entry, set))) else {
                    return Err(self.refuse_call(cap, Supplier::Client, "", not_held()));
                };
                Ok(Granted { cap, entry, held, net: &set.net, upstreams: &set.upstreams, supplier: Supplier::Client })
            }
            Some(held) => {
                let Some(entry) = self.gw.menu.get(cap) else { return Err(self.refuse(not_held())) };
                Ok(Granted { cap, entry, held, net: &self.gw.net, upstreams: &self.gw.upstreams, supplier: Supplier::Host })
            }
            None if own_set.is_some_and(|set| set.lookup(cap).is_some()) => Err(self.refuse_call(cap, Supplier::Client, "", not_held())),
            None if self.gw.menu.contains_key(cap) => Err(self.refuse_call(cap, Supplier::Host, "", not_held())),
            None => Err(self.refuse(not_held())),
        }
    }

    /// Step 5. What this kind of capability takes, and what would be sent.
    fn planned(&self, granted: &Granted<'_>, asked: &Asked<'_>) -> Result<Plan, Refused> {
        let Granted { cap, entry, held, net, upstreams, supplier } = granted;
        let mut planned = plan::plan(net, upstreams, entry, &held.grant, asked, &self.stamps(cap, held)).map_err(|r| {
            // A query the capability does not take: one line for the operator's
            // log, naming the client, the capability and the setting, and never
            // the key — the guest chose the key, so it is the caller's to know.
            // Only a kind that has the setting (a git capability's query has
            // none to mend); a client's capability has its definition from the
            // client, and the line says so.
            if plan::is_query_refusal(&r)
                && matches!(entry, Capability::Backend { .. } | Capability::HttpApi { .. } | Capability::HttpRoute { .. })
            {
                self.gw.query_refusals.one(&self.who, *supplier, cap);
            }
            self.refuse_call(cap, *supplier, asked.rest, r)
        })?;
        if *supplier == Supplier::Client {
            if let Dest::Unix { socket, timeout } = &planned.dest {
                planned.dest = self.own_socket(cap, socket, *timeout).ok_or_else(|| self.refuse_call(cap, *supplier, asked.rest, backend::UPSTREAM_ERROR))?;
            }
        }
        Ok(planned)
    }

    /// The gateway's own headers for a tool: who is calling.
    fn stamps(&self, cap: &str, held: &Held) -> Vec<(&'static str, String)> {
        let mut stamps = vec![
            ("capability-client", self.who.client().to_string()),
            ("capability-caller", self.who.kind().to_string()),
            ("capability-name", cap.to_string()),
        ];
        if let Who::Vm { principal, .. } = &self.who {
            stamps.push(("capability-sandbox", principal.sandbox.clone()));
            stamps.push(("capability-session", principal.session.clone()));
        }
        if let Some(scope) = &held.grant.scope_header {
            stamps.push(("capability-scope", scope.clone()));
        }
        stamps
    }

    /// A client's own tool: its socket in that client's directory, and nowhere else.
    fn own_socket(&self, cap: &str, socket: &Path, timeout: Duration) -> Option<Dest> {
        let Who::Vm { principal, own: Some(set), .. } = &self.who else { return None };
        let (directory, gateway_uid) = set.socket_dir.as_ref()?;
        Some(Dest::OwnUnix {
            directory: directory.clone(),
            gateway_uid: *gateway_uid,
            socket: socket.to_path_buf(),
            timeout,
            capability: cap.to_string(),
            client: principal.client.clone(),
            sandbox: principal.sandbox.clone(),
        })
    }
}

/// A refusal for one of the grant's limits, naming the limit and whose it is.
fn with_limit(mut r: Refusal, n: u64, unit: &str, source: LimitSource) -> Refusal {
    r.message = format!("{} ({n} {unit}: {})", r.message, source.words()).into();
    r
}

/// A call that has a plan. Its counts and rows name the plan's target: a path, or a repository.
struct Call<'a> {
    asker: &'a Asker,
    cap: &'a str,
    supplier: Supplier,
    held: Arc<Held>,
    target: String,
    /// The bytes of its body so far: all of one read whole, once it is; what has gone on of one
    /// passed on as it arrives.
    sent: Arc<AtomicU64>,
}

impl Call<'_> {
    fn refused(&self, r: Refusal, counted: bool) -> Refused {
        let Asker { gw, who, method, started } = self.asker;
        Box::new(gw.refused(who, self.cap, Some(self.supplier), method, &self.target, r, *started, self.sent.load(Ordering::Relaxed), counted))
    }

    /// A refusal of a call that has taken no unit of its day.
    fn refuse(&self, r: Refusal) -> Refused {
        self.refused(r, false)
    }

    /// A refusal of a call that has taken a unit of its day: its row is kept
    /// whatever its caller's other refusals this minute. It does the counting
    /// `pending` would have done.
    fn refuse_sent(&self, pending: &mut Pending, r: Refusal) -> Refused {
        pending.disarm();
        self.refused(r, true)
    }

    fn body_too_large(&self) -> Refusal {
        with_limit(backend::TOO_LARGE, self.held.grant.limits.body_max_bytes, "bytes", self.held.grant.sources.body)
    }

    /// Step 5. The size its body says it has.
    fn said_size_fits(&self, body: &Incoming) -> Result<(), Refused> {
        if body.size_hint().lower() > self.held.grant.limits.body_max_bytes {
            return Err(self.refuse(self.body_too_large()));
        }
        Ok(())
    }

    /// Step 6. The limits: in flight and this minute. (Today's is taken last of
    /// all, [`Call::day_taken`]: the day counts calls that were sent on, so a caller's
    /// refused requests cannot spend what its client's other sandboxes share.)
    /// The windows are kept by caller and capability across a stop and a resume. A client's
    /// capability is another than the menu's of its name (`R-88`), so it has windows of its
    /// own: when a name changes supplier at a resume, one's calls never count against the other's.
    /// (`:` is in no name.)
    fn admitted(&self) -> Result<Permit, Refused> {
        let Asker { gw, who, started, .. } = self.asker;
        let (limits, sources) = (self.held.grant.limits, self.held.grant.sources);
        let window = match self.supplier {
            Supplier::Client => format!("client:{}", self.cap),
            Supplier::Host => self.cap.to_string(),
        };
        gw.quotas.admit(&who.quota_key(), &window, limits.concurrent, limits.per_minute, *started).map_err(|denied| {
            self.refuse(match denied {
                Denied::Concurrency => with_limit(refusal("concurrency", StatusCode::TOO_MANY_REQUESTS, "too many of this capability's calls are in flight"), u64::from(limits.concurrent), "at once", sources.concurrent),
                Denied::RateLimit => with_limit(refusal("rate_limit", StatusCode::TOO_MANY_REQUESTS, "this capability's calls per minute are used up"), limits.per_minute.unwrap_or_default(), "a minute", sources.per_minute),
            })
        })
    }

    /// Step 7. The body.
    ///
    /// A body that says its length, on its way to a tool, is passed on as it
    /// arrives: it was judged against the limit above, and can be no longer
    /// than it said. Every other body is read whole first: one that does not
    /// say its length (chunked), so that a body over the limit is refused
    /// before a tool has seen a byte of it; and every body that leaves with a
    /// credential of the gateway's (`whole`), so that a push is judged before its
    /// upstream is connected to, and a call can be made again with a fresh token.
    ///
    /// The room such a body takes is put in `room`, the caller's to hold: it is taken before a
    /// byte is read, and outlives this step.
    async fn body(&self, incoming: Incoming, whole: bool, deadline: tokio::time::Instant, cancel: &mut watch::Receiver<bool>, room: &mut Option<BodyRoom>) -> Result<Payload, Refused> {
        let limit = self.held.grant.limits.body_max_bytes;
        let said = incoming.size_hint().exact();
        match said {
            Some(n) if !whole => {
                let exceeded = Arc::new(AtomicBool::new(false));
                return Ok(Payload::Stream { body: backend::limited(incoming, limit, Arc::clone(&self.sent), Arc::clone(&exceeded)), length: n, exceeded });
            }
            Some(0) => return Ok(Payload::Whole(Bytes::new())),
            _ => {}
        }
        // The room it takes: what it says it is, or all it may be.
        let taken = BodyRoom::take(&self.asker.gw, self.asker.who.quota_key(), kib(said.unwrap_or(limit).min(limit))).map_err(|none| {
            self.refuse(refusal("concurrency", StatusCode::TOO_MANY_REQUESTS, match none {
                NoRoom::Caller => "this caller is holding too many request bodies; try again",
                NoRoom::Gateway => "the gateway is holding too many request bodies; try again",
            }))
        })?;
        let room = room.insert(taken);
        let body = self.read_whole(incoming, deadline, cancel).await?;
        // What it turned out to be is what it holds from here on: a small body
        // that did not say its length gives the rest of its room back.
        room.give_back(room.kib.saturating_sub(kib(body.len() as u64)));
        self.sent.store(body.len() as u64, Ordering::Relaxed);
        Ok(Payload::Whole(body))
    }

    /// Reads a body to its end, within the grant's size and time and while the grant lasts.
    async fn read_whole(&self, mut incoming: Incoming, deadline: tokio::time::Instant, cancel: &mut watch::Receiver<bool>) -> Result<Bytes, Refused> {
        let (limits, sources) = (self.held.grant.limits, self.held.grant.sources);
        // Held as it arrives, and joined once at its exact size: a buffer
        // grown by doubling would hold up to twice what it is charged.
        let mut chunks: Vec<Bytes> = Vec::new();
        let mut got: u64 = 0;
        loop {
            let frame = tokio::select! {
                biased;
                _ = cancelled(cancel) => return Err(self.refuse(backend::REVOKED)),
                f = tokio::time::timeout_at(deadline, incoming.frame()) => f,
            };
            match frame {
                Err(_) => return Err(self.refuse(with_limit(refusal("bad_request", StatusCode::REQUEST_TIMEOUT, "the request body did not arrive in time"), limits.max_secs, "seconds", sources.time))),
                Ok(None) => break,
                Ok(Some(Err(_))) => return Err(self.refuse(refusal("bad_request", StatusCode::BAD_REQUEST, "the request body did not arrive whole"))),
                Ok(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else { continue };
                    got += data.len() as u64;
                    if got > limits.body_max_bytes {
                        return Err(self.refuse(self.body_too_large()));
                    }
                    chunks.push(data);
                }
            }
        }
        Ok(match chunks.len() {
            0 => Bytes::new(),
            1 => chunks.pop().unwrap_or_default(),
            _ => {
                let mut joined = bytes::BytesMut::with_capacity(got as usize);
                for c in chunks.drain(..) {
                    joined.extend_from_slice(&c);
                }
                joined.freeze()
            }
        })
    }

    /// Step 7. A push: every ref it names, judged before its upstream hears of it.
    fn push_allowed(&self, planned: &Plan, payload: &Payload) -> Result<(), Refused> {
        let Some(policy) = &planned.push else { return Ok(()) };
        // A push is read whole, always (`Plan::whole`). One that was not could
        // not be judged, and what is not judged is not sent.
        let Payload::Whole(body) = payload else {
            return Err(self.refuse(refusal("other", StatusCode::INTERNAL_SERVER_ERROR, "a push was not read whole")));
        };
        gitpkt::parse_push(body).and_then(|commands| gitpkt::judge_push(&commands, policy)).map_err(|e| {
            let (mut r, message) = match e {
                PushError::Malformed(reason) => (refusal("bad_request", StatusCode::BAD_REQUEST, ""), gitpkt::malformed_advice(reason).into()),
                PushError::Refused(why) => (refusal("scope", StatusCode::FORBIDDEN, ""), gitpkt::advice(why, policy, matches!(self.asker.who, Who::Host(_))).into()),
            };
            r.message = message;
            self.refuse(r)
        })
    }

    /// Step 7. A route's body, against what the menu says one may say: as a push is,
    /// before its upstream hears of it, and sent on as it came or not at all.
    fn body_allowed(&self, planned: &Plan, payload: &Payload) -> Result<(), Refused> {
        if !planned.body.any() {
            return Ok(());
        }
        let Payload::Whole(body) = payload else {
            return Err(self.refuse(refusal("other", StatusCode::INTERNAL_SERVER_ERROR, "a body under rules was not read whole")));
        };
        planned.body.judge(body).map_err(|r| self.refuse(r))
    }

    /// Step 8. Today's count, taken once everything the gateway can judge without
    /// asking anyone has passed, but for one thing: whose pull request a call
    /// names is judged after it ([`pull_admitted`]), also where the head branch is
    /// remembered and nobody is asked. A refusal for a pull request that is
    /// not the caller's spends a unit whichever kind it was, so the day's count
    /// cannot tell one the gateway remembers (the repository's own, from
    /// another branch) from one it does not (a fork's, a plain issue, nothing).
    ///
    /// A capability of the sandbox's own takes no unit of a day (proposal 0013, `NG-71`): the
    /// store is not asked, and nothing of it is written there.
    async fn day_taken(&self) -> Result<(), Refused> {
        let Asker { gw, who, .. } = self.asker;
        let per_day = self.held.grant.limits.per_day.unwrap_or(u64::MAX);
        if self.supplier != Supplier::Client && !gw.store.take(&who.account(), self.cap, per_day).await {
            return Err(self.refuse(refusal("quota", StatusCode::TOO_MANY_REQUESTS, "this capability's calls for today are used up (the count starts again at 00:00 UTC) or could not be counted just now")));
        }
        Ok(())
    }

    /// The guard of a call the gateway has set out to send.
    fn pending(&self) -> Pending {
        let Asker { gw, who, method, started } = self.asker;
        Pending {
            gw: Arc::clone(gw),
            who: who.clone(),
            cap: self.cap.to_string(),
            supplier: self.supplier,
            row: Some(AuditRow {
                ts_ms: store::now_ms(),
                caller: who.kind(),
                client: who.client().to_string(),
                sandbox: who.sandbox().to_string(),
                session: who.session().to_string(),
                capability: self.cap.to_string(),
                supplier: Some(self.supplier),
                method: audit_method(method),
                target: self.target.clone(),
                outcome: "granted".into(),
                end: "error",
                status: 0,
                duration_ms: 0,
                req_bytes: 0,
                resp_bytes: 0,
            }),
            started: *started,
            sent: Arc::clone(&self.sent),
        }
    }

    /// Steps 9 and 10. Whose pull request, where the capability asks; then what is behind the
    /// capability, with the credential, which `plan` attaches and nothing before it holds.
    async fn asked_and_sent(&self, net: &Net, planned: &Plan, payload: Payload, cancel: &mut watch::Receiver<bool>) -> Result<Forwarded, Refusal> {
        let Asker { gw, method, .. } = self.asker;
        if let Some(pull) = &planned.pull {
            pull_admitted(gw, net, planned, pull, method, cancel).await?;
        }
        plan::send(net, planned, method, payload, cancel).await
    }

    /// What a refusal of the exchange's says to the caller: a body cut at the limit names it.
    fn sent_refusal(&self, r: Refusal) -> Refusal {
        if r == backend::TOO_LARGE { self.body_too_large() } else { r }
    }

    fn out_of_time(&self) -> Refusal {
        with_limit(refusal("upstream_timeout", StatusCode::GATEWAY_TIMEOUT, "no answer within the exchange's time"), self.held.grant.limits.max_secs, "seconds", self.held.grant.sources.time)
    }

    /// The headers that go back to the caller, and how many bytes of a body may follow them.
    ///
    /// The answer's size is its head's and its body's together: the headers
    /// that go back to the caller are counted first, and the body has what is
    /// left. A head over the limit by itself is no answer at all.
    fn answer_fits(&self, planned: &Plan, fwd: &Forwarded) -> Result<(HeaderMap, u64), Refusal> {
        let limits = self.held.grant.limits;
        let status = fwd.response.status();
        // A HEAD, a 204 and a 304 carry no body, whatever their length says.
        let bodiless = self.asker.method == Method::HEAD || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED;
        let declared = fwd.response.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok());
        // The gateway's own credential to an `http` upstream may go out under any header
        // name (`header_file`): an upstream that echoes its request must not hand it back.
        let credential = match &planned.dest {
            Dest::Http(up) => up.credential().map(|c| c.name.clone()),
            _ => None,
        };
        let headers = backend::response_headers(fwd.response.headers(), credential.as_ref());
        match limits.response_max_bytes.checked_sub(backend::head_bytes(&headers)) {
            Some(left) if bodiless || declared.is_none_or(|n| n <= left) => Ok((headers, left)),
            _ => Err(with_limit(backend::ANSWER_TOO_LARGE, limits.response_max_bytes, "bytes", self.held.grant.sources.response)),
        }
    }

    /// The answer, on its way to the caller with everything that is still held for the call.
    fn answer(&self, answer: Answer, mut row: AuditRow, mut cancel: watch::Receiver<bool>, deadline: tokio::time::Instant, permit: Permit, kill: Arc<watch::Sender<bool>>) -> Response<RespBody> {
        let (limits, sources) = (self.held.grant.limits, self.held.grant.sources);
        let (parts, body) = answer.fwd.response.into_parts();
        row.end = "ok";
        row.status = parts.status.as_u16();
        let reason: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
        let watchdog = self.watchdog(deadline, Arc::clone(&reason), kill);
        let tracked = Tracked {
            inner: body,
            cancel: Box::pin(async move { cancelled(&mut cancel).await }),
            deadline: Box::pin(tokio::time::sleep_until(deadline)),
            left: answer.left,
            sent: 0,
            end: None,
            done: Some(Done { gw: Arc::clone(&self.asker.gw), row, started: self.asker.started, req_bytes: Arc::clone(&self.sent) }),
            reason,
            limit_details: (limits.response_max_bytes, sources.response, limits.max_secs, sources.time),
            _watchdog: watchdog,
            _conn: answer.fwd.conn,
            _permit: permit,
        };
        let mut resp = Response::new(tracked.boxed());
        *resp.status_mut() = parts.status;
        *resp.headers_mut() = answer.headers;
        resp
    }

    /// The answer is cut when the grant goes and at the exchange's end even if
    /// its caller has stopped reading (and so stopped polling the body): the
    /// watchdog ends the connection itself.
    fn watchdog(&self, deadline: tokio::time::Instant, reason: Arc<Mutex<Option<&'static str>>>, kill: Arc<watch::Sender<bool>>) -> WatchDog {
        let mut cancel = self.held.cancel.subscribe();
        WatchDog(tokio::spawn(async move {
            let why = tokio::select! {
                biased;
                _ = cancelled(&mut cancel) => "revoked",
                _ = tokio::time::sleep_until(deadline) => "timeout",
            };
            *reason.lock().unwrap() = Some(why);
            let _ = kill.send(true);
        }))
    }
}

/// An upstream's answer that fits: its head read, the headers that go back, and what is left for its body.
struct Answer {
    fwd: Forwarded,
    headers: HeaderMap,
    left: u64,
}

/// Why a body that is read whole has no room to be read into.
enum NoRoom {
    /// This caller holds its share already.
    Caller,
    /// All callers together hold the whole of it.
    Gateway,
}

/// Room for one request body read whole: a part of the gateway's
/// [`super::BUFFER_BUDGET`], counted against its caller's [`BUFFER_PER_CALLER`] for
/// as long as it is held. Its drop frees both.
struct BodyRoom {
    gw: Arc<Gateway>,
    key: String,
    kib: u32,
    permit: tokio::sync::OwnedSemaphorePermit,
}

/// The room `bytes` take, in KiB: one at the least.
fn kib(bytes: u64) -> u32 {
    u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX).max(1)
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
