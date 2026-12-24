//! The proxy itself: the accept loop, the cap, and one connection's steps
//! in order (docs/runner.md, *One connection*): the greeting and the
//! request (`socks`); the name (`name`); the policy before any lookup; the
//! lookup of `name.` under 5 s and at most 8 at once, every answer judged
//! (`address`); a connection to the judged addresses themselves; the
//! policy's generation checked again; the grant with a zero bound address;
//! then the tunnel (`tunnel`). The steps up to the grant together have
//! 10 s.
//!
//! At most [`CAP`] connections are held at once, handshakes counted; past it
//! a connection is closed before its greeting is read (`cap`).
//!
//! The policy is swapped by generation: a connection remembers the
//! generation it passed, and is judged again under a newer one before its
//! reply; a tunnel is registered under the current generation, so a swap
//! finds every tunnel it must close. Both happen
//! under one lock, so no tunnel slips between the two.
//!
//! What is logged: words and counts (`Refusal`, `tunnel::End`), never a
//! name, an address or a byte (G-9).
//!
//! What is counted per name, for the `counters` answer alone (never the
//! log): each hostname a request got as far as (a valid one: a `bad_name`
//! has none), its grants and its refusals by word, at most [`NAMES_MAX`]
//! names; past that, under [`OTHERS`]. The runner carries the last of them
//! into its guest's `last_end.usage.names`, and the broker into its private
//! audit (ADR-0009).

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(not(target_os = "macos"))]
use std::net::ToSocketAddrs;
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{timeout_at, Instant};

use hostside_addr::{self as address, AddressReason, Prefix};
use crate::record::{Attempt, Page, Store, Tally};
use crate::refusal::{Refusal, REFUSAL_WORDS};
use crate::socks::Step;
use crate::tls::TlsNameCheck;
use crate::tunnel;

/// The system's resolver, on a thread that may block.
#[cfg(not(target_os = "macos"))]
fn system_lookup(dotted: &str, _deadline: Instant) -> io::Result<Vec<IpAddr>> {
    (dotted, 0u16).to_socket_addrs().map(|addrs| addrs.map(|a| a.ip()).collect())
}

#[cfg(target_os = "macos")]
fn system_lookup(dotted: &str, deadline: Instant) -> io::Result<Vec<IpAddr>> {
    crate::dnssd::lookup(dotted, deadline.into_std())
}

/// The grant: `VER=5 REP=0 RSV=0 ATYP=1 BND.ADDR=0.0.0.0 BND.PORT=0`. The
/// host's address is never the guest's.
const GRANT: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

/// The most connections held at once, handshakes counted.
pub const CAP: usize = 64;
/// The most lookups at once.
pub const LOOKUPS_AT_ONCE: usize = 8;
/// Steps 1 to 6 together.
pub const HANDSHAKE_LIMIT: Duration = Duration::from_secs(10);
/// One lookup.
pub const LOOKUP_LIMIT: Duration = Duration::from_secs(5);
/// The tunnel's first TLS record, whole, under `enforce`.
pub const TLS_FIRST_LIMIT: Duration = Duration::from_secs(10);
/// One connection attempt.
pub const CONNECT_LIMIT: Duration = Duration::from_secs(10);
/// The most hostnames counted each on their own; past it, under [`OTHERS`].
/// A name that is granted has a place before one that was only refused:
/// see `Counts::of_name`.
pub const NAMES_MAX: usize = 256;
/// The one entry the names past [`NAMES_MAX`] are counted under: not a
/// hostname, so it never meets one.
pub const OTHERS: &str = "(others)";

/// What a guest may reach: names, and the ports for them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Exact names, lower-case, each with at least one dot; or a wildcard
    /// `*.suffix`, which matches any name under the suffix with at least
    /// one more label before it (never the suffix itself), the suffix as a
    /// name is. An entry is kept as written; `check` is its judge.
    pub names: Vec<String>,
    /// `[443]` in this slice.
    pub ports: Vec<u16>,
    /// `allow-all`: any name passes; the address rule still judges every answer.
    pub any_name: bool,
}

/// The address rule's inputs beyond its fixed ranges.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// The host's own prefixes: the config's, plus every interface's address
    /// and on-link prefix.
    pub own: Vec<Prefix>,
    /// What is done with each tunnel's first TLS record (the runner's
    /// `tls_name_check`); never applied under an `any_name` policy.
    pub tls_name_check: TlsNameCheck,
}

/// Counts since `bind`, and the binary's `{"counters":…}` on the wire.
///
/// `tunnels_open` counts the connections served: those that got a place under
/// the cap. A connection refused at the cap is not in it; it is counted under
/// `refused.cap` alone. So `tunnels_open` is `granted`, every refusal but the
/// cap's, and the connections the guest closed before their reply. `granted`
/// counts the grants. `egress_bytes` and `ingress_bytes` count data frames'
/// payloads, guest to outside and outside to guest.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Counters {
    pub tunnels_open: u64,
    pub granted: u64,
    /// By closed word (docs/runner.md, *Refusal words*); only those seen.
    pub refused: BTreeMap<&'static str, u64>,
    /// By closed word, the name check's four under `log`: what `enforce`
    /// would have refused. Only those seen, and left out of the answer
    /// when there are none.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub warned: BTreeMap<&'static str, u64>,
    /// Guest → outside.
    pub egress_bytes: u64,
    /// Outside → guest.
    pub ingress_bytes: u64,
    /// By the normalised hostname a request asked for: its grants and its
    /// refusals. At most [`NAMES_MAX`] names, and [`OTHERS`] past them; a
    /// name with a grant is among the names while any name there has none.
    /// The control channel's alone: never logged.
    pub names: BTreeMap<String, NameCounters>,
}

/// One hostname's counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct NameCounters {
    pub granted: u64,
    /// By closed word; only those seen.
    pub refused: BTreeMap<&'static str, u64>,
    /// By closed word, under `log`; only those seen, and left out of the
    /// answer when there are none.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub warned: BTreeMap<&'static str, u64>,
}

/// One hostname's counts, as they are kept.
#[derive(Clone, Default)]
struct NameCount {
    granted: u64,
    refused: [u64; REFUSAL_WORDS.len()],
    warned: [u64; REFUSAL_WORDS.len()],
}

/// The counts, as they are kept.
#[derive(Default)]
pub(crate) struct Counts {
    tunnels_open: AtomicU64,
    granted: AtomicU64,
    refused: [AtomicU64; REFUSAL_WORDS.len()],
    warned: [AtomicU64; REFUSAL_WORDS.len()],
    pub(crate) egress: AtomicU64,
    pub(crate) ingress: AtomicU64,
    /// By name, bounded ([`NAMES_MAX`] and [`OTHERS`]).
    names: Mutex<BTreeMap<String, NameCount>>,
}

impl Counts {
    fn snapshot(&self) -> Counters {
        let refused = REFUSAL_WORDS
            .iter()
            .enumerate()
            .map(|(i, word)| {
                let n = self.refused[i].load(Ordering::Relaxed);
                (*word, n)
            })
            .filter(|(_, n)| *n > 0)
            .collect();
        let warned = REFUSAL_WORDS
            .iter()
            .enumerate()
            .map(|(i, word)| (*word, self.warned[i].load(Ordering::Relaxed)))
            .filter(|(_, n)| *n > 0)
            .collect();
        let names = self
            .names()
            .iter()
            .map(|(name, c)| {
                let refused = REFUSAL_WORDS
                    .iter()
                    .zip(c.refused)
                    .filter(|(_, n)| *n > 0)
                    .map(|(word, n)| (*word, n))
                    .collect();
                let warned = REFUSAL_WORDS
                    .iter()
                    .zip(c.warned)
                    .filter(|(_, n)| *n > 0)
                    .map(|(word, n)| (*word, n))
                    .collect();
                (name.clone(), NameCounters { granted: c.granted, refused, warned })
            })
            .collect();
        Counters {
            tunnels_open: self.tunnels_open.load(Ordering::Relaxed),
            granted: self.granted.load(Ordering::Relaxed),
            refused,
            warned,
            egress_bytes: self.egress.load(Ordering::Relaxed),
            ingress_bytes: self.ingress.load(Ordering::Relaxed),
            names,
        }
    }

    fn names(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, NameCount>> {
        // A poisoned lock still guards whole counts: each is one addition.
        self.names.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The counts of `name`: its own while fewer than [`NAMES_MAX`] names
    /// are counted, else [`OTHERS`]'s.
    ///
    /// A guest chooses what it asks for, and a refusal costs it nothing, so
    /// the places must not go to whoever asks first: with every place taken,
    /// a name that is being granted (`granting`) takes the place of one that
    /// was only ever refused, whose counts move to [`OTHERS`]. So where a
    /// guest was let through is kept by name while there is a name to give
    /// way, whatever it was refused before. Only with [`NAMES_MAX`] granted
    /// names counted is a grant [`OTHERS`]'s.
    fn of_name(&self, name: &str, granting: bool, count: impl FnOnce(&mut NameCount)) {
        let mut names = self.names();
        let mut mine = names.contains_key(name) || names.len() - usize::from(names.contains_key(OTHERS)) < NAMES_MAX;
        if !mine && granting {
            let only_refused = names.iter().find(|(key, c)| key.as_str() != OTHERS && c.granted == 0).map(|(key, _)| key.clone());
            if let Some(gone) = only_refused.and_then(|key| names.remove(&key)) {
                let others = names.entry(OTHERS.to_string()).or_default();
                for (sum, n) in others.refused.iter_mut().zip(gone.refused) {
                    *sum += n;
                }
                for (sum, n) in others.warned.iter_mut().zip(gone.warned) {
                    *sum += n;
                }
                mine = true;
            }
        }
        let key = if mine { name } else { OTHERS };
        if let Some(c) = names.get_mut(key) {
            return count(c);
        }
        count(names.entry(key.to_string()).or_default());
    }

    /// A grant, of a name (counted once its reply is written).
    fn grant(&self, name: &str) {
        self.granted.fetch_add(1, Ordering::Relaxed);
        self.of_name(name, true, |c| c.granted += 1);
    }

    /// A refusal, and of the name the request asked for when it got as far
    /// as a valid one. The log has the word alone (G-9).
    fn refuse(&self, refusal: Refusal, name: Option<&str>) {
        self.refused[refusal.index()].fetch_add(1, Ordering::Relaxed);
        if let Some(name) = name {
            self.of_name(name, false, |c| c.refused[refusal.index()] += 1);
        }
        tracing::info!(word = refusal.word(), "refused");
    }

    /// A refusal that `log` did not make: the word the name check would
    /// have refused the tunnel of `name` by. The log has the word alone (G-9).
    pub(crate) fn warn(&self, word: Refusal, name: &str) {
        self.warned[word.index()].fetch_add(1, Ordering::Relaxed);
        self.of_name(name, false, |c| c.warned[word.index()] += 1);
        tracing::info!(word = word.word(), "warned");
    }
}

/// The policy in force, and the generation it is.
struct Current {
    policy: Policy,
    generation: u64,
}

/// A live tunnel, for a swap of the policy to find and close.
pub(crate) struct Live {
    id: u64,
    /// The name it was granted for; never logged.
    name: String,
    port: u16,
    /// Whether the policy at registration allowed any name.
    any_name: bool,
    /// Its bytes so far, each way, for its connection record (HS-111) while it runs: `None`
    /// while the recording is off (no tally is made, no byte counted into any).
    pub(crate) tally: Option<Arc<Tally>>,
    pub(crate) stop: Notify,
}

struct PolicyState {
    current: Arc<Current>,
    next_id: u64,
    tunnels: HashMap<u64, Arc<Live>>,
}

/// A lookup's failure: the two the handshake tells apart.
enum Failed {
    Timeout,
    Error,
}

/// Why a connection that reached step 6 is not granted.
enum NotGranted {
    PolicyChanged,
    Stopped,
}

/// Everything a connection shares with the proxy.
pub(crate) struct Shared {
    pub(crate) counts: Arc<Counts>,
    rules: Rules,
    policy: Mutex<PolicyState>,
    cap: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
    /// Set by `shutdown`: the handshakes and the accept loop see it through
    /// the watch channel, the tunnels through their `stop` and this flag.
    pub(crate) stopping: AtomicBool,
    stop_tx: watch::Sender<bool>,
    stop_rx: watch::Receiver<bool>,
    /// The session's connection records (HS-111), made when the runner turns the recording
    /// on: absent while it is off, so nothing is kept or allocated.
    pub(crate) records: OnceLock<Arc<Store>>,
    limits: Limits,
    #[cfg(test)]
    hooks: Option<Hooks>,
}

/// The limits of one connection's steps, as the spec has them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub handshake: Duration,
    pub lookup: Duration,
    pub connect: Duration,
    pub tls_first: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { handshake: HANDSHAKE_LIMIT, lookup: LOOKUP_LIMIT, connect: CONNECT_LIMIT, tls_first: TLS_FIRST_LIMIT }
    }
}

/// A test's own resolver and judge, and limits: the crate's tests alone
/// have them (`Proxy::bind_for_test`), so a local server can be reached
/// past the address rule, which no other build turns off.
/// A test's resolver: the lookup of the dotted name.
#[cfg(test)]
pub(crate) type Resolve = Arc<dyn Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync>;

/// A test's judge: the answers, given the `own` prefixes.
#[cfg(test)]
pub(crate) type Judge = Arc<dyn Fn(&[IpAddr], &[Prefix]) -> Result<Vec<IpAddr>, AddressReason> + Send + Sync>;

#[cfg(test)]
pub(crate) struct Hooks {
    pub resolve: Resolve,
    pub judge: Judge,
    pub limits: Limits,
}

impl Shared {
    fn new(policy: Policy, rules: Rules, limits: Limits) -> Arc<Shared> {
        let (stop_tx, stop_rx) = watch::channel(false);
        Arc::new(Shared {
            counts: Arc::new(Counts::default()),
            rules,
            policy: Mutex::new(PolicyState {
                current: Arc::new(Current { policy: policy.normalised(), generation: 0 }),
                next_id: 0,
                tunnels: HashMap::new(),
            }),
            cap: Arc::new(Semaphore::new(CAP)),
            lookups: Arc::new(Semaphore::new(LOOKUPS_AT_ONCE)),
            stopping: AtomicBool::new(false),
            stop_tx,
            stop_rx,
            records: OnceLock::new(),
            limits,
            #[cfg(test)]
            hooks: None,
        })
    }

    #[cfg(test)]
    fn set_hooks(&mut self, hooks: Hooks) {
        self.hooks = Some(hooks);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PolicyState> {
        // A poisoned lock still guards whole data: every field is set
        // before the lock is released.
        self.policy.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The policy in force and its generation.
    fn current(&self) -> Arc<Current> {
        Arc::clone(&self.lock().current)
    }

    /// Step 4: the lookup of `name.`, through the system's resolver on a
    /// thread of tokio's blocking pool, within the lookup's limit and at
    /// most [`LOOKUPS_AT_ONCE`] at once. A permit is held until the system's
    /// call returns, even when the handshake gave up on it, so a resolver
    /// that hangs leaves at most that many threads behind.
    async fn lookup(&self, name: &str) -> Result<Vec<IpAddr>, Failed> {
        let deadline = Instant::now() + self.limits.lookup;
        let permit = match timeout_at(deadline, Arc::clone(&self.lookups).acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            _ => return Err(Failed::Timeout),
        };
        let dotted = format!("{name}.");
        #[cfg(test)]
        let resolve = self.hooks.as_ref().map(|hooks| Arc::clone(&hooks.resolve));
        let answers = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            if let Some(resolve) = resolve {
                return resolve(&dotted);
            }
            system_lookup(&dotted, deadline)
        });
        match timeout_at(deadline, answers).await {
            Ok(Ok(Ok(mut answers))) => {
                // One address per socket type comes back on some systems.
                let mut seen: Vec<IpAddr> = Vec::with_capacity(answers.len());
                answers.retain(|ip: &IpAddr| {
                    let new = !seen.contains(ip);
                    seen.push(*ip);
                    new
                });
                Ok(answers)
            }
            Ok(Ok(Err(_))) | Ok(Err(_)) => Err(Failed::Error),
            Err(_) => Err(Failed::Timeout),
        }
    }

    /// Every answer judged by the address rule.
    fn judge(&self, answers: &[IpAddr]) -> Result<Vec<IpAddr>, AddressReason> {
        #[cfg(test)]
        if let Some(hooks) = &self.hooks {
            return (hooks.judge)(answers, &self.rules.own);
        }
        address::judge_lookup(answers, &self.rules.own)
    }

    /// Whether a connection that passed `passed` still does under the policy
    /// in force: the name and the port, if the generation moved.
    fn check(&self, passed: &Current, name: &str, port: u16) -> Result<(), Hs> {
        let current = self.current();
        if current.generation != passed.generation && current.policy.passes(name, port).is_err() {
            return Err(Hs::Refused(Refusal::PolicyChanged));
        }
        Ok(())
    }

    /// Step 6 and the tunnel's registration, under the policy's lock: a
    /// connection that passed an older generation is judged again, and one
    /// that passes is registered before the lock goes, so a swap that
    /// follows finds it.
    fn register(&self, passed: &Current, name: String, port: u16, tally: Option<Arc<Tally>>) -> Result<Arc<Live>, NotGranted> {
        let mut state = self.lock();
        if self.stopping.load(Ordering::SeqCst) {
            return Err(NotGranted::Stopped);
        }
        if state.current.generation != passed.generation && state.current.policy.passes(&name, port).is_err() {
            return Err(NotGranted::PolicyChanged);
        }
        state.next_id += 1;
        let live = Arc::new(Live { id: state.next_id, name, port, any_name: state.current.policy.any_name, tally, stop: Notify::new() });
        state.tunnels.insert(live.id, Arc::clone(&live));
        Ok(live)
    }
}

pub struct Proxy {
    shared: Arc<Shared>,
    /// The accept loop, which owns every connection's task and ends when
    /// they have.
    accept: Option<JoinHandle<()>>,
    /// The socket file `bind` made, removed at `shutdown`.
    path: Option<PathBuf>,
}

impl Proxy {
    /// Listens on `path` (made by this call, mode 0600, owned by `owner`
    /// when given) until `shutdown`. A path that exists is an error, not
    /// removed: another proxy's socket is not this one's to take. The directory must be the
    /// caller's alone to write: the owner (and on macOS the mode) is set by the name.
    pub async fn bind(path: &Path, owner: Option<(u32, u32)>, policy: Policy, rules: Rules) -> io::Result<Proxy> {
        let listener = bind_unix(path, owner)?;
        let listener = UnixListener::from_std(listener)?;
        Self::start(listener, Some(path.to_path_buf()), Shared::new(policy, rules, Limits::default()))
    }

    /// Serves a listener made by someone else (the runner hands it over as fd 3).
    pub fn from_listener(listener: std::os::unix::net::UnixListener, policy: Policy, rules: Rules) -> io::Result<Proxy> {
        listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(listener)?;
        Self::start(listener, None, Shared::new(policy, rules, Limits::default()))
    }

    #[cfg(test)]
    pub(crate) async fn bind_for_test(path: &Path, policy: Policy, rules: Rules, hooks: Hooks) -> io::Result<Proxy> {
        let limits = hooks.limits;
        let listener = bind_unix(path, None)?;
        let listener = UnixListener::from_std(listener)?;
        let mut shared = Shared::new(policy, rules, limits);
        Arc::get_mut(&mut shared).expect("a shared state of this call alone").set_hooks(hooks);
        Self::start(listener, Some(path.to_path_buf()), shared)
    }

    fn start(listener: UnixListener, path: Option<PathBuf>, shared: Arc<Shared>) -> io::Result<Proxy> {
        let accept = tokio::spawn(accept(listener, Arc::clone(&shared)));
        Ok(Proxy { shared, accept: Some(accept), path })
    }

    /// Swaps the policy; closes tunnels that no longer pass and tunnels granted
    /// under any_name when the new policy is restricted. Judges handshakes again.
    pub fn set_policy(&self, policy: Policy) {
        let policy = policy.normalised();
        let mut state = self.shared.lock();
        state.current = Arc::new(Current { generation: state.current.generation + 1, policy: policy.clone() });
        let mut closed = 0u64;
        for live in state.tunnels.values() {
            if (!policy.any_name && live.any_name) || policy.passes(&live.name, live.port).is_err() {
                live.stop.notify_one();
                closed += 1;
            }
        }
        tracing::info!(
            generation = state.current.generation,
            names = policy.names.len(),
            any_name = policy.any_name,
            closed,
            "policy"
        );
    }

    pub fn counters(&self) -> Counters {
        self.shared.counts.snapshot()
    }

    /// Turns the recording of connection attempts on (HS-111): from here every
    /// connection the proxy takes has a record, bounded, for the `connections`
    /// answers alone. Once on, it stays on for the proxy's life.
    pub fn record_connections(&self) {
        let _ = self.shared.records.set(Store::new());
        tracing::info!("recording");
    }

    /// Whether the recording is on.
    pub fn recording(&self) -> bool {
        self.shared.records.get().is_some()
    }

    /// One page of the connection records, for a `connections` question.
    pub fn connections(&self) -> Page {
        self.shared.records.get().map(|s| s.page()).unwrap_or_default()
    }

    /// Stops listening, closes every tunnel, and finalizes every record; removes the
    /// socket file if `bind` made it. The proxy then serves its control channel
    /// until stdin's end (the runner's `connections` pages).
    pub async fn stop(&mut self) {
        // No tunnel registers after this (step 6 checks it under the lock),
        // so every one is found below.
        self.shared.stopping.store(true, Ordering::SeqCst);
        // The accept loop stops, the handshakes in flight end; each tunnel
        // is told, and ends its own way.
        let _ = self.shared.stop_tx.send(true);
        for live in self.shared.lock().tunnels.values() {
            live.stop.notify_one();
        }
        if let Some(accept) = self.accept.take() {
            let _ = accept.await;
        }
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
        // Every connection's task has ended with the accept loop: no record is open.
        if let Some(records) = self.shared.records.get() {
            records.finalize();
        }
        tracing::info!("shutdown");
    }

    /// `stop`, and the proxy is gone.
    pub async fn shutdown(mut self) {
        self.stop().await;
    }
}

/// Serves the listener until the proxy stops, then ends with the last of
/// its connections: each connection past the cap gets a task of its own
/// (the permit is held until the connection ends). The listener is dropped
/// when this returns, which stops the listening.
async fn accept(listener: UnixListener, shared: Arc<Shared>) {
    let mut tasks = JoinSet::new();
    // The watch goes from false to true once, at `shutdown`; a change is it.
    let mut stopping = shared.stop_rx.clone();
    loop {
        if *stopping.borrow() {
            break;
        }
        tokio::select! {
            _ = stopping.changed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let (guest, _) = match accepted {
                    Ok(accepted) => accepted,
                    Err(_) => {
                        // Transient (no descriptor left, say): do not spin.
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                match Arc::clone(&shared.cap).try_acquire_owned() {
                    Ok(permit) => {
                        tasks.spawn(serve(guest, Arc::clone(&shared), permit));
                    }
                    Err(_) => {
                        drop(guest);
                        shared.counts.refuse(Refusal::Cap, None);
                        // Closed unread: its record (HS-111) is `cap`, with nothing asked; only when the
                        // recording is on (nothing is made for a connection of an off session).
                        if let Some(records) = shared.records.get() {
                            Attempt::begin(Some(records)).end("cap");
                        }
                    }
                }
            }
        }
    }
    drop(listener);
    while tasks.join_next().await.is_some() {}
}

/// One connection, from its greeting to its end.
async fn serve(mut guest: UnixStream, shared: Arc<Shared>, _permit: OwnedSemaphorePermit) {
    shared.counts.tunnels_open.fetch_add(1, Ordering::Relaxed);
    let deadline = Instant::now() + shared.limits.handshake;
    // What the request asked for, once the handshake has it (a valid name from step 2, the
    // port with it): what its refusal (a timeout's too) is counted under, and its record holds.
    let mut asked = Asked::default();
    // Its connection record (HS-111): kept while the recording is on, ended at every way out;
    // its tally is the tunnel's too, so the record's bytes are current while the tunnel runs
    // (none while off: nothing is made for it, nothing counted).
    let mut record = Attempt::begin(shared.records.get());
    let result = {
        let hs = tokio::time::timeout_at(deadline, handshake(&mut guest, &shared, deadline, &mut asked, &record.tally));
        tokio::pin!(hs);
        let mut stop = shared.stop_rx.clone();
        tokio::select! {
            biased;
            _ = stop.wait_for(|&s| s) => Err(Hs::Stopped),
            r = &mut hs => r.unwrap_or(Err(Hs::Timeout)),
        }
    };
    record.asked(asked.name.clone(), asked.port);
    match result {
        Ok(granted) => {
            // 7. The grant: the bound address always zero.
            if guest.write_all(&GRANT).await.is_err() {
                shared.lock().tunnels.remove(&granted.live.id);
                tracing::info!("left");
                // The guest left before the grant: never a granted tunnel (the counters do not
                // count one), and its record says `closed`.
                record.end("closed");
                return;
            }
            record.granted(&granted.live.name, granted.live.port);
            shared.counts.grant(&granted.live.name);
            tracing::info!("granted");
            // The name check, unless any name passes anyway.
            let first = match shared.rules.tls_name_check {
                TlsNameCheck::Off => None,
                _ if granted.live.any_name => None,
                mode => Some(tunnel::First {
                    enforce: mode == TlsNameCheck::Enforce,
                    name: granted.live.name.clone(),
                    deadline: Instant::now() + shared.limits.tls_first,
                }),
            };
            let end = tunnel::run(guest, granted.outside, &granted.live, &shared, first).await;
            shared.lock().tunnels.remove(&granted.live.id);
            if let Some(refusal) = end.refusal() {
                shared.counts.refuse(refusal, Some(&granted.live.name));
            }
            record.end(end.word());
        }
        // Counted before the reply, so a reply seen is a refusal counted.
        Err(Hs::Refused(refusal)) => {
            shared.counts.refuse(refusal, asked.name.as_deref());
            let _ = guest.write_all(refusal.reply()).await;
            record.end(refusal.word());
        }
        Err(Hs::Malformed) => {
            shared.counts.refuse(Refusal::Greeting, None);
            let _ = guest.write_all(&REPLY_01).await;
            record.end(Refusal::Greeting.word());
        }
        Err(Hs::Closed) => {
            tracing::info!("left");
            record.end("closed");
        }
        Err(Hs::Timeout) => {
            shared.counts.refuse(Refusal::HandshakeTimeout, asked.name.as_deref());
            let _ = guest.write_all(Refusal::HandshakeTimeout.reply()).await;
            record.end(Refusal::HandshakeTimeout.word());
        }
        // Not counted (the proxy's shutdown, no word of the guest's); a record, as `shutdown`.
        Err(Hs::Stopped) => record.end("shutdown"),
    }
}

/// What the handshake obtained of the request, for the connection's record.
#[derive(Default)]
struct Asked {
    /// The normalised name, once it is a valid one.
    name: Option<String>,
    /// The request's port, once the request was read that far.
    port: Option<u16>,
}

enum Hs {
    Refused(Refusal),
    /// The request's head was not SOCKS5's: counted as a [`Refusal::Greeting`],
    /// answered `01`.
    Malformed,
    /// The guest's connection ended before its reply.
    Closed,
    Timeout,
    Stopped,
}

/// `VER=5 REP=01 RSV=0 ATYP=1 BND.ADDR=0 BND.PORT=0`: a general failure.
const REPLY_01: [u8; 10] = [5, 1, 0, 1, 0, 0, 0, 0, 0, 0];

struct Granted {
    outside: TcpStream,
    live: Arc<Live>,
}

fn step(step: Step) -> Hs {
    match step {
        Step::Closed => Hs::Closed,
        Step::Refused(refusal) => Hs::Refused(refusal),
        Step::Malformed => Hs::Malformed,
    }
}

/// Steps 1 to 6, under `deadline` (the caller's timeout is the last word).
/// `asked` holds what the steps obtained of the request, for the record.
async fn handshake(guest: &mut UnixStream, shared: &Shared, deadline: Instant, asked: &mut Asked, tally: &Option<Arc<Tally>>) -> Result<Granted, Hs> {
    // 1. The greeting.
    crate::socks::greeting(guest).await.map_err(step)?;
    // 2. The request, to a name the proxy takes.
    let request = crate::socks::request(guest).await.map_err(step)?;
    asked.port = Some(request.port);
    let name = crate::name::normalise(&request.name).ok_or(Hs::Refused(Refusal::BadName))?;
    asked.name = Some(name.clone());
    let port = request.port;
    // 3. The policy, before any lookup.
    let passed = shared.current();
    passed.policy.passes(&name, port).map_err(Hs::Refused)?;
    // 4. The lookup, and every answer judged.
    let answers = shared.lookup(&name).await.map_err(|failed| {
        Hs::Refused(match failed {
            Failed::Timeout => Refusal::LookupTimeout,
            Failed::Error => Refusal::NoAnswer,
        })
    })?;
    if answers.is_empty() {
        return Err(Hs::Refused(Refusal::NoAnswer));
    }
    let judged = shared.judge(&answers).map_err(|_| Hs::Refused(Refusal::AddressRule))?;
    // The policy's generation, before anything is connected to: a name
    // revoked while the lookup ran is never reached.
    shared.check(&passed, &name, port)?;
    // 5. The connection, to the judged addresses themselves.
    let outside = connect(&judged, port, deadline, shared.limits.connect).await?;
    // 6. Judged again under any newer policy, and registered.
    let live = shared.register(&passed, name, port, tally.clone()).map_err(|not_granted| match not_granted {
        NotGranted::PolicyChanged => Hs::Refused(Refusal::PolicyChanged),
        NotGranted::Stopped => Hs::Stopped,
    })?;
    Ok(Granted { outside, live })
}

/// Step 5: the judged addresses in order, each within `connect` and within
/// what is left of the handshake. A refusal by the far end is tried past;
/// when none opens, `refused` if any did refuse, else `unreachable`.
async fn connect(addrs: &[IpAddr], port: u16, deadline: Instant, connect: Duration) -> Result<TcpStream, Hs> {
    let mut refused = false;
    for ip in addrs {
        let until = Instant::now().checked_add(connect).unwrap_or(deadline).min(deadline);
        match timeout_at(until, TcpStream::connect(SocketAddr::new(*ip, port))).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                if e.kind() == io::ErrorKind::ConnectionRefused {
                    refused = true;
                }
            }
            Err(_) => {}
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(Hs::Refused(if refused { Refusal::Refused } else { Refusal::Unreachable }))
}

/// Binds a Unix socket at `path` with mode 0600 from its first instant (the
/// mode is set on the descriptor before the path exists), owned by `owner`
/// when given, listening, non-blocking.
#[cfg(target_os = "linux")]
fn bind_unix(path: &Path, owner: Option<(u32, u32)>) -> io::Result<StdUnixListener> {
    // SAFETY: each call is checked; the descriptor is closed on every failure
    // and given to a `UnixListener` on success; `addr` is a whole `sockaddr_un`
    // with a path shorter than its field, zero-terminated by `zeroed`.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut bound = false;
        let result = (|| -> io::Result<()> {
            if libc::fchmod(fd, 0o600) != 0 {
                return Err(io::Error::last_os_error());
            }
            // 108: `sun_path`'s length on this platform.
            let mut addr = libc::sockaddr_un { sun_family: libc::AF_UNIX as libc::sa_family_t, sun_path: [0; 108] };
            let bytes = path.as_os_str().as_bytes();
            if bytes.is_empty() || bytes.len() >= addr.sun_path.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "a socket path of 1 to 107 bytes"));
            }
            // `sun_path` is `c_char`s on this platform: the path's bytes as such.
            addr.sun_path[..bytes.len()]
                .iter_mut()
                .zip(bytes)
                .for_each(|(slot, byte)| *slot = *byte as libc::c_char);
            if libc::bind(fd, &addr as *const libc::sockaddr_un as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t) != 0 {
                return Err(io::Error::last_os_error());
            }
            bound = true;
            if let Some((uid, gid)) = owner {
                // By the path: fchown of a socket's descriptor changes the
                // socket, not the file its bind made (Linux), so it would
                // leave the file root's. The file is already 0600 (fchmod
                // before the bind), so nobody else can use it meanwhile.
                std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
            }
            if libc::listen(fd, 128) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(StdUnixListener::from_raw_fd(fd)),
            Err(e) => {
                if bound {
                    let _ = std::fs::remove_file(path);
                }
                libc::close(fd);
                Err(e)
            }
        }
    }
}

/// The same on macOS, where a socket's descriptor has no mode to set: the file gets its mode and
/// owner between the bind and the listen. Nobody can connect before the listen (ECONNREFUSED), so
/// no one gets in while the file still has the mode the umask gave it.
#[cfg(not(target_os = "linux"))]
fn bind_unix(path: &Path, owner: Option<(u32, u32)>) -> io::Result<StdUnixListener> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let check = |r: libc::c_int| if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) };
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: plain calls with checked results; `sock` alone owns the descriptor; `addr` is a
    // whole `sockaddr_un`, zeroed, and the name fits it with its closing NUL; `name` outlives its uses.
    unsafe {
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        let bytes = name.as_bytes_with_nul();
        if bytes.len() > addr.sun_path.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the socket path is too long"));
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (to, from) in addr.sun_path.iter_mut().zip(bytes) {
            *to = *from as libc::c_char;
        }
        let sock = OwnedFd::from_raw_fd(check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0))?);
        check(libc::fcntl(sock.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))?;
        check(libc::bind(sock.as_raw_fd(), (&raw const addr).cast(), size_of::<libc::sockaddr_un>() as libc::socklen_t))?;
        let rest = || -> io::Result<()> {
            // By name, never through a link.
            check(libc::fchmodat(libc::AT_FDCWD, name.as_ptr(), 0o600, libc::AT_SYMLINK_NOFOLLOW))?;
            if let Some((uid, gid)) = owner {
                check(libc::lchown(name.as_ptr(), uid, gid))?;
            }
            check(libc::listen(sock.as_raw_fd(), 128)).map(drop)
        };
        if let Err(e) = rest() {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        let listener = StdUnixListener::from(sock);
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn already_stopped_connection_never_starts_handshake() {
        let mut shared = Shared::new(Policy { any_name: true, ports: vec![443], ..Policy::default() }, Rules::default(), Limits::default());
        Arc::get_mut(&mut shared).unwrap().set_hooks(Hooks {
            resolve: Arc::new(|_| panic!("shutdown must not resolve a name")),
            judge: Arc::new(|_, _| panic!("shutdown must not judge an address")),
            limits: Limits::default(),
        });
        let (server, mut client) = UnixStream::pair().unwrap();
        client.write_all(&[5, 1, 0, 5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm', 1, 187]).await.unwrap();
        shared.stop_tx.send(true).unwrap();
        let permit = shared.cap.clone().acquire_owned().await.unwrap();
        tokio::time::timeout(Duration::from_millis(200), serve(server, shared.clone(), permit)).await.expect("stopped immediately");
        let mut response = [0; 16];
        let response = client.read(&mut response).await;
        assert!(matches!(response, Ok(0)) || response.is_err_and(|e| e.kind() == io::ErrorKind::ConnectionReset), "no handshake reply");
        assert!(shared.counts.snapshot().refused.is_empty());
    }

    /// With `NAMES_MAX` granted names counted there is no name to give way:
    /// a grant past them is `(others)`'s, and so is a refusal.
    #[test]
    fn a_grant_past_the_bound_of_granted_names_is_others() {
        let counts = Counts::default();
        for i in 0..NAMES_MAX {
            counts.grant(&format!("g{i}.example.net"));
        }
        counts.grant("one-more.example.net");
        counts.refuse(Refusal::NotAllowed, Some("junk.example.net"));
        let names = counts.snapshot().names;
        assert_eq!(names.len(), NAMES_MAX + 1);
        assert!(!names.contains_key("one-more.example.net") && !names.contains_key("junk.example.net"));
        assert_eq!(names[OTHERS], NameCounters { granted: 1, refused: [("not_allowed", 1)].into_iter().collect(), warned: Default::default() });
        assert!(names.iter().all(|(name, c)| name == OTHERS || c.granted == 1));
    }

    #[test]
    fn bind_makes_the_socket_0600_owned_and_shutdown_removes_it() {
        let dir = crate::tests::temp_dir("bind");
        let path = dir.join("p.sock");
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let proxy = runtime.block_on(async {
            let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
            Proxy::bind(&path, Some((uid, gid)), Policy::default(), Rules::default())
                .await
                .unwrap()
        });
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!((meta.uid(), meta.gid()), unsafe { (libc::getuid(), libc::getgid()) });
        assert!(meta.file_type().is_socket(), "a socket");
        // A path that exists is not taken.
        assert!(runtime.block_on(Proxy::bind(&path, None, Policy::default(), Rules::default())).is_err());
        runtime.block_on(proxy.shutdown());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

}
