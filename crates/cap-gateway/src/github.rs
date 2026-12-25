//! GitHub App tokens: the one credential the gateway makes rather than
//! reads (proposal 0005, `H-19`, `R-17`).
//!
//! A GitHub App's private key can ask GitHub for a token to anything the
//! app is installed on. The gateway never holds such a token. What it asks
//! for, every time, is a token for **one repository** of one installation
//! with **exactly the permissions** a capability declares, so that a token
//! that did leak would open one repository in one way for an hour.
//!
//! The ask is signed with a short-lived JWT (RS256, nine minutes), made
//! over the outbound client (`outbound`), and its answer is held in a small
//! cache until shortly before it expires. Callers who need the same token
//! at once share one ask; callers who need different ones do not wait on
//! each other.
//!
//! No token, JWT or byte of the key is in any error, any `Debug` or any
//! log line: what went wrong is one of a closed list of words, and
//! GitHub's own account of it goes no further than here.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use hyper::{Method, Request, StatusCode};
use zeroize::{Zeroize, Zeroizing};

use crate::outbound::{self, HttpError, Own, Target};

/// The most of GitHub's answer to a mint that is read.
const MAX_ANSWER: usize = 64 * 1024;

/// The most tokens held at once.
const MAX_ENTRIES: usize = 128;

/// How long a token is new, in seconds. GitHub does not honour a token it
/// has just made everywhere at once: for its first seconds a call that
/// carries it may be answered `401`, as if there were no such token, or
/// `403` or `404`, as if the token could not reach the repository it was
/// minted for.
pub const NEW_FOR_SECS: u64 = 5;

/// The waits before a call that a new token was refused is made again: one
/// wait, then one more, and the answer after that is the caller's.
pub const NEW_WAITS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

/// A GitHub App's private key.
pub struct AppKey {
    pair: ring::rsa::KeyPair,
}

/// The key shows that it is one, and nothing of itself.
impl fmt::Debug for AppKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppKey(..)")
    }
}

/// The one block of a PEM file: its label, and what its lines hold.
fn pem_block(pem: &[u8]) -> Option<(&str, Zeroizing<Vec<u8>>)> {
    let text = std::str::from_utf8(pem).ok()?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let label = lines.next()?.strip_prefix("-----BEGIN ")?.strip_suffix("-----")?;
    let mut body = Zeroizing::new(String::with_capacity(pem.len()));
    let mut closed = false;
    for line in lines {
        if closed {
            // One key, and nothing after it.
            return None;
        }
        match line.strip_prefix("-----END ") {
            Some(end) if end.strip_suffix("-----") == Some(label) => closed = true,
            Some(_) => return None,
            None => body.push_str(line),
        }
    }
    if !closed {
        return None;
    }
    let mut der = Zeroizing::new(vec![0u8; body.len()]);
    let n = STANDARD.decode_slice(body.as_bytes(), &mut der).ok()?;
    der.truncate(n);
    Some((label, der))
}

impl AppKey {
    /// An RSA private key in PEM: PKCS#1 (the label `RSA PRIVATE KEY`, what
    /// GitHub hands out) or PKCS#8 (`PRIVATE KEY`). The error says what is
    /// wrong with the file and never holds a byte of it.
    pub fn from_pem(pem: &[u8]) -> Result<AppKey, String> {
        let (label, der) = pem_block(pem).ok_or("not one PEM block holding a key")?;
        let pair = match label {
            "RSA PRIVATE KEY" => ring::rsa::KeyPair::from_der(&der),
            "PRIVATE KEY" => ring::rsa::KeyPair::from_pkcs8(&der),
            _ => return Err("not an RSA private key in PEM (PKCS#1 or PKCS#8, and not encrypted)".into()),
        };
        // What ring says of a key it refuses is a word of its own closed list.
        pair.map(|pair| AppKey { pair }).map_err(|e| format!("not an RSA private key that can sign ({e})"))
    }

    /// RS256 JWT: header `{"alg":"RS256","typ":"JWT"}`, claims `{"iat":
    /// now-60, "exp": now+480, "iss": app_id}`. Nine minutes in all, under
    /// GitHub's ten, and a minute back for a clock that runs ahead (`A-17`).
    #[allow(clippy::result_unit_err)]
    pub fn jwt(&self, app_id: u64, now_unix: u64) -> Result<Zeroizing<String>, ()> {
        let claims = format!(r#"{{"iat":{},"exp":{},"iss":{}}}"#, now_unix.saturating_sub(60), now_unix.saturating_add(480), app_id);
        let mut signature = vec![0u8; self.pair.public().modulus_len()];
        // Room for the whole of it, so that it is never copied to a larger buffer and left behind.
        let room = 40 + (claims.len() + signature.len()) * 4 / 3 + 12;
        let mut out = Zeroizing::new(String::with_capacity(room));
        URL_SAFE_NO_PAD.encode_string(br#"{"alg":"RS256","typ":"JWT"}"#, &mut out);
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(claims.as_bytes(), &mut out);
        self.pair.sign(&ring::signature::RSA_PKCS1_SHA256, &ring::rand::SystemRandom::new(), out.as_bytes(), &mut signature).map_err(|_| ())?;
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(&signature, &mut out);
        Ok(out)
    }
}

/// One GitHub App as the config names it: where its API is, and its key.
pub struct App {
    pub name: String,
    pub app_id: u64,
    pub api: Target,
    /// The whole of one mint: the connection, the ask and the answer.
    pub timeout: Duration,
    key: Mutex<Arc<AppKey>>,
}

impl App {
    pub fn new(name: String, app_id: u64, api: Target, timeout: Duration, key: AppKey) -> App {
        App { name, app_id, api, timeout, key: Mutex::new(Arc::new(key)) }
    }

    /// A reload (SIGHUP): asks made from now on are signed with `key`.
    pub fn set_key(&self, key: AppKey) {
        *self.key.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(key);
    }

    fn key(&self) -> Arc<AppKey> {
        Arc::clone(&self.key.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// An installation token, wiped when the last holder lets go of it.
pub type Token = Arc<Zeroizing<String>>;

/// When a token was minted, by the minter's clock. It is all a caller is
/// told of a token besides the token itself, and it says nothing but to the
/// minter ([`Minter::again`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Born(u64);

/// What is to be done with a call the code host refused a token
/// ([`Minter::again`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Again {
    /// The token is new: the call is made again with it, after this wait.
    After(Duration),
    /// The token is new, and the call has been made again as often as one
    /// may be: the answer is the caller's.
    Spent,
    /// The token is not new: the answer means what it says.
    Old,
}

/// Why there is no token: a closed list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintError {
    /// The ask did not get a whole answer.
    Http(HttpError),
    /// GitHub answered, and not with `201`.
    Status(u16),
    /// A `201` that does not hold a usable token for what was asked.
    BadAnswer,
    /// The JWT could not be signed.
    Sign,
    /// What was asked for names no one repository or no permission: the
    /// ask is not made, since its answer would be a token wider than any
    /// capability may hold.
    Unscoped,
}

impl MintError {
    pub fn word(self) -> &'static str {
        match self {
            MintError::Http(e) => e.word(),
            MintError::Status(401) => "mint_unauthorized",
            MintError::Status(400..=499) => "mint_refused",
            MintError::Status(_) => "mint_failed",
            MintError::BadAnswer => "bad_answer",
            MintError::Sign => "sign_failed",
            MintError::Unscoped => "unscoped",
        }
    }
}

impl fmt::Display for MintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// Whether an ask names one repository and at least one permission, in the
/// shapes GitHub's names have.
fn scoped(repo: &str, permissions: &BTreeMap<String, String>) -> bool {
    let name = !repo.is_empty() && repo.len() <= 128 && repo != "." && repo != ".." && repo.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let word = |s: &str| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    name && !permissions.is_empty() && permissions.iter().all(|(k, v)| word(k) && word(v))
}

/// The days from 1970-01-01 to a date of the Gregorian calendar.
fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A time as GitHub writes one: RFC 3339, in UTC, `2026-12-02T10:00:00Z`
/// (a fraction of a second is read past). Seconds since 1970.
fn rfc3339_utc(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<u64> {
        let digits = &b[from..to];
        digits.iter().all(u8::is_ascii_digit).then(|| digits.iter().fold(0u64, |n, d| n * 10 + u64::from(d - b'0')))
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let rest = match &b[19..] {
        [b'.', fraction @ ..] => {
            let n = fraction.iter().take_while(|d| d.is_ascii_digit()).count();
            if n == 0 || n > 9 {
                return None;
            }
            &fraction[n..]
        }
        rest => rest,
    };
    if rest != b"Z" {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if year < 1970 || day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// A string of GitHub's answer that is a secret from the moment it is read.
struct Secret(Zeroizing<String>);

impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Secret, D::Error> {
        String::deserialize(d).map(|s| Secret(Zeroizing::new(s)))
    }
}

#[derive(serde::Deserialize)]
struct Named {
    name: String,
}

/// GitHub's answer to a mint, as much of it as is used.
#[derive(serde::Deserialize)]
struct Answer {
    token: Secret,
    expires_at: String,
    /// `selected` for a token of named repositories; `all` for one of the
    /// whole installation.
    #[serde(default)]
    repository_selection: Option<String>,
    #[serde(default)]
    repositories: Option<Vec<Named>>,
    /// What the token may do, as GitHub says it.
    #[serde(default)]
    permissions: Option<BTreeMap<String, String>>,
}

#[derive(serde::Serialize)]
struct Ask<'a> {
    repositories: [&'a str; 1],
    permissions: &'a BTreeMap<String, String>,
}

/// A token held, and the two times that say how long it is good for.
struct Entry {
    token: Token,
    /// When the mint was asked: what `expires_at` is judged against
    /// ([`Entry::fresh`]), as it always was.
    minted_at: u64,
    expires_at: u64,
    /// When the mint's answer was in hand: from here the token is new
    /// ([`Born`]). A slow mint does not make a token old before it is used.
    born: u64,
}

impl Entry {
    /// Good for a while yet: five minutes, or a quarter of its life if that
    /// is less (so a one-hour token and a test's eight-second one both work).
    fn fresh(&self, now: u64) -> bool {
        let life = self.expires_at.saturating_sub(self.minted_at);
        now.saturating_add((life / 4).min(300)) < self.expires_at
    }
}

/// One ask, made and read: `POST {prefix}/app/installations/{id}/access_tokens`.
async fn mint(app: &App, own: &Own, installation: u64, repo: &str, permissions: &BTreeMap<String, String>, now: u64) -> Result<Entry, MintError> {
    let jwt = app.key().jwt(app.app_id, now).map_err(|()| MintError::Sign)?;
    let mut bearer = Zeroizing::new(String::with_capacity(7 + jwt.len()));
    bearer.push_str("Bearer ");
    bearer.push_str(&jwt);
    let mut authorization = HeaderValue::from_str(&bearer).map_err(|_| MintError::Sign)?;
    authorization.set_sensitive(true);
    let body = serde_json::to_vec(&Ask { repositories: [repo], permissions }).map_err(|_| MintError::Unscoped)?;
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("{}/app/installations/{installation}/access_tokens", app.api.base().prefix))
        .header(AUTHORIZATION, authorization)
        .header(ACCEPT, "application/vnd.github+json")
        .header(USER_AGENT, "hostside-gateway")
        .header("x-github-api-version", "2022-11-28")
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| MintError::Unscoped)?;

    let (status, _headers, body) = outbound::request(&app.api, own, req, app.timeout, MAX_ANSWER).await.map_err(MintError::Http)?;
    // Whatever GitHub says of a refusal stays here: the status is all that goes on.
    if status != StatusCode::CREATED {
        return Err(MintError::Status(status.as_u16()));
    }
    let answer = serde_json::from_slice::<Answer>(&body);
    // The bytes the token was read from are wiped, where they are this
    // function's alone to wipe.
    if let Ok(mut raw) = body.try_into_mut() {
        raw[..].zeroize();
    }
    let answer = answer.map_err(|_| MintError::BadAnswer)?;
    let token = answer.token.0;
    if token.is_empty() || token.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(MintError::BadAnswer);
    }
    let expires_at = rfc3339_utc(&answer.expires_at).ok_or(MintError::BadAnswer)?;
    if expires_at <= now {
        return Err(MintError::BadAnswer);
    }
    // One repository was asked for, and the answer must say that is what
    // the token is for: `selected`, and that one name. An answer that says
    // more, or another, **or does not say**, is not held or handed on: a
    // token whose reach is unknown is treated as one that reaches too far.
    if answer.repository_selection.as_deref() != Some("selected") {
        return Err(MintError::BadAnswer);
    }
    if !answer.repositories.is_some_and(|list| list.len() == 1 && list[0].name.eq_ignore_ascii_case(repo)) {
        return Err(MintError::BadAnswer);
    }
    // And where it says what the token may do, that is no more than was
    // asked (`metadata: read` comes with every token).
    let level = |l: &str| match l {
        "read" => Some(1),
        "write" => Some(2),
        _ => None,
    };
    // The answer must say what the token may do; one that does not say is
    // refused like one that says more (GitHub always says).
    let Some(granted) = &answer.permissions else {
        return Err(MintError::BadAnswer);
    };
    for (name, got) in granted {
        let within = match permissions.get(name) {
            Some(asked) => level(got).zip(level(asked)).is_some_and(|(g, a)| g <= a),
            None => name == "metadata" && got == "read",
        };
        if !within {
            return Err(MintError::BadAnswer);
        }
    }
    Ok(Entry { token: Arc::new(token), minted_at: now, expires_at, born: now })
}

/// What a token is for: no two of these share one.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    app: String,
    installation: u64,
    repo: String,
    permissions: Vec<(String, String)>,
}

impl Key {
    fn new(app: &str, installation: u64, repo: &str, permissions: &BTreeMap<String, String>) -> Key {
        // A sorted map's pairs in its order: one spelling of one set.
        Key { app: app.to_string(), installation, repo: repo.to_string(), permissions: permissions.iter().map(|(k, v)| (k.clone(), v.clone())).collect() }
    }
}

#[derive(Default)]
struct State {
    entry: Option<Entry>,
    /// Why the last ask for this key failed, for the callers who were
    /// waiting on it. Cleared by an ask that succeeds.
    failed: Option<MintError>,
}

/// One key's place in the cache: its token under a lock held across the
/// ask, so that the callers of one key wait on one ask and on no other
/// key's.
#[derive(Default)]
struct Slot {
    state: tokio::sync::Mutex<State>,
    /// Asks finished for this key, whatever came of them.
    flights: AtomicU64,
}

#[derive(Default)]
struct Cache {
    slots: HashMap<Key, (Arc<Slot>, u64)>,
    tick: u64,
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The tokens held, and the asks that fill them.
pub struct Minter {
    cache: Mutex<Cache>,
    minted: AtomicU64,
    failed: AtomicU64,
    /// Calls made again because a new token was refused.
    again: AtomicU64,
    clock: Clock,
    /// `NEW_WAITS`, but in a test (`set_new_waits`).
    new_waits: Mutex<Vec<Duration>>,
}

impl Default for Minter {
    fn default() -> Minter {
        Minter::new()
    }
}

/// Which slot goes first when the cache is full: one that holds nothing and
/// that nobody waits on, then one nobody waits on, then any.
fn rank(slot: &Arc<Slot>) -> u8 {
    if Arc::strong_count(slot) > 1 {
        return 2;
    }
    match slot.state.try_lock() {
        Ok(state) if state.entry.is_none() => 0,
        _ => 1,
    }
}

impl Minter {
    /// At most 128 entries, least recently used evicted.
    pub fn new() -> Minter {
        Minter::with_clock(Arc::new(|| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())))
    }

    pub(crate) fn with_clock(clock: Clock) -> Minter {
        Minter { cache: Mutex::new(Cache::default()), minted: AtomicU64::new(0), failed: AtomicU64::new(0), again: AtomicU64::new(0), clock, new_waits: Mutex::new(NEW_WAITS.to_vec()) }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        // Every change under the lock is whole, so a poisoned one still guards whole data.
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The key's slot, made if it is not there. The cache's own lock is
    /// held for this and never across an ask.
    fn slot(&self, key: Key) -> Arc<Slot> {
        let mut cache = self.cache();
        cache.tick += 1;
        let tick = cache.tick;
        if let Some((slot, used)) = cache.slots.get_mut(&key) {
            *used = tick;
            return Arc::clone(slot);
        }
        while cache.slots.len() >= MAX_ENTRIES {
            let Some(oldest) = cache.slots.iter().min_by_key(|(_, (slot, used))| (rank(slot), *used)).map(|(k, _)| k.clone()) else { break };
            cache.slots.remove(&oldest);
        }
        let slot = Arc::new(Slot::default());
        cache.slots.insert(key, (Arc::clone(&slot), tick));
        slot
    }

    /// A token for ONE repository of one installation with exactly these
    /// permissions; cached, minted once under contention. `repo` is the
    /// bare repository name, already lowercased, no owner, no `.git`.
    ///
    /// An ask that names no repository or no permission is `Unscoped`, and
    /// is never sent: there is no installation-wide token here. A failed
    /// ask is told to the callers who were waiting on it and is not kept:
    /// the next caller asks again.
    pub async fn token(&self, app: &App, own: &Own, installation: u64, repo: &str, permissions: &BTreeMap<String, String>) -> Result<Token, MintError> {
        self.token_born(app, own, installation, repo, permissions).await.map(|(token, _)| token)
    }

    /// [`Minter::token`], and when the token was minted: what a caller
    /// whose call is then refused asks [`Minter::again`] with.
    pub async fn token_born(&self, app: &App, own: &Own, installation: u64, repo: &str, permissions: &BTreeMap<String, String>) -> Result<(Token, Born), MintError> {
        if !scoped(repo, permissions) {
            return Err(MintError::Unscoped);
        }
        let slot = self.slot(Key::new(&app.name, installation, repo, permissions));
        let seen = slot.flights.load(Ordering::SeqCst);
        let mut state = slot.state.lock().await;
        let now = (self.clock)();
        if let Some(entry) = state.entry.as_ref().filter(|e| e.fresh(now)) {
            return Ok((Arc::clone(&entry.token), Born(entry.born)));
        }
        // An ask finished while this caller waited, and failed: that was
        // this caller's ask too.
        if slot.flights.load(Ordering::SeqCst) != seen {
            if let Some(e) = state.failed {
                return Err(e);
            }
        }
        state.entry = None;
        let result = mint(app, own, installation, repo, permissions, now).await;
        slot.flights.fetch_add(1, Ordering::SeqCst);
        match result {
            Ok(mut entry) => {
                // The age of the token counts from the moment the mint returned,
                // by the clock as it is now and not as it was before the ask.
                entry.born = (self.clock)().max(entry.minted_at);
                let held = (Arc::clone(&entry.token), Born(entry.born));
                state.entry = Some(entry);
                state.failed = None;
                self.minted.fetch_add(1, Ordering::Relaxed);
                Ok(held)
            }
            Err(e) => {
                state.failed = Some(e);
                self.failed.fetch_add(1, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    /// Forget one entry, if it is `used`: the token the upstream answered
    /// `401` to. What is held for the key now may be another, minted by a
    /// caller who was quicker, and that one stays. The tokens are compared
    /// by identity (`Arc::ptr_eq`), not by value: the caller holds `used`,
    /// so no other token can be at its address.
    ///
    /// This never waits. The slot's lock is held across a whole mint, which
    /// can take as long as the upstream's timeout, and a caller with its
    /// answer in hand must not sit behind it. If the lock is taken, nothing
    /// is forgotten: a mint under way has already let go of the entry it
    /// replaces, so there is nothing to forget; and if it was only a reader
    /// handing the token out, the token stays until the next `401` to it
    /// evicts it.
    pub fn evict(&self, app: &str, installation: u64, repo: &str, permissions: &BTreeMap<String, String>, used: &Token) {
        let slot = self.cache().slots.get(&Key::new(app, installation, repo, permissions)).map(|(slot, _)| Arc::clone(slot));
        let Some(slot) = slot else { return };
        let Ok(mut state) = slot.state.try_lock() else { return };
        if state.entry.as_ref().is_some_and(|e| Arc::ptr_eq(&e.token, used)) {
            state.entry = None;
        }
    }

    /// Forget everything (a key reload). An ask in flight still answers its
    /// own callers, and what it brings back is not kept.
    pub fn flush(&self) {
        self.cache().slots.clear();
    }

    /// Mints that succeeded, mints that failed.
    pub fn counts(&self) -> (u64, u64) {
        (self.minted.load(Ordering::Relaxed), self.failed.load(Ordering::Relaxed))
    }

    /// Whether a call that the code host answered `401`, `403` or `404`,
    /// carrying a token minted at `born`, is to be made again with that
    /// token, and after how long a wait. The token is new for
    /// `NEW_FOR_SECS`, by the minter's clock, read now and not when the
    /// call was sent. While it is, the call is made again
    /// ([`Again::After`]) until it has been as many times as there are
    /// waits (`made_again` times so far), and then no more
    /// ([`Again::Spent`]). A clock that has gone back leaves a token new,
    /// and the waits still bound the call. This only judges; a call that is
    /// then made again says so ([`Minter::made_again`]).
    pub fn again(&self, born: Born, made_again: usize) -> Again {
        let waits = self.new_waits.lock().unwrap_or_else(|e| e.into_inner());
        if waits.is_empty() || (self.clock)().saturating_sub(born.0) >= NEW_FOR_SECS {
            return Again::Old;
        }
        match waits.get(made_again) {
            Some(wait) => Again::After(*wait),
            None => Again::Spent,
        }
    }

    /// A call was made again because a new token was refused: its wait is
    /// over and the request goes out.
    pub fn made_again(&self) {
        self.again.fetch_add(1, Ordering::Relaxed);
    }

    /// Calls made again because a new token was refused.
    pub fn repeats(&self) -> u64 {
        self.again.load(Ordering::Relaxed)
    }

    /// For a test, which cannot wait seconds and whose every token is new:
    /// other waits than `NEW_WAITS`, or none, with which no token is new
    /// and nothing is made again for one. It can only shrink the rule: at
    /// most as many waits as `NEW_WAITS` has, each at most as long as the
    /// built-in one at its place, so that no caller of the library can raise
    /// the number of requests a call makes or the time it waits. No setting
    /// reaches this.
    #[doc(hidden)]
    pub fn set_new_waits(&self, waits: &[Duration]) {
        let kept: Vec<Duration> = waits.iter().zip(NEW_WAITS).map(|(wait, most)| (*wait).min(most)).collect();
        *self.new_waits.lock().unwrap_or_else(|e| e.into_inner()) = kept;
    }
}

// Open to the crate for what `plan`'s tests stand a code host up with: the
// key, the mock and the minter whose clock a test holds.
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::outbound::testing::{loopback, nothing_own, resolver, Ca, ClosedPort, BOTH};
    use crate::outbound::{Base, BoxIo, ConnectError};
    use http_body_util::BodyExt;
    use hyper::header::{HeaderMap, HOST};
    use hyper_util::rt::TokioIo;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;
    use tokio::sync::Semaphore;

    // Two keys made for these tests alone (`openssl genrsa 2048`), as the
    // base64 of their PKCS#1 form; the PEM around them is put on below.
    pub(crate) const KEY_ONE: &[&str] = &[
        "MIIEowIBAAKCAQEAp0uAJd9OZtLlbdhMa2JspGOx1uRetvxOSYNClftzgFHwJRBIH6kF+6UMMA3pLi1NLnkpkvydEfdpOrnFhDNR",
        "UZOn51P4h5AZUmaGPSHlTv3qk99tFkERP2RomPu9YFalMC4UfUVARZ3epjG1fc5LieVW0I7X7/CAggqjVsSRbMUzaXvLq9K4LGDi",
        "2m3LNIakGmbP4kqXy1cKIzauN9Dt9bUiNDOtDl+V6MS2ShYmj+SLVwBCocR9jff3OsB7OQq4ei4vcpwKhcgt8G/nCQk6T0rfTmvI",
        "UmzPteVAVdIGkwMYj5IAJ/3MRHElnMEEsuB63T1nqDlfqaD+GClC7NxLyQIDAQABAoIBAAHuWH8naklimw8aTjrplsEyUBlsk9rN",
        "g5sfeQXphX8B6YSWARnrdEQZttZGdm5bGI8mJLvISNX0bgPYl9rwXpqM7dg/czWTLSjZaEIdowU9ku1flXiw3TtgkNprAnfRldD+",
        "ISxEGVgyxXqHEmlOhHdZCdHfUKCgHS2f5FxSQvvEFkUqsnff7MI1mAIwFu++Lz4BODyfkoSUfFtJ8oM92SE64MroDRSp4x+XFmJv",
        "StdLD3jYIJk67cPozl3bcPLoDRQ2J97GGVIdEHBnPEeaMBgxGYES+MV7eHwfVA33JgaDY9rzJuFBktrEK9DdWRNC2rASXnaghJru",
        "jCsfHcVlzXECgYEA3WaS9UpQo4TJ0SYKaLgI5pLzbv6AC72tmJHfsxtcAyM3bn5pZDfZo3jYMk0M3sB6LnBT/eiavt86P3UCzquj",
        "CZlcOeOcORCCL6NFvF+nbNR1ycoDdzp4UFhOyqnw57pnteoDOiqfy4o2Nhtm7wc8R2aN992PSGaHtlgQcL1xY7ECgYEAwXBavk/7",
        "EYnESrU1obUgLtmSG+6tLzNrP4IgeIFB5yY+yJqTVtoJYc7EwJcoIowqBGeiJNelC/RWMFxmLyEa1bK9+2/b46BouNP6yUvY+bVp",
        "1ZMi88zwuhUWRvBY9IYUfPhZA92W0Yw9ZSRaB2LsdfPlNPXK9xIc2+AMVg0T55kCgYEAkW1XCpgN79rBVghOvgpkjk/oZvf008F7",
        "zcPD1Lob7lOrjYCraZDl/GLcX+4MjiSQHQDbquSnAMlQUW5isa48IYoC8mN3smQNn4z3uYx7RRkpZaq0LBTUArJ+ztBh1VSz2uIj",
        "zIlC/UeD5HaLXma6SYwrpKx7+Wqfqj6eTe+iE4ECgYBy9jgn5Na83JiZIcrm+QNQdKO+EAJDDBcQHmD33THykys7A4rPUjPDOiR6",
        "pRsINS7/gSu/I54GVccnZLKiDdWp7Vm1ZgxT4tB6EBl6qqYf+a4VbSWXqVPj84ZS0KK9aDYi82HLx1TL4sHWK12KCEOp8jJlYDKo",
        "1c3q6uPJ/Gm4+QKBgBtiRWz4UGm6SehSttUoqwXIub2Ox+mHj8phYm3R8sD8UBpIaK9yj9ZYOI72zPvaEZUAhYGyCOGG7nkxayYK",
        "kfnMnoDOUJUWLJwQlSt0WrMsrGtUPE+VHkwPWE1KALqfpV03gyS3zSRHeSCetD6PS41rxK0KBsI6n+RJaLBRa1ls",
    ];
    const KEY_TWO: &[&str] = &[
        "MIIEowIBAAKCAQEAsqzzm/1KlLfOuy5Sd7Es6T/ivGL31uKojXmWASC2Mrp4y7c/Q7pEW3S9p7w1w8dNlkrza+G9IiAxtwIImsro",
        "TvJHpbvYjcsSWAOOBqUdaJFdZB/Fvfcj6daGzrRjKBPM7ewO3dh8LMEOS5N1S66Yeds0QbJOGaH7KtsvxG86jBosnG3VqN+svy6h",
        "D+xZMqPjbyC3lBGFuUn/LxwhEOmW9x8tA/WcF/aoAGuOTyjReLYiLq23x86ECArO22xQfr5cvbqK7M+1Ck+p27aBOs6xSAIxZsxq",
        "egRQYAOE0hOjJqwSvqlvYbVlAILsNc/y1/MSfYh19f89ZIg4S+iYhY9gtwIDAQABAoIBAAr8WlAdfz/smz/kBbsJQD8pJ+o4VY+3",
        "SPDF6ISyO7GbyICSCEhERB6xa1XMWyvp7anPeu8HpqbZ/uSHMfs+fZEZEXGtvo9dTIfv1AQxk8DRq0HUOEbJUsJ2Z7x+19fne8Kn",
        "MHTQcjYYOqZH7z7TgdmAMlLVwTqPPI+ygVndEub5PJ4Tf2nY8oR/O1CXZvdZJbPtTr3oGpXKzR0j7fk1sEii8DmJmFhMXib3Uif4",
        "ZwtvWjqPmmu/I5Dn6Tx3O85dwpvIQdjbCpuKUm9pvYYAsDRtdqnq2eyksHX0urqTMLITAkiseimVzltUViquj6idHkPTvves2NYG",
        "/V5peujDSKECgYEA6SfMthOMVtPYxa1Dfr76gWK3UwhfBLEx71+irQtbGorPWA6NAPlcj60s8FhYXgUyitZC8cdTSgfkstWHoLIv",
        "6ylsLF0R9jFdmKt9ChZajnxmp3OIWGLX9gHxqiTnRdW4OiR1aj0hFDlXWgsF/pU5RCW5MvWU0Dkm7SEVphsnt6ECgYEAxC6kZVnG",
        "DNyUiu8dJNztEpDfxdy90CqpjgT3FFWgsC46PXAJKEsPePeSBq1eQJKmpnCJtuQUOOLMfUQHa9BlVyXFGfjcbvuzpiea1NX6lknF",
        "Na7v1oe2Re7QZ7Jrd0CEQxnqptOUKQ/u5g8rhE6e0Bf1thgHif0sB3LxGp2ZWVcCgYEAsLFKwEl8N2kAhH5UAj+1FEy9ZZ2YdLPc",
        "he3SGJXcivbbP353eV+AuBmjTtmEzmvd672IqjZGdnoY5TZRPIUNL4gKxGwb6plqtwJvFi/unMDGAuzZTTJLO9IpVKn24sOeg+GR",
        "YdvFr8/s1P45or9v0KdN/MKD7nEBgP9rqqA1r0ECgYBvNPlfsloAJHHXp9/fa5S/t3wBzzWR8P0YUlw1HKzv8eR1uzKVsqbcrYoL",
        "Wu9Yr0jkhFqsX/HOpVHBmHSUexdXJUPrixR5nRijEURFbd6UntC5s6ak910tm0hr38nnWZ0f5GsNklYkSLHlm6fRYjfIQiy4wjpT",
        "0D3LIy7lJX0uFQKBgG9TUnLbVp7SwsfkSRKu6ehRy9+4yfQLDwk65DQ0/aMrY3OaWws21AgbD/poeWjht1Yuv3v35R89PvP76rVp",
        "1UcZz4H23FLisKS789337dqIwQ9etVX+jUIqtMUNJdqkmTn4miptCquSzq3r8eFsuUhHP/FB2XuANLlGE4Fxe0lh",
    ];

    const PKCS1: &str = "RSA PRIVATE KEY";
    const PKCS8: &str = "PRIVATE KEY";

    fn armor(label: &str, body: &str) -> String {
        format!("-----{} {label}-----\n{body}\n-----{} {label}-----\n", "BEGIN", "END")
    }

    pub(crate) fn pem_of(lines: &[&str]) -> String {
        armor(PKCS1, &lines.join("\n"))
    }

    fn key_one() -> AppKey {
        AppKey::from_pem(pem_of(KEY_ONE).as_bytes()).unwrap()
    }

    fn key_two() -> AppKey {
        AppKey::from_pem(pem_of(KEY_TWO).as_bytes()).unwrap()
    }

    fn public(key: &AppKey) -> Vec<u8> {
        key.pair.public().as_ref().to_vec()
    }

    /// DER's tag, length and value.
    fn der(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match value.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(value);
        out
    }

    /// A PKCS#1 key wrapped as PKCS#8: version 0, rsaEncryption, the key.
    fn pkcs8_of(pkcs1: &[u8]) -> Vec<u8> {
        let algorithm = der(0x30, &[&[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01][..], &[0x05, 0x00]].concat());
        der(0x30, &[&[0x02, 0x01, 0x00][..], &algorithm, &der(0x04, pkcs1)].concat())
    }

    /// The header and claims of a JWT whose signature `public` verifies, or nothing.
    fn verified(jwt: &str, public: &[u8]) -> Option<(serde_json::Value, serde_json::Value)> {
        let (signed, signature) = jwt.rsplit_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA256, public).verify(signed.as_bytes(), &signature).ok()?;
        let (header, claims) = signed.split_once('.')?;
        let json = |part: &str| serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok();
        Some((json(header)?, json(claims)?))
    }

    /// 2026-12-02T10:00:00Z.
    pub(crate) const T0: u64 = 1_796_205_600;

    #[test]
    fn the_jwt_is_rs256_over_the_claims_github_asks_for() {
        let key = key_one();
        let jwt = key.jwt(4242, T0).unwrap();
        assert_eq!(jwt.matches('.').count(), 2);
        let (header, claims) = verified(&jwt, &public(&key)).expect("the signature verifies under the key's public half");
        assert_eq!(header, serde_json::json!({"alg": "RS256", "typ": "JWT"}));
        assert_eq!(claims, serde_json::json!({"iat": T0 - 60, "exp": T0 + 480, "iss": 4242}));
        assert!(claims["iss"].is_u64(), "the app's id is a number");
        assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 540);
        assert_eq!(claims["iat"].as_u64().unwrap(), T0 - 60);
        // Another key's public half does not verify it, and a changed claim does not verify.
        assert!(verified(&jwt, &public(&key_two())).is_none());
        let (signed, signature) = jwt.rsplit_once('.').unwrap();
        let (head, _) = signed.split_once('.').unwrap();
        let forged = format!("{head}.{}.{signature}", URL_SAFE_NO_PAD.encode(format!(r#"{{"iat":{},"exp":{},"iss":1}}"#, T0 - 60, T0 + 480)));
        assert!(verified(&forged, &public(&key)).is_none());
    }

    #[test]
    fn a_key_is_read_in_either_form() {
        let pkcs1 = STANDARD.decode(KEY_ONE.concat()).unwrap();
        let wrapped = AppKey::from_pem(armor(PKCS8, &STANDARD.encode(pkcs8_of(&pkcs1))).as_bytes()).unwrap();
        // The same key: what one signs the other's public half verifies.
        assert_eq!(public(&wrapped), public(&key_one()));
        assert!(verified(&wrapped.jwt(1, T0).unwrap(), &public(&key_one())).is_some());
        // Windows line endings and space around the block are a file's, not the key's.
        assert!(AppKey::from_pem(format!("\n  {}\n\n", pem_of(KEY_ONE).replace('\n', "\r\n")).as_bytes()).is_ok());
    }

    #[test]
    fn what_is_not_one_rsa_key_in_pem_is_refused_without_a_byte_of_it() {
        let body = KEY_ONE.join("\n");
        let pkcs1 = STANDARD.decode(KEY_ONE.concat()).unwrap();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("not pem", KEY_ONE.concat().into_bytes()),
            ("der", pkcs1.clone()),
            ("another label", armor("EC PRIVATE KEY", &body).into_bytes()),
            ("encrypted", armor("ENCRYPTED PRIVATE KEY", &body).into_bytes()),
            ("a certificate", armor("CERTIFICATE", &body).into_bytes()),
            ("pkcs1 under the pkcs8 label", armor(PKCS8, &body).into_bytes()),
            ("pkcs8 under the pkcs1 label", armor(PKCS1, &STANDARD.encode(pkcs8_of(&pkcs1))).into_bytes()),
            ("cut short", armor(PKCS1, &KEY_ONE[..8].join("\n")).into_bytes()),
            ("not base64", armor(PKCS1, &format!("{body}\n!!!!")).into_bytes()),
            ("never closed", pem_of(KEY_ONE).split("-----END").next().unwrap().as_bytes().to_vec()),
            ("closed as another", pem_of(KEY_ONE).replace("END RSA", "END EC").into_bytes()),
            ("two keys", format!("{}{}", pem_of(KEY_ONE), pem_of(KEY_TWO)).into_bytes()),
            ("something after", format!("{}trailing", pem_of(KEY_ONE)).into_bytes()),
            ("something before", format!("leading\n{}", pem_of(KEY_ONE)).into_bytes()),
        ];
        for (what, pem) in cases {
            let e = AppKey::from_pem(&pem).expect_err(what);
            for line in KEY_ONE.iter().chain(KEY_TWO) {
                assert!(!e.contains(&line[..12]) && !e.contains(&line[40..52]), "{what}: {e}");
            }
            assert!(e.len() < 120, "{what}: {e}");
        }
    }

    #[test]
    fn an_expiry_is_read_as_rfc_3339_in_utc() {
        for (text, unix) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2026-12-02T10:00:00Z", T0),
            ("2016-07-11T22:14:10Z", 1_468_275_250),
            ("2000-02-29T12:34:56Z", 951_827_696),
            ("2024-02-29T23:59:59Z", 1_709_251_199),
            ("2038-01-19T03:14:08Z", 2_147_483_648),
            ("9999-12-31T23:59:59Z", 253_402_300_799),
            ("2026-12-02T10:00:00.000Z", T0),
            ("2026-12-02T10:00:00.5Z", T0),
        ] {
            assert_eq!(rfc3339_utc(text), Some(unix), "{text}");
        }
        for bad in [
            "",
            "2026-12-02",
            "2026-12-02T10:00:00",
            "2026-12-02T10:00:00z",
            "2026-12-02t10:00:00Z",
            "2026-12-02 10:00:00Z",
            "2026-12-02T10:00:00+00:00",
            "2026-12-02T10:00:00-07:00",
            "2026-12-02T10:00:00ZZ",
            "2026-12-02T10:00:00Z ",
            " 2026-12-02T10:00:00Z",
            "2026-12-02T10:00:00.Z",
            "2026-12-02T10:00:00.1234567890Z",
            "2026-12-02T10:00:0Z",
            "2026-12-02T10:0:00Z",
            "2026-13-02T10:00:00Z",
            "2026-00-02T10:00:00Z",
            "2026-12-00T10:00:00Z",
            "2026-12-32T10:00:00Z",
            "2026-11-31T10:00:00Z",
            "2026-02-29T10:00:00Z",
            "2100-02-29T10:00:00Z",
            "2026-12-02T24:00:00Z",
            "2026-12-02T10:60:00Z",
            "2026-12-02T10:00:60Z",
            "1969-12-31T23:59:59Z",
            "+026-12-02T10:00:00Z",
            "2026-1２-02T10:00:00Z",
            "2026/12/02T10:00:00Z",
            "1796205600",
        ] {
            assert_eq!(rfc3339_utc(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_token_is_fresh_until_five_minutes_or_a_quarter_of_its_life_before_its_end() {
        let entry = |life| Entry { token: Arc::new(Zeroizing::new("tok-1".into())), minted_at: T0, expires_at: T0 + life, born: T0 };
        let hour = entry(3600);
        assert!(hour.fresh(T0) && hour.fresh(T0 + 3299));
        assert!(!hour.fresh(T0 + 3300) && !hour.fresh(T0 + 3600) && !hour.fresh(T0 + 9999));
        let short = entry(8);
        assert!(short.fresh(T0 + 5));
        assert!(!short.fresh(T0 + 6) && !short.fresh(T0 + 8));
        // A clock that went back does not make a token stale, nor one that never ends.
        assert!(hour.fresh(T0 - 100));
        assert!(!entry(0).fresh(T0));
    }

    /// One request as the mock saw it.
    #[derive(Clone)]
    pub(crate) struct Call {
        method: Method,
        pub(crate) path: String,
        headers: HeaderMap,
        pub(crate) body: Bytes,
    }

    impl Call {
        pub(crate) fn header(&self, name: &str) -> &str {
            self.headers.get(name).map_or("", |v| v.to_str().unwrap())
        }

        fn json(&self) -> serde_json::Value {
            serde_json::from_slice(&self.body).unwrap()
        }

        fn jwt(&self) -> String {
            self.header("authorization").strip_prefix("Bearer ").unwrap().to_string()
        }
    }

    /// What the mock answers: after `delay`, and once `hold` (if any) lets one through.
    pub(crate) struct Reply {
        status: u16,
        body: String,
        /// Say, as GitHub does, that the token is for the one repository asked for.
        scoped: bool,
        delay: Duration,
        hold: Option<Arc<Semaphore>>,
        /// One more header on the answer.
        pub(crate) header: Option<(&'static str, &'static str)>,
    }

    pub(crate) fn reply(status: u16, body: impl Into<String>) -> Reply {
        Reply { status, body: body.into(), scoped: false, delay: Duration::ZERO, hold: None, header: None }
    }

    /// GitHub's answer to a mint that worked.
    pub(crate) fn granted(token: &str, expires_at: &str) -> Reply {
        Reply { scoped: true, ..reply(201, serde_json::json!({"token": token, "expires_at": expires_at}).to_string()) }
    }

    pub(crate) const IN_AN_HOUR: &str = "2026-12-02T11:00:00Z";

    /// A mock of GitHub's API on the loopback: every request is kept, and
    /// answered by `script` (which is told how many came before it).
    pub(crate) struct Mock {
        pub(crate) port: u16,
        calls: Arc<Mutex<Vec<Call>>>,
    }

    impl Mock {
        pub(crate) fn hits(&self) -> usize {
            self.calls.lock().unwrap().len()
        }

        pub(crate) fn call(&self, i: usize) -> Call {
            self.calls.lock().unwrap()[i].clone()
        }
    }

    async fn mock_on(tls: Option<Arc<rustls::ServerConfig>>, script: impl Fn(usize, &Call) -> Reply + Send + Sync + 'static) -> Mock {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::<Call>::new()));
        let script = Arc::new(script);
        let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
        let kept = Arc::clone(&calls);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                let (kept, script, acceptor) = (Arc::clone(&kept), Arc::clone(&script), acceptor.clone());
                tokio::spawn(async move {
                    let io: BoxIo = match acceptor {
                        Some(a) => match a.accept(stream).await {
                            Ok(s) => Box::new(s),
                            Err(_) => return,
                        },
                        None => Box::new(stream),
                    };
                    let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let (kept, script) = (Arc::clone(&kept), Arc::clone(&script));
                        async move {
                            let (head, body) = req.into_parts();
                            let call = Call { method: head.method, path: head.uri.to_string(), headers: head.headers, body: body.collect().await.unwrap().to_bytes() };
                            let n = {
                                let mut kept = kept.lock().unwrap();
                                kept.push(call.clone());
                                kept.len() - 1
                            };
                            let mut reply = script(n, &call);
                            if reply.scoped {
                                let mut body: serde_json::Value = serde_json::from_str(&reply.body).unwrap();
                                body["repository_selection"] = "selected".into();
                                body["repositories"] = serde_json::json!([{ "name": call.json()["repositories"][0] }]);
                                if body.get("permissions").is_none() {
                                    body["permissions"] = call.json()["permissions"].clone();
                                }
                                reply.body = body.to_string();
                            }
                            tokio::time::sleep(reply.delay).await;
                            if let Some(hold) = &reply.hold {
                                hold.acquire().await.unwrap().forget();
                            }
                            let mut answer = hyper::Response::builder().status(reply.status).header("content-type", "application/json");
                            if let Some((name, value)) = reply.header {
                                answer = answer.header(name, value);
                            }
                            Ok::<_, std::convert::Infallible>(answer.body(Full::new(Bytes::from(reply.body))).unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(io), service).await;
                });
            }
        });
        Mock { port, calls }
    }

    pub(crate) async fn mock(script: impl Fn(usize, &Call) -> Reply + Send + Sync + 'static) -> Mock {
        mock_on(None, script).await
    }

    fn app_named(name: &str, port: u16) -> App {
        let api = Target::new(Base::parse(&format!("http://127.0.0.1:{port}/api/v3")).unwrap(), true, None).unwrap();
        App::new(name.into(), 4242, api, Duration::from_secs(5), key_one())
    }

    fn app(port: u16) -> App {
        app_named("gh", port)
    }

    fn perms(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn write() -> BTreeMap<String, String> {
        perms(&[("contents", "write")])
    }

    /// A minter whose clock the test holds.
    pub(crate) fn minter_at(start: u64) -> (Minter, Arc<AtomicU64>) {
        let now = Arc::new(AtomicU64::new(start));
        let clock = Arc::clone(&now);
        (Minter::with_clock(Arc::new(move || clock.load(Ordering::SeqCst))), now)
    }

    #[tokio::test]
    async fn the_mint_asks_for_one_repository_and_its_permissions_and_nothing_wider() {
        let github = mock(|_, _| granted("tok-1", IN_AN_HOUR)).await;
        let (minter, _) = minter_at(T0);
        let app = app(github.port);
        let permissions = perms(&[("pull_requests", "write"), ("contents", "read")]);
        let token = minter.token(&app, &nothing_own(), 987, "widgets", &permissions).await.unwrap();
        assert_eq!(token.as_str(), "tok-1");
        assert_eq!(github.hits(), 1);
        let call = github.call(0);
        assert_eq!(call.method, Method::POST);
        assert_eq!(call.path, "/api/v3/app/installations/987/access_tokens");
        assert_eq!(call.header("accept"), "application/vnd.github+json");
        assert_eq!(call.header("user-agent"), "hostside-gateway");
        assert_eq!(call.header("x-github-api-version"), "2022-11-28");
        assert_eq!(call.header("content-type"), "application/json");
        assert_eq!(call.header("host"), format!("127.0.0.1:{}", github.port));
        assert_eq!(call.header("content-length"), call.body.len().to_string());
        // The body, byte for byte: one repository, the permissions in one order.
        assert_eq!(&call.body[..], br#"{"repositories":["widgets"],"permissions":{"contents":"read","pull_requests":"write"}}"#);
        assert_eq!(call.json()["repositories"].as_array().unwrap().len(), 1);
        // The bearer is the app's JWT, signed by its key, by the minter's clock.
        let (header, claims) = verified(&call.jwt(), &public(&key_one())).unwrap();
        assert_eq!(header["alg"], "RS256");
        assert_eq!(claims, serde_json::json!({"iat": T0 - 60, "exp": T0 + 480, "iss": 4242}));
        assert_eq!(minter.counts(), (1, 0));
    }

    #[tokio::test]
    async fn over_tls_the_mint_goes_to_the_named_host_under_the_given_roots() {
        let ca = Ca::new();
        let github = mock_on(Some(ca.server(&["api.test.example"], BOTH)), |_, _| granted("tok-tls", IN_AN_HOUR)).await;
        let over = |ca_file: Option<&std::path::Path>| {
            let (seam, asked) = resolver(vec![loopback()]);
            let api = Target::new(Base::parse(&format!("https://api.test.example:{}", github.port)).unwrap(), true, ca_file).unwrap().with_resolver(seam);
            (App::new("gh".into(), 4242, api, Duration::from_secs(5), key_one()), asked)
        };
        let (minter, _) = minter_at(T0);
        let (app, asked) = over(Some(ca.file.path()));
        assert_eq!(minter.token(&app, &nothing_own(), 987, "widgets", &write()).await.unwrap().as_str(), "tok-tls");
        let call = github.call(0);
        assert_eq!(call.path, "/app/installations/987/access_tokens");
        assert_eq!(call.header(HOST.as_str()), format!("api.test.example:{}", github.port));
        assert!(verified(&call.jwt(), &public(&key_one())).is_some());
        assert_eq!(*asked.lock().unwrap(), vec!["api.test.example.".to_string()]);

        // Under the public roots the same server is nobody: no JWT is sent to it.
        let (app, _) = over(None);
        assert_eq!(minter.token(&app, &nothing_own(), 987, "gadgets", &write()).await.err(), Some(MintError::Http(HttpError::Connect(ConnectError::Tls))));
        // And a name that resolves to a private address is refused when nobody vouches for it.
        let (seam, _) = resolver(vec![loopback()]);
        let api = Target::new(Base::parse(&format!("https://api.test.example:{}", github.port)).unwrap(), false, Some(ca.file.path())).unwrap().with_resolver(seam);
        let app = App::new("gh".into(), 4242, api, Duration::from_secs(5), key_one());
        assert_eq!(minter.token(&app, &nothing_own(), 987, "gizmos", &write()).await.err(), Some(MintError::Http(HttpError::Connect(ConnectError::Refused))));
        assert_eq!(github.hits(), 1);
        assert_eq!(minter.counts(), (1, 2));
    }

    #[tokio::test]
    async fn an_ask_for_no_one_repository_or_no_permission_is_never_sent() {
        let github = mock(|_, _| granted("tok-wide", IN_AN_HOUR)).await;
        let (minter, _) = minter_at(T0);
        let app = app(github.port);
        let own = nothing_own();
        assert_eq!(minter.token(&app, &own, 987, "widgets", &BTreeMap::new()).await.err(), Some(MintError::Unscoped));
        let long = "a".repeat(129);
        for repo in ["", ".", "..", "owner/widgets", "widgets,gadgets", "wid gets", "widgets\"", "wid\u{e9}gets", "*", long.as_str()] {
            assert_eq!(minter.token(&app, &own, 987, repo, &write()).await.err(), Some(MintError::Unscoped), "{repo:?}");
        }
        for permissions in [perms(&[("", "read")]), perms(&[("contents", "")]), perms(&[("contents", "read"), ("issues", "")]), perms(&[("Contents", "read")]), perms(&[("contents", "read write")]), perms(&[("con\"tents", "read")])] {
            assert_eq!(minter.token(&app, &own, 987, "widgets", &permissions).await.err(), Some(MintError::Unscoped), "{permissions:?}");
        }
        assert_eq!(github.hits(), 0, "nothing reached the network");
        assert_eq!(minter.counts(), (0, 0));
        assert_eq!(minter.cache().slots.len(), 0);
        // The names GitHub's repositories do have are asked for.
        for repo in ["widgets", "a", "wid.gets_2-x", ".github", "Widgets"] {
            assert!(minter.token(&app, &own, 987, repo, &write()).await.is_ok(), "{repo}");
        }
    }

    #[tokio::test]
    async fn anything_but_a_201_with_a_token_and_an_expiry_to_come_is_refused() {
        let own = nothing_own();
        for status in [200u16, 202, 204, 301, 302, 400, 401, 403, 404, 422, 500, 503] {
            let github = mock(move |_, _| reply(status, serde_json::json!({"token": "tok-1", "expires_at": IN_AN_HOUR}).to_string())).await;
            let (minter, _) = minter_at(T0);
            assert_eq!(minter.token(&app(github.port), &own, 987, "widgets", &write()).await.err(), Some(MintError::Status(status)));
            assert_eq!(minter.counts(), (0, 1));
        }
        let bad_answers = [
            String::new(),
            "not json".to_string(),
            "[]".to_string(),
            r#"{"expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok-1"}"#.to_string(),
            r#"{"token":null,"expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":12345,"expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"","expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok 1","expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok-1\r\nx-injected: 1","expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok-1\u0000","expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok-1\u007f","expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok-é","expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"soon"}"#.to_string(),
            r#"{"token":"tok-1","expires_at":1796209200}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00+00:00"}"#.to_string(),
            // An expiry that is now, or gone.
            r#"{"token":"tok-1","expires_at":"2026-12-02T10:00:00Z"}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T09:59:59Z"}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2016-07-11T22:14:10Z"}"#.to_string(),
            // A token that says it is for more than was asked, or for something else.
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"all"}"#.to_string(),
            // An answer that does not say what the token is for is one that might be for anything.
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z"}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected"}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repositories":[{"name":"widgets"}]}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"all","repositories":[{"name":"widgets"}]}"#.to_string(),
            // Or names the one repository and does not say what the token may do.
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected","repositories":[{"name":"widgets"}]}"#.to_string(),
            // Or says it may do more than was asked (`contents: write` was).
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected","repositories":[{"name":"widgets"}],"permissions":{"contents":"write","workflows":"write"}}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected","repositories":[{"name":"widgets"}],"permissions":{"contents":"admin"}}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected","repositories":[{"name":"widgets"}],"permissions":{"metadata":"write","contents":"write"}}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected","repositories":[{"name":"widgets"},{"name":"gadgets"}]}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected","repositories":[{"name":"gadgets"}]}"#.to_string(),
            r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","repository_selection":"selected","repositories":[]}"#.to_string(),
        ];
        for body in bad_answers {
            let shown = body.clone();
            let github = mock(move |_, _| reply(201, body.clone())).await;
            let (minter, _) = minter_at(T0);
            assert_eq!(minter.token(&app(github.port), &own, 987, "widgets", &write()).await.err(), Some(MintError::BadAnswer), "{shown}");
            assert_eq!(minter.counts(), (0, 1));
        }
        // GitHub's own full answer, with what it says the token is for, is taken.
        let full = r#"{"token":"tok-1","expires_at":"2026-12-02T11:00:00Z","permissions":{"contents":"write","metadata":"read"},"repository_selection":"selected","repositories":[{"id":1,"name":"Widgets","full_name":"acme/Widgets"}]}"#;
        let github = mock(move |_, _| reply(201, full)).await;
        let (minter, _) = minter_at(T0);
        assert_eq!(minter.token(&app(github.port), &own, 987, "widgets", &write()).await.unwrap().as_str(), "tok-1");

        // An answer over 64 KiB is not read to its end.
        let github = mock(|_, _| reply(201, serde_json::json!({"token": "tok-1", "expires_at": IN_AN_HOUR, "padding": "x".repeat(MAX_ANSWER)}).to_string())).await;
        let (minter, _) = minter_at(T0);
        assert_eq!(minter.token(&app(github.port), &own, 987, "widgets", &write()).await.err(), Some(MintError::Http(HttpError::TooLarge)));
        // An API that is not there, and one that never answers.
        let closed = ClosedPort::new();
        assert_eq!(minter.token(&app(closed.port()), &own, 987, "widgets", &write()).await.err(), Some(MintError::Http(HttpError::Connect(ConnectError::Connect))));
        let hold = Arc::new(Semaphore::new(0));
        let held = Arc::clone(&hold);
        let github = mock(move |_, _| Reply { hold: Some(Arc::clone(&held)), ..granted("tok-1", IN_AN_HOUR) }).await;
        let mut slow = app(github.port);
        slow.timeout = Duration::from_millis(200);
        assert_eq!(minter.token(&slow, &own, 987, "widgets", &write()).await.err(), Some(MintError::Http(HttpError::Timeout)));
    }

    #[tokio::test]
    async fn a_token_is_held_for_its_app_installation_repository_and_permissions_and_no_other() {
        let github = mock(|n, _| granted(&format!("tok-{n}"), IN_AN_HOUR)).await;
        let (minter, _) = minter_at(T0);
        let own = nothing_own();
        let gh = app(github.port);
        let first = minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap();
        assert_eq!(first.as_str(), "tok-0");
        // The same four again: the same token, and nothing asked of GitHub.
        for _ in 0..5 {
            assert!(Arc::ptr_eq(&first, &minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap()));
        }
        assert_eq!(github.hits(), 1);
        // Any one of the four differing is another token, asked for as itself.
        assert_eq!(minter.token(&gh, &own, 987, "gadgets", &write()).await.unwrap().as_str(), "tok-1");
        assert_eq!(github.call(1).json()["repositories"], serde_json::json!(["gadgets"]));
        assert_eq!(minter.token(&gh, &own, 987, "widgets", &perms(&[("contents", "read")])).await.unwrap().as_str(), "tok-2");
        assert_eq!(github.call(2).json()["permissions"], serde_json::json!({"contents": "read"}));
        assert_eq!(minter.token(&gh, &own, 987, "widgets", &perms(&[("contents", "write"), ("issues", "write")])).await.unwrap().as_str(), "tok-3");
        assert_eq!(github.call(3).json()["permissions"], serde_json::json!({"contents": "write", "issues": "write"}));
        assert_eq!(minter.token(&gh, &own, 988, "widgets", &write()).await.unwrap().as_str(), "tok-4");
        assert_eq!(github.call(4).path, "/api/v3/app/installations/988/access_tokens");
        assert_eq!(minter.token(&app_named("gh-other", github.port), &own, 987, "widgets", &write()).await.unwrap().as_str(), "tok-5");
        assert_eq!(github.hits(), 6);
        // And each is still held as its own.
        assert_eq!(minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap().as_str(), "tok-0");
        assert_eq!(minter.token(&gh, &own, 987, "gadgets", &write()).await.unwrap().as_str(), "tok-1");
        assert_eq!(minter.token(&gh, &own, 987, "widgets", &perms(&[("contents", "read")])).await.unwrap().as_str(), "tok-2");
        assert_eq!(minter.token(&gh, &own, 988, "widgets", &write()).await.unwrap().as_str(), "tok-4");
        assert_eq!(github.hits(), 6);
        assert_eq!(minter.counts(), (6, 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn evict_never_waits_behind_a_mint_and_the_mint_is_kept() {
        let hold = Arc::new(Semaphore::new(0));
        let held = Arc::clone(&hold);
        let github = mock(move |n, _| Reply { hold: (n == 1).then(|| Arc::clone(&held)), ..granted(&format!("tok-{n}"), IN_AN_HOUR) }).await;
        let (minter, now) = minter_at(T0);
        let minter = Arc::new(minter);
        let (gh, own) = (Arc::new(app(github.port)), Arc::new(nothing_own()));
        let old = minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap();
        // The token is due for a new one; the ask for it is held at the code host.
        now.store(T0 + 3300, Ordering::SeqCst);
        let asking = {
            let (minter, gh, own) = (Arc::clone(&minter), Arc::clone(&gh), Arc::clone(&own));
            tokio::spawn(async move { minter.token(&gh, &own, 987, "widgets", &write()).await })
        };
        while github.hits() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // A caller with a 401 to the old token in hand is not kept waiting for that ask: evict is
        // not async, and with the lock taken it returns and forgets nothing.
        minter.evict("gh", 987, "widgets", &write(), &old);
        assert!(!asking.is_finished());
        hold.add_permits(1);
        let new = asking.await.unwrap().unwrap();
        assert_eq!(new.as_str(), "tok-1");
        // What the ask brought back is held, and is handed to the next caller.
        assert!(Arc::ptr_eq(&new, &minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap()));
        assert_eq!((github.hits(), minter.counts()), (2, (2, 0)));
    }

    async fn held(minter: &Minter, gh: &App, own: &Own) -> String {
        minter.token(gh, own, 987, "widgets", &write()).await.unwrap().as_str().to_string()
    }

    #[tokio::test]
    async fn a_token_is_minted_again_before_it_expires() {
        // An hour's token: asked for again once five minutes are left.
        let github = mock(|n, _| granted(&format!("tok-{n}"), ["2026-12-02T11:00:00Z", "2026-12-02T11:55:00Z", "2026-12-02T12:55:00Z"][n])).await;
        let (minter, now) = minter_at(T0);
        let own = nothing_own();
        let gh = app(github.port);
        assert_eq!(held(&minter, &gh, &own).await, "tok-0");
        now.store(T0 + 3299, Ordering::SeqCst);
        assert_eq!(held(&minter, &gh, &own).await, "tok-0");
        assert_eq!(github.hits(), 1);
        now.store(T0 + 3300, Ordering::SeqCst);
        assert_eq!(held(&minter, &gh, &own).await, "tok-1");
        assert_eq!(github.hits(), 2);
        // The new one's JWT is of the new time.
        assert_eq!(verified(&github.call(1).jwt(), &public(&key_one())).unwrap().1["iat"], T0 + 3300 - 60);
        // Long after it has expired, too.
        now.store(T0 + 7000, Ordering::SeqCst);
        assert_eq!(held(&minter, &gh, &own).await, "tok-2");
        assert_eq!(github.hits(), 3);

        // A mock's eight seconds: a quarter of its life before the end.
        let github = mock(|n, _| granted(&format!("short-{n}"), ["2026-12-02T10:00:08Z", "2026-12-02T10:00:14Z"][n])).await;
        let (minter, now) = minter_at(T0);
        let gh = app(github.port);
        assert_eq!(held(&minter, &gh, &own).await, "short-0");
        now.store(T0 + 5, Ordering::SeqCst);
        assert_eq!(held(&minter, &gh, &own).await, "short-0");
        now.store(T0 + 6, Ordering::SeqCst);
        assert_eq!(held(&minter, &gh, &own).await, "short-1");
        assert_eq!(github.hits(), 2);
    }

    #[tokio::test]
    async fn a_token_is_new_for_five_seconds_and_a_call_it_was_refused_is_made_again_twice_at_most() {
        let github = mock(|n, _| granted(&format!("tok-{}", n + 1), IN_AN_HOUR)).await;
        let (minter, now) = minter_at(T0);
        let (app, own) = (app(github.port), nothing_own());
        let (token, born) = minter.token_born(&app, &own, 987, "widgets", &write()).await.unwrap();
        assert_eq!(token.as_str(), "tok-1");
        // New: one second's wait, then two, then no more, however new the token still is.
        let (first, second) = (Again::After(Duration::from_secs(1)), Again::After(Duration::from_secs(2)));
        assert_eq!((minter.again(born, 0), minter.again(born, 1)), (first, second));
        assert_eq!((minter.again(born, 2), minter.again(born, 3), minter.again(born, usize::MAX)), (Again::Spent, Again::Spent, Again::Spent));
        assert_eq!(minter.repeats(), 0, "judging counts nothing: a call made again says so ([`Minter::made_again`])");
        // By the minter's clock, read when it is asked: new in its fifth second, not after.
        now.store(T0 + NEW_FOR_SECS - 1, Ordering::SeqCst);
        assert_eq!((minter.again(born, 0), minter.again(born, 2)), (first, Again::Spent));
        for later in [NEW_FOR_SECS, NEW_FOR_SECS + 1, 3000, u64::MAX - T0] {
            now.store(T0 + later, Ordering::SeqCst);
            assert_eq!((minter.again(born, 0), minter.again(born, 1), minter.again(born, 2)), (Again::Old, Again::Old, Again::Old), "{later}");
        }
        assert_eq!(minter.repeats(), 0);
        minter.made_again();
        assert_eq!(minter.repeats(), 1);
        // The token held is handed out with the time it was minted, not the time it is handed out:
        // an old token is no newer for being asked for again.
        now.store(T0 + 60, Ordering::SeqCst);
        let (again, held) = minter.token_born(&app, &own, 987, "widgets", &write()).await.unwrap();
        assert!(Arc::ptr_eq(&again, &token) && held == born);
        assert_eq!(minter.again(held, 0), Again::Old);
        // One minted now is new now.
        let (other, young) = minter.token_born(&app, &own, 987, "gadgets", &write()).await.unwrap();
        assert_eq!(other.as_str(), "tok-2");
        assert_eq!(minter.again(young, 0), first);
        // A clock that went back leaves it new, and the waits are still two.
        now.store(T0 - 100, Ordering::SeqCst);
        assert_eq!((minter.again(young, 1), minter.again(young, 2)), (second, Again::Spent));
        // Nothing here asked the code host for anything but the two tokens, or forgot one.
        assert_eq!((github.hits(), minter.counts(), minter.repeats()), (2, (2, 0), 1));

        // A test's waits, and none: with none, no token is new and nothing is made again.
        minter.set_new_waits(&[Duration::from_millis(3)]);
        assert_eq!((minter.again(young, 0), minter.again(young, 1)), (Again::After(Duration::from_millis(3)), Again::Spent));
        minter.set_new_waits(&[]);
        assert_eq!((minter.again(young, 0), minter.again(young, 1)), (Again::Old, Again::Old));
        // What a gateway that is serving waits: the constants, which no setting reaches.
        assert_eq!(NEW_WAITS, [Duration::from_secs(1), Duration::from_secs(2)]);
        assert_eq!(NEW_FOR_SECS, 5);
        assert_eq!(*Minter::new().new_waits.lock().unwrap(), NEW_WAITS);

        // And they can only shrink the rule: no more waits than the built-in ones, none longer.
        let hour = Duration::from_secs(3600);
        minter.set_new_waits(&[hour, hour, hour, hour]);
        assert_eq!(*minter.new_waits.lock().unwrap(), NEW_WAITS);
        minter.set_new_waits(&[Duration::from_millis(5), hour]);
        assert_eq!(*minter.new_waits.lock().unwrap(), [Duration::from_millis(5), NEW_WAITS[1]]);
    }

    #[tokio::test]
    async fn a_token_is_new_from_when_its_mint_returned() {
        // The mint is answered slowly: the clock reads T0 when it was asked and T0 + 9 when the
        // answer came back. The token has been in hand for no time, and is as new as any.
        let (minter, now) = minter_at(T0);
        let clock = Arc::clone(&now);
        let github = mock(move |_, _| {
            clock.store(T0 + 9, Ordering::SeqCst);
            granted("tok-1", IN_AN_HOUR)
        })
        .await;
        let (app, own) = (app(github.port), nothing_own());
        let (_, born) = minter.token_born(&app, &own, 987, "widgets", &write()).await.unwrap();
        assert_eq!(minter.again(born, 0), Again::After(Duration::from_secs(1)));
        // It stays new for as long as any other, counted from there.
        now.store(T0 + 9 + NEW_FOR_SECS - 1, Ordering::SeqCst);
        assert_eq!(minter.again(born, 0), Again::After(Duration::from_secs(1)));
        now.store(T0 + 9 + NEW_FOR_SECS, Ordering::SeqCst);
        assert_eq!(minter.again(born, 0), Again::Old);
        // The one held is handed out with that same time, and is judged by the expiry as before.
        let (_, held) = minter.token_born(&app, &own, 987, "widgets", &write()).await.unwrap();
        assert_eq!((held, github.hits()), (born, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sixteen_callers_for_one_key_cause_one_mint() {
        let github = mock(|n, _| Reply { delay: Duration::from_millis(150), ..granted(&format!("tok-{n}"), IN_AN_HOUR) }).await;
        let minter = Arc::new(minter_at(T0).0);
        let app = Arc::new(app(github.port));
        let own = Arc::new(nothing_own());
        let callers: Vec<_> = (0..16)
            .map(|_| {
                let (minter, app, own) = (Arc::clone(&minter), Arc::clone(&app), Arc::clone(&own));
                tokio::spawn(async move { minter.token(&app, &own, 987, "widgets", &write()).await })
            })
            .collect();
        let mut tokens = Vec::new();
        for caller in callers {
            tokens.push(caller.await.unwrap().unwrap());
        }
        assert_eq!(github.hits(), 1, "one ask for sixteen callers");
        assert!(tokens.iter().all(|t| Arc::ptr_eq(t, &tokens[0]) && t.as_str() == "tok-0"));
        assert_eq!(minter.counts(), (1, 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_mint_is_shared_by_those_waiting_and_kept_for_nobody() {
        // The first ask is held at GitHub until all sixteen callers are waiting on it.
        let hold = Arc::new(Semaphore::new(0));
        let held = Arc::clone(&hold);
        let github = mock(move |n, _| match n {
            0 => Reply { hold: Some(Arc::clone(&held)), ..reply(503, "{}") },
            _ => granted(&format!("tok-{n}"), IN_AN_HOUR),
        })
        .await;
        let minter = Arc::new(minter_at(T0).0);
        let app = Arc::new(app(github.port));
        let own = Arc::new(nothing_own());
        let callers: Vec<_> = (0..16)
            .map(|_| {
                let (minter, app, own) = (Arc::clone(&minter), Arc::clone(&app), Arc::clone(&own));
                tokio::spawn(async move { minter.token(&app, &own, 987, "widgets", &write()).await })
            })
            .collect();
        // Each caller holds the key's slot, and the cache holds it once more.
        while github.hits() < 1 || minter.cache().slots.values().next().map_or(0, |(slot, _)| Arc::strong_count(slot)) < 17 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        hold.add_permits(1);
        for caller in callers {
            assert_eq!(caller.await.unwrap().err(), Some(MintError::Status(503)));
        }
        assert_eq!(github.hits(), 1, "sixteen callers did not become sixteen asks of an API that is failing");
        assert_eq!(minter.counts(), (0, 1));
        // The failure was not kept: the next caller asks, and is answered.
        assert_eq!(minter.token(&app, &own, 987, "widgets", &write()).await.unwrap().as_str(), "tok-1");
        assert_eq!(github.hits(), 2);
        assert_eq!(minter.counts(), (1, 1));
    }

    #[tokio::test]
    async fn every_failed_mint_is_tried_again_by_the_next_caller() {
        let github = mock(|n, _| if n < 3 { reply(500, "{}") } else { granted("tok-1", IN_AN_HOUR) }).await;
        let (minter, _) = minter_at(T0);
        let (gh, own) = (app(github.port), nothing_own());
        for _ in 0..3 {
            assert_eq!(minter.token(&gh, &own, 987, "widgets", &write()).await.err(), Some(MintError::Status(500)));
        }
        assert_eq!(minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap().as_str(), "tok-1");
        assert_eq!(github.hits(), 4);
        assert_eq!(minter.counts(), (1, 3));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn callers_for_different_keys_do_not_wait_on_each_other() {
        // The ask for "slow" is held at GitHub until the test lets it go.
        let hold = Arc::new(Semaphore::new(0));
        let held = Arc::clone(&hold);
        let github = mock(move |_, call| {
            let repo = call.json()["repositories"][0].as_str().unwrap().to_string();
            Reply { hold: (repo == "slow").then(|| Arc::clone(&held)), ..granted(&format!("tok-{repo}"), IN_AN_HOUR) }
        })
        .await;
        let minter = Arc::new(minter_at(T0).0);
        let app = Arc::new(app(github.port));
        let own = Arc::new(nothing_own());
        let slow = {
            let (minter, app, own) = (Arc::clone(&minter), Arc::clone(&app), Arc::clone(&own));
            tokio::spawn(async move { minter.token(&app, &own, 987, "slow", &write()).await })
        };
        while github.hits() < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // While it is held: another repository, other permissions, another installation, all answered.
        let quick = tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(minter.token(&app, &own, 987, "quick", &write()).await.unwrap().as_str(), "tok-quick");
            assert_eq!(minter.token(&app, &own, 988, "quick", &write()).await.unwrap().as_str(), "tok-quick");
            assert_eq!(minter.token(&app, &own, 987, "quick", &perms(&[("contents", "read")])).await.unwrap().as_str(), "tok-quick");
            // And the cache's other work goes on.
            minter.evict("gh", 987, "nothing", &write(), &Arc::new(Zeroizing::new("none".into())));
            assert_eq!(minter.counts().0, 3);
        })
        .await;
        assert!(quick.is_ok(), "another key's caller waited on the held one");
        assert!(!slow.is_finished());
        hold.add_permits(1);
        assert_eq!(slow.await.unwrap().unwrap().as_str(), "tok-slow");
    }

    #[tokio::test]
    async fn a_caller_that_gives_up_leaves_the_key_free_for_the_next() {
        let hold = Arc::new(Semaphore::new(0));
        let held = Arc::clone(&hold);
        let github = mock(move |n, _| Reply { hold: (n == 0).then(|| Arc::clone(&held)), ..granted(&format!("tok-{n}"), IN_AN_HOUR) }).await;
        let (minter, _) = minter_at(T0);
        let (gh, own, write) = (app(github.port), nothing_own(), write());
        // The first caller is dropped mid-ask (its grant was withdrawn, say): once its ask is at GitHub, not
        // after a set time. Dropped before that, it would leave the held answer to the next caller.
        let asked = async {
            while github.hits() < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            answer = minter.token(&gh, &own, 987, "widgets", &write) => panic!("the held ask ended: {:?}", answer.err()),
            () = asked => {}
        }
        let next = tokio::time::timeout(Duration::from_secs(10), minter.token(&gh, &own, 987, "widgets", &write)).await;
        assert_eq!(next.expect("the key was left taken").unwrap().as_str(), "tok-1");
        assert_eq!(minter.counts(), (1, 0));
    }

    #[tokio::test]
    async fn evict_forgets_one_entry_and_flush_forgets_all() {
        let github = mock(|n, _| granted(&format!("tok-{n}"), IN_AN_HOUR)).await;
        let (minter, _) = minter_at(T0);
        let (gh, own) = (app(github.port), nothing_own());
        let widgets = minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap();
        let gadgets = minter.token(&gh, &own, 987, "gadgets", &write()).await.unwrap();
        // Evicting what is not held changes nothing.
        minter.evict("gh", 987, "widgets", &perms(&[("contents", "read")]), &widgets);
        minter.evict("gh", 988, "widgets", &write(), &widgets);
        minter.evict("gh-other", 987, "widgets", &write(), &widgets);
        assert!(Arc::ptr_eq(&widgets, &minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap()));
        assert_eq!(github.hits(), 2);
        // Nor does evicting a token that is not the one held, even one of the same words.
        minter.evict("gh", 987, "widgets", &write(), &gadgets);
        minter.evict("gh", 987, "widgets", &write(), &Arc::new(Zeroizing::new(widgets.as_str().to_string())));
        assert!(Arc::ptr_eq(&widgets, &minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap()));
        assert_eq!(github.hits(), 2);
        // Evicting one leaves the other.
        minter.evict("gh", 987, "widgets", &write(), &widgets);
        let newer = minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap();
        assert_eq!(newer.as_str(), "tok-2");
        assert!(Arc::ptr_eq(&gadgets, &minter.token(&gh, &own, 987, "gadgets", &write()).await.unwrap()));
        assert_eq!(github.hits(), 3);
        // A late eviction of the token that was refused leaves the newer one a caller minted since.
        minter.evict("gh", 987, "widgets", &write(), &widgets);
        assert!(Arc::ptr_eq(&newer, &minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap()));
        assert_eq!(github.hits(), 3);
        // A flush leaves none, and what the cache held is let go of.
        let before = Arc::strong_count(&gadgets);
        minter.flush();
        assert_eq!(Arc::strong_count(&gadgets), before - 1);
        assert_eq!(minter.cache().slots.len(), 0);
        assert_eq!(minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap().as_str(), "tok-3");
        assert_eq!(minter.token(&gh, &own, 987, "gadgets", &write()).await.unwrap().as_str(), "tok-4");
        assert_eq!(github.hits(), 5);
    }

    #[tokio::test]
    async fn a_reloaded_key_signs_the_next_mint() {
        let github = mock(|n, _| granted(&format!("tok-{n}"), IN_AN_HOUR)).await;
        let (minter, _) = minter_at(T0);
        let (gh, own) = (app(github.port), nothing_own());
        minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap();
        // The reload, as SIGHUP does it: the new key, and nothing held from the old.
        gh.set_key(key_two());
        minter.flush();
        assert_eq!(minter.token(&gh, &own, 987, "widgets", &write()).await.unwrap().as_str(), "tok-1");
        assert_eq!(github.hits(), 2);
        let (old, new) = (public(&key_one()), public(&key_two()));
        assert!(verified(&github.call(0).jwt(), &old).is_some() && verified(&github.call(0).jwt(), &new).is_none());
        assert!(verified(&github.call(1).jwt(), &new).is_some() && verified(&github.call(1).jwt(), &old).is_none());
    }

    #[tokio::test]
    async fn the_cache_holds_128_and_the_least_recently_used_goes_first() {
        let github = mock(|n, _| granted(&format!("tok-{n}"), IN_AN_HOUR)).await;
        let (minter, _) = minter_at(T0);
        let (gh, own) = (app(github.port), nothing_own());
        for i in 0..MAX_ENTRIES {
            minter.token(&gh, &own, 987, &format!("r{i}"), &write()).await.unwrap();
        }
        assert_eq!((github.hits(), minter.cache().slots.len()), (128, 128));
        // r0 is used again, so r1 is now the one longest unused.
        assert_eq!(minter.token(&gh, &own, 987, "r0", &write()).await.unwrap().as_str(), "tok-0");
        assert_eq!(github.hits(), 128);
        minter.token(&gh, &own, 987, "one-more", &write()).await.unwrap();
        assert_eq!((github.hits(), minter.cache().slots.len()), (129, 128));
        assert_eq!(minter.token(&gh, &own, 987, "r0", &write()).await.unwrap().as_str(), "tok-0");
        assert_eq!(minter.token(&gh, &own, 987, "r2", &write()).await.unwrap().as_str(), "tok-2");
        assert_eq!(github.hits(), 129, "r0 and r2 were still held");
        assert_eq!(minter.token(&gh, &own, 987, "r1", &write()).await.unwrap().as_str(), "tok-129");
        assert_eq!(minter.cache().slots.len(), 128);
        // However many are asked for, no more are held.
        for i in 0..300 {
            minter.token(&gh, &own, 987, &format!("more{i}"), &write()).await.unwrap();
        }
        assert_eq!(minter.cache().slots.len(), 128);
    }

    #[tokio::test]
    async fn a_key_that_failed_goes_before_one_that_holds_a_token() {
        let github = mock(|_, call| match call.json()["repositories"][0].as_str().unwrap() {
            "missing" => reply(422, "{}"),
            repo => granted(&format!("tok-{repo}"), IN_AN_HOUR),
        })
        .await;
        let (minter, _) = minter_at(T0);
        let (gh, own) = (app(github.port), nothing_own());
        for i in 0..MAX_ENTRIES - 1 {
            minter.token(&gh, &own, 987, &format!("r{i}"), &write()).await.unwrap();
        }
        // The newest entry holds nothing: it goes first, and the oldest token stays.
        assert_eq!(minter.token(&gh, &own, 987, "missing", &write()).await.err(), Some(MintError::Status(422)));
        minter.token(&gh, &own, 987, "one-more", &write()).await.unwrap();
        let hits = github.hits();
        assert_eq!(minter.token(&gh, &own, 987, "r0", &write()).await.unwrap().as_str(), "tok-r0");
        assert_eq!(github.hits(), hits);
    }

    #[tokio::test]
    async fn no_token_jwt_or_key_byte_is_in_any_debug_display_or_error() {
        // GitHub (or something in its place) answers with secrets in every body, good and bad.
        let secret = "tok-very-secret-1";
        let github = mock(move |n, call| {
            let echo = serde_json::json!({"token": secret, "expires_at": if n == 2 { "never" } else { IN_AN_HOUR }, "message": call.header("authorization")}).to_string();
            Reply { scoped: n == 0, ..reply([201, 500, 201, 401, 201][n], if n == 4 { format!("{secret} {}", call.header("authorization")) } else { echo }) }
        })
        .await;
        let (minter, _) = minter_at(T0);
        let (gh, own) = (app(github.port), nothing_own());
        let mut shown = Vec::new();
        let token = minter.token(&gh, &own, 987, "r0", &write()).await.unwrap();
        assert_eq!(token.as_str(), secret);
        for i in 1..5 {
            let e = minter.token(&gh, &own, 987, &format!("r{i}"), &write()).await.unwrap_err();
            shown.push(format!("{e:?} {e} {}", e.word()));
        }
        assert_eq!(github.hits(), 5);
        // Every error there is, in every way it can be written.
        use ConnectError::*;
        for c in [Refused, NoAnswer, Lookup, Connect, Tls, Timeout] {
            shown.push(format!("{c:?} {c} {}", c.word()));
            let (h, m) = (HttpError::Connect(c), MintError::Http(HttpError::Connect(c)));
            shown.push(format!("{h:?} {h} {} {m:?} {m} {}", h.word(), m.word()));
        }
        for h in [HttpError::Timeout, HttpError::Protocol, HttpError::TooLarge] {
            shown.push(format!("{h:?} {h} {} {:?} {}", h.word(), MintError::Http(h), MintError::Http(h)));
        }
        for m in [MintError::Status(401), MintError::Status(404), MintError::Status(500), MintError::BadAnswer, MintError::Sign, MintError::Unscoped] {
            shown.push(format!("{m:?} {m} {}", m.word()));
        }
        // What is Debug among what holds or stands near a secret: the key, and the target.
        let key = key_one();
        shown.push(format!("{key:?} {:?} {:?}", gh.api, Arc::new(key_two())));
        // The key's errors, for files that hold most of a real key.
        for pem in [pem_of(KEY_ONE).replace("RSA ", ""), pem_of(KEY_ONE).replacen('M', "!", 1), pem_of(&KEY_ONE[..10]), format!("{}{}", pem_of(KEY_ONE), pem_of(KEY_TWO))] {
            shown.push(AppKey::from_pem(pem.as_bytes()).unwrap_err());
        }
        // A secret file's error, for a file that holds the token.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wide");
        std::fs::write(&path, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        shown.push(crate::secret::read(&path).unwrap_err());
        shown.push(crate::secret::read_pem(&path).unwrap_err());

        let jwts: Vec<String> = (0..5).map(|i| github.call(i).jwt()).collect();
        let key_text = KEY_ONE.concat();
        let key_bytes = STANDARD.decode(&key_text).unwrap();
        let key_hex: String = key_bytes.iter().map(|b| format!("{b:02x}")).collect();
        for line in &shown {
            assert!(!line.contains(secret) && !line.contains("very-secret"), "{line}");
            for jwt in &jwts {
                // Whole, and by any of its three parts.
                assert!(!line.contains(jwt.as_str()), "{line}");
                assert!(jwt.split('.').all(|part| !line.contains(part)), "{line}");
            }
            for at in (0..key_text.len() - 16).step_by(16) {
                assert!(!line.contains(&key_text[at..at + 16]), "{line}");
            }
            for at in (0..key_hex.len() - 16).step_by(16) {
                assert!(!line.to_ascii_lowercase().contains(&key_hex[at..at + 16]), "{line}");
            }
        }
        assert_eq!(format!("{key:?}"), "AppKey(..)");
    }

    #[test]
    fn the_words_are_a_closed_list() {
        let words: Vec<&str> = [MintError::Status(401), MintError::Status(403), MintError::Status(404), MintError::Status(422), MintError::Status(500), MintError::Status(200), MintError::BadAnswer, MintError::Sign, MintError::Unscoped]
            .iter()
            .map(|e| e.word())
            .collect();
        assert_eq!(words, ["mint_unauthorized", "mint_refused", "mint_refused", "mint_refused", "mint_failed", "mint_failed", "bad_answer", "sign_failed", "unscoped"]);
        assert_eq!(MintError::Http(HttpError::Timeout).word(), "timeout");
        assert_eq!(MintError::Http(HttpError::Connect(ConnectError::Refused)).to_string(), "address_refused");
    }
}
