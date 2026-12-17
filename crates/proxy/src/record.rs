//! The connection records of one session (HS-111; SPEC.md, *The audit*;
//! ADR-0011): one per connection attempt the proxy accepts, refusals and
//! failures included, bounded in memory, handed to the runner alone through
//! the control channel's `connections` answers (docs/runner.md, *The proxy's
//! process*). Never the log, never `counters`: a record holds a hostname
//! (G-9).
//!
//! The bound: at most [`ROWS_MAX`] individual records are kept, and of those
//! at most [`REFUSED_MAX`] are attempts that never became a granted tunnel.
//! At the bound a granted tunnel takes precedence over a refused attempt: an
//! attempt takes a place at its acceptance while one is free; with every
//! place taken, a place is given only to an attempt that is *granted* (a
//! refused-only record gives way to it then, never before its class is
//! known: an attempt that arrives at a full store and is refused evicts
//! nothing), and a refused-only attempt that ends while [`REFUSED_MAX`] are
//! retained is the total's. Which attempts of a class are kept is not
//! promised (SPEC.md, *Connection audit*: not the first accepted, nor the
//! first ended); which record gives way below is the store's own choice, not
//! a contract. An attempt with no place, and one a later granted tunnel
//! displaces, counts once in the session's total: its count, bytes and
//! duration, and the earliest start among them. The total is one more value,
//! not a record.
//!
//! Pages drain: each answer holds the records not yet answered, the final
//! versions of those answered while still open, the records displaced since
//! the last answer, and, once the proxy has stopped and every attempt has
//! ended, the total. A record is marked answered only as a page emits it, so
//! a final version left for a later page stays owed there.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

/// The most individual records kept for one session.
pub const ROWS_MAX: usize = 4096;
/// The most of them that are refused-only attempts (never a granted tunnel).
pub const REFUSED_MAX: usize = 512;
/// A page's JSON, under the runner's line limit (256 KiB) with room to spare.
pub const PAGE_BYTES: usize = 192 * 1024;

/// Now, in Unix milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// One attempt's bytes so far, each way: the tunnel's directions count into
/// it as they forward, so an interrupted tunnel's bytes are known at its end
/// (the futures' return values alone cannot give them).
#[derive(Debug, Default)]
pub struct Tally {
    pub egress: AtomicU64,
    pub ingress: AtomicU64,
}

impl Tally {
    pub fn new() -> Arc<Tally> {
        Arc::new(Tally::default())
    }
}

/// One record as it is kept.
#[derive(Debug, Clone)]
struct Record {
    seq: u64,
    at_ms: u64,
    host: Option<String>,
    port: Option<u16>,
    /// `None` while the attempt is open.
    outcome: Option<&'static str>,
    egress: u64,
    ingress: u64,
    duration_ms: u64,
    granted: bool,
    /// The attempt's bytes so far, and when it began: an open record's page says them.
    tally: Arc<Tally>,
    started: Instant,
    /// Answered in a page while still open, and not since at its end: its final version is owed.
    sent_open: bool,
    /// Answered in a page at least once: if it is displaced, that is told.
    sent_ever: bool,
}

impl Record {
    fn json(&self) -> Value {
        let (egress, ingress, duration_ms) = match self.outcome {
            // Open: its bytes and time so far.
            None => (self.tally.egress.load(Ordering::Relaxed), self.tally.ingress.load(Ordering::Relaxed), self.started.elapsed().as_millis() as u64),
            Some(_) => (self.egress, self.ingress, self.duration_ms),
        };
        json!({
            "seq": self.seq,
            "at_ms": self.at_ms,
            "host": self.host,
            "port": self.port,
            "outcome": self.outcome,
            "egress_bytes": egress,
            "ingress_bytes": ingress,
            "duration_ms": duration_ms,
        })
    }
}

/// The sums over the attempts without a record of their own.
#[derive(Debug, Default, Clone)]
struct Total {
    count: u64,
    /// The earliest start among them.
    at_ms: Option<u64>,
    egress: u64,
    ingress: u64,
    duration_ms: u64,
}

impl Total {
    fn add(&mut self, at_ms: u64, egress: u64, ingress: u64, duration_ms: u64) {
        self.count = self.count.saturating_add(1);
        self.at_ms = Some(self.at_ms.map_or(at_ms, |a| a.min(at_ms)));
        self.egress = self.egress.saturating_add(egress);
        self.ingress = self.ingress.saturating_add(ingress);
        self.duration_ms = self.duration_ms.saturating_add(duration_ms);
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// The records kept, by `seq` (which of a class are kept is not promised: the bound).
    records: VecDeque<Record>,
    /// How many of them are done and were never granted.
    refused: usize,
    next_seq: u64,
    /// Displaced since the last page, that a page had answered.
    dropped: VecDeque<u64>,
    total: Total,
}

/// A session's records, bounded; made when the runner turns the recording on.
#[derive(Debug, Default)]
pub struct Store {
    inner: Mutex<Inner>,
    /// Set once the proxy has stopped and every attempt has ended: the total
    /// is final, and goes with every page from then on.
    finalized: AtomicBool,
}

impl Store {
    pub fn new() -> Arc<Store> {
        Arc::new(Store::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock still guards whole data: every field is set before the lock is let go.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new attempt at acceptance: its record kept if a place is free, else one for the
    /// total at its end unless it is granted later ([`Store::place_granted`]). A full store
    /// gives way to a granted tunnel alone, so nothing is displaced here: an attempt's class is
    /// not known at its acceptance.
    fn begin(&self, at_ms: u64, started: Instant, tally: Arc<Tally>) -> (u64, bool) {
        let mut inner = self.lock();
        inner.next_seq += 1;
        let seq = inner.next_seq;
        if inner.records.len() >= ROWS_MAX {
            return (seq, false);
        }
        inner.records.push_back(Record { seq, at_ms, host: None, port: None, outcome: None, egress: 0, ingress: 0, duration_ms: 0, granted: false, tally, started, sent_open: false, sent_ever: false });
        (seq, true)
    }

    /// An attempt with no place of its own was granted, a granted tunnel for the bound: with
    /// every place taken, a refused-only record gives way to it (as the store is written, the
    /// oldest by `seq`: a choice of the store's, not the contract's; counted once in the
    /// total, told `dropped` if a page had answered it); with none to give way, the attempt
    /// stays the total's. Its record takes its place among the others by `seq`, and says it
    /// was open and granted from here to its end.
    fn place_granted(&self, seq: u64, at_ms: u64, started: Instant, tally: Arc<Tally>, host: String, port: u16) -> bool {
        let mut inner = self.lock();
        if inner.records.len() >= ROWS_MAX {
            match inner.records.iter().enumerate().filter(|(_, r)| r.outcome.is_some() && !r.granted).min_by_key(|(_, r)| r.seq).map(|(i, _)| i) {
                Some(i) => {
                    let gone = inner.records.remove(i).expect("a position of the records");
                    inner.refused -= 1;
                    if gone.sent_ever {
                        inner.dropped.push_back(gone.seq);
                    }
                    inner.total.add(gone.at_ms, gone.egress, gone.ingress, gone.duration_ms);
                }
                None => return false,
            }
        }
        let at = inner.records.iter().position(|r| r.seq > seq).unwrap_or(inner.records.len());
        inner.records.insert(at, Record { seq, at_ms, host: Some(host), port: Some(port), outcome: None, egress: 0, ingress: 0, duration_ms: 0, granted: true, tally, started, sent_open: false, sent_ever: false });
        true
    }

    /// What the request asked for, as far as it was obtained, on a kept record.
    fn asked(&self, seq: u64, host: Option<String>, port: Option<u16>) {
        let mut inner = self.lock();
        if let Some(r) = inner.records.iter_mut().find(|r| r.seq == seq) {
            r.host = host;
            r.port = port;
        }
    }

    /// The attempt was granted: it counts as a granted tunnel for the bound, whatever its end.
    fn granted(&self, seq: u64, host: String, port: u16) {
        let mut inner = self.lock();
        if let Some(r) = inner.records.iter_mut().find(|r| r.seq == seq) {
            r.granted = true;
            r.host = Some(host);
            r.port = Some(port);
        }
    }

    /// The attempt's end: its record filled in, or the total added to. A refused-only record
    /// past [`REFUSED_MAX`] is the total's.
    fn end(&self, seq: u64, retained: bool, outcome: &'static str, egress: u64, ingress: u64, duration_ms: u64) {
        let mut inner = self.lock();
        let Some(i) = inner.records.iter().position(|r| r.seq == seq) else {
            if !retained {
                inner.total.add(0, egress, ingress, duration_ms);
            }
            return;
        };
        let r = &mut inner.records[i];
        r.outcome = Some(outcome);
        r.egress = egress;
        r.ingress = ingress;
        r.duration_ms = duration_ms;
        if !r.granted {
            inner.refused += 1;
            if inner.refused > REFUSED_MAX {
                let gone = inner.records.remove(i).expect("a position of the records");
                inner.refused -= 1;
                if gone.sent_ever {
                    inner.dropped.push_back(gone.seq);
                }
                inner.total.add(gone.at_ms, gone.egress, gone.ingress, gone.duration_ms);
            }
        }
    }

    /// The proxy has stopped: no attempt is open, and nothing changes from here.
    pub fn finalize(&self) {
        self.finalized.store(true, Ordering::SeqCst);
    }

    /// A page: the records not yet answered and the final versions of those answered open,
    /// the displaced ones, and the total once final. `more` says another page has more.
    pub fn page(&self) -> Page {
        let mut inner = self.lock();
        let dropped: Vec<u64> = inner.dropped.drain(..).collect();
        let mut connections: Vec<Value> = Vec::new();
        let mut bytes = 0usize;
        let mut more = false;
        let mut answered: Vec<usize> = Vec::new();
        for (i, r) in inner.records.iter().enumerate() {
            // Never answered, wherever its `seq` stands (a record placed at its grant comes
            // among later ones); or answered while open, and ended since: its final version.
            let new = !r.sent_ever;
            let owed = r.sent_open && r.outcome.is_some();
            if !(new || owed) {
                continue;
            }
            let v = r.json();
            let cost = v.to_string().len() + 1;
            if bytes + cost > PAGE_BYTES {
                more = true;
                break;
            }
            bytes += cost;
            connections.push(v);
            answered.push(i);
        }
        // Only what this page answered: a final version left for a later page stays owed there.
        for i in answered {
            let r = &mut inner.records[i];
            r.sent_ever = true;
            r.sent_open = r.outcome.is_none();
        }
        let total = self.finalized.load(Ordering::SeqCst).then(|| {
            let t = &inner.total;
            json!({"count": t.count, "at_ms": t.at_ms, "egress_bytes": t.egress, "ingress_bytes": t.ingress, "duration_ms": t.duration_ms})
        });
        Page { connections, dropped, more, total }
    }

    /// How many records are kept: the tests' view of the bound.
    #[cfg(test)]
    pub fn kept(&self) -> (usize, usize, u64) {
        let inner = self.lock();
        (inner.records.len(), inner.refused, inner.total.count)
    }
}

/// One `connections` answer.
#[derive(Debug, Default)]
pub struct Page {
    pub connections: Vec<Value>,
    /// The `seq` of every record an earlier page answered that has been displaced since.
    pub dropped: Vec<u64>,
    pub more: bool,
    /// The session's total, once final.
    pub total: Option<Value>,
}

impl Page {
    /// The answer as it goes on the wire.
    pub fn json(&self) -> Value {
        let mut v = json!({"connections": self.connections, "more": self.more});
        if !self.dropped.is_empty() {
            v["dropped"] = json!(self.dropped);
        }
        if let Some(t) = &self.total {
            v["total"] = t.clone();
        }
        v
    }
}

/// One connection attempt's record, from its acceptance to its end; held by
/// the connection's own task, so an attempt without a place costs nothing here.
pub struct Attempt {
    store: Option<Arc<Store>>,
    seq: u64,
    /// When it was accepted, on both clocks: `Some` when the recording is on. Off, no
    /// clock is read for the record.
    when: Option<(u64, Instant)>,
    retained: bool,
    /// The attempt's bytes so far, each way, while it runs: `Some` when the recording is on
    /// (the tunnel counts into it, so a record's bytes are current), `None` when it is off,
    /// so an off session allocates no tally and counts no byte into any (HS-111: nothing is
    /// collected or kept while off).
    pub tally: Option<Arc<Tally>>,
}

impl Attempt {
    /// At acceptance.
    pub fn begin(store: Option<&Arc<Store>>) -> Attempt {
        let when = store.map(|_| (now_ms(), Instant::now()));
        let (store, seq, retained, tally) = match store.zip(when) {
            Some((s, (at_ms, started))) => {
                let tally = Tally::new();
                let (seq, retained) = s.begin(at_ms, started, Arc::clone(&tally));
                (Some(Arc::clone(s)), seq, retained, Some(tally))
            }
            None => (None, 0, false, None),
        };
        Attempt { store, seq, when, retained, tally }
    }

    #[cfg(test)]
    pub fn recording(&self) -> bool {
        self.store.is_some()
    }

    /// The request's name and port, as far as the handshake obtained them.
    pub fn asked(&mut self, host: Option<String>, port: Option<u16>) {
        if let Some(s) = &self.store {
            s.asked(self.seq, host, port);
        }
    }

    /// Granted: a granted tunnel for the bound, whatever its end. An attempt with no place
    /// of its own takes one here if a refused-only record can give way (`retained` from then
    /// on), so a full store is never displaced by an attempt that is merely accepted.
    pub fn granted(&mut self, host: &str, port: u16) {
        // Off (no store, no tally): nothing is kept.
        let (Some(s), Some(tally)) = (&self.store, &self.tally) else { return };
        if self.retained {
            s.granted(self.seq, host.to_string(), port);
        } else if self.when.is_some_and(|(at_ms, started)| s.place_granted(self.seq, at_ms, started, Arc::clone(tally), host.to_string(), port)) {
            self.retained = true;
        }
    }

    /// The attempt's end, under its outcome's word.
    pub fn end(self, outcome: &'static str) {
        self.end_at(outcome, Instant::now());
    }

    /// `end`, with the end's instant given (the tests').
    pub fn end_at(self, outcome: &'static str, now: Instant) {
        let Self { store, seq, when, retained, tally } = self;
        // Off (no store, no tally): nothing was kept, and nothing is counted.
        let (Some(store), Some(tally), Some((at_ms, started))) = (store, tally, when) else { return };
        let egress = tally.egress.load(Ordering::Relaxed);
        let ingress = tally.ingress.load(Ordering::Relaxed);
        let duration_ms = now.saturating_duration_since(started).as_millis() as u64;
        // A record never kept: the total's, by its own start time.
        if !retained {
            let mut inner = store.lock();
            inner.total.add(at_ms, egress, ingress, duration_ms);
            return;
        }
        store.end(seq, retained, outcome, egress, ingress, duration_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(store: &Arc<Store>, host: &str, port: u16, outcome: &'static str, egress: u64, ingress: u64) -> Attempt {
        let mut a = Attempt::begin(Some(store));
        a.asked(Some(host.to_string()), Some(port));
        if !matches!(outcome, "not_allowed" | "bad_name" | "cap" | "closed") {
            a.granted(host, port);
        }
        a.tally.as_ref().unwrap().egress.store(egress, Ordering::Relaxed);
        a.tally.as_ref().unwrap().ingress.store(ingress, Ordering::Relaxed);
        a
    }

    #[test]
    fn off_keeps_nothing() {
        let mut a = Attempt::begin(None);
        a.asked(Some("example.com".into()), Some(443));
        a.granted("example.com", 443);
        a.end("both_fin");
        let store = Store::new();
        assert_eq!(store.kept(), (0, 0, 0));
    }

    #[test]
    fn a_record_has_the_attempt_and_its_end() {
        let store = Store::new();
        attempt(&store, "example.com", 443, "both_fin", 100, 200).end("both_fin");
        attempt(&store, "example.com", 443, "not_allowed", 0, 0).end("not_allowed");
        store.finalize();
        let page = store.page();
        assert!(!page.more);
        assert_eq!(page.total.as_ref().unwrap()["count"], 0, "a total goes with every page once final, even empty");
        let rows = &page.connections;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["seq"], 1);
        assert_eq!(rows[0]["host"], "example.com");
        assert_eq!(rows[0]["port"], 443);
        assert_eq!(rows[0]["outcome"], "both_fin");
        assert_eq!(rows[0]["egress_bytes"], 100);
        assert_eq!(rows[0]["ingress_bytes"], 200);
        assert!(rows[0]["duration_ms"].is_u64());
        assert!(rows[0]["at_ms"].is_u64());
        assert_eq!(rows[1]["outcome"], "not_allowed");
        assert_eq!(store.page().connections.len(), 0, "a page drains: nothing is answered twice while nothing changed");
    }

    #[test]
    fn an_open_record_is_answered_with_its_bytes_so_far_and_again_at_its_end() {
        let store = Store::new();
        let mut a = Attempt::begin(Some(&store));
        a.granted("example.com", 443);
        a.tally.as_ref().unwrap().egress.store(10, Ordering::Relaxed);
        let first = store.page();
        assert_eq!(first.connections.len(), 1);
        assert_eq!(first.connections[0]["outcome"], Value::Null);
        assert_eq!(first.connections[0]["egress_bytes"], 10);
        assert!(first.total.is_none(), "not final: no total");
        assert_eq!(store.page().connections.len(), 0, "still open: its version was answered");
        a.tally.as_ref().unwrap().egress.store(30, Ordering::Relaxed);
        a.end("shutdown");
        store.finalize();
        let last = store.page();
        assert_eq!(last.connections.len(), 1, "its final version");
        assert_eq!(last.connections[0]["seq"], 1);
        assert_eq!(last.connections[0]["outcome"], "shutdown");
        assert_eq!(last.connections[0]["egress_bytes"], 30);
        assert!(last.total.is_some());
    }

    #[test]
    fn the_bound_is_4096_and_refused_only_512() {
        let store = Store::new();
        // 512 refused-only records are kept; the 513th is the total's.
        for _ in 0..600 {
            attempt(&store, "example.com", 443, "not_allowed", 1, 1).end("not_allowed");
        }
        assert_eq!(store.kept(), (512, 512, 88));
        // Granted tunnels fill the rest of the places: 4096 in all, refused ones kept.
        for _ in 0..(ROWS_MAX - 512) {
            attempt(&store, "example.com", 443, "both_fin", 0, 0).end("both_fin");
        }
        assert_eq!(store.kept(), (4096, 512, 88));
        // Every record answered, in pages.
        let mut answered = 0;
        loop {
            let page = store.page();
            answered += page.connections.len();
            if !page.more {
                break;
            }
        }
        assert_eq!(answered, ROWS_MAX);
        assert_eq!(store.page().connections.len(), 0, "drained");
        // Every place taken: a granted tunnel displaces a refused-only record (as the store is
        // written, the oldest by `seq`: the contract promises the counts alone, not which),
        // which is told as dropped if a page had answered it, and counts in the total.
        let displaced = attempt(&store, "example.com", 443, "both_fin", 5, 5);
        displaced.end("both_fin");
        assert_eq!(store.kept(), (4096, 511, 89));
        let after = store.page();
        assert_eq!(after.dropped, vec![1], "the oldest refused-only record by `seq`, as the store is written, answered before");
        assert_eq!(after.connections.len(), 1);
        assert_eq!(after.connections[0]["seq"], ROWS_MAX as u64 + 89);
        // With no refused-only record left to displace, a granted attempt is the total's.
        for _ in 0..511 {
            attempt(&store, "example.com", 443, "both_fin", 0, 0).end("both_fin");
        }
        assert_eq!(store.kept(), (4096, 0, 600));
        attempt(&store, "example.com", 443, "both_fin", 7, 7).end("both_fin");
        assert_eq!(store.kept(), (4096, 0, 601));
        store.finalize();
        let last = store.page();
        let total = last.total.unwrap();
        assert_eq!(total["count"], 601);
        // Each omitted or displaced attempt once, with its bytes: the 88 past the share and
        // the 512 displaced (1 each), and the last, kept by none (7).
        assert_eq!(total["egress_bytes"], 88 + 512 + 7);
    }

    /// The record's `seq`s as the pages answer them, drained.
    fn seqs(store: &Arc<Store>) -> Vec<u64> {
        let mut seqs = Vec::new();
        loop {
            let page = store.page();
            seqs.extend(page.connections.iter().map(|r| r["seq"].as_u64().unwrap()));
            if !page.more {
                return seqs;
            }
        }
    }

    #[test]
    fn an_attempt_without_a_place_takes_a_refused_one_s_only_once_granted() {
        let store = Store::new();
        for _ in 0..512 {
            attempt(&store, "example.com", 443, "not_allowed", 0, 0).end("not_allowed");
        }
        for _ in 0..(ROWS_MAX - 512) {
            attempt(&store, "example.com", 443, "both_fin", 0, 0).end("both_fin");
        }
        // Everything answered first, so a displacement is told.
        assert_eq!(seqs(&store).len(), ROWS_MAX);
        // Opened with every place taken: nothing gives way at an acceptance, whose class is
        // not known yet...
        let mut open = Attempt::begin(Some(&store));
        assert!(open.recording());
        open.asked(Some("example.com".into()), Some(443));
        assert_eq!(store.kept(), (4096, 512, 0));
        // ...and granted: a refused-only record gives way to it (the oldest by `seq`, as the
        // store is written)...
        open.granted("example.com", 443);
        assert_eq!(store.kept(), (4096, 511, 1));
        // ...and refused at its end: a granted tunnel for the bound stays, whatever its end.
        open.end("policy_changed");
        assert_eq!(store.kept(), (4096, 511, 1));
        let page = store.page();
        assert_eq!(page.dropped, vec![1], "the oldest refused-only record by `seq`, as the store is written, answered before");
        let placed = page.connections.last().unwrap().clone();
        assert_eq!((placed["seq"].as_u64(), placed["outcome"].as_str(), placed["host"].as_str()), (Some(ROWS_MAX as u64 + 1), Some("policy_changed"), Some("example.com")));
    }

    /// A refused attempt that arrives at a full store evicts nothing: no refusal gives way
    /// (they are kept as they were), and the newcomer is the total's, never told dropped.
    #[test]
    fn a_refused_newcomer_at_a_full_store_evicts_no_refusal() {
        let store = Store::new();
        for _ in 0..(ROWS_MAX - 512) {
            attempt(&store, "example.com", 443, "both_fin", 0, 0).end("both_fin");
        }
        for _ in 0..512 {
            attempt(&store, "example.com", 443, "not_allowed", 1, 1).end("not_allowed");
        }
        assert_eq!(store.kept(), (4096, 512, 0));
        attempt(&store, "example.com", 443, "not_allowed", 2, 2).end("not_allowed");
        assert_eq!(store.kept(), (4096, 512, 1), "one for the total, the refusals as they were");
        let first = store.page();
        assert!(first.dropped.is_empty() && first.more, "nothing displaced, and more to come");
        let mut answered = first.connections.iter().map(|r| r["seq"].as_u64().unwrap()).collect::<Vec<_>>();
        answered.extend(seqs(&store));
        assert_eq!(answered.len(), ROWS_MAX);
        assert_eq!(answered[ROWS_MAX - 512], ROWS_MAX as u64 - 511, "no refusal gave way: the first by `seq` is still there");
        assert!(!answered.contains(&(ROWS_MAX as u64 + 1)), "the newcomer has no record");
        store.finalize();
        let total = store.page().total.unwrap();
        assert_eq!((total["count"].as_u64(), total["egress_bytes"].as_u64()), (Some(1), Some(2)), "once, with its bytes");
    }

    /// A record placed at its grant, among later ones by its `seq`, is answered as never
    /// answered, whatever pages were taken since its acceptance.
    #[test]
    fn a_record_placed_at_its_grant_is_answered_after_pages_taken_since() {
        let store = Store::new();
        for _ in 0..(ROWS_MAX - 512) {
            attempt(&store, "example.com", 443, "both_fin", 0, 0).end("both_fin");
        }
        for _ in 0..512 {
            attempt(&store, "example.com", 443, "not_allowed", 0, 0).end("not_allowed");
        }
        assert_eq!(seqs(&store).len(), ROWS_MAX, "everything answered; the store is full");
        let mut late = Attempt::begin(Some(&store));
        assert_eq!(store.page().connections.len(), 0, "nothing new at its acceptance");
        late.granted("late.example.net", 443);
        let page = store.page();
        assert_eq!(page.dropped, vec![ROWS_MAX as u64 - 511], "a refusal (the oldest by `seq`, as the store is written), answered before");
        assert_eq!(page.connections.len(), 1, "the placed record, answered though pages came since its acceptance");
        assert_eq!((page.connections[0]["seq"].as_u64(), page.connections[0]["host"].as_str()), (Some(ROWS_MAX as u64 + 1), Some("late.example.net")));
        assert_eq!(page.connections[0]["outcome"], Value::Null);
        late.end("both_fin");
        let page = store.page();
        assert_eq!(page.connections.len(), 1, "its final version");
        assert_eq!(page.connections[0]["outcome"], "both_fin");
    }

    #[test]
    fn an_open_attempt_refused_past_the_share_is_the_totals() {
        let store = Store::new();
        for _ in 0..512 {
            attempt(&store, "example.com", 443, "not_allowed", 0, 0).end("not_allowed");
        }
        for _ in 0..(ROWS_MAX - 513) {
            attempt(&store, "example.com", 443, "both_fin", 0, 0).end("both_fin");
        }
        assert_eq!(store.kept(), (4095, 512, 0));
        // Opened with a place free: kept while open, its class unknown...
        let open = Attempt::begin(Some(&store));
        assert!(open.recording());
        assert_eq!(store.kept(), (4096, 512, 0));
        // ...and refused at its end with the share full: the total's, never kept nor told dropped.
        open.end("not_allowed");
        assert_eq!(store.kept(), (4095, 512, 1));
        let page = store.page();
        assert!(page.dropped.is_empty());
        store.finalize();
        assert_eq!(store.page().total.unwrap()["count"], 1);
    }

    /// The final versions of many open records, answered while open, span pages: each is
    /// answered once, on one page or a later one, never dropped between two.
    #[test]
    fn the_final_versions_of_open_records_answered_span_pages_without_being_lost() {
        let store = Store::new();
        let long = format!("{}.example.com", "x".repeat(240));
        let mut open = Vec::new();
        for _ in 0..3000 {
            let mut a = Attempt::begin(Some(&store));
            a.granted(&long, 443);
            a.tally.as_ref().unwrap().egress.store(10, Ordering::Relaxed);
            open.push(a);
        }
        // Every one answered while open.
        let mut seen = 0;
        loop {
            let page = store.page();
            assert!(page.connections.iter().all(|r| r["outcome"].is_null()));
            seen += page.connections.len();
            if !page.more {
                break;
            }
        }
        assert_eq!(seen, 3000);
        assert_eq!(store.page().connections.len(), 0, "drained while open");
        // All end: their final versions take more than one page.
        for a in open {
            a.end("both_fin");
        }
        store.finalize();
        let mut finals = Vec::new();
        let mut pages = 0;
        loop {
            let page = store.page();
            pages += 1;
            assert!(page.dropped.is_empty());
            finals.extend(page.connections.iter().map(|r| (r["seq"].as_u64().unwrap(), r["outcome"].as_str().unwrap().to_string())));
            if !page.more {
                assert!(page.total.is_some());
                break;
            }
        }
        assert!(pages > 1, "{pages} pages");
        finals.sort();
        let want: Vec<(u64, String)> = (1..=3000).map(|i| (i, "both_fin".to_string())).collect();
        assert_eq!(finals, want, "every final version, exactly once");
    }

    /// With the recording off an attempt has no tally at all (HS-111: nothing is collected,
    /// nothing counted while off): no allocation per connection, no byte into any count of
    /// the record's. On, a record's tally is its own.
    #[test]
    fn an_off_attempt_has_no_tally_and_counts_no_byte() {
        let store = Store::new();
        let mut a = Attempt::begin(None);
        assert!(!a.recording());
        assert!(a.tally.is_none(), "no tally while off");
        a.asked(Some("example.com".into()), Some(443));
        a.granted("example.com", 443);
        a.end("both_fin");
        assert_eq!(store.kept(), (0, 0, 0), "nothing in a store, and none was given");
        let mut on = Attempt::begin(Some(&store));
        assert!(on.tally.is_some(), "a recording attempt counts into its own tally");
        on.granted("example.com", 443);
        on.tally.as_ref().unwrap().egress.store(10, Ordering::Relaxed);
        on.end("both_fin");
        assert_eq!(store.kept(), (1, 0, 0));
        assert_eq!(store.page().connections[0]["egress_bytes"], 10);
    }

    #[test]
    fn pages_stay_under_the_line_limit() {
        let store = Store::new();
        let long = format!("{}.example.com", "x".repeat(240));
        for _ in 0..ROWS_MAX {
            attempt(&store, &long, 443, "both_fin", u64::MAX, u64::MAX).end("both_fin");
        }
        store.finalize();
        let mut pages = 0;
        let mut rows = 0;
        loop {
            let page = store.page();
            let line = page.json().to_string();
            assert!(line.len() < 256 * 1024, "{} bytes", line.len());
            rows += page.connections.len();
            pages += 1;
            if !page.more {
                assert!(page.total.is_some());
                break;
            }
        }
        assert_eq!(rows, ROWS_MAX);
        assert!(pages > 1, "{pages} pages");
    }

    #[test]
    fn the_totals_sums_saturate() {
        let store = Store::new();
        for _ in 0..600 {
            attempt(&store, "example.com", 443, "not_allowed", u64::MAX, u64::MAX).end_at("not_allowed", Instant::now());
        }
        store.finalize();
        let total = store.page().total.unwrap();
        assert_eq!(total["count"], 88);
        assert_eq!(total["egress_bytes"], u64::MAX);
        assert_eq!(total["ingress_bytes"], u64::MAX);
    }
}