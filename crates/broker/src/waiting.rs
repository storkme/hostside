//! In-memory room queues for create and resume calls. Queue membership is
//! protected by one short std mutex; a call never holds it while it awaits.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::Notify;
use tokio::time::Instant;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum WaitFor {
    Running(String),
    Capacity(String),
}

impl WaitFor {
    pub(crate) fn cap(&self) -> &'static str {
        match self {
            Self::Running(_) => crate::error::cap::RUNNING,
            Self::Capacity(_) => crate::error::cap::CAPACITY,
        }
    }

    pub(crate) fn key(&self) -> &str {
        match self {
            Self::Running(k) | Self::Capacity(k) => k,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Kind {
    Create,
    Resume(String),
}

pub(crate) struct Entry {
    pub(crate) arrival: u64,
    pub(crate) client: String,
    pub(crate) kind: Kind,
    pub(crate) waits_for: WaitFor,
    /// The runner's last refusal named the host's total disk as the room it lacks (HS-232).
    /// A label on the entry, set from each refusal (`waits_disk` on the mapped error), never
    /// a queue of its own: the queue, its order and its wakes are `Capacity`'s, as before
    /// HS-232. `/v1/status`'s `waits_for` says `disk` while it is set, `capacity` else
    /// ([`Entry::waits_word`]); the gauge keeps the cap's word (`counts`).
    pub(crate) waits_disk: AtomicBool,
    /// The last refusal was the operator's drain (`cap: "draining"`): a label as `waits_disk` is,
    /// on a call in a capacity queue. `/v1/status` says `draining` while it is set; the gauge
    /// keeps the cap's word.
    pub(crate) waits_drain: AtomicBool,
    pub(crate) arrived_at: Instant,
    pub(crate) arrived_wall: SystemTime,
    pub(crate) wait_until: Instant,
    pub(crate) wake: Notify,
    /// 0 waiting; 1 the attempt has claimed its running place; 2 the runner has made the guest.
    /// A call at stage 1 no longer waits for a running place, and at stage 2 for nothing: it stays
    /// in its queue's map (a refusal by the runner puts it back at its arrival) but takes no place
    /// in the order, the status or the gauge.
    pub(crate) stage: AtomicU8,
}

impl Entry {
    /// Whether the call is still waiting for what its queue is for.
    pub(crate) fn participates(&self) -> bool {
        let stage = self.stage.load(Ordering::SeqCst);
        match self.waits_for {
            WaitFor::Running(_) => stage < 1,
            WaitFor::Capacity(_) => stage < 2,
        }
    }

    /// The word the status's waiting row shows in `waits_for`: the queue's cap word, except
    /// that a call whose runner refusal named the host's disks says so (HS-232). The gauge
    /// keeps the cap's word for both (`counts`): it counts room waits, not the reasons.
    pub(crate) fn waits_word(&self) -> &'static str {
        match self.waits_for {
            WaitFor::Running(_) => crate::error::cap::RUNNING,
            WaitFor::Capacity(_) if self.waits_drain.load(Ordering::SeqCst) => crate::error::cap::DRAINING,
            WaitFor::Capacity(_) if self.waits_disk.load(Ordering::SeqCst) => "disk",
            WaitFor::Capacity(_) => crate::error::cap::CAPACITY,
        }
    }
}

fn first(q: &BTreeMap<u64, Arc<Entry>>) -> Option<&Arc<Entry>> {
    q.values().find(|e| e.participates())
}

#[derive(Default)]
struct State {
    next: u64,
    running: HashMap<String, BTreeMap<u64, Arc<Entry>>>,
    capacity: HashMap<String, BTreeMap<u64, Arc<Entry>>>,
    /// Test hook: the wake `admit` sends is dropped, as if it were lost (`lose_admit_wakes`).
    #[cfg(feature = "test-hooks")]
    admit_wakes_lost: bool,
    /// Test hook: timer wakes that left a call not first (`count_not_first_timer_wake`).
    #[cfg(feature = "test-hooks")]
    not_first_timer_wakes: u64,
}

#[derive(Default)]
pub(crate) struct Queues(Mutex<State>);

impl Queues {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn arrival(&self) -> u64 {
        let mut s = self.state();
        s.next = s.next.wrapping_add(1).max(1);
        s.next
    }

    fn queues<'a>(s: &'a mut State, key: &WaitFor) -> &'a mut HashMap<String, BTreeMap<u64, Arc<Entry>>> {
        match key {
            WaitFor::Running(_) => &mut s.running,
            WaitFor::Capacity(_) => &mut s.capacity,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn join(
        &self,
        arrival: u64,
        client: &str,
        kind: Kind,
        key: WaitFor,
        arrived_at: Instant,
        arrived_wall: SystemTime,
        wait_until: Instant,
        waits_disk: bool,
        waits_drain: bool,
    ) -> Arc<Entry> {
        let entry = Arc::new(Entry {
            arrival,
            client: client.to_string(),
            kind,
            waits_for: key.clone(),
            waits_disk: AtomicBool::new(matches!(key, WaitFor::Capacity(_)) && waits_disk),
            waits_drain: AtomicBool::new(matches!(key, WaitFor::Capacity(_)) && waits_drain),
            arrived_at,
            arrived_wall,
            wait_until,
            wake: Notify::new(),
            stage: AtomicU8::new(0),
        });
        let mut s = self.state();
        Self::queues(&mut s, &key)
            .entry(key.key().to_string())
            .or_default()
            .insert(arrival, entry.clone());
        entry
    }

    pub(crate) fn has_older(&self, key: &WaitFor, arrival: u64) -> bool {
        let mut s = self.state();
        Self::queues(&mut s, key)
            .get(key.key())
            .is_some_and(|q| q.values().any(|e| e.arrival < arrival && e.participates()))
    }

    pub(crate) fn is_head(&self, key: &WaitFor, arrival: u64) -> bool {
        let mut s = self.state();
        Self::queues(&mut s, key)
            .get(key.key())
            .and_then(|q| first(q).map(|e| e.arrival))
            .is_none_or(|head| head == arrival)
    }

    /// Wakes the head of a queue, unless it is `skip` (the call whose own attempt freed the
    /// room: its attempt has just ended and it decides for itself; waking it would make a
    /// refused head retry at once, without end).
    pub(crate) fn wake_head(&self, key: &WaitFor, skip: Option<u64>) {
        let mut s = self.state();
        if let Some(entry) = Self::queues(&mut s, key)
            .get(key.key())
            .and_then(first)
            .filter(|e| Some(e.arrival) != skip)
        {
            entry.wake.notify_one();
        }
    }

    /// Wakes the head of every runner's capacity queue: the operator's drain changed (turned on,
    /// replaced or off), and a call that waits for its end reads the new time.
    pub(crate) fn wake_capacity_heads(&self) {
        let s = self.state();
        for q in s.capacity.values() {
            if let Some(entry) = first(q) {
                entry.wake.notify_one();
            }
        }
    }

    /// Wakes the head of every queue, both kinds: a new config is in force (`App::put_in_force`),
    /// and each head's next attempt is judged by it, its room perhaps larger.
    pub(crate) fn wake_heads(&self) {
        let s = self.state();
        for q in s.running.values().chain(s.capacity.values()) {
            if let Some(entry) = first(q) {
                entry.wake.notify_one();
            }
        }
    }

    pub(crate) fn leave(&self, key: &WaitFor, arrival: u64) {
        let mut s = self.state();
        let queues = Self::queues(&mut s, key);
        let mut remove = false;
        let mut was_head = false;
        if let Some(q) = queues.get_mut(key.key()) {
            was_head = first(q).map(|e| e.arrival) == Some(arrival);
            q.remove(&arrival);
            remove = q.is_empty();
        }
        if remove {
            queues.remove(key.key());
        }
        if was_head {
            if let Some(next) = queues.get(key.key()).and_then(first) {
                next.wake.notify_one();
            }
        }
    }

    /// The call's attempt has got further (see `Entry::stage`). Where that takes it out of the
    /// order of its queue, the call now first in it is woken: the room a call behind it needs
    /// may not be the room this call has just taken.
    pub(crate) fn admit(&self, entry: &Arc<Entry>, stage: u8) {
        let mut s = self.state();
        let was = entry.participates();
        entry.stage.fetch_max(stage, Ordering::SeqCst);
        #[cfg(feature = "test-hooks")]
        let lost = s.admit_wakes_lost;
        #[cfg(not(feature = "test-hooks"))]
        let lost = false;
        if was && !entry.participates() && !lost {
            let key = entry.waits_for.clone();
            if let Some(next) = Self::queues(&mut s, &key).get(key.key()).and_then(first) {
                next.wake.notify_one();
            }
        }
    }

    fn move_entry(&self, entry: &Arc<Entry>, key: WaitFor, waits_disk: bool, waits_drain: bool) -> Arc<Entry> {
        let mut s = self.state();
        let old = entry.waits_for.clone();
        let old_queues = Self::queues(&mut s, &old);
        let was_head = old_queues.get(old.key()).and_then(|q| first(q).map(|e| e.arrival)) == Some(entry.arrival);
        let old_entry = old_queues.get_mut(old.key()).and_then(|q| q.remove(&entry.arrival));
        if old_queues.get(old.key()).is_some_and(BTreeMap::is_empty) {
            old_queues.remove(old.key());
        }
        let old_entry = old_entry.unwrap_or_else(|| entry.clone());
        let entry = Arc::new(Entry {
            arrival: old_entry.arrival,
            client: old_entry.client.clone(),
            kind: old_entry.kind.clone(),
            waits_for: key.clone(),
            waits_disk: AtomicBool::new(matches!(key, WaitFor::Capacity(_)) && waits_disk),
            waits_drain: AtomicBool::new(matches!(key, WaitFor::Capacity(_)) && waits_drain),
            arrived_at: old_entry.arrived_at,
            arrived_wall: old_entry.arrived_wall,
            wait_until: old_entry.wait_until,
            wake: Notify::new(),
            stage: AtomicU8::new(0),
        });
        Self::queues(&mut s, &key)
            .entry(key.key().to_string())
            .or_default()
            .insert(entry.arrival, entry.clone());
        if was_head {
            if let Some(next) = Self::queues(&mut s, &old).get(old.key()).and_then(first) {
                next.wake.notify_one();
            }
        }
        entry
    }

    /// Test hook: from now on `admit` sends no wake, so only a waiter's slow re-check moves the
    /// queue past an admitted call.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn lose_admit_wakes(&self) {
        self.state().admit_wakes_lost = true;
    }

    /// Test hook: a call woke on its timer, found itself not first, and waits again.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn count_not_first_timer_wake(&self) {
        self.state().not_first_timer_wakes += 1;
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn not_first_timer_wakes(&self) -> u64 {
        self.state().not_first_timer_wakes
    }

    /// This client's waiting calls, oldest arrival first, each with how many calls are ahead of
    /// it in its queue (other clients' included).
    pub(crate) fn of_client(&self, client: &str) -> Vec<(Arc<Entry>, usize)> {
        let s = self.state();
        let mut out = Vec::new();
        for qs in [&s.running, &s.capacity] {
            for q in qs.values() {
                for (ahead, e) in q.values().filter(|e| e.participates()).enumerate() {
                    if e.client == client {
                        out.push((e.clone(), ahead));
                    }
                }
            }
        }
        out.sort_by_key(|(e, _)| e.arrival);
        out
    }

    /// Waiting calls by client and by what they wait for.
    pub(crate) fn counts(&self) -> HashMap<(String, &'static str), i64> {
        let s = self.state();
        let mut out: HashMap<(String, &'static str), i64> = HashMap::new();
        for q in s.running.values().chain(s.capacity.values()) {
            for e in q.values().filter(|e| e.participates()) {
                *out.entry((e.client.clone(), e.waits_for.cap())).or_default() += 1;
            }
        }
        out
    }

    /// The calls still waiting (see `Entry::stage`).
    pub(crate) fn len(&self) -> usize {
        let s = self.state();
        s.running
            .values()
            .chain(s.capacity.values())
            .map(|q| q.values().filter(|e| e.participates()).count())
            .sum()
    }
}

pub(crate) struct QueuePlace<'a> {
    queues: &'a Queues,
    pub(crate) entry: Arc<Entry>,
}

impl<'a> QueuePlace<'a> {
    pub(crate) fn new(queues: &'a Queues, entry: Arc<Entry>) -> Self {
        Self { queues, entry }
    }

    pub(crate) fn move_to(&mut self, key: WaitFor, waits_disk: bool, waits_drain: bool) {
        if self.entry.waits_for == key {
            return;
        }
        self.entry = self.queues.move_entry(&self.entry, key, waits_disk, waits_drain);
    }
}

impl Drop for QueuePlace<'_> {
    fn drop(&mut self) {
        self.queues.leave(&self.entry.waits_for, self.entry.arrival);
    }
}
