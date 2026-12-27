//! The limits kept in memory: how many of a capability's calls one caller
//! has in flight, and how many it began in the last minute (proposal 0005,
//! `R-20`). The day's count is the store's (`crate::store`), and outlives a
//! restart; these two do not (`K-22`).
//!
//! A caller here is a sandbox by client and name, or a client on the host. The window
//! is keyed by client and name across sessions, so stopping and
//! resuming a sandbox does not hand it a fresh minute.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Entry {
    inflight: u32,
    began: VecDeque<Instant>,
}

#[derive(Default)]
pub struct Quotas {
    inner: Mutex<HashMap<(String, String), Entry>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    Concurrency,
    RateLimit,
}

/// One call in flight. Its end is its drop.
pub struct Permit {
    quotas: Arc<Quotas>,
    key: (String, String),
}

impl Drop for Permit {
    fn drop(&mut self) {
        if let Some(e) = self.quotas.inner.lock().unwrap().get_mut(&self.key) {
            e.inflight = e.inflight.saturating_sub(1);
        }
    }
}

impl Quotas {
    pub fn new() -> Arc<Quotas> {
        Arc::new(Quotas::default())
    }

    /// Admits one call or says which limit refused it. A refused call is
    /// not counted against the minute.
    pub fn admit(self: &Arc<Self>, who: &str, cap: &str, concurrent: u32, per_minute: Option<u64>, now: Instant) -> Result<Permit, Denied> {
        let key = (who.to_string(), cap.to_string());
        let mut inner = self.inner.lock().unwrap();
        let e = inner.entry(key.clone()).or_default();
        if e.inflight >= concurrent {
            return Err(Denied::Concurrency);
        }
        while e.began.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
            e.began.pop_front();
        }
        if let Some(limit) = per_minute {
            if e.began.len() as u64 >= limit {
                return Err(Denied::RateLimit);
            }
            e.began.push_back(now);
        }
        e.inflight += 1;
        Ok(Permit { quotas: Arc::clone(self), key })
    }

    /// Forgets callers with nothing in flight and nothing in the last
    /// minute. An entry with a call in flight is never removed, so a
    /// permit's drop always finds its own.
    pub fn sweep(&self, now: Instant) {
        self.inner.lock().unwrap().retain(|_, e| {
            while e.began.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
                e.began.pop_front();
            }
            e.inflight > 0 || !e.began.is_empty()
        });
    }

    pub fn inflight(&self) -> u64 {
        self.inner.lock().unwrap().values().map(|e| e.inflight as u64).sum()
    }

    #[cfg(test)]
    fn entries(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrency_is_per_caller_and_capability() {
        let q = Quotas::new();
        let t = Instant::now();
        let a = q.admit("sw-1", "c", 2, None, t).unwrap();
        let _b = q.admit("sw-1", "c", 2, None, t).unwrap();
        assert_eq!(q.admit("sw-1", "c", 2, None, t).err(), Some(Denied::Concurrency));
        assert!(q.admit("sw-2", "c", 2, None, t).is_ok(), "another caller");
        assert!(q.admit("sw-1", "d", 2, None, t).is_ok(), "another capability");
        drop(a);
        assert!(q.admit("sw-1", "c", 2, None, t).is_ok());
        assert_eq!(q.inflight(), 1, "the permits not kept are dropped");
    }

    #[test]
    fn the_minute_slides_and_a_refusal_costs_nothing() {
        let q = Quotas::new();
        let t = Instant::now();
        for i in 0..3 {
            drop(q.admit("sw-1", "c", 1, Some(3), t + Duration::from_secs(i * 10)).unwrap());
        }
        for _ in 0..5 {
            assert_eq!(q.admit("sw-1", "c", 1, Some(3), t + Duration::from_secs(30)).err(), Some(Denied::RateLimit));
        }
        // The first call leaves the window at 60 s, and one more is admitted: not five.
        assert_eq!(q.admit("sw-1", "c", 1, Some(3), t + Duration::from_secs(59)).err(), Some(Denied::RateLimit));
        drop(q.admit("sw-1", "c", 1, Some(3), t + Duration::from_secs(60)).unwrap());
        assert_eq!(q.admit("sw-1", "c", 1, Some(3), t + Duration::from_secs(61)).err(), Some(Denied::RateLimit));
    }

    #[test]
    fn a_sweep_keeps_what_is_live() {
        let q = Quotas::new();
        let t = Instant::now();
        let held = q.admit("busy", "c", 1, None, t).unwrap();
        drop(q.admit("recent", "c", 1, Some(5), t + Duration::from_secs(50)).unwrap());
        drop(q.admit("old", "c", 1, Some(5), t).unwrap());
        drop(q.admit("idle", "c", 1, None, t).unwrap());
        q.sweep(t + Duration::from_secs(70));
        assert_eq!(q.entries(), 2);
        drop(held);
        assert_eq!(q.inflight(), 0);
        assert_eq!(q.admit("old", "c", 1, Some(1), t + Duration::from_secs(70)).err(), None);
    }
}
