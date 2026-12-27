//! Persisted grant deadlines and their single broker timer.
use crate::{api, now_ms, App};
use rusqlite::params;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::error;

#[derive(Default)]
pub(crate) struct Timer {
    /// A row whose removal failed: the end it failed at and when to try it again. It holds only
    /// while the row's earliest end is still that one: a grants change that writes new limits
    /// is acted on at its own time.
    retry: HashMap<i64, (i64, Instant)>,
}

impl Timer {
    fn next_due(&self, id: i64, end: i64) -> Instant {
        let delay_ms = end.saturating_sub(now_ms()).clamp(0, 60_000) as u64;
        let deadline = Instant::now() + Duration::from_millis(delay_ms);
        match self.retry.get(&id) {
            Some(&(failed, retry)) if failed == end => deadline.max(retry),
            _ => deadline,
        }
    }

    // Rows are read without their turns; only one with a time due is acted on, under its turn
    // and re-read there. A turn held elsewhere is waited for at most a second, so one busy
    // sandbox never holds up another's removal: that row is tried again a second later. A failed
    // row is deferred for five seconds, even when an unrelated write wakes the timer.
    pub(crate) async fn pass(&mut self, app: &Arc<App>) -> Duration {
        let rows = match app.db().rows("status != 'deleted' AND grant_until IS NOT NULL", params![]) {
            Ok(rows) => rows,
            Err(e) => {
                error!(error = %e, "could not read grant deadlines");
                return Duration::from_secs(5);
            }
        };
        let mut next = Instant::now() + Duration::from_secs(60);
        for candidate in rows {
            let id = candidate.id;
            match candidate.grant_until().map(|u| u.values().min().copied()) {
                Ok(Some(end)) if self.next_due(id, end) > Instant::now() => {
                    next = next.min(self.next_due(id, end));
                    continue;
                }
                Ok(None) => continue,
                _ => {}
            }
            let Ok(_turn) = tokio::time::timeout(Duration::from_secs(1), app.lock(id)).await else {
                next = next.min(Instant::now() + Duration::from_secs(1));
                continue;
            };
            let row = match app.row(id) {
                Ok(row) if row.status != "deleted" => row,
                _ => continue,
            };
            let end = match row.grant_until() {
                Ok(until) => until.values().min().copied(),
                Err(_) => {
                    next = next.min(Instant::now() + Duration::from_secs(5));
                    continue;
                }
            };
            let Some(end) = end else { continue };
            let earliest = self.next_due(id, end);
            if earliest <= Instant::now() {
                if let Err(e) = api::expire_grants(app, &row).await {
                    error!(client = %row.client, sandbox = %row.name, code = e.code, "could not expire grants");
                    self.retry.insert(id, (end, Instant::now() + Duration::from_secs(5)));
                } else {
                    self.retry.remove(&id);
                }
                // Recalculate remaining ends after this transition.
                match app.row(id).and_then(|r| r.grant_until()) {
                    Ok(until) => if let Some(end) = until.values().min() {
                        next = next.min(self.next_due(id, *end));
                    },
                    Err(_) => next = next.min(Instant::now() + Duration::from_secs(5)),
                }
            } else {
                next = next.min(earliest);
            }
        }
        next.saturating_duration_since(Instant::now())
    }

    pub(crate) async fn run(mut self, app: Arc<App>, mut wait: Duration) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {},
                _ = app.grant_due.notified() => {},
            }
            wait = self.pass(&app).await;
        }
    }
}
