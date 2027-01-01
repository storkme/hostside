//! Persisted grant deadlines and their single broker timer: a capability's `for_ms`/`until`,
//! and a named network grant's end (proposal 0019).
use crate::{api, now_ms, App};
use rusqlite::params;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::error;

/// The earliest end of a row's grants: its capabilities' and its named network grants'.
fn earliest_end(cfg: &crate::config::Config, row: &crate::db::Row) -> Result<Option<i64>, crate::error::BrokerError> {
    let caps = row.grant_until()?.values().min().copied();
    Ok([caps, crate::net_grants::next_end(cfg, row)].into_iter().flatten().min())
}

#[derive(Default)]
pub(crate) struct Timer {
    /// A row whose removal failed: the end it failed at and when to try it again. It holds only
    /// while the row's earliest end is still that one: a grants change that writes new limits
    /// is acted on at its own time.
    retry: HashMap<i64, (i64, Instant)>,
    /// The rows that ran with named network grants when this broker started, until each one's
    /// proxy has the names this config gives them: one given under an earlier config may have a
    /// host its profile no longer lists. `None` before the first pass.
    unsent: Option<HashSet<i64>>,
}

impl Timer {
    /// When the row is next acted on: now while its names are unsent, else at its earliest end.
    fn end_of(&self, cfg: &crate::config::Config, row: &crate::db::Row) -> Result<Option<i64>, crate::error::BrokerError> {
        match self.is_unsent(row.id) {
            true => Ok(Some(0)),
            false => earliest_end(cfg, row),
        }
    }

    fn is_unsent(&self, id: i64) -> bool {
        self.unsent.as_ref().is_some_and(|u| u.contains(&id))
    }

    /// What is over is ended, and the names of a row not yet sent them are, by `cfg`, read under
    /// the row's turn.
    async fn act(&mut self, app: &App, cfg: &crate::config::Config, row: &crate::db::Row) -> Result<(), crate::error::BrokerError> {
        api::expire_grants(app, cfg, row).await?;
        if self.is_unsent(row.id) {
            api::send_network(app, cfg, &app.row(row.id)?).await?;
            if let Some(u) = self.unsent.as_mut() {
                u.remove(&row.id);
            }
        }
        Ok(())
    }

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
        let rows = match app.db().rows("status != 'deleted' AND (grant_until IS NOT NULL OR net_grants IS NOT NULL)", params![]) {
            Ok(rows) => rows,
            Err(e) => {
                error!(error = %e, "could not read grant deadlines");
                return Duration::from_secs(5);
            }
        };
        if self.unsent.is_none() {
            self.unsent = Some(rows.iter().filter(|r| r.status == "running" && r.net_grants.is_some()).map(|r| r.id).collect());
        }
        let mut next = Instant::now() + Duration::from_secs(60);
        // When each row is due, by the version in force as the pass begins; a row due is acted on
        // by the one in force under its turn (`App::cfg`).
        let scan = app.cfg();
        for candidate in rows {
            let id = candidate.id;
            match self.end_of(&scan, &candidate) {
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
            let cfg = app.cfg();
            let end = match self.end_of(&cfg, &row) {
                Ok(end) => end,
                Err(_) => {
                    next = next.min(Instant::now() + Duration::from_secs(5));
                    continue;
                }
            };
            let Some(end) = end else { continue };
            let earliest = self.next_due(id, end);
            if earliest <= Instant::now() {
                if let Err(e) = self.act(app, &cfg, &row).await {
                    error!(client = %row.client, sandbox = %row.name, code = e.code, "could not expire grants");
                    self.retry.insert(id, (end, Instant::now() + Duration::from_secs(5)));
                } else {
                    self.retry.remove(&id);
                }
                // Recalculate remaining ends after this transition.
                match app.row(id).and_then(|r| self.end_of(&cfg, &r)) {
                    Ok(until) => if let Some(end) = until {
                        next = next.min(self.next_due(id, end));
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
