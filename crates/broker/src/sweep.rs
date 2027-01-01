//! The sweep (SPEC.md's table): orphans, vanished guests, ends the broker did
//! not see (a deadline, a crash, a runner's restart), guests that run behind
//! the table's back, stopped non-persistent sandboxes, idle, open networks,
//! old persistent sandboxes, reminders, stale notices, disk pressure. Its
//! list is `GET /v1/vms` on each runner. Safety actions never wait for an
//! ack. There are no quota stops: caps refuse new work only.

use crate::db::{EndRecord, Env, Row, LIVE};
use crate::audit::kind;
use crate::config::Config;
use crate::{end, month, runner, stopped, App};

use rusqlite::params;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OwnedMutexGuard;
use tracing::{error, info, warn};

/// How long the sweep waits for a call on a sandbox to finish before leaving
/// that sandbox to the next pass.
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// The row's lock, and the row read again once it is held. A call changing a
/// sandbox holds its lock, so the sweep acts between calls, on the row as it
/// then stands. `None`: leave it to the next pass.
async fn hold(app: &App, row: &Row) -> Option<(OwnedMutexGuard<()>, Row)> {
    let Ok(held) = tokio::time::timeout(LOCK_WAIT, app.lock(row.id)).await else {
        warn!(client = %row.client, sandbox = %row.name, "sweep: a call on this sandbox is taking long; left to the next pass");
        return None;
    };
    Some((held, app.row(row.id).ok()?))
}

/// How long a pass waits for a runner to delete an orphan before leaving it to the next pass.
/// The pass's cuts and stops of other sandboxes come after it, and a runner may make a delete
/// wait for the guest's turn (behind a copy nobody waits for any more, say) for as long as
/// the call's own limit.
const ORPHAN_DELETE_WAIT: Duration = Duration::from_secs(30);

/// A guest as a runner listed it.
#[derive(Debug, Clone)]
struct Seen {
    runner: String,
    guest: runner::Guest,
}

/// Every guest of every runner, by id, the runners that answered, and each
/// answering runner's last health. A runner that did not answer has not lost
/// its guests: its rows are left to the next pass. Each runner's health is
/// read beside its list, for the metrics (`runner_health`) and the
/// disk-pressure pass (`reclaim_disk`).
async fn list(
    app: &App,
) -> (
    HashMap<String, Seen>,
    HashSet<String>,
    HashMap<String, runner::Health>,
) {
    let mut out = HashMap::new();
    let mut answered = HashSet::new();
    let mut healths = HashMap::new();
    for (name, r) in app.runners_map() {
        let listed = r.list().await;
        // A runner that did not answer its list is down for this pass
        // (`up` 0): its health is not asked, so a hung runner costs one call
        // timeout per sweep, not two.
        let health = if listed.is_ok() { Some(r.health().await) } else { None };
        if let Some(Err(e)) = &health {
            let (category, status) = e.shape();
            warn!(runner = %name, category, status = status.unwrap_or(0), "sweep: the runner did not answer its health");
        }
        let health = health.and_then(Result::ok);
        if let Some(h) = &health {
            healths.insert(name.clone(), h.clone());
            // The broker's reading of the runner's image (SPEC.md, *Stale*) and the rest: a health
            // that answers replaces it, with none when it names none; one that does not leaves it.
            app.note_health(name, h);
        } else {
            app.forget_host_cpu_wait(name);
        }
        runner_health(app, name, health.as_ref(), listed.as_ref().ok().map(Vec::as_slice));
        match listed {
            Ok(vms) => {
                answered.insert(name.clone());
                for g in vms {
                    out.insert(g.id.clone(), Seen { runner: name.clone(), guest: g });
                }
            }
            Err(e) => {
                let (category, status) = e.shape();
                warn!(runner = %name, category, status = status.unwrap_or(0), "sweep: could not list a runner's guests; its sandboxes are left to the next pass");
            }
        }
    }
    (out, answered, healths)
}

/// The runner's gauges, from the health and the list this sweep read (never
/// from a scrape): `hostside_runner_up` is 1 when it answered both,
/// and the rest are its health's figures and the guests its list shows not
/// stopped. A runner that did not answer both has `up` 0 and none of the
/// rest, rather than figures from an earlier pass.
fn runner_health(app: &App, name: &str, health: Option<&runner::Health>, listed: Option<&[runner::Guest]>) {
    const FIGURES: [&str; 7] = [
        "hostside_runner_slots_free",
        "hostside_runner_guests_running",
        "hostside_runner_state_free_bytes",
        "hostside_runner_disks_bytes",
        "hostside_runner_mem_available_bytes",
        "hostside_runner_mem_budget_free_bytes",
        "hostside_runner_kvm",
    ];
    let l = [("runner", name)];
    let (Some(h), Some(vms)) = (health, listed) else {
        app.metrics.set("hostside_runner_up", &l, 0);
        for f in FIGURES {
            app.metrics.remove(f, &l);
        }
        return;
    };
    let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let running = vms.iter().filter(|g| g.state != "stopped").count() as u64;
    app.metrics.set("hostside_runner_up", &l, 1);
    // In bytes, as the others are; a runner without a budget has no such figure.
    let budget_free = h.mem_budget_free_mib.map(|m| m.saturating_mul(1 << 20));
    // 1 when the runner's /dev/kvm is a character device, 0 when not; absent from a runner older than the field.
    let kvm = h.kvm.map(u64::from);
    let figures = [
        Some(h.slots_free),
        Some(running),
        Some(h.state_free_bytes),
        Some(h.disks_bytes),
        Some(h.mem_available_bytes),
        budget_free,
        kvm,
    ];
    for (f, v) in FIGURES.into_iter().zip(figures) {
        match v {
            Some(v) => app.metrics.set(f, &l, n(v)),
            None => app.metrics.remove(f, &l),
        }
    }
}

/// `v-<tag>-<digits>` with this database's tag: an id only this broker makes.
fn own_tag(app: &App, id: &str) -> bool {
    let tag = app.db().tag();
    match id.strip_prefix(&format!("v-{tag}-")) {
        Some(n) => !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// A guest the runner runs that the table does not count as running (a
/// resume or a create whose answer was never recorded): stopped, so its usage
/// reaches the ledger, and its end kept as the row's last session; its end
/// counted as `stray`. No notice and no after_stop, as ever: nothing changed
/// that the client could see, and no state of the row changes for it (it never
/// ran, per the table: a row made `running` here would be a persistent
/// sandbox that an abandoned create's retry resurrected). The end is written
/// once, by `stray_end`. Returns whether the end is in the audit: false only
/// when the guest could not be stopped or its end could not be written (the
/// guest and the row are left as they are; an orphan's delete, which would
/// take the guest's records with it, waits for the pass that writes it).
async fn stop_stray(app: &App, row: &Row, seen: &Seen) -> bool {
    error!(client = %row.client, sandbox = %row.name, status = %row.status, "a guest runs on the runner that the table doesn't count as running; stopping it");
    // Through the runner that listed it, not the one the row names: a row may name a runner
    // the config no longer has (renamed, say), and the guest is where it was seen.
    if row.runner.as_deref() != Some(seen.runner.as_str()) {
        warn!(client = %row.client, sandbox = %row.name, row_runner = ?row.runner, listed_by = %seen.runner,
              "sweep: the row names another runner than the one that listed its guest (a runner renamed in the config?); stopping it where it was seen");
    }
    let Some(r) = app.runners_map().get(&seen.runner) else { return false };
    if let Err(e) = app.db().stray_found(row.id) {
        error!(client = %row.client, sandbox = %row.name, error = %e, "sweep: writing the table; the guest is stopped by the next pass");
        return false;
    }
    // The runner's words are its own (a taken runner could write anything): the log has the
    // shape of the failure alone.
    let g = match r.stop(&seen.guest.id).await {
        Ok(g) => g,
        Err(e) => {
            let (category, status) = e.shape();
            warn!(client = %row.client, sandbox = %row.name, category, status = status.unwrap_or(0), "sweep: could not stop the guest; the next pass retries");
            return false;
        }
    };
    stray_stopped(app, row, r, g).await
}

/// The metric and the capacity of a stop the sweep made, then the end recorded once: what
/// `stop_stray` does once its stop has answered, shared with `settle_boot_asked` (HS-251),
/// whose stop answers the same way. Whether the end is in the audit.
async fn stray_stopped(app: &App, row: &Row, r: &runner::Runner, g: runner::Guest) -> bool {
    act(app, "stray_stop");
    app.capacity_freed(&r.name);
    stray_end(app, row, r, &g).await
}

/// A stopped stray guest's end, written once (HS-111): the connection records
/// are read while the guest is stopped, then the one transaction
/// (`App::stray_ended`), which writes nothing when the audit already holds the
/// end. `g` is the guest as the runner reports it stopped: the stop's answer,
/// or the list's guest of one an earlier pass stopped. Whether the end is in
/// the audit. HS-251: when it is, a boot mark on the row (`boot_asked_ms`) is
/// settled with it — the end it was waiting to hear of is in the audit, whether
/// this call wrote it or an earlier one's did.
async fn stray_end(app: &App, row: &Row, r: &runner::Runner, g: &runner::Guest) -> bool {
    let sid = row.session_id.clone().unwrap_or_default();
    // HS-251: the mark is settled by the same transaction that finds or writes the end
    // (`App::stray_ended` clears it in both of its arms), so neither the early return here —
    // the end already in the audit — nor a clear that fails leaves a mark behind an end that
    // is in the audit: nothing commits without the mark gone, and a failed clear counts as
    // unsettled (`false`), the end left for the pass that can commit it.
    if app.db().session_end_recorded(&row.client, &row.name, &sid).unwrap_or(false) {
        // Already there: the same transaction settles the mark alone, and answers false.
        app.stray_ended(row, &sid, g, end::STRAY, None).is_ok()
    } else {
        let connections = app.connections_of(row, r, g).await;
        app.stray_ended(row, &sid, g, end::STRAY, connections.as_ref()).is_ok()
    }
}

/// HS-251: what came of a boot a resume asked the runner for and the broker never heard back
/// about. The mark is the row's `boot_asked_ms`, written with the pending session id before
/// `runner.start` and cleared by the write that records the boot; it means the broker asked
/// for this row's `session_id` to boot and has not settled what came of it. The mark, not the
/// audit's silence, is the only trigger: audit rows are pruned after `audit.retention_days`,
/// so a kept sandbox stopped longer ago than that holds no row to look for, and its silence
/// would charge an old session a second time.
///
/// Called with the row's lock held and `row` read under it, wherever the row goes on past the
/// mark: the sweep's pass for such rows, a resume about to boot the row again (before its own
/// session id and mark are written over the lost boot's: a retry after the crash must not lose
/// the session the crashed one booted), and a delete of the row (before the guest's delete
/// takes the session's records with it; a delete is never blocked by this). Nothing here
/// changes the row's state, and no client is told, as for a stray: the row never ran, per the
/// table.
///
/// The runner is asked to stop the guest first, and read only when it says there was nothing to
/// stop. A read alone is not enough: the runner answers it at once, while a start may still wait
/// for the guest's turn (behind a copy of its disk, say), the guest `stopped` until it has it. A
/// stop waits for the same turn, so it comes after any start already asked for.
/// - The stop answers: the lost boot ran (or its interrupted end is now finished). Recorded as
///   the sweep records a stray it stopped, the mark cleared in the same transaction.
///   But a stop that failed though the guest is stopped (HS-316) may have found it so: its boot
///   is read against the mark, as below.
/// - `conflict`, and the guest reads `stopped`, its boot past the mark: it ran and ended.
///   Recorded, whether or not the runner has a `last_end` for it: the runner writes the two
///   together, so a stopped guest without one never gains it, and is a lost usage.
/// - `conflict`, and it reads `stopped` otherwise: the boot never ran. The mark is cleared and
///   nothing is recorded, the earlier session least of all.
/// - `conflict`, and it reads anything else: nothing known yet ([`Unsettled::Busy`]).
/// - Any other error is the runner's ([`Unsettled::Runner`]). A guest the runner no longer has
///   is left to the `gone` rule, mark and all.
///
/// The runner's `started_ms` read against the mark is the runner's clock against the broker's,
/// as when the broker gives the runner its deadlines on its own clock: accepted.
///
/// `Ok(true)`: the boot's guest was running, and this call's stop ended it.
pub(crate) async fn settle_boot_asked(app: &App, row: &Row) -> Result<bool, Unsettled> {
    match row.runner.as_deref().and_then(|name| app.runners_map().get(name)) {
        Some(r) => settle_boot_on(app, row, r).await,
        None if row.boot_asked_ms.is_none() || row.status == "running" => Ok(false),
        None => Err(Unsettled::Busy),
    }
}

/// [`settle_boot_asked`] on the runner `r`: the row's own, or the one that lists its guest.
async fn settle_boot_on(app: &App, row: &Row, r: &runner::Runner) -> Result<bool, Unsettled> {
    let Some(mark) = row.boot_asked_ms else { return Ok(false) };
    if row.status == "running" {
        // Its boot was recorded: the row's own rules end it.
        return Ok(false);
    }
    if app.db().resuming.contains_key(&row.id) {
        return Err(Unsettled::Busy);
    }
    let id = row.vm_id.as_deref().unwrap_or("");
    let failed = |e: runner::RunnerError| {
        // A `gone` sandbox's guest that is still not there (its client deletes it) is no news.
        if row.status == "gone" && matches!(&e, runner::RunnerError::Refused { code, .. } if code == "not_found") {
            return Unsettled::Runner(e);
        }
        let (category, status) = e.shape();
        warn!(client = %row.client, sandbox = %row.name, category, status = status.unwrap_or(0),
              "a boot the broker asked for could not be settled with its runner; its mark is left for the next pass");
        Unsettled::Runner(e)
    };
    let ran = |g: &runner::Guest| g.started_ms.is_some_and(|started| started >= mark);
    // This call's stop ended the guest where the end is not the guest's own (a crash as the stop came,
    // say) and, for a stop that failed though the guest is stopped, is no older than the call.
    let (asked, mut stopped) = (crate::now_ms(), false);
    let written = match r.stop(id).await {
        Ok(g) if !g.stop_failed || ran(&g) => {
            let end = g.last_end.as_ref();
            let its_own = end.is_some_and(|e| matches!(e.reason.as_str(), "crash" | "out_of_memory" | "deadline" | "runner_restart"));
            stopped = !its_own && (!g.stop_failed || end.is_some_and(|e| e.at_ms >= asked));
            stray_stopped(app, row, r, g).await
        }
        Ok(_) => app.db().boot_settled(row.id).is_ok(),
        Err(runner::RunnerError::Refused { code, .. }) if code == "conflict" => {
            let g = r.get(id).await.map_err(failed)?;
            if g.state != "stopped" {
                return Err(Unsettled::Busy);
            }
            if ran(&g) {
                stray_end(app, row, r, &g).await
            } else {
                app.db().boot_settled(row.id).is_ok()
            }
        }
        Err(e) => return Err(failed(e)),
    };
    written.then_some(stopped).ok_or(Unsettled::Db)
}

/// Why a lost boot is not settled yet; its mark is as it was.
pub(crate) enum Unsettled {
    /// The guest is on its way up or down, a resume has it, or the config has no such runner.
    Busy,
    /// The broker's own write failed.
    Db,
    /// The runner's answer to the call that failed.
    Runner(runner::RunnerError),
}

fn rows(app: &App, cond: &str, p: impl rusqlite::Params) -> Vec<Row> {
    app.db().rows(cond, p).unwrap_or_else(|e| {
        error!(error = %e, "sweep: reading the table");
        vec![]
    })
}

/// A write the pass goes on without: its failure is logged.
fn log_failed(written: rusqlite::Result<()>) {
    if let Err(e) = written {
        error!(error = %e, "sweep: writing the table");
    }
}

fn act(app: &App, action: &str) {
    app.metrics
        .inc("hostside_sweep_actions_total", &[("action", action)]);
}

/// One pass. `now` is a parameter so tests can move time.
pub async fn run(app: &Arc<App>, now: i64) {
    timed(app, now).await;
}

/// One pass, and the runners that gave no health in it, for the early looks at them ([`look_early`]).
pub(crate) async fn timed(app: &Arc<App>, now: i64) -> Vec<String> {
    let began = std::time::Instant::now();
    let away = pass(app, now).await;
    // The pass ended: when (the wall clock's, not `now`, which a test may
    // have moved) and how long it took. A pass that never ends moves
    // neither, which is what a rule on the timestamp's age is for.
    app.metrics.observe_new("hostside_sweep_seconds", &[], &crate::SWEEP_BUCKETS, began.elapsed().as_secs_f64());
    app.metrics.set("hostside_sweep_last_end_timestamp_seconds", &[], crate::now());
    away
}

/// Early looks at a runner the last pass found away, until the next: its health alone is read
/// [`LOOK_FIRST`] after, then twice as long after that read began, and so on, each read given as
/// long as the wait before it. The first that answers is noted and ends them, so `arch` and `base`
/// in the status come soon after the runner is up. They are no pass: nothing else a pass does is
/// done, and nothing is logged.
pub(crate) async fn look_early(app: &App, name: &str) {
    let Some(r) = app.runners_map().get(name) else { return };
    let mut wait = LOOK_FIRST;
    tokio::time::sleep(wait).await;
    loop {
        let began = tokio::time::Instant::now();
        if let Ok(Ok(mut h)) = tokio::time::timeout(wait, r.health()).await {
            // How busy the host is stays a pass's to say (`App::host_cpu_wait`).
            h.host_cpu_wait_percent = None;
            app.note_health(name, &h);
            return;
        }
        wait *= 2;
        tokio::time::sleep_until(began + wait).await;
    }
}

/// The wait before the first early look at a runner a pass found away.
const LOOK_FIRST: Duration = Duration::from_secs(2);

/// Whether the pass's version is still the one in force: asked under a sandbox's lock, or the
/// database guard, before a pass writes that sandbox's network, or takes a place for it. One
/// that is not leaves the sandbox to the next pass, which reads the new one (`App::cfg`).
fn still_in_force(app: &App, cfg: &Arc<Config>) -> bool {
    Arc::ptr_eq(cfg, &app.cfg())
}

async fn pass(app: &Arc<App>, now: i64) -> Vec<String> {
    // One version for the whole pass: every time and limit it judges by is of it.
    let cfg = &app.cfg();
    // The private audit keeps audit.retention_days (ADR-0009).
    app.prune_audit(cfg, now);
    // A truncate of the write-ahead log owed since an env was cleared while a reader held it.
    app.db().wipe_wal_owed();
    // A gone or deleted sandbox's last network counts go once their time has passed: its
    // logs_until, or, for a gone one with none, [logs] retention_secs after its last use (HS-59).
    let retention = i64::try_from(cfg.logs.retention_secs).unwrap_or(i64::MAX);
    if let Err(e) = app.db().drop_network_past(now, retention) {
        error!(error = %e, "network counts past their time not dropped");
    }
    // A create the broker never heard back from is failed; if its guest
    // exists on a runner, the orphan rule below deletes it. Never one in flight (HS-224):
    // a create the broker is making holds its row (`App::creating`) from `insert_starting`
    // until it is promoted or failed, however long the runner takes to boot the guest, and its
    // row is left `starting` and its guest is never an orphan's.
    let stale_at = now - cfg.sweep.starting_stale_secs;
    let stale_rows: Vec<(i64, bool)> = app
        .db()
        .conn
        .prepare("SELECT id, env IS NOT NULL FROM sandboxes WHERE status = 'starting' AND created <= ?1")
        .and_then(|mut s| {
            let rows = s.query_map(params![stale_at], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)))?;
            rows.collect()
        })
        .unwrap_or_else(|e| {
            error!(error = %e, "sweep: writing the table");
            vec![]
        });
    let held = stale_rows.iter().any(|(id, env)| *env && !app.is_creating(*id));
    let mut stale = 0usize;
    for (id, _) in stale_rows {
        if app.is_creating(id) {
            info!(sandbox_id = id, "sweep: a create is in flight on a starting row past the stale time; left alone");
            continue;
        }
        match app.db().create_abandoned(id) {
            Ok(n) => stale += n,
            Err(e) => {
                error!(error = %e, "sweep: writing the table");
            }
        }
    }
    if stale > 0 {
        let _ = app.db().wipe_wal_if(held);
        for client in cfg.clients.keys() {
            app.room_freed(client);
        }
    }
    // The running sessions as the table has them before the lists are read (`charge_running`).
    let ran = rows(app, "status = 'running'", []);
    let (listed, answered, healths) = list(app).await;
    charge_running(app, now, &ran, &listed);
    let returned = reconcile(app, cfg, &listed, &answered).await;
    revokes_owed(app, &answered).await;
    // The disks awaiting deletion: a replaced environment's old disk, a deleted one's, whose
    // runner's delete has not yet answered 204 or not_found. The runners where one went have
    // their health read again before the disk pressure is judged there.
    let freed = owed_disks(app).await;
    // Stopped by any path and not persistent: nothing to resume, so delete.
    let leftovers = rows(app, "status = 'stopped' AND persistent = 0", []);
    for row in leftovers {
        app.after_stop(&row).await;
    }
    running(app, cfg, now, &answered).await;
    persistent(app, cfg, now, &returned).await;
    reclaim_disk(app, cfg, now, &healths, &freed, &listed, &returned).await;
    notices(app, cfg, now);
    app.runners_map().keys().filter(|n| !healths.contains_key(*n)).cloned().collect()
}

/// Each running session's CPU since its last charge, into its client's row for the pass's UTC
/// day (SPEC.md, *Budgets and caps*), from the guests the lists gave: no call of its own. `ran`
/// was read before the lists, and a charge is made only while the row still runs that session
/// (`Db::charge_running`), so a figure is never put on a session booted after it was read. A
/// guest with no figure (not read yet, a runner from before it) is charged at its end, as is
/// what a session uses after the last pass.
fn charge_running(app: &App, now: i64, ran: &[Row], listed: &HashMap<String, Seen>) {
    let day = crate::day(now);
    for row in ran {
        let (Some(sid), Some(vm)) = (row.session_id.as_deref(), row.vm_id.as_deref()) else { continue };
        let Some(ms) = listed.get(vm).and_then(|seen| seen.guest.cpu_so_far()) else { continue };
        if let Err(e) = app.db().charge_running(row.id, sid, &row.client, &day, ms) {
            error!(client = %row.client, sandbox = %row.name, error = %e, "sweep: a running session's CPU was not charged; the next pass or its end charges it");
        }
    }
}

/// The revokes still owed, from the start (`control::revoke_at_start`) or an operator's that
/// failed since, once their runner answers. One whose runner the config no longer has is tried too: that fails, and its log
/// line is how the operator learns of it.
async fn revokes_owed(app: &Arc<App>, answered: &HashSet<String>) {
    let mut owed: Vec<(i64, String)> = app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
    owed.retain(|key| {
        app.row(key.0).is_ok_and(|row| {
            let away = |r: &String| app.runners_map().contains_key(r) && !answered.contains(r);
            // One whose session ended owes nothing, and goes whatever its runner says.
            row.status != "running" || crate::control::owed_key(&row) != *key || !row.runner.as_ref().is_some_and(away)
        })
    });
    crate::control::revoke_owed(app, owed).await;
}

/// The table and the runners' lists made to agree. The sandboxes it brought back from `gone`.
async fn reconcile(app: &Arc<App>, cfg: &Arc<Config>, listed: &HashMap<String, Seen>, answered: &HashSet<String>) -> HashSet<i64> {
    // Read under one hold of the table, so no environment's `PUT` commits between them: its
    // one transaction moves a guest from a live row to an environment (and a replaced one's
    // disk to `disks_to_delete`), and a guest read in neither would be taken for an orphan.
    let (live, envs, owed) = {
        let db = app.db();
        let read = (|| {
            Ok::<_, rusqlite::Error>((
                db.rows(LIVE, [])?,
                db.envs_all()?,
                db.owed(None, None)?,
            ))
        })();
        match read {
            Ok(r) => r,
            Err(e) => {
                // Nothing is known, so nothing may be judged an orphan this pass.
                error!(error = %e, "sweep: reading the table; reconcile left to the next pass");
                return HashSet::new();
            }
        }
    };
    // An environment's disk, and a disk awaiting deletion, are known too (SPEC.md, *The sweep
    // and the operator*): the orphan rule takes neither.
    let known: HashSet<String> = live
        .iter()
        .filter_map(|r| r.vm_id.clone())
        .chain(envs.iter().map(|e| e.vm_id.clone()))
        .chain(owed.iter().map(|o| o.vm_id.clone()))
        .collect();
    let mut foreign = 0;
    let mut orphans = vec![];
    let mut left = vec![];
    for (id, seen) in listed.iter().filter(|(id, _)| !known.contains(*id)) {
        if !own_tag(app, id) {
            // Not an id this database makes (another broker's, a hand-run
            // guest): never deleted.
            foreign += 1;
            if app
                .foreign_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id.clone())
            {
                error!(guest = %id, "on a runner but not this broker's; leaving it alone");
            }
            continue;
        }
        // Deleted only where the table says the broker or a client decided to end it (HS-317).
        // Anything else may be work somebody still wants, back from a runner that had lost it.
        // Read on its own: an answer of the table's that fails decides nothing this pass.
        let ended = app.db().ended(id);
        match ended {
            Ok(EndRecord::Decided(row)) => orphans.push((id, seen, row)),
            Ok(ended) => left.push((id, seen, ended)),
            Err(e) => error!(guest = %id, error = %e, "sweep: reading the table; a guest with no live row is left to the next pass"),
        }
    }
    // All at once: of several orphans a pass waits for the slowest, not for their sum.
    let (_, left) = tokio::join!(
        futures_util::future::join_all(orphans.into_iter().map(|(id, seen, row)| orphan(app, id, seen, row))),
        futures_util::future::join_all(left.into_iter().map(|(id, seen, ended)| async move {
            // Bounded, as an orphan's delete is. Cut short, a stop still finishes on the runner,
            // and the next pass records the end. Until then the guest counts as left.
            tokio::time::timeout(crate::agent::waits(ORPHAN_DELETE_WAIT), leave(app, cfg, id, seen, ended)).await.unwrap_or(Left::Kept)
        })),
    );

    app.metrics
        .set("hostside_foreign_sandboxes", &[], foreign);
    app.metrics
        .set("hostside_left_guests", &[], left.iter().filter(|l| matches!(l, Left::Kept)).count() as i64);
    for row in live.iter().filter(|r| r.status != "starting" && r.vm_id.is_some()) {
        // Only a runner that answered says anything about its guests.
        let Some(seen) = listed.get(row.vm_id.as_deref().unwrap_or("")) else {
            if !row.runner.as_deref().is_some_and(|r| answered.contains(r)) {
                continue;
            }
            // Not on its runner: gone (a list is the runner's whole).
            // Not if a call finished with it meanwhile (a delete, say).
            let Some((_held, now)) = hold(app, row).await else {
                continue;
            };
            if now.status != row.status || now.session_id != row.session_id {
                continue;
            }
            // Under the lock, the guest is asked for again (as `env_gone` is): the list was read
            // before the rows, so a guest made since (a create's, a resume's) is on its runner
            // now though the list did not have it. Only a `not_found` marks the row `gone`.
            if !runner_says_gone(app, &now).await {
                continue;
            }
            // What this call moved, not the row as it was read: a client's call to the guest's
            // agent holds no row lock, and may have found it missing and marked the row while
            // the runner was asked above (`App::guest_missing`, which has then said all this).
            // The action metric counts the pass's own moves, so it is counted here.
            if app.mark_gone(&now) {
                act(app, "gone");
            }
            continue;
        };
        // A disk only grows, so the runner's size is the row's where it is larger: a resume's
        // growth whose own write failed (HS-286).
        if row.disk_mb.is_some_and(|mb| mb < seen.guest.disk_size_bytes >> 20) {
            log_failed(app.db().disk_grown(row.id, seen.guest.disk_size_bytes >> 20));
        }
        // A kept workspace's size is the runner's, read while it is there.
        if row.status == "stopped" && row.persistent {
            log_failed(app.db().set_workspace_size(row.id, seen.guest.disk_used_bytes));
        }
        let ended = row.status == "running" && !seen.guest.running();
        let stray = row.status != "running" && seen.guest.running();
        if !ended && !stray {
            // HS-251: a row with a boot the broker asked for and never heard back about, whose
            // guest its runner has stopped: settled here, under the row's lock, once. A guest
            // the list showed running is the stray rule's, just below, and settles the mark
            // with its end.
            if row.boot_asked_ms.is_some() {
                let Some((_held, now)) = hold(app, row).await else {
                    continue;
                };
                // Bounded, as an orphan's delete is: the pass goes on to its other rules. Cut
                // short, the stop still finishes on the runner, and the next pass records it.
                let _ = tokio::time::timeout(crate::agent::waits(ORPHAN_DELETE_WAIT), settle_boot_asked(app, &now)).await;
            }
            continue;
        }
        // A call on this sandbox (a resume, a stop) may be mid-way: wait for
        // it, then act only if the row still says the same, and only on what the
        // runner says now.
        let Some((_held, now)) = hold(app, row).await else {
            continue;
        };
        if now.status != row.status || now.session_id != row.session_id {
            continue;
        }
        let Some(r) = app.runners_map().get(&seen.runner) else {
            continue;
        };
        // The list's guest is a snapshot from before the rows were read (TOCTOU, SEC-STATE-01):
        // under the lock the guest is read again, and that read decides. A guest resumed since
        // runs a new session; a guest that ended since is not stopped as a stray; and an end's
        // usage and `last_end` are the fresh read's, never a snapshot taken before a resume.
        let g = match r.get(row.vm_id.as_deref().unwrap_or("")).await {
            Ok(g) => g,
            Err(e) => {
                let (category, status) = e.shape();
                warn!(client = %now.client, sandbox = %now.name, category, status = status.unwrap_or(0),
                      "sweep: a guest the list showed ended or stray could not be read again; left to the next pass");
                continue;
            }
        };
        if stray {
            if g.running() && now.status != "running" {
                stop_stray(app, &now, &Seen { runner: seen.runner.clone(), guest: g }).await;
            } else {
                info!(client = %now.client, sandbox = %now.name, status = %now.status, "sweep: a guest the list showed running is not; nothing to stop");
            }
            continue;
        }
        if g.running() {
            // Resumed since the list (a new session): leave the row alone.
            info!(client = %now.client, sandbox = %now.name, state = runner::closed_state(&g.state), "sweep: a guest the list showed ended is not; left alone");
            continue;
        }
        if record_end(app, &now, r, &g).await {
            act(app, "ended");
        }
    }
    for env in &envs {
        if !app.runners_map().contains_key(&env.runner) {
            error!(client = %env.client, environment = %env.name, runner = %env.runner,
                   "an environment's runner is not in the config; its disk cannot be reached from here");
            continue;
        }
        // Only a runner that answered says anything about its guests, and its list only
        // nominates: absence is decided under the lock, by the runner's answer for that disk.
        if answered.contains(&env.runner) && !listed.contains_key(&env.vm_id) {
            env_gone(app, env).await;
        }
    }
    left.into_iter().filter_map(|l| if let Left::Returned(id) = l { Some(id) } else { None }).collect()
}

/// A guest that ended on the runner's side without the broker (its deadline, a crash, a
/// restart), read under the row's lock: the row to stopped, the runner's usage kept, the
/// client told, and a sandbox that is not persistent deleted. `true` if this call recorded it.
async fn record_end(app: &App, now: &Row, r: &runner::Runner, g: &runner::Guest) -> bool {
    let sid = now.session_id.clone().unwrap_or_default();
    let reason = g.last_end.as_ref().map(|e| e.reason.clone()).unwrap_or_default();
    let connections = app.connections_of(now, r, g).await;
    // A halt the broker did not make is the sweep's, and the row says so.
    let recorded = app.stopped(now, &sid, Some(g), end::HALT, Some(stopped::SWEEP), connections.as_ref()).unwrap_or(false);
    if recorded {
        app.notice_ended(now, &reason);
        app.after_stop(now).await;
    }
    recorded
}

/// The pass's rule for a guest that ended, for one row and ahead of the pass: a resume's, a
/// grant expiry's, a control revoke's and the pass's own network cut's, whose caller holds the
/// row's lock. `true` if the row said `running`, its runner says the
/// guest is not, and the end is now recorded. A runner that cannot say, a guest that runs and
/// one the runner does not have leave the row as it was.
pub(crate) async fn reconcile_ended(app: &App, id: i64) -> bool {
    let Ok(now) = app.row(id) else {
        return false;
    };
    if now.status != "running" {
        return false;
    }
    let Some(r) = now.runner.as_deref().and_then(|name| app.runners_map().get(name)) else {
        return false;
    };
    match r.get(now.vm_id.as_deref().unwrap_or("")).await {
        Ok(g) if !g.running() => record_end(app, &now, r, &g).await,
        _ => false,
    }
}

/// A live row the list did not have, read again under the row's lock: `true` only when the
/// row's runner answers `not_found` for the guest now (as `env_gone` decides a disk). A guest
/// the runner has (made since the list: a create's, a resume's), a runner that cannot be asked,
/// and any other answer, say `false`: the row is left to the next pass (SEC-STATE-01).
async fn runner_says_gone(app: &App, now: &Row) -> bool {
    let Some(r) = now.runner.as_deref().and_then(|name| app.runners_map().get(name)) else {
        return false;
    };
    let Some(vm_id) = now.vm_id.as_deref() else {
        return true;
    };
    match r.get(vm_id).await {
        Err(runner::RunnerError::Refused { status: 404, code, .. }) if code == "not_found" => true,
        Ok(g) => {
            info!(client = %now.client, sandbox = %now.name, state = runner::closed_state(&g.state), "sweep: a sandbox the list did not have is on its runner; left alone");
            false
        }
        Err(e) => {
            let (category, status) = e.shape();
            warn!(client = %now.client, sandbox = %now.name, category, status = status.unwrap_or(0),
                  "sweep: a sandbox the list did not have could not be read again; left to the next pass");
            false
        }
    }
}

/// An environment whose disk a runner that answered did not list (SPEC.md, *A disk gone*): a
/// candidate only, since the list was read before the rows and a `PUT` that committed since
/// makes an environment of a guest the list may not hold. Under the client's environments
/// lock (30 s at most), read again (nothing unless its build is the one chosen), its runner is
/// asked for that guest: only a `not_found` removes it, by its build; any other answer, or
/// none, leaves it.
async fn env_gone(app: &Arc<App>, env: &Env) {
    let lock = app.env_lock(&env.client);
    let Ok(_held) = tokio::time::timeout(LOCK_WAIT, lock.write_owned()).await else {
        warn!(client = %env.client, environment = %env.name, "sweep: the client's environments are busy; a disk not listed is left to the next pass");
        return;
    };
    let now = match app.db().env(&env.client, &env.name) {
        Ok(Some(e)) if e.build == env.build => e,
        Ok(_) => return,
        Err(e) => {
            error!(error = %e, "sweep: reading an environment");
            return;
        }
    };
    let Some(r) = app.runners_map().get(&now.runner) else { return };
    match r.get(&now.vm_id).await {
        Err(runner::RunnerError::Refused { status: 404, code, .. }) if code == "not_found" => {}
        Ok(_) => return,
        Err(e) => {
            let (category, status) = e.shape();
            warn!(client = %env.client, environment = %env.name, category, status = status.unwrap_or(0),
                  "sweep: an environment's disk was not listed and its runner did not say it is gone; left");
            return;
        }
    }
    if matches!(app.db().remove_env_build(&now.client, &now.name, now.build), Ok(true)) {
        warn!(client = %now.client, environment = %now.name, build = now.build,
              "the runner no longer has this environment's disk; the environment is removed");
        act(app, "environment_gone");
        let body = json!({"type": "environment_deleted", "environment": now.name, "build": now.build, "reason": "sweep"});
        app.notice(&now.client, body);
    }
}

/// The disks awaiting deletion (`disks_to_delete`), deleted on their runners, each client's
/// under its environments lock whole (30 s at most, else the next pass), so a `PUT`'s own
/// step 2 and this pass never delete the same disk at once. A disk whose runner the config no
/// longer has is left, with an error at each pass.
async fn owed_disks(app: &Arc<App>) -> HashSet<String> {
    let mut freed = HashSet::new();
    let owed = match app.db().owed(None, None) {
        Ok(o) => o,
        Err(e) => {
            error!(error = %e, "sweep: reading the disks awaiting deletion");
            return freed;
        }
    };
    let mut clients: Vec<String> = vec![];
    for o in &owed {
        if !app.runners_map().contains_key(&o.runner) {
            error!(client = %o.client, disk = %o.vm_id, runner = %o.runner,
                   "a disk awaiting deletion is on a runner the config no longer has; it cannot be deleted from here");
            continue;
        }
        if !clients.contains(&o.client) {
            clients.push(o.client.clone());
        }
    }
    for client in clients {
        let lock = app.env_lock(&client);
        let Ok(_held) = tokio::time::timeout(LOCK_WAIT, lock.write_owned()).await else {
            warn!(client = %client, "sweep: the client's environments are busy; its disks awaiting deletion are left to the next pass");
            continue;
        };
        // Read again under the lock: a `PUT` before it may have deleted them.
        let still = app.db().owed(Some(&client), None).unwrap_or_default();
        for o in still.iter().filter(|o| app.runners_map().contains_key(&o.runner)) {
            if app.settle_owed(&o.runner, &o.vm_id, o.logs_until).await {
                act(app, "owed_disk_delete");
                info!(client = %client, disk = %o.vm_id, "sweep: a disk awaiting deletion was deleted");
                freed.insert(o.runner.clone());
            }
        }
    }
    freed
}

/// A guest on a runner with this database's tag whose row says that the broker or its client
/// decided to end it (`deleted`, or `failed`: an abandoned create): deleted, its session stopped
/// and ledgered first if the broker gave up on it and the runner still has the guest (HS-111:
/// its end is in the audit before the delete, which takes the guest's records with it). One that
/// runs is stopped first; one an earlier pass stopped, whose end did not commit, is written
/// from the list's guest, once. Nothing is owed by a guest that never ran (`last_end` null),
/// nor by a row the client deleted (its end was written at its stop, under the session that ran),
/// unless the row has the mark of a session not settled: its guest was missing at the delete, or
/// an earlier pass's stop of it had no answer. A write that fails leaves the guest
/// and the row as they are for the next pass.
async fn orphan(app: &Arc<App>, id: &str, seen: &Seen, row: Box<Row>) {
    error!(guest = %id, "orphan: on a runner with this database's tag, and its row says it was ended; deleting it");
    app.metrics.inc("hostside_orphans_total", &[]);
    let stopped = if seen.guest.running() {
        stop_stray(app, &row, seen).await
    } else if row.status != "deleted" && seen.guest.last_end.is_some() {
        match app.runners_map().get(&seen.runner) {
            Some(r) => stray_end(app, &row, r, &seen.guest).await,
            None => false,
        }
    } else if row.boot_asked_ms.is_some() {
        match app.runners_map().get(&seen.runner) {
            Some(r) => settle_boot_on(app, &row, r).await.is_ok(),
            None => false,
        }
    } else {
        true
    };
    if !stopped {
        error!(guest = %id, "orphan: its end could not be written; the guest is kept for the pass that writes it");
        return;
    }
    let deleted = match app.runners_map().get(&seen.runner) {
        Some(r) => matches!(tokio::time::timeout(crate::agent::waits(ORPHAN_DELETE_WAIT), r.delete(id, None)).await, Ok(Ok(()))),
        None => false,
    };
    if deleted {
        app.capacity_freed(&seen.runner);
        act(app, "orphan_delete");
    } else {
        error!(guest = %id, "orphan delete failed; the next sweep retries");
    }
}

/// What came of a guest that nobody is recorded to have decided to end ([`leave`]).
enum Left {
    /// It stays on its runner, and nothing the client can use names it.
    Kept,
    /// Its sandbox, by id, is `stopped` again ([`give_back`]).
    Returned(i64),
    /// Settled by another call since the list was read.
    Settled,
}

/// A guest with this database's tag that nothing live names, and that nobody is recorded to have
/// decided to end (HS-317): one whose runner had lost it (its row `gone`, held or not), the disk
/// of an environment removed because its runner no longer had it, or one with no record at all.
/// One that runs is stopped, and its end is recorded as an orphan's is, where it has a row. Then
/// a kept sandbox's is given back to its client where it can be (HS-320). Any other stays on its
/// runner, with an error in the log once per start of the broker that says what it is, why it
/// stays and how it is deleted.
async fn leave(app: &Arc<App>, cfg: &Arc<Config>, id: &str, seen: &Seen, ended: EndRecord) -> Left {
    let Some(r) = app.runners_map().get(&seen.runner) else { return Left::Kept };
    let before = app.left_seen.lock().unwrap_or_else(|e| e.into_inner()).get(id).copied().unwrap_or_default();
    // Whether its end is dealt with, by an earlier pass of this broker's.
    let mut settled = before.settled && !seen.guest.running();
    let row = match &ended {
        EndRecord::Undecided(row) => Some(row),
        _ => None,
    };
    if settled && row.is_none_or(|row| cannot_return(cfg, row, seen).is_some()) {
        return Left::Kept;
    }
    // Between calls on the sandbox, and only while its row still says what it said: its client
    // may have deleted it since.
    let held = match row {
        Some(row) => {
            let Some((held, now)) = hold(app, row).await else { return Left::Kept };
            if now.status != "gone" {
                return Left::Settled;
            }
            Some((held, now))
        }
        None => None,
    };
    let row = held.as_ref().map(|(_, now)| now);
    // Asked for again: the list was read before the table, and it may have gone since.
    let guest = match r.get(id).await {
        Ok(g) => g,
        Err(runner::RunnerError::Refused { status: 404, code, .. }) if code == "not_found" => return Left::Settled,
        Err(e) => {
            let (category, status) = e.shape();
            warn!(guest = %id, category, status = status.unwrap_or(0), "sweep: a guest with no live row could not be read again; left to the next pass");
            return Left::Kept;
        }
    };
    if row.is_some() && guest.state == "starting" {
        // Neither running, to be stopped, nor stopped yet.
        return Left::Kept;
    }
    if !settled || guest.running() {
        // Its end is recorded only where the row says that it has not been: the mark of a session
        // not settled (HS-251), which a row that ran when its guest was lost has too. Without
        // it a stopped guest's last end is an earlier one, charged at its stop, whatever session
        // the row names since (a refused resume's never ran).
        settled = match row {
            Some(row) if row.boot_asked_ms.is_some() => settle_boot_on(app, row, r).await.is_ok(),
            Some(row) if guest.running() => stop_stray(app, row, seen).await,
            None if guest.running() => match r.stop(id).await {
                Ok(_) => {
                    act(app, "stray_stop");
                    app.capacity_freed(&r.name);
                    app.count_end(end::STRAY, None, None, Some(id));
                    true
                }
                Err(e) => {
                    let (category, status) = e.shape();
                    warn!(guest = %id, category, status = status.unwrap_or(0), "sweep: could not stop a guest that is left on its runner; the next pass retries");
                    false
                }
            },
            _ => true,
        };
    }
    let why = match row {
        None => "",
        Some(_) if !settled => "its guest could not be stopped, or its end not recorded, yet",
        Some(row) => match give_back(app, cfg, row, seen) {
            Ok(()) => {
                app.left_seen.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
                return Left::Returned(row.id);
            }
            // Not a reason it stays: the next pass judges it, and has the one line to say why.
            Err(NotBack::Swapped) => {
                app.left_seen.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_string(), crate::LeftSeen { told: before.told, settled });
                return Left::Kept;
            }
            Err(NotBack::Because(why)) => why,
        },
    };
    // A sandbox's once its end is settled: only then is it known why it stays (what failed until
    // then has its own line in the log).
    let tell = !before.told && (settled || row.is_none());
    if tell {
        const BY_HAND: &str = "to delete it, send DELETE /v1/vms/<guest> to its runner's socket (docs/runner.md, A guest the broker left)";
        match (row, &ended) {
            (Some(row), _) => error!(guest = %id, runner = %seen.runner, sandbox = %row.name, client = %row.client, protected = row.protected, held = row.held, why,
                "a sandbox's guest is on a runner again after its runner had lost it; it is kept, with its files, and its sandbox stays gone while that is so; to delete it, its client deletes the sandbox (hostside rm), a protected one unprotected and a held one released first"),
            (None, EndRecord::LostDisk(env)) => error!(guest = %id, runner = %seen.runner, environment = %env, "the disk of an environment that was removed because its runner had lost it is there again; it is kept; {BY_HAND}"),
            _ => error!(guest = %id, runner = %seen.runner, "a guest with this database's tag that the table has no record of; it is kept, stopped; {BY_HAND}"),
        }
    }
    app.left_seen.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_string(), crate::LeftSeen { told: before.told || tell, settled });
    Left::Kept
}

/// Why a `gone` sandbox whose guest is listed again cannot be `stopped` again, whatever its
/// client's limits have room for; `None` when it can.
fn cannot_return(cfg: &Config, row: &Row, seen: &Seen) -> Option<&'static str> {
    if !row.persistent {
        Some("it was not a kept sandbox")
    } else if row.runner.as_deref() != Some(seen.runner.as_str()) {
        Some("another runner than its own lists it")
    } else if !cfg.clients.contains_key(&row.client) {
        // Back under the time limits of a client nobody configured, it would be deleted.
        Some("its client is not in the config")
    } else {
        None
    }
}

/// Why [`give_back`] did not: a reason to tell the operator, or a config swapped during the pass,
/// which left it unjudged.
enum NotBack {
    Because(&'static str),
    Swapped,
}

/// Makes a `gone` sandbox whose own runner lists its stopped guest again `stopped` (HS-320),
/// with the row's lock held: its files, with no network and no grants, so that nothing comes back
/// by itself at the next resume ([`crate::db::Db::come_back`]). It takes a place among its client's
/// kept sandboxes, and without one free it stays `gone`. The time limits give it a warning period
/// first, as a release does; the pass's reminder tells its client it is there. `Err`: why not.
fn give_back(app: &App, cfg: &Arc<Config>, row: &Row, seen: &Seen) -> Result<(), NotBack> {
    if let Some(why) = cannot_return(cfg, row, seen) {
        return Err(NotBack::Because(why));
    }
    let after = Row {
        status: "stopped".into(),
        snapshot_expires: row.expiry_from(crate::now_ms()),
        ..row.clone()
    };
    // The place it takes is judged under the database guard, by the pass's version only while it
    // is in force there.
    let mut swapped = false;
    let back = crate::control::under_limits_again(app, cfg, &after, |db| {
        if !still_in_force(app, cfg) {
            swapped = true;
            return Err(crate::error::BrokerError::internal());
        }
        App::check_return_caps(cfg, db, row)?;
        for cmd in db.come_back(row.id, after.snapshot_expires)? {
            app.command_ended(db, &cmd);
        }
        Ok::<_, crate::error::BrokerError>(())
    });
    if let Err(e) = back {
        if swapped {
            return Err(NotBack::Swapped);
        }
        return Err(NotBack::Because(if e.code == "broker_quota" { "its client is at its limit of kept sandboxes; it comes back once there is room" } else { "its row could not be written; the next pass tries again" }));
    }
    app.cmd_ended.notify_waiters();
    act(app, "returned");
    warn!(sandbox = %row.name, client = %row.client, runner = %seen.runner, "a sandbox's guest is on its runner again after the runner had lost it; the sandbox is stopped again, with its files, on deny-all and with no grants");
    let deny = ["deny-all".to_string()];
    // The whole network it had, every grant's: none of it comes back.
    let whole = crate::net_grants::now(cfg, row);
    let (profiles, hosts) = (whole.list, whole.names);
    if profiles != deny || !hosts.is_empty() {
        let mut details = crate::profiles::change_keys(&profiles, &hosts, &deny, &[]);
        details.insert("by".into(), json!("sweep"));
        app.audit(&row.client, Some(&row.name), kind::PROFILE, None, serde_json::Value::Object(details));
    }
    let (grants, own) = (row.grant_names(), row.own_names());
    if !grants.is_empty() || !own.is_empty() {
        let mut details = json!({"from": grants, "to": [], "by": "sweep"});
        if !own.is_empty() {
            details["own_revoked"] = json!(own);
        }
        app.audit(&row.client, Some(&row.name), kind::GRANTS, None, details);
    }
    Ok(())
}

/// A sandbox is idle: no broker call open on it, no command of its running.
fn busy(app: &App, row: &Row) -> bool {
    if app.db().inflight.contains_key(&row.id) {
        return true;
    }
    app.db().running_count(row.id).unwrap_or(0) > 0
}

/// The use the broker does not see, as the runner's network counts of a running session give
/// it (HS-140; the proxy's names too since the owner's decision of 2026-12-14, ~16:35Z): every
/// network count the host keeps for the session, the proxy's names and the capability calls,
/// granted and refused alike. The accepted cost: a process that keeps polling holds its
/// sandbox to its deadline (SPEC.md, *Idle*).
fn network_activity(n: &runner::Network) -> u64 {
    summed(&n.caps) + summed(&n.names)
}

/// Every count of a counts list: the grants and the refusals. (A `warned` map, where a list
/// has one, is a grant the name check let through under `log`, so already among the grants.)
/// Whatever is not a whole count is 0: the list is the guest's choosing, read as the audit
/// reads it.
fn summed(counts: &Value) -> u64 {
    granted(counts) + refused(counts)
}

/// The `granted` of every name of a counts list, summed.
fn granted(counts: &Value) -> u64 {
    counts
        .as_object()
        .map_or(0, |all| all.values().map(|c| c.get("granted").and_then(Value::as_u64).unwrap_or(0)).fold(0, u64::saturating_add))
}

/// Every refusal of a counts list, over its names and their words, summed.
fn refused(counts: &Value) -> u64 {
    counts
        .as_object()
        .map_or(0, |all| {
            all.values()
                .filter_map(|c| c.get("refused").and_then(Value::as_object))
                .flat_map(|words| words.values().filter_map(Value::as_u64))
                .fold(0, u64::saturating_add)
        })
}

/// How long the sweep gives its network reads before the idle stops: one budget for them all
/// in a pass (not one each), a short wait of its own and not the runner call's limit
/// (`runner::CALL_TIMEOUT`, 180 s), since stalled reads must not hold up the stops and cuts
/// behind it. A read not finished when it ends is given up on: no touch, its sandbox decided
/// as before, and the log says once how many did not finish. (A constant, no config key; a
/// test may shorten it: `App::set_network_read_wait`.)
pub(crate) const NETWORK_READ_WAIT: Duration = Duration::from_secs(10);

/// The sweep's looks at the network counts, at the start of the pass and before the idle stops
/// (`running`): of every running row that is idle by its `last_used` (`eff_idle`), busy or not.
/// A count that rose since the last look touches the row at once, busy or not, and logs it
/// there: the touch is made when the rise is seen, not when the row's turn comes (a rise seen
/// while a command runs is kept, though the row be busy then), and a touched row is no longer
/// idle when the loop reads it under its lock, so it is not stopped, its network's deadline
/// still checked there. The reads go at once, every candidate asked (there is no limit in
/// flight: the candidates are bounded by the running sandboxes, and each then gets its read
/// within the one `network_read_wait` all of them share, so none is stopped unread; a runner is
/// asked about each of its idle guests whether or not one read stalls, its read being per
/// guest), under no row lock. A read not finished when the budget ends is given up on (no
/// touch; the row is decided as before). The counts are read at the start of the pass (SPEC.md,
/// *Idle*): one that was flat at its read and rises while other reads wait is stopped all the
/// same, as any idle rule may be.
async fn looks(app: &Arc<App>, cfg: &Arc<Config>, now: i64, running: &[Row], answered: &HashSet<String>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Each candidate owned: a read holds its row, the app and `answered`, nothing borrowed
    // from the list under a fresh lifetime (which the pass's `Send` check cannot see past).
    let idle: Vec<Row> = running
        .iter()
        .filter(|row| {
            let idle_secs = eff_idle(cfg, row);
            idle_secs > 0 && now - row.last_used >= idle_secs
        })
        .cloned()
        .collect();
    let total = idle.len();
    // How many reads came back, for the line that says how many did not.
    let finished = Arc::new(AtomicUsize::new(0));
    let by = tokio::time::Instant::now() + app.network_read_wait();
    // All at once: of many reads a pass waits for the slowest within its one budget, not for
    // their sum, and no candidate waits behind another for a place.
    let reads = idle.into_iter().map(|row| {
        let finished = finished.clone();
        async move {
            look(app, &row, answered).await;
            finished.fetch_add(1, Ordering::SeqCst);
        }
    });
    let all = tokio::time::timeout_at(by, futures_util::future::join_all(reads)).await.is_ok();
    let gave_up = if all { 0 } else { total - finished.load(Ordering::SeqCst) };
    if gave_up > 0 {
        warn!(reads = gave_up, of = total, wait_ms = app.network_read_wait().as_millis() as u64,
              "sweep: network reads before the idle stops did not finish within the sweep's wait; those sandboxes are decided as before");
    }
}

/// One read, of one sandbox's session: whether a sandbox about to be idle-stopped did work
/// the broker does not see (HS-140). The runner is asked for the session's network counts, and
/// any count that rose since the last look (`App::note_counts_seen`, kept per session in
/// memory) is use: the row is touched here and now. The total seen is kept as the last look,
/// risen or not. A boot daemon merely alive is not counted: a wedged one would hold its guest
/// to its deadline. A runner that did not answer its list is not asked (`list` logged it). A
/// row with no session or no guest to ask is not asked either, unlogged: there was nothing to
/// ask. A read the runner refuses, or whose counts are not the running session's or were
/// lost, says so in the log, one line per read, and the row is left to the loop as before.
///
/// The touch is for the session read (`App::touch_session`: one statement, on the row only
/// while it still runs that session). The read waits on the runner under no row lock, and a
/// late answer must touch neither a row that stopped meanwhile nor the new session of one that
/// stopped and resumed: its `last_used` stays, and its `delete_warned` is not reset.
async fn look(app: &App, row: &Row, answered: &HashSet<String>) {
    let (Some(sid), Some(vm)) = (row.session_id.as_deref(), row.vm_id.as_deref()) else {
        return;
    };
    let Some(r) = row.runner.as_deref().and_then(|name| app.runners_map().get(name)) else {
        return;
    };
    if !answered.contains(&r.name) {
        return;
    }
    match r.network(vm).await {
        Ok(n) if n.live && !n.counts_lost => {
            let total = network_activity(&n);
            if app.note_counts_seen(sid, total) {
                if app.touch_session(row.id, sid) {
                    info!(client = %row.client, sandbox = %row.name, counts = total, "sweep: network activity since the last look; touched, not stopped for idle");
                } else {
                    info!(client = %row.client, sandbox = %row.name, counts = total, "sweep: network activity since the last look, but the row no longer runs the session read; not touched");
                }
            }
        }
        Ok(n) => {
            warn!(client = %row.client, sandbox = %row.name, live = n.live, counts_lost = n.counts_lost,
                  "sweep: the runner's network counts are not the running session's; the idle stop goes on");
        }
        Err(e) => {
            let (category, status) = e.shape();
            warn!(client = %row.client, sandbox = %row.name, category, status = status.unwrap_or(0),
                  "sweep: the runner did not answer a network read before an idle stop; stopped as before");
        }
    }
}

/// Whether a running row is idle by `cfg` at `now` (unix s): its threshold passed since its last
/// use. The sweep's idle rule, before it looks at the row's calls.
fn idle_due(cfg: &Config, row: &Row, now: i64) -> bool {
    let idle_secs = eff_idle(cfg, row);
    idle_secs > 0 && now - row.last_used >= idle_secs
}

/// Whether the sweep stops a running row for idle, as it stands: idle, and no call or command of
/// its open. Asked by the pass under the row's lock, and by a reload's count ([`due`]).
fn stops(app: &App, cfg: &Config, row: &Row, now: i64) -> bool {
    idle_due(cfg, row, now) && !busy(app, row)
}

/// Whether the sweep cuts a running row's network at `now`: open as long as its limit.
fn cut_due(cfg: &Config, row: &Row, now: i64) -> bool {
    row.net_since.is_some_and(|since| now - since >= eff_open(cfg, row))
}

/// Whether the sweep deletes a kept sandbox for its time at `now`: running or stopped, not held by
/// an operator, and due ([`delete_due`]).
fn deletes(cfg: &Config, row: &Row, now: i64) -> bool {
    row.persistent && matches!(row.status.as_str(), "running" | "stopped") && !row.held && delete_due(cfg, row, now).is_some_and(|due| now >= due)
}

/// What a pass at `now` would do by `cfg`, counted from the rules the pass itself asks
/// ([`stops`], [`cut_due`], [`deletes`]), on the rows as they are: the sandboxes it would stop
/// for idle, those whose network it would cut, and the kept ones it would delete. A reload says
/// it (proposal 0020). A row is counted once for the stop or the cut, as the pass does one; a
/// kept one it stops may be deleted by the same pass, and is counted there too. A look at the
/// network counts that finds use (HS-140), a call that comes first, or a sandbox the pass brings
/// back, can make the pass do less.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Due {
    pub stop: usize,
    pub cut: usize,
    pub delete: usize,
}

pub(crate) fn due(app: &App, cfg: &Config, now: i64) -> Due {
    let mut d = Due::default();
    for row in rows(app, "status = 'running'", []) {
        if stops(app, cfg, &row, now) {
            d.stop += 1;
        } else if cut_due(cfg, &row, now) {
            d.cut += 1;
        }
    }
    d.delete = rows(app, "persistent = 1 AND status IN ('running', 'stopped')", []).iter().filter(|row| deletes(cfg, row, now)).count();
    d
}

/// The client's own idle stop threshold, else the sweep's. A client no longer
/// in config gets the sweep's; `<= 0` disables idle stop for that sandbox.
fn eff_idle(cfg: &Config, row: &Row) -> i64 {
    match cfg.clients.get(&row.client) {
        Some(a) => a.idle_secs.unwrap_or(cfg.sweep.idle_secs),
        None => cfg.sweep.idle_secs,
    }
}

/// How long the network may stay open for this sandbox: the smallest of its
/// current profiles' limits, each its `open_secs` if it sets one, else the
/// sweep's `network_open_secs`, whether the list still passes or now counts as
/// deny-all. Measured from `net_since`, which a switch between open lists
/// keeps, so the limit that applies is always the current list's. A client or
/// profile no longer in config gets the sweep's.
fn eff_open(cfg: &Config, row: &Row) -> i64 {
    crate::profiles::now(cfg, &row.client, &row.profile, row.allow.as_deref()).limit
}

async fn running(app: &Arc<App>, cfg: &Arc<Config>, now: i64, answered: &HashSet<String>) {
    let s = &cfg.sweep;
    let running = rows(app, "status = 'running'", []);
    // The sweep's memory of a session's network counts (`looks`) goes with the session.
    let sessions: HashSet<String> = running.iter().filter_map(|r| r.session_id.clone()).collect();
    app.forget_counts_seen_but(&sessions);
    // The reads first, at the start of the pass and under no row lock. A rise touches its row
    // at once, busy or not, so a touched row is no longer idle when the loop reads it under
    // `hold`, and is not stopped. The loop is the idle rule itself, as before HS-140, and
    // needs nothing from the reads: a row whose read did not finish or said nothing is idle
    // as it was, and stopped as before.
    looks(app, cfg, now, &running, answered).await;
    for row in running {
        let idle = idle_due(cfg, &row, now);
        let warn_at = eff_open(cfg, &row) - s.network_warn_secs;
        if !idle && row.net_since.is_none_or(|t| now - t < warn_at) && named_due(&row, now, s.network_warn_secs).is_empty() {
            continue;
        }
        // Something may be due: once any call on it has finished, decide on
        // the row as it then stands.
        #[cfg(feature = "test-hooks")]
        app.sweep_hold().await;
        let Some((_held, row)) = hold(app, &row).await else {
            continue;
        };
        if row.status != "running" {
            continue;
        }
        // A cut writes the sandbox's network: under its lock, by the version in force there.
        if !still_in_force(app, cfg) {
            continue;
        }
        let idle = now - row.last_used;
        if stops(app, cfg, &row, now) {
            // The notice says the row's word: `idle`, unless the runner's answer names an end of
            // the guest's own (a crash whose end it took up), which is then the word.
            if let Some(word) = app.stop_row(&row, end::IDLE, Some(stopped::IDLE)).await {
                act(app, "idle_stop");
                let mut body = json!({"type": "stopped", "reason": word, "sandbox": row.name,
                                      "persistent": row.persistent});
                if word == stopped::IDLE {
                    body["idle_min"] = json!(idle / 60);
                }
                app.notice(&row.client, body);
                app.after_stop(&row).await;
            }
            continue;
        }
        // A named grant whose end is near (proposal 0019): warned of when a host really closes.
        warn_named(app, cfg, &row, now, s.network_warn_secs);
        // Wall-clock time since the network last left deny-all, whatever the activity.
        let Some(since) = row.net_since else { continue };
        let open = now - since;
        let limit = eff_open(cfg, &row);
        let grants = crate::net_grants::decode(row.net_grants.as_deref());
        // The named grants that hold at `default`'s end: what is left once it is cut.
        let at_end = (since + limit) * 1000;
        let named = !crate::net_grants::live(cfg, &row.client, row.revoked, &grants, at_end).is_empty();
        if cut_due(cfg, &row, now) {
            let before = crate::net_grants::now(cfg, &row);
            let rest = crate::net_grants::with(cfg, &row, "deny-all", None, &grants, crate::now_ms());
            // The proxy's list is the policy: swapped to what the named grants leave, no readback.
            // The swap goes out even when nothing closes: a list that fell back is still on the proxy.
            let cut = crate::api::swap_network(app, cfg, &row, &rest.union, crate::api::Change::End, "the sweep's cut of the network", None, |db| db.network_closed(row.id)).await;
            match cut {
                Ok(()) => {
                    act(app, "cut_network");
                    let hosts = crate::net_grants::closing(&before.union, &rest.union);
                    // Told once the row says it (HS-286). With named grants standing, only of hosts
                    // that really closed.
                    if !named || hosts.as_ref().is_none_or(|h| !h.is_empty()) {
                        let mut body = json!({"type": "done", "action": "cut_network", "sandbox": row.name,
                                              "open_min": open / 60});
                        // None: every host closes, so there is no list.
                        if let Some(hosts) = hosts.filter(|_| named) {
                            body["hosts"] = json!(hosts);
                        }
                        app.notice(&row.client, crate::profiles::with_keys(body, &rest.list, &rest.names));
                    }
                }
                // The guest ended on its own since this pass read the runners' lists: no network is
                // left to cut, and its end is recorded as its own (HS-97).
                Err(f) if f.error.code == "broker_not_running" && reconcile_ended(app, row.id).await => act(app, "ended"),
                Err(f) if f.error.code == "broker_not_running" => {
                    error!(client = %row.client, sandbox = %row.name, "could not cut the network; stopping the guest instead");
                    if app.stop_fail_closed(&row, "sweep").await {
                        act(app, "cut_network_stop");
                    }
                }
                Err(f) if f.stopped => act(app, "cut_network_stop"),
                // A row not written still says the network is open, and the next pass cuts it
                // again and tells the client then.
                Err(f) => error!(client = %row.client, sandbox = %row.name, code = f.error.code, "sweep: the network was not cut, or its row not written; the next pass does it again"),
            }
        } else if open >= limit - s.network_warn_secs && row.net_warned != limit {
            // With named grants standing at its end, the warning names the hosts that really
            // close, and none is given while they cover every one (looked at again each pass).
            let mut body = json!({"type": "warning", "action": "cut_network", "sandbox": row.name,
                                  "open_min": open / 60, "in_min": (limit - open + 59) / 60});
            if named {
                let before = crate::net_grants::with(cfg, &row, &row.profile, row.allow.as_deref(), &grants, at_end);
                let rest = crate::net_grants::with(cfg, &row, "deny-all", None, &grants, at_end);
                let hosts = crate::net_grants::closing(&before.union, &rest.union);
                match hosts {
                    Some(h) if h.is_empty() => continue,
                    Some(h) => body["hosts"] = json!(h),
                    None => {}
                }
            }
            // The limit this warning is given under is stored: a warning given under another
            // limit (the profile's changed, or its list's) is not this one.
            log_failed(app.db().network_warned(row.id, limit));
            let whole = crate::net_grants::now(cfg, &row);
            app.notice(&row.client, crate::profiles::with_keys(body, &whole.list, &whole.names));
        }
    }
}

/// The named grants of a running row whose warning is due at `now` (unix s): an end within the
/// warning time, not passed, and not warned of.
fn named_due(row: &Row, now: i64, warn_secs: i64) -> Vec<String> {
    let at = now * 1000;
    crate::net_grants::decode(row.net_grants.as_deref())
        .into_iter()
        .filter(|(_, g)| !g.warned && g.until.is_some_and(|end| end > at && end - warn_secs * 1000 <= at))
        .map(|(n, _)| n)
        .collect()
}

/// The warning of a named grant's end (proposal 0019), given 5 minutes (the warning time) before
/// a host really closes: it names the hosts no other grant covers then. A grant whose hosts others
/// cover gives none, and is looked at again each pass, so a withdrawal of the other is warned of
/// in time. The caller holds the turn.
fn warn_named(app: &App, cfg: &Arc<Config>, row: &Row, now: i64, warn_secs: i64) {
    let due = named_due(row, now, warn_secs);
    if due.is_empty() {
        return;
    }
    let mut grants = crate::net_grants::decode(row.net_grants.as_deref());
    let default_end = row.net_since.map(|t| (t + eff_open(cfg, row)) * 1000);
    for name in due {
        let Some(end) = grants.get(&name).and_then(|g| g.until) else { continue };
        let mut others = grants.clone();
        let own = others.remove(&name).map(|g| (name.clone(), g)).into_iter().collect();
        // `default` covers what it opens only while its clock runs past this end.
        let (profile, allow) = match default_end {
            Some(d) if d > end => (row.profile.as_str(), row.allow.as_deref()),
            _ => ("deny-all", None),
        };
        let before = crate::net_grants::with(cfg, row, profile, allow, &own, end - 1);
        let rest = crate::net_grants::with(cfg, row, profile, allow, &others, end);
        let Some(hosts) = crate::net_grants::closing(&before.union, &rest.union) else { continue };
        if hosts.is_empty() {
            continue;
        }
        if let Some(g) = grants.get_mut(&name) {
            g.warned = true;
        }
        if let Err(e) = app.db().set_net_grants(row.id, crate::net_grants::encode(&grants).as_deref()) {
            error!(client = %row.client, sandbox = %row.name, error = %e, "sweep: a network grant's warning was not recorded; not given");
            return;
        }
        let in_min = (end - now * 1000 + 59_999) / 60_000;
        let body = json!({"type": "warning", "action": "end_grant", "sandbox": row.name,
                          "grants": [name], "hosts": hosts, "in_min": in_min});
        app.notice(&row.client, body);
    }
}

/// The client's own idle expiry, else the sweep's. A client no longer in
/// config gets the sweep's: its rows live on in the table after a config
/// edit, and a removed `[clients.x]` must never stop the sweep.
pub(crate) fn eff_unused(cfg: &Config, row: &Row) -> i64 {
    match cfg.clients.get(&row.client) {
        Some(a) => a
            .persistent_unused_secs
            .unwrap_or(cfg.sweep.persistent_unused_secs),
        None => cfg.sweep.persistent_unused_secs,
    }
}

/// Whether the client's kept workspaces may be reclaimed under disk
/// pressure; a client no longer in config counts as evictable, the
/// default.
fn evictable(cfg: &Config, client: &str) -> bool {
    cfg.clients.get(client).is_none_or(|a| a.evictable)
}

/// The time limits of a persistent sandbox, as configured, in unix seconds: the end of its
/// unused time (`last_used` plus its effective `persistent_unused_secs`, `eff_unused`; 0
/// disables idle time alone), and, while it is stopped, its kept workspace's expiry (the stop's
/// time plus the create's `snapshot_expiry_ms`, moved at every stop). Neither for a protected
/// sandbox: its client chose to keep it as it is.
pub(crate) fn limits(cfg: &Config, row: &Row) -> (Option<i64>, Option<i64>) {
    if row.protected {
        return (None, None);
    }
    let eff = eff_unused(cfg, row);
    let unused = (eff > 0).then(|| row.last_used + eff);
    let snap = match (row.status.as_str(), row.snapshot_expires) {
        ("stopped", Some(ms)) if ms > 0 => Some(ms.div_euclid(1000)),
        _ => None,
    };
    (unused, snap)
}

/// When a persistent sandbox is deleted, judged at `now` (unix s): the earlier of its two
/// `limits`. Its kept workspace's expiry is its client's own choice and counts as it is. The end
/// of its unused time is the operator's, and counts only once its client was warned of it: not
/// before the time the warning gave (`delete_warned`), and, while none stands, not before the
/// time a warning given now would give (`persistent_warn_secs` from now). With no warning
/// period (`persistent_warn_secs` 0) and no warning standing, it is the end of its unused time
/// itself. `None`: no time limit applies, so nothing ever deletes it for time.
pub(crate) fn delete_due(cfg: &Config, row: &Row, now: i64) -> Option<i64> {
    let (unused, snap) = limits(cfg, row);
    let warn = cfg.sweep.persistent_warn_secs;
    let unused = unused.map(|end| match row.delete_warned {
        0 if warn > 0 => end.max(now.saturating_add(warn)),
        0 => end,
        given => end.max(given),
    });
    // The earlier of the two; `None` only when neither limit applies
    // (`Option::min` alone would answer `None` when just one is `None`).
    [unused, snap].into_iter().flatten().min()
}

/// The time limits of the kept sandboxes, their warnings and the daily reminder. One this pass
/// brought back (`returned`) is not deleted by it, whatever the warning period: its client has
/// not been told that it is there.
async fn persistent(app: &Arc<App>, cfg: &Arc<Config>, now: i64, returned: &HashSet<i64>) {
    let s = &cfg.sweep;
    let kept = rows(
        app,
        "persistent = 1 AND status IN ('running', 'stopped')",
        [],
    );
    for row in kept {
        let unused = now - row.last_used;
        if row.held {
            // An operator's stop holds it: no time limit deletes it, and no
            // warning of a deletion that will not come is sent.
            let (unused_end, snap) = limits(cfg, &row);
            if [unused_end, snap].into_iter().flatten().min().is_some_and(|end| now >= end) {
                info!(client = %row.client, sandbox = %row.name, "sweep: held by an operator, so past its time limit it is kept");
            }
            continue;
        }
        let due = delete_due(cfg, &row, now);
        if deletes(cfg, &row, now) && !returned.contains(&row.id) {
            // Only if it is still due once any call on it has finished.
            let Some((_held, row)) = hold(app, &row).await else {
                continue;
            };
            let unused = now - row.last_used;
            if deletes(cfg, &row, now) && app.delete_row(&row, end::DELETE).await.is_ok()
            {
                act(app, "persistent_delete");
                let body = json!({"type": "done", "action": "delete", "sandbox": row.name,
                                  "unused_days": unused / 86_400});
                app.notice(&row.client, body);
            }
            continue;
        }
        if let Some(due) = due {
            // Judged under the lock, on the row as it is then: a protect, a hold or a use since
            // the list moves or removes the deletion this warns of.
            if s.persistent_warn_secs > 0 && now >= due - s.persistent_warn_secs && row.delete_warned == 0 {
                if let Some((_held, fresh)) = hold(app, &row).await {
                    let fresh_due = (matches!(fresh.status.as_str(), "running" | "stopped") && !fresh.held && fresh.delete_warned == 0)
                        .then(|| delete_due(cfg, &fresh, now))
                        .flatten();
                    if let Some(due) = fresh_due.filter(|due| now >= due - s.persistent_warn_secs) {
                        // The time the warning gives is the row's first: a warning not recorded
                        // is not given, and the sandbox is not deleted for its unused time until
                        // a later pass has recorded and given one.
                        let written = app.db().delete_warned(row.id, due, fresh.last_used);
                        match written {
                            Ok(true) => {
                                let in_min = (due - now).saturating_add(59) / 60;
                                let body = json!({"type": "warning", "action": "delete", "sandbox": row.name, "in_min": in_min});
                                app.notice(&row.client, body);
                            }
                            Ok(false) => {} // used since it was read: the next pass judges it again
                            Err(e) => error!(client = %row.client, sandbox = %row.name, error = %e, "sweep: a deletion's warning was not recorded; not given, and the next pass tries again"),
                        }
                    }
                }
            }
        }
        if now - row.reminded >= s.reminder_secs {
            log_failed(app.db().reminded(row.id, now));
            let body = json!({"type": "reminder", "sandbox": row.name, "status": row.status,
                              "persistent": true,
                              "unused_days": unused / 86_400, "age_days": (now - row.created) / 86_400});
            let whole = crate::net_grants::now(cfg, &row);
            let body = crate::profiles::with_keys(body, &whole.list, &whole.names);
            app.notice(&row.client, body);
        }
    }
}

/// A candidate of the disk-pressure pass: a kept sandbox, or an environment. Both boxed, so
/// neither's size is the list's: a `Row` (640 bytes as of the `own` column) and an `Env` differ
/// by more than clippy's `large_enum_variant`, and the list is only walked.
enum Candidate {
    Sandbox(Box<Row>),
    Env(Box<Env>),
}

/// Disk pressure on a runner: its stopped, evictable persistent sandboxes, least recently
/// used first, then its environments, least recently used first, then its protected
/// sandboxes, are deleted until the pressure is relieved (or the pass's cap is hit). The
/// thresholds are the runner's config, 0 (the default) disabling the pass. The health figures
/// are the sweep's own reads, re-read after every delete: a workspace's disk is a sparse
/// file, so a freed `disk_mb` is not freed bytes. Only a disk this pass's list has on the
/// runner its record names: one that is not there frees nothing, and its delete, which a
/// runner without the guest answers as done, would give up a disk that is safe elsewhere (two
/// runners' sockets swapped in the config). A runner that did not answer its list has none.
/// Nor a sandbox this pass brought back (`returned`): its client has not been told yet.
async fn reclaim_disk(app: &Arc<App>, cfg: &Arc<Config>, now: i64, healths: &HashMap<String, runner::Health>, freed: &HashSet<String>, listed: &HashMap<String, Seen>, returned: &HashSet<i64>) {
    let bytes = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    for (name, rc) in &cfg.runners {
        let Some(h) = healths.get(name) else {
            continue;
        };
        if rc.disk_reclaim_below_bytes <= 0 && rc.disks_reclaim_above_bytes <= 0 {
            continue;
        }
        let (mut free, mut disks) = (bytes(h.state_free_bytes), bytes(h.disks_bytes));
        // A failed statfs on the runner's side answers `state_free_bytes` 0
        // in a health that is otherwise fine (runtime.rs): a measurement
        // that says nothing must not read as the deepest pressure, so
        // exactly 0 never counts as pressure or as unrelieved here. A disk
        // driven to genuinely 0 was crossed through any positive threshold
        // on the way down, and the disks_bytes trigger does not read this
        // figure at all.
        let need_free = |free: i64| {
            rc.disk_reclaim_below_bytes > 0 && free > 0 && free < rc.disk_reclaim_below_bytes
        };
        let need_disks = |disks: i64| {
            rc.disks_reclaim_above_bytes > 0 && disks > rc.disks_reclaim_above_bytes
        };
        if !need_free(free) && !need_disks(disks) {
            continue;
        }
        if freed.contains(name) {
            // This pass's owed deletes freed space here since the health above: judged on a
            // reading after them, or, with none, not at all this pass.
            match app.runners_map()[name].health().await {
                Ok(h) => {
                    app.note_health(name, &h);
                    free = bytes(h.state_free_bytes);
                    disks = bytes(h.disks_bytes);
                }
                Err(e) => {
                    let (category, status) = e.shape();
                    warn!(runner = %name, category, status = status.unwrap_or(0),
                          "sweep: the runner did not answer its health after its owed deletes; reclaim left to the next pass");
                    continue;
                }
            }
            if !need_free(free) && !need_disks(disks) {
                continue;
            }
        }
        let there = |vm_id: &str| listed.get(vm_id).is_some_and(|s| &s.runner == name);
        let mut sandboxes = rows(
            app,
            "persistent = 1 AND status = 'stopped' AND runner = ?1",
            params![name],
        );
        sandboxes.retain(|r| !returned.contains(&r.id) && r.vm_id.as_deref().is_some_and(there));
        let envs: Vec<Env> = app
            .db()
            .envs_all()
            .unwrap_or_else(|e| {
                error!(error = %e, "sweep: reading the environments");
                vec![]
            })
            .into_iter()
            .filter(|e| &e.runner == name && there(&e.vm_id))
            .collect();
        // Unprotected sandboxes first, least recently used first; then the environments,
        // least recently used first (`Env::last_use_ms`); a protected sandbox (a template) goes only once
        // every other candidate has (SPEC.md, *Sweep*).
        let mut candidates: Vec<((u8, i64, i64), Candidate)> = sandboxes
            .into_iter()
            .map(|r| ((if r.protected { 2 } else { 0 }, r.last_used, r.id), Candidate::Sandbox(Box::new(r))))
            .chain(envs.into_iter().map(|e| ((1, e.last_use_ms(), e.id), Candidate::Env(Box::new(e)))))
            .collect();
        candidates.sort_by_key(|(k, _)| *k);
        let mut deleted = 0;
        for (_, candidate) in candidates {
            if deleted >= rc.disk_reclaim_max_per_sweep {
                break;
            }
            let (client, fresh_enough) = match &candidate {
                Candidate::Sandbox(row) => (&row.client, now - row.last_used >= rc.disk_reclaim_min_age_secs),
                // From the later of its build and its last create, in whole seconds as `now`.
                Candidate::Env(env) => (&env.client, now - env.last_use_secs() >= rc.disk_reclaim_min_age_secs),
            };
            if !evictable(cfg, client) || !fresh_enough {
                continue;
            }
            // Relieved: stop reclaiming this runner. The triggers and the
            // targets differ, so the pressure is re-judged against the
            // targets, not the thresholds.
            let needed = rc.disk_reclaim_below_bytes > 0
                && free > 0
                && free < rc.disk_reclaim_target()
                || rc.disks_reclaim_above_bytes > 0
                    && disks > rc.disks_reclaim_target();
            if !needed {
                break;
            }
            let done = match candidate {
                Candidate::Sandbox(row) => reclaim_sandbox(app, cfg, now, rc, name, *row).await,
                Candidate::Env(env) => reclaim_env(app, cfg, now, rc, *env).await,
            };
            if !done {
                continue;
            }
            deleted += 1;
            // The next candidate is judged on the space really freed.
            match app.runners_map()[name].health().await {
                Ok(h) => {
                    // Every health the sweep reads is the broker's reading of the runner too.
                    app.note_health(name, &h);
                    free = bytes(h.state_free_bytes);
                    disks = bytes(h.disks_bytes);
                }
                Err(e) => {
                    let (category, status) = e.shape();
                    warn!(runner = %name, category, status = status.unwrap_or(0),
                          "sweep: the runner did not answer its health; reclaim left to the next pass");
                    break;
                }
            }
        }
    }
}

/// A kept sandbox chosen under disk pressure, deleted if it still is what it was chosen as.
async fn reclaim_sandbox(app: &Arc<App>, cfg: &Arc<Config>, now: i64, rc: &crate::config::RunnerCfg, name: &str, row: Row) -> bool {
    if row.held {
        info!(client = %row.client, sandbox = %row.name, runner = %name,
              "sweep: held by an operator, so disk pressure passes it over");
        return false;
    }
    // Its place in the order was judged on this read: a protect since is not
    // one the order allowed for, so the candidate is left for the next pass.
    let was_protected = row.protected;
    let Some((_held, row)) = hold(app, &row).await else {
        return false;
    };
    let fresh_enough = now - row.last_used >= rc.disk_reclaim_min_age_secs;
    if row.status != "stopped"
        || row.protected != was_protected
        || row.held
        || !row.persistent
        || !evictable(cfg, &row.client)
        || !fresh_enough
    {
        return false;
    }
    match app.delete_row(&row, end::DELETE).await {
        Ok(()) => {
            act(app, "disk_pressure_delete");
            let body = json!({"type": "done", "action": "delete",
                              "reason": "disk_pressure", "sandbox": row.name,
                              "unused_days": (now - row.last_used) / 86_400});
            app.notice(&row.client, body);
            true
        }
        Err(e) => {
            warn!(client = %row.client, sandbox = %row.name, code = e.code, status = e.status.as_u16(),
                  "sweep: the disk-pressure delete failed; the next candidate goes on");
            false
        }
    }
}

/// An environment chosen under disk pressure (SPEC.md, *Environments under disk pressure*):
/// under its client's environments lock whole (30 s at most, else the next pass), read again,
/// and deleted as its client's `DELETE` deletes it only if its build and its last create are
/// those it was chosen by.
async fn reclaim_env(app: &Arc<App>, cfg: &Arc<Config>, now: i64, rc: &crate::config::RunnerCfg, env: Env) -> bool {
    #[cfg(feature = "test-hooks")]
    app.env_reclaim_gate().await;
    let lock = app.env_lock(&env.client);
    let Ok(_held) = tokio::time::timeout(LOCK_WAIT, lock.write_owned()).await else {
        warn!(client = %env.client, environment = %env.name, "sweep: the client's environments are busy; left to the next pass");
        return false;
    };
    let fresh = match app.db().env(&env.client, &env.name) {
        Ok(Some(e)) if e.build == env.build && e.last_create_ms == env.last_create_ms => e,
        Ok(_) => return false,
        Err(e) => {
            error!(error = %e, "sweep: reading an environment");
            return false;
        }
    };
    if !evictable(cfg, &fresh.client) || now - fresh.last_use_secs() < rc.disk_reclaim_min_age_secs {
        return false;
    }
    let gone = match app.db().delete_env(&fresh.client, &fresh.name, crate::now_ms()) {
        Ok(Some(e)) => e,
        Ok(None) => return false,
        Err(e) => {
            error!(error = %e, "sweep: deleting an environment");
            return false;
        }
    };
    app.settle_owed(&gone.runner, &gone.vm_id, gone.logs_until).await;
    act(app, "environment_delete");
    info!(client = %gone.client, environment = %gone.name, build = gone.build, "sweep: an environment deleted under disk pressure");
    let body = json!({"type": "environment_deleted", "environment": gone.name, "build": gone.build, "reason": "disk_pressure"});
    app.notice(&gone.client, body);
    true
}

/// Unacked notices older than a day: logged once each, and counted.
fn notices(app: &App, cfg: &Arc<Config>, now: i64) {
    let cutoff = now - cfg.sweep.notice_stale_secs;
    let db = app.db();
    let stale: Vec<(i64, String)> = db
        .conn
        .prepare("SELECT id, agent FROM notices WHERE acked IS NULL AND created <= ?1 AND stale_logged = 0")
        .and_then(|mut st| st.query_map(params![cutoff], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .unwrap_or_default();
    for (id, client) in &stale {
        warn!(client = %client, id, "notice unacked for over a day");
    }
    let _ = db.conn.execute(
        "UPDATE notices SET stale_logged = 1 WHERE acked IS NULL AND created <= ?1",
        params![cutoff],
    );
    let m = month(now);
    for client in cfg.clients.keys() {
        let (unacked, stale): (i64, i64) = db
            .conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(created <= ?2), 0) FROM notices WHERE agent = ?1 AND acked IS NULL",
                params![client, cutoff],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));
        let l = [("client", client.as_str())];
        app.metrics
            .set("hostside_unacked_notices", &l, unacked);
        app.metrics.set("hostside_stale_notices", &l, stale);
        let cpu = db.usage(&[client.as_str()], &m).unwrap_or(0);
        app.metrics.set("hostside_cpu_ms_month", &l, cpu);
        // Running sandboxes holding an upload from their client, off deny-all or holding an egress grant.
        let open = db
            .rows(
                "agent = ?1 AND status = 'running' AND tainted = 1",
                params![client],
            )
            .map(|rs| {
                rs.iter()
                    .filter(|r| {
                        App::off_deny_all(cfg, r)
                            || App::has_egress_grant(cfg, client, &r.menu_grants())
                    })
                    .count()
            })
            .unwrap_or(0);
        app.metrics
            .set("hostside_tainted_open", &l, open as i64);
    }
}
