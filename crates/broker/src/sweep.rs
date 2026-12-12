//! The sweep (SPEC.md's table): orphans, vanished guests, ends the broker did
//! not see (a deadline, a crash, a runner's restart), guests that run behind
//! the table's back, stopped non-persistent sandboxes, idle, open networks,
//! old persistent sandboxes, reminders, stale notices, disk pressure. Its
//! list is `GET /v1/vms` on each runner. Safety actions never wait for an
//! ack. There are no quota stops: caps refuse new work only.

use crate::db::{Row, LIVE};
use crate::{end, month, runner, App};

use rusqlite::params;
use serde_json::json;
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
        warn!(sandbox = %row.name, "sweep: a call on this sandbox is taking long; left to the next pass");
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
            warn!(runner = %name, error = ?e, "sweep: the runner did not answer its health");
        }
        let health = health.and_then(Result::ok);
        if let Some(h) = &health {
            healths.insert(name.clone(), h.clone());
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
                warn!(runner = %name, error = ?e, "sweep: could not list a runner's guests; its sandboxes are left to the next pass");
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
/// reaches the ledger, and kept as the row's last session; its end counted
/// as `stray`. No notice: nothing changed that the client could see. Returns
/// whether it was stopped.
async fn stop_stray(app: &App, row: &Row, seen: &Seen) -> bool {
    error!(sandbox = %row.name, status = %row.status, "a guest runs on the runner that the table doesn't count as running; stopping it");
    // Through the runner that listed it, not the one the row names: a row may name a runner
    // the config no longer has (renamed, say), and the guest is where it was seen.
    if row.runner.as_deref() != Some(seen.runner.as_str()) {
        warn!(sandbox = %row.name, row_runner = ?row.runner, listed_by = %seen.runner,
              "sweep: the row names another runner than the one that listed its guest (a runner renamed in the config?); stopping it where it was seen");
    }
    match app.runners_map().get(&seen.runner).map(|r| r.stop(&seen.guest.id)) {
        Some(f) => match f.await {
            Ok(g) => {
                let sid = row.session_id.clone().unwrap_or_default();
                if !app.stopped(row, &sid, Some(&g), end::STRAY) {
                    // Not running per the table: the usage is ledgered (and
                    // its audit row written), and the end counted, anyway.
                    app.count_end(end::STRAY, Some(&g));
                    app.session_ended(&app.db(), row, &sid, end::STRAY, Some(&g));
                    let _ = app.db().conn.execute(
                        "UPDATE sandboxes SET snapshot_size = COALESCE(?1, snapshot_size) WHERE id = ?2",
                        params![g.disk_used_bytes, row.id],
                    );
                }
                act(app, "stray_stop");
                true
            }
            Err(e) => {
                warn!(sandbox = %row.name, error = ?e, "sweep: could not stop the guest; the next pass retries");
                false
            }
        },
        // Not reached: a guest is listed by a runner of the map.
        None => false,
    }
}

fn rows(app: &App, cond: &str, p: impl rusqlite::Params) -> Vec<Row> {
    app.db().rows(cond, p).unwrap_or_else(|e| {
        error!(error = %e, "sweep: reading the table");
        vec![]
    })
}

fn exec(app: &App, sql: &str, p: impl rusqlite::Params) {
    if let Err(e) = app.db().conn.execute(sql, p) {
        error!(error = %e, "sweep: writing the table");
    }
}

fn act(app: &App, action: &str) {
    app.metrics
        .inc("hostside_sweep_actions_total", &[("action", action)]);
}

/// One pass. `now` is a parameter so tests can move time.
pub async fn run(app: &Arc<App>, now: i64) {
    let began = std::time::Instant::now();
    pass(app, now).await;
    // The pass ended: when (the wall clock's, not `now`, which a test may
    // have moved) and how long it took. A pass that never ends moves
    // neither, which is what a rule on the timestamp's age is for.
    app.metrics.observe_new("hostside_sweep_seconds", &[], &crate::SWEEP_BUCKETS, began.elapsed().as_secs_f64());
    app.metrics.set("hostside_sweep_last_end_timestamp_seconds", &[], crate::now());
}

async fn pass(app: &Arc<App>, now: i64) {
    // The private audit keeps audit.retention_days (ADR-0009).
    app.prune_audit(now);
    // A gone or deleted sandbox's last network counts go once their time has passed: its
    // logs_until, or, for a gone one with none, [logs] retention_secs after its last use (HS-59).
    let retention = i64::try_from(app.cfg.logs.retention_secs).unwrap_or(i64::MAX);
    if let Err(e) = app.db().drop_network_past(now, retention) {
        error!(error = %e, "network counts past their time not dropped");
    }
    // A create the broker never heard back from is failed; if its guest
    // exists on a runner, the orphan rule below deletes it.
    exec(
        app,
        "UPDATE sandboxes SET status = 'failed' WHERE status = 'starting' AND created <= ?1",
        params![now - app.cfg.sweep.starting_stale_secs],
    );
    let (listed, answered, healths) = list(app).await;
    reconcile(app, &listed, &answered).await;
    // Stopped by any path and not persistent: nothing to resume, so delete.
    let leftovers = rows(app, "status = 'stopped' AND persistent = 0", []);
    for row in leftovers {
        app.after_stop(&row).await;
    }
    running(app, now).await;
    persistent(app, now).await;
    reclaim_disk(app, now, &healths).await;
    notices(app, now);
}

async fn reconcile(app: &Arc<App>, listed: &HashMap<String, Seen>, answered: &HashSet<String>) {
    let live = rows(app, LIVE, []);
    // A held row whose guest the runner no longer had (`gone`) and now lists
    // again is the operator's: not an orphan to delete.
    let held_gone = rows(app, "held = 1 AND status = 'gone'", []);
    let known: HashSet<String> = live.iter().chain(held_gone.iter()).filter_map(|r| r.vm_id.clone()).collect();
    let mut foreign = 0;
    let mut orphans = vec![];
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
        orphans.push((id, seen));
    }
    // All at once: of several orphans a pass waits for the slowest, not for their sum.
    futures_util::future::join_all(orphans.into_iter().map(|(id, seen)| orphan(app, id, seen))).await;

    app.metrics
        .set("hostside_foreign_sandboxes", &[], foreign);
    // A held `gone` row whose guest the runner lists running again: the
    // operator's stop is owed. The guest is stopped, never deleted, and its end
    // is not counted or ledgered again (the loss counted `gone` when the row
    // went `gone`).
    for row in &held_gone {
        let Some(seen) = row.vm_id.as_deref().and_then(|v| listed.get(v)).filter(|s| s.guest.running()) else {
            continue;
        };
        let Some((_held, now)) = hold(app, row).await else { continue };
        if !now.held || now.status != "gone" {
            continue;
        }
        if let Some(r) = app.runners_map().get(&seen.runner) {
            match r.stop(&seen.guest.id).await {
                Ok(_) => {
                    act(app, "stray_stop");
                    info!(sandbox = %row.name, "sweep: a held sandbox's guest ran again on its runner; stopped, and kept");
                }
                Err(e) => warn!(sandbox = %row.name, error = ?e, "sweep: could not stop a held sandbox's guest; the next pass retries"),
            }
        }
    }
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
            if now.status != row.status {
                continue;
            }
            // A running session lost so ended without counts: an earlier session's are not
            // kept for it (SPEC.md, *The network counts*); a stopped one's last are its own.
            exec(
                app,
                "UPDATE sandboxes SET status = 'gone', network = CASE status WHEN 'running' THEN NULL ELSE network END WHERE id = ?1",
                params![row.id],
            );
            if now.status == "running" {
                app.count_end(end::GONE, None);
            }
            act(app, "gone");
            let body = json!({"type": "stopped", "reason": "sweep", "sandbox": row.name,
                              "persistent": row.persistent});
            app.notice(&row.client, body);
            continue;
        };
        // A kept workspace's size is the runner's, read while it is there.
        if row.status == "stopped" && row.persistent {
            exec(
                app,
                "UPDATE sandboxes SET snapshot_size = ?1 WHERE id = ?2",
                params![seen.guest.disk_used_bytes, row.id],
            );
        }
        let ended = row.status == "running" && !seen.guest.running();
        let stray = row.status != "running" && seen.guest.running();
        if !ended && !stray {
            continue;
        }
        // A call on this sandbox (a resume, a stop) may be mid-way: wait for
        // it, then act only if the row still says the same.
        let Some((_held, now)) = hold(app, row).await else {
            continue;
        };
        if now.status != row.status {
            continue;
        }
        if stray {
            stop_stray(app, &now, seen).await;
            continue;
        }
        // Ended on the runner's side without the broker: its deadline, a
        // crash, a restart. The runner kept its usage.
        let sid = row.session_id.clone().unwrap_or_default();
        let reason = seen.guest.last_end.as_ref().map(|e| e.reason.clone()).unwrap_or_default();
        if app.stopped(row, &sid, Some(&seen.guest), end::HALT) {
            act(app, "ended");
            app.notice_ended(row, &reason);
            app.after_stop(row).await;
        }
    }
}

/// A guest on a runner with this database's tag and no live row: deleted, its session
/// stopped and ledgered first if it still runs.
async fn orphan(app: &Arc<App>, id: &str, seen: &Seen) {
    error!(guest = %id, "orphan: on a runner with this database's tag but not in the table; deleting it");
    app.metrics.inc("hostside_orphans_total", &[]);
    // A row the broker gave up on (an abandoned create, say) whose guest
    // still runs: that session is stopped and ledgered before the delete.
    let abandoned = app.db().one("vm_id = ?1", params![id]).unwrap_or(None);
    let stopped = match abandoned.filter(|_| seen.guest.running()) {
        Some(row) => stop_stray(app, &row, seen).await,
        None => false,
    };
    let deleted = match app.runners_map().get(&seen.runner) {
        Some(r) => matches!(tokio::time::timeout(crate::agent::waits(ORPHAN_DELETE_WAIT), r.delete(id, None)).await, Ok(Ok(()))),
        None => false,
    };
    if deleted {
        if seen.guest.running() && !stopped {
            // The runner ended it with its delete.
            app.count_end(end::STRAY, None);
        }
        act(app, "orphan_delete");
    } else {
        error!(guest = %id, "orphan delete failed; the next sweep retries");
    }
}

/// A sandbox is idle: no broker call open on it, no command of its running.
fn busy(app: &App, row: &Row) -> bool {
    if app.db().inflight.contains_key(&row.id) {
        return true;
    }
    app.db().running_count(row.id).unwrap_or(0) > 0
}

/// The client's own idle stop threshold, else the sweep's. A client no longer
/// in config gets the sweep's; `<= 0` disables idle stop for that sandbox.
fn eff_idle(app: &App, row: &Row) -> i64 {
    match app.cfg.clients.get(&row.client) {
        Some(a) => a.idle_secs.unwrap_or(app.cfg.sweep.idle_secs),
        None => app.cfg.sweep.idle_secs,
    }
}

/// How long the network may stay open for this sandbox: its current
/// profile's `open_secs` if it sets one, else the sweep's `network_open_secs`.
/// Measured from `net_since`, which a switch between open profiles keeps, so
/// the limit that applies is always the current profile's. A client or
/// profile no longer in config gets the sweep's.
fn eff_open(app: &App, row: &Row) -> i64 {
    app.cfg.open_limit(&row.client, &row.profile)
}

async fn running(app: &Arc<App>, now: i64) {
    let s = &app.cfg.sweep;
    let running = rows(app, "status = 'running'", []);
    for row in running {
        let idle_secs = eff_idle(app, &row);
        let idle = idle_secs > 0 && now - row.last_used >= idle_secs;
        let warn_at = eff_open(app, &row) - s.network_warn_secs;
        if !idle && row.net_since.is_none_or(|t| now - t < warn_at) {
            continue;
        }
        // Something may be due: once any call on it has finished, decide on
        // the row as it then stands.
        let Some((_held, row)) = hold(app, &row).await else {
            continue;
        };
        if row.status != "running" {
            continue;
        }
        let idle_secs = eff_idle(app, &row);
        let idle = now - row.last_used;
        if idle_secs > 0 && idle >= idle_secs && !busy(app, &row) {
            if app.stop_row(&row, end::IDLE).await {
                act(app, "idle_stop");
                let body = json!({"type": "stopped", "reason": "idle", "sandbox": row.name,
                                  "persistent": row.persistent, "idle_min": idle / 60});
                app.notice(&row.client, body);
                app.after_stop(&row).await;
            }
            continue;
        }
        // Wall-clock time since the network last left deny-all, whatever the activity.
        let Some(since) = row.net_since else { continue };
        let open = now - since;
        let limit = eff_open(app, &row);
        if open >= limit {
            // The proxy's list is the policy: swapped to deny-all, no readback.
            let cut = match row.runner.as_deref().and_then(|r| app.runners_map().get(r)) {
                Some(r) => r.names(row.vm_id.as_deref().unwrap_or(""), &[], false).await.is_ok(),
                None => false,
            };
            if cut {
                exec(
                    app,
                    "UPDATE sandboxes SET profile = 'deny-all', net_since = NULL, net_warned = 0 WHERE id = ?1",
                    params![row.id],
                );
                act(app, "cut_network");
                let body = json!({"type": "done", "action": "cut_network", "sandbox": row.name,
                                  "profile": "deny-all", "open_min": open / 60});
                app.notice(&row.client, body);
            } else {
                error!(sandbox = %row.name, "could not cut the network to deny-all; stopping the guest instead");
                if app.stop_row(&row, end::CUT_NETWORK).await {
                    act(app, "cut_network_stop");
                    let body = json!({"type": "stopped", "reason": "sweep", "sandbox": row.name,
                                      "persistent": row.persistent});
                    app.notice(&row.client, body);
                    app.after_stop(&row).await;
                }
            }
        } else if open >= limit - s.network_warn_secs && !row.net_warned {
            exec(
                app,
                "UPDATE sandboxes SET net_warned = 1 WHERE id = ?1",
                params![row.id],
            );
            let in_min = (limit - open + 59) / 60;
            let body = json!({"type": "warning", "action": "cut_network", "sandbox": row.name,
                              "profile": row.profile, "open_min": open / 60, "in_min": in_min});
            app.notice(&row.client, body);
        }
    }
}

/// The client's own idle expiry, else the sweep's. A client no longer in
/// config gets the sweep's: its rows live on in the table after a config
/// edit, and a removed `[clients.x]` must never stop the sweep.
pub(crate) fn eff_unused(app: &App, row: &Row) -> i64 {
    match app.cfg.clients.get(&row.client) {
        Some(a) => a
            .persistent_unused_secs
            .unwrap_or(app.cfg.sweep.persistent_unused_secs),
        None => app.cfg.sweep.persistent_unused_secs,
    }
}

/// Whether the client's kept workspaces may be reclaimed under disk
/// pressure; a client no longer in config counts as evictable, the
/// default.
fn evictable(app: &App, client: &str) -> bool {
    app.cfg.clients.get(client).is_none_or(|a| a.evictable)
}

/// When a persistent sandbox is deleted: unused for its effective
/// `persistent_unused_secs` (`eff_unused`; 0 disables idle time alone), or,
/// while it is stopped, at its kept
/// workspace's expiry (the stop's time plus the create's
/// `snapshot_expiry_ms`, moved at every stop), whichever comes first. Unix
/// seconds. `None`: no time limit applies, so nothing ever deletes it for
/// time; a protected sandbox is always so.
pub(crate) fn delete_due(app: &App, row: &Row) -> Option<i64> {
    // A protected sandbox is never deleted for time: its client chose to keep it as it is.
    if row.protected {
        return None;
    }
    let eff = eff_unused(app, row);
    let unused_due = (eff > 0).then(|| row.last_used + eff);
    let snap_due = match (row.status.as_str(), row.snapshot_expires) {
        ("stopped", Some(ms)) if ms > 0 => Some(ms.div_euclid(1000)),
        _ => None,
    };
    // The earlier of the two; `None` only when neither limit applies
    // (`Option::min` alone would answer `None` when just one is `None`).
    [unused_due, snap_due].into_iter().flatten().min()
}

async fn persistent(app: &Arc<App>, now: i64) {
    let s = &app.cfg.sweep;
    let kept = rows(
        app,
        "persistent = 1 AND status IN ('running', 'stopped')",
        [],
    );
    for row in kept {
        let unused = now - row.last_used;
        let due = delete_due(app, &row);
        if row.held {
            // An operator's stop holds it: no time limit deletes it, and no
            // warning of a deletion that will not come is sent.
            if due.is_some_and(|due| now >= due) {
                info!(sandbox = %row.name, "sweep: held by an operator, so past its time limit it is kept");
            }
            continue;
        }
        if due.is_some_and(|due| now >= due) {
            // Only if it is still due once any call on it has finished.
            let Some((_held, row)) = hold(app, &row).await else {
                continue;
            };
            let unused = now - row.last_used;
            let kept = matches!(row.status.as_str(), "running" | "stopped");
            if kept
                && !row.held
                && delete_due(app, &row).is_some_and(|due| now >= due)
                && app.delete_row(&row, end::DELETE).await.is_ok()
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
            if now >= due - s.persistent_warn_secs && !row.delete_warned {
                if let Some((_held, fresh)) = hold(app, &row).await {
                    let fresh_due = (matches!(fresh.status.as_str(), "running" | "stopped") && !fresh.held && !fresh.delete_warned)
                        .then(|| delete_due(app, &fresh))
                        .flatten();
                    if let Some(due) = fresh_due.filter(|due| now >= due - s.persistent_warn_secs) {
                        exec(
                            app,
                            "UPDATE sandboxes SET delete_warned = 1 WHERE id = ?1",
                            params![row.id],
                        );
                        let in_min = (due - now + 59) / 60;
                        let body = json!({"type": "warning", "action": "delete", "sandbox": row.name, "in_min": in_min});
                        app.notice(&row.client, body);
                    }
                }
            }
        }
        if now - row.reminded >= s.reminder_secs {
            exec(
                app,
                "UPDATE sandboxes SET reminded = ?1 WHERE id = ?2",
                params![now, row.id],
            );
            let body = json!({"type": "reminder", "sandbox": row.name, "status": row.status,
                              "profile": row.profile, "persistent": true,
                              "unused_days": unused / 86_400, "age_days": (now - row.created) / 86_400});
            app.notice(&row.client, body);
        }
    }
}

/// Disk pressure on a runner: its stopped, evictable persistent sandboxes,
/// the protected ones last, least-recently-used first within each, are deleted until the pressure is relieved
/// (or the pass's cap is hit). The thresholds are the runner's config, 0
/// (the default) disabling the pass. The health figures are the sweep's
/// own reads, re-read after every delete: a workspace's disk is a sparse
/// file, so a freed `disk_mb` is not freed bytes.
async fn reclaim_disk(app: &Arc<App>, now: i64, healths: &HashMap<String, runner::Health>) {
    let bytes = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    for (name, rc) in &app.cfg.runners {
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
        let mut candidates = rows(
            app,
            "persistent = 1 AND status = 'stopped' AND runner = ?1",
            params![name],
        );
        // Unprotected first, least recently used first among each: a protected sandbox (a
        // template) goes only once every other candidate has.
        candidates.sort_by_key(|row| (row.protected, row.last_used, row.id));
        let mut deleted = 0;
        for row in candidates {
            if deleted >= rc.disk_reclaim_max_per_sweep {
                break;
            }
            let fresh_enough = now - row.last_used >= rc.disk_reclaim_min_age_secs;
            if !evictable(app, &row.client) || !fresh_enough {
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
            if row.held {
                info!(sandbox = %row.name, runner = %name,
                      "sweep: held by an operator, so disk pressure passes it over");
                continue;
            }
            // Its place in the order was judged on this read: a protect since is not
            // one the order allowed for, so the candidate is left for the next pass.
            let was_protected = row.protected;
            let Some((_held, row)) = hold(app, &row).await else {
                continue;
            };
            let fresh_enough = now - row.last_used >= rc.disk_reclaim_min_age_secs;
            if row.status != "stopped"
                || row.protected != was_protected
                || row.held
                || !row.persistent
                || !evictable(app, &row.client)
                || !fresh_enough
            {
                continue;
            }
            match app.delete_row(&row, end::DELETE).await {
                Ok(()) => {
                    deleted += 1;
                    act(app, "disk_pressure_delete");
                    let body = json!({"type": "done", "action": "delete",
                                      "reason": "disk_pressure", "sandbox": row.name,
                                      "unused_days": (now - row.last_used) / 86_400});
                    app.notice(&row.client, body);
                    // The next candidate is judged on the space really freed.
                    match app.runners_map()[name].health().await {
                        Ok(h) => {
                            free = bytes(h.state_free_bytes);
                            disks = bytes(h.disks_bytes);
                        }
                        Err(e) => {
                            warn!(runner = %name, error = ?e,
                                  "sweep: the runner did not answer its health; reclaim left to the next pass");
                            break;
                        }
                    }
                }
                Err(e) => {
                    warn!(sandbox = %row.name, error = ?e,
                          "sweep: the disk-pressure delete failed; the next candidate goes on");
                }
            }
        }
    }
}

/// Unacked notices older than a day: logged once each, and counted.
fn notices(app: &App, now: i64) {
    let cutoff = now - app.cfg.sweep.notice_stale_secs;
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
    for client in app.cfg.clients.keys() {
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
                        app.off_deny_all(client, &r.profile)
                            || app.has_egress_grant(client, &r.grant_names())
                    })
                    .count()
            })
            .unwrap_or(0);
        app.metrics
            .set("hostside_tainted_open", &l, open as i64);
    }
}
