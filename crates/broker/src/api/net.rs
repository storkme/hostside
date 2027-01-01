//! Changes of a sandbox's network (proposal 0019): the one fail-closed swap every change of a
//! running network goes through, and the named grants' calls and ends.

use super::{locked, read_json, reply, Ctx, Meta, Timings};
use crate::audit::kind;
use crate::config::{Config, Profile};
use crate::db::{Db, Row};
use crate::error::BrokerError;
use crate::net_grants::{self, Grant, Grants, DEFAULT};
use crate::profiles::{self, Now};
use crate::runner::{self, RunnerError};
use crate::{now_ms, App};
use axum::body::Body;
use axum::response::Response;
use serde_json::{json, Value};
use tracing::{error, warn};

/// A change of a running network that did not happen as asked: why, and whether the guest was
/// stopped for it.
pub(crate) struct Failed {
    pub error: BrokerError,
    pub stopped: bool,
}

impl From<Failed> for BrokerError {
    fn from(f: Failed) -> Self {
        f.error
    }
}

/// What a change of the network is, which says how it fails.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    /// A client's call: a grant given or taken back, a profile change.
    Asked,
    /// A grant is over, or the sweep cuts `default`: it must happen.
    End,
}

/// Every change of a running network: the runner swaps the guest's names to `to` (closing only
/// the tunnels that no longer pass), then `write` records it. The caller holds the sandbox's
/// turn. A row that is not running is only written.
///
/// Fail closed: a runner's answer of 5xx, or none, may be a swap the proxy took, so the guest is
/// stopped. An [`Change::End`] stops the guest at any failure. A `conflict` is a guest that is not
/// running: `broker_not_running`, nothing stopped. A row that is not written is a stop too: the
/// next swap is made from the row, and would open again what this one closed. The one exception is
/// the sweep's cut of a sandbox with no named grant, which only its own next pass swaps again.
/// `cfg` is the caller's, read under the turn, by which `to` was decided.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn swap_network(
    app: &App,
    cfg: &Config,
    row: &Row,
    to: &Profile,
    change: Change,
    what: &str,
    timings: Option<&mut Timings>,
    write: impl FnOnce(&Db) -> rusqlite::Result<()>,
) -> Result<(), Failed> {
    let by_hand = |why: &str| {
        let says = net_grants::now(cfg, row);
        error!(client = %row.client, sandbox = %row.name, row_network = %profiles::network_text(&says.list, &says.names), what,
               "{why} and the guest could not be stopped: its proxy may allow other hosts than its row says; stop or revoke it by hand");
    };
    let running = row.status == "running";
    if running {
        let res = match app.runner_of(row) {
            Ok(r) => {
                let (names, any_name) = to.runner_names();
                let swap = r.names(row.vm_id.as_deref().unwrap_or(""), &names, any_name);
                match timings {
                    Some(t) => t.timed("runner", swap).await.map(|_| ()),
                    None => swap.await.map(|_| ()),
                }
            }
            Err(e) => Err(RunnerError::Unreachable(e.message.clone())),
        };
        if let Err(e) = res {
            if super::conflict(&e) {
                return Err(Failed { error: BrokerError::not_running(row), stopped: false });
            }
            // The runner refuses a swap it will not make (4xx) before it touches the proxy. Its own
            // failure, or an answer that never came whole, may be a swap the proxy took all the same.
            let applied_maybe = match &e {
                RunnerError::Refused { status, .. } => *status >= 500,
                RunnerError::Unreachable(_) => true,
                RunnerError::TooBig(_) | RunnerError::BeforeOwn | RunnerError::CannotShare | RunnerError::CannotKeepCache | RunnerError::CannotKillFirst { .. } => false,
            };
            if !(applied_maybe || change == Change::End) {
                return Err(Failed { error: app.runner_err(row, e, what), stopped: false });
            }
            warn!(client = %row.client, sandbox = %row.name, what, "a change of the network failed at the runner; stopping the guest to fail closed");
            let stopped = app.stop_fail_closed(row, "sweep").await;
            if !stopped {
                let ended = match app.runner_of(row) {
                    Ok(r) => r.get(row.vm_id.as_deref().unwrap_or("")).await.ok().map(|g| g.state).filter(|s| s != "running"),
                    Err(_) => None,
                };
                match ended {
                    // The runner ends a guest whose proxy did not confirm a swap itself: its end
                    // comes to the row as any end of its own does.
                    Some(state) => warn!(client = %row.client, sandbox = %row.name, state = runner::closed_state(&state), what, "a change of the network failed at the runner, which ended the guest itself"),
                    None => by_hand("a change of the network failed at the runner"),
                }
            }
            return Err(Failed { error: app.runner_err(row, e, what), stopped });
        }
    }
    let written = write(&app.db());
    if let Err(e) = written {
        let mut stopped = false;
        if running && (change == Change::Asked || row.net_grants.is_some()) {
            stopped = app.stop_fail_closed(row, "sweep").await;
            if !stopped {
                by_hand("a change of the network's row was not written");
            }
        }
        return Err(Failed { error: e.into(), stopped });
    }
    Ok(())
}

/// The row's named grants become `grants`: swapped on a running guest and written. The swap is
/// made even when the network looks the same: the proxy keeps the names it was given under an
/// earlier config, which this one may no longer count (a client whose trust was taken off), and
/// the same names again close nothing. The network before and after.
async fn set_grants(app: &App, cfg: &Config, row: &Row, grants: &Grants, change: Change, what: &str, timings: Option<&mut Timings>) -> Result<(Now, Now), Failed> {
    let all = net_grants::decode(row.net_grants.as_deref());
    let before = net_grants::with(cfg, row, &row.profile, row.allow.as_deref(), &all, i64::MIN);
    let after = net_grants::with(cfg, row, &row.profile, row.allow.as_deref(), grants, now_ms());
    let text = net_grants::encode(grants);
    swap_network(app, cfg, row, &after.union, change, what, timings, |db| db.set_net_grants(row.id, text.as_deref())).await?;
    Ok((before, after))
}

/// A sandbox a grant call can change: running, or stopped (its row alone, once [`settled`]).
async fn changeable(app: &App, row: &Row) -> Result<(), BrokerError> {
    match row.status.as_str() {
        "running" | "stopped" => settled(app, row).await,
        _ => Err(BrokerError::not_running(row)),
    }
}

/// A stopped row may have a running guest: a resume's boot whose answer was lost (HS-251). It is
/// stopped before the row alone is changed, or its proxy would keep what the row no longer says.
async fn settled(app: &App, row: &Row) -> Result<(), BrokerError> {
    super::resume::settle_stopped(app, row, "a network change").await
}

/// The audit row of a grant given, withdrawn or ended.
fn audit_row(name: &str, action: &str, g: &Grant) -> Value {
    let mut d = net_grants::grant_keys(g);
    d.insert("grant".into(), json!(name));
    d.insert("action".into(), json!(action));
    d.insert("until".into(), net_grants::until_shown(g.until));
    Value::Object(d)
}

fn tainted(app: &App, row: &Row, before: &Now, after: &Now, how: &str) {
    if row.tainted && !before.off_deny_all() && after.off_deny_all() {
        app.tainted_open(&row.client, &row.name, &after.list, &after.names, how);
    }
}

/// `PUT …/network/grants/{name}`: gives the grant, or replaces the one of that name.
pub(super) async fn put(ctx: &Ctx, meta: &mut Meta, row: Row, name: &str, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    // The body's shape and the client's right to it, before the turn; judged again under it.
    let early = app.cfg();
    let a = early.client(&ctx.client);
    net_grants::check_name(name)?;
    net_grants::may_use(a, row.revoked)?;
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    net_grants::parse(a, &m, "", now_ms(), early.sweep.network_warn_secs * 1000)?;
    let (_held, row) = locked(ctx, &row).await?;
    // Under the turn (`App::cfg`): the grant written is of the version in force here.
    let cfg = app.cfg();
    let a = cfg.client(&ctx.client);
    changeable(app, &row).await?;
    net_grants::may_use(a, row.revoked)?;
    let g = net_grants::parse(a, &m, "", now_ms(), cfg.sweep.network_warn_secs * 1000)?;
    let mut grants = net_grants::decode(row.net_grants.as_deref());
    let replaced = grants.insert(name.to_string(), g.clone()).is_some();
    let base = profiles::now(&cfg, &row.client, &row.profile, row.allow.as_deref()).union;
    net_grants::within_limits(a, &grants, &base)?;
    let (before, after) = set_grants(app, &cfg, &row, &grants, Change::Asked, "a network grant", Some(&mut meta.timings)).await?;
    if g.until.is_some() {
        app.grant_due.notify_one();
    }
    tainted(app, &row, &before, &after, "given a network grant");
    let mut d = audit_row(name, "given", &g);
    if replaced {
        d["replaced"] = json!(true);
    }
    super::audit(ctx, meta, kind::NETWORK_GRANT, None, d);
    reply(app, &cfg, row.id).await
}

/// `DELETE …/network/grants/{name}`: withdraws it. `default` is closed as the sweep closes it.
pub(super) async fn delete(ctx: &Ctx, meta: &mut Meta, row: Row, name: &str) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let early = app.cfg();
    let a = early.client(&ctx.client);
    if name != DEFAULT {
        net_grants::check_name(name)?;
    }
    net_grants::may_use(a, row.revoked)?;
    let (_held, row) = locked(ctx, &row).await?;
    let cfg = app.cfg();
    let a = cfg.client(&ctx.client);
    changeable(app, &row).await?;
    net_grants::may_use(a, row.revoked)?;
    let mut grants = net_grants::decode(row.net_grants.as_deref());
    let gone = if name == DEFAULT {
        if !net_grants::default_open(&row) {
            return Err(BrokerError::not_found("network grant"));
        }
        let after = net_grants::with(&cfg, &row, "deny-all", None, &grants, now_ms());
        swap_network(app, &cfg, &row, &after.union, Change::Asked, "a network grant", Some(&mut meta.timings), |db| db.network_closed(row.id)).await?;
        Grant {
            profiles: profiles::decode(&row.profile),
            allow: profiles::decode_names(row.allow.as_deref()),
            until: None,
            warned: false,
        }
    } else {
        let Some(g) = grants.remove(name) else {
            return Err(BrokerError::not_found("network grant"));
        };
        set_grants(app, &cfg, &row, &grants, Change::Asked, "a network grant", Some(&mut meta.timings)).await?;
        g
    };
    let mut d = audit_row(name, "withdrawn", &gone);
    if name == DEFAULT {
        if let Some(o) = d.as_object_mut() {
            o.remove("until");
        }
    }
    super::audit(ctx, meta, kind::NETWORK_GRANT, None, d);
    reply(app, &cfg, row.id).await
}

/// After a change that had to happen failed: whether the guest is down, stopped for it or ended by
/// itself (its end then recorded).
async fn is_down(app: &App, row: &Row, f: &Failed) -> bool {
    f.stopped || f.error.code == "broker_not_running" && (crate::sweep::reconcile_ended(app, row.id).await || app.stop_fail_closed(row, "sweep").await)
}

/// A running guest's proxy is sent the network its row says under this config. The caller holds
/// the turn, has read the row again, and read `cfg` under the turn.
pub(crate) async fn send_network(app: &App, cfg: &Config, row: &Row) -> Result<(), BrokerError> {
    if row.status != "running" || row.net_grants.is_none() {
        return Ok(());
    }
    let to = net_grants::now(cfg, row).union;
    match swap_network(app, cfg, row, &to, Change::End, "the config in force (a start or a reload)", None, |_| Ok(())).await {
        Err(f) if !is_down(app, row, &f).await => Err(f.error),
        _ => Ok(()),
    }
}

/// The named grants that are over, by their time or by the config, removed (the grant timer's, and a resume's before it
/// boots): an audit row each, and a notice naming the hosts that really closed, when any did.
/// The caller holds the turn, has read the row again, and read `cfg` under the turn. `Ok(true)`:
/// one or more ended.
pub(crate) async fn expire_net_grants(app: &App, cfg: &Config, row: &Row) -> Result<bool, BrokerError> {
    let at = now_ms();
    let (ended, left) = net_grants::over(cfg, row, at);
    if ended.is_empty() {
        return Ok(false);
    }
    settled(app, row).await?;
    let changed = set_grants(app, cfg, row, &left, Change::End, "a network grant's end", None).await;
    let (before, after) = match changed {
        Ok(both) => both,
        Err(f) => {
            // The row alone is left to write.
            if is_down(app, row, &f).await {
                app.db().set_net_grants(row.id, net_grants::encode(&left).as_deref())?;
                for (name, g) in &ended {
                    app.audit(&row.client, Some(&row.name), kind::NETWORK_GRANT, None, audit_row(name, "ended", g));
                }
                return Ok(true);
            }
            return Err(f.error);
        }
    };
    for (name, g) in &ended {
        app.audit(&row.client, Some(&row.name), kind::NETWORK_GRANT, None, audit_row(name, "ended", g));
    }
    if row.status == "running" {
        if let Some(hosts) = net_grants::closing(&before.union, &after.union).filter(|h| !h.is_empty()) {
            let body = json!({"type": "done", "action": "end_grant", "sandbox": row.name,
                              "grants": ended.keys().collect::<Vec<_>>(), "hosts": hosts});
            app.notice(&row.client, body);
        }
    }
    Ok(true)
}
