//! The operator's control socket (`[control]`, SPEC.md, *Control socket*):
//! the fleet's list, a live network revoke, an emergency stop that holds the sandbox, and its release, for the
//! operator and the warden. It is a listener of its own, mounted beside the
//! clients' `/v1` and never on a client's socket (H-10): a client's or a
//! guest's uid cannot connect (SO_PEERCRED), and nothing here is reachable
//! from `/v1` — a request for `/control/v1/*` on a client's socket stays
//! with `api::handle` and is refused as an unknown path. Part A only: no
//! `ask` switch rule, no pending grants, no event stream (Part B).
//!
//! This module holds the router the control listener serves, and the
//! `hostsided control` client (`ls`, `revoke`, `stop`, `release`), which speaks
//! HTTP/1.1 over that one socket, one call one connection, as the runner
//! client does.

use crate::audit::{kind, REVOKE_APPLIED, REVOKE_FAILED};
use crate::config::Config;
use crate::end;
use crate::error::BrokerError;
use crate::profiles;
use crate::rules;
use crate::runner::RunnerError;
use crate::sweep::Unsettled;
use crate::{rfc3339, App, Db, Row};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::{error, info, warn};

/// The control socket's router. Mounted on the control listener alone; an
/// client's socket keeps `api::handle` and answers `/control/v1/*` with its
/// own 404 (the wall between the two is the bind, not a check in a handler).
pub fn router(app: Arc<App>) -> Router {
    Router::new().fallback(handle).with_state(app)
}

async fn handle(State(app): State<Arc<App>>, method: Method, uri: Uri, body: Body) -> Response {
    let segs: Vec<&str> = uri
        .path()
        .strip_prefix('/')
        .unwrap_or("")
        .split('/')
        .collect();
    if method == Method::POST && uri.query().is_some() {
        return BrokerError::bad("control POST takes no query, specify client in the body").into_response();
    }
    let res = match (method, segs.as_slice()) {
        (Method::GET, ["control", "v1", "sandboxes"]) => list(&app).await,
        (Method::POST, ["control", "v1", "sandboxes", name, "revoke"]) => {
            let (app, name) = (app.clone(), name.to_string());
            to_its_end(async move { revoke(&app, &name, body).await }).await
        }
        (Method::POST, ["control", "v1", "sandboxes", name, "release"]) => {
            let (app, name) = (app.clone(), name.to_string());
            to_its_end(async move { release(&app, &name, body).await }).await
        }
        (Method::POST, ["control", "v1", "sandboxes", name, "unprotect"]) => {
            let (app, name) = (app.clone(), name.to_string());
            to_its_end(async move { unprotect(&app, &name, body).await }).await
        }
        (Method::POST, ["control", "v1", "sandboxes", name, "stop"]) => {
            let (app, name) = (app.clone(), name.to_string());
            to_its_end(async move { stop(&app, &name, body).await }).await
        }
        (Method::GET, ["control", "v1", "drain"]) => crate::drain::get(&app, body).await,
        (Method::PUT, ["control", "v1", "drain"]) => {
            let app = app.clone();
            to_its_end(async move { crate::drain::put(&app, body).await }).await
        }
        (Method::DELETE, ["control", "v1", "drain"]) => {
            let app = app.clone();
            to_its_end(async move { crate::drain::delete(&app, body).await }).await
        }
        (Method::GET, ["control", "v1", "environments"]) => environments(&app),
        (Method::DELETE, ["control", "v1", "environments", client, name]) => {
            let (app, client, name) = (app.clone(), client.to_string(), name.to_string());
            to_its_end(async move { delete_environment(&app, &client, &name, body).await }).await
        }
        _ => Err(BrokerError::new(
            StatusCode::NOT_FOUND,
            "broker_not_found",
            "not an endpoint of the control socket",
        )),
    };
    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

/// A call that changes something runs in a task of its own, which the
/// connection only awaits (as `api::handle` has it): an operator's client that
/// gives up leaves a revoke or a stop to finish and be recorded, never cut
/// between the runner's swap and the row that records it.
async fn to_its_end(
    call: impl std::future::Future<Output = Result<Response, BrokerError>> + Send + 'static,
) -> Result<Response, BrokerError> {
    tokio::spawn(call).await.unwrap_or_else(|e| {
        error!(error = %e, "a control call's task failed");
        Err(BrokerError::internal())
    })
}

/// The fleet, over all clients, newest first: the table, nothing of the
/// runner's or the guest's side.
async fn list(app: &Arc<App>) -> Result<Response, BrokerError> {
    let rows = app.db().list_active_all()?;
    let cfg = app.cfg();
    let all: Vec<Value> = rows.iter().map(|r| controlled(&cfg, r)).collect();
    Ok(Json(json!({"sandboxes": all})).into_response())
}

/// Every client's environments, by client, then name: the table, nothing of the runner's.
fn environments(app: &Arc<App>) -> Result<Response, BrokerError> {
    let all: Vec<Value> = app
        .db()
        .envs_all()?
        .iter()
        .map(|e| {
            json!({
                "client": e.client,
                "name": e.name,
                "build": e.build,
                "built_ms": e.built_ms,
                "runner": e.runner,
                "disk_mib": e.disk_mb,
                "disk_used_bytes": e.disk_used_bytes,
            })
        })
        .collect();
    Ok(Json(json!({"environments": all})).into_response())
}

/// The operator's delete of a client's environment: as the client's own `DELETE`
/// (`App::delete_environment`: the client's environments lock whole, the row read under it,
/// one transaction, the runner's delete), with its notice, audit row and metric. Names off
/// their rules are refused before any lock.
async fn delete_environment(app: &Arc<App>, client: &str, name: &str, body: Body) -> Result<Response, BrokerError> {
    no_fields(body).await?;
    if !rules::valid_id(client) {
        return Err(BrokerError::bad("client names must match ^[A-Za-z0-9_-]+$"));
    }
    if !rules::valid_env_name(name) {
        return Err(BrokerError::bad("an environment's name must match ^[a-z0-9][a-z0-9-]{0,39}$"));
    }
    let (gone, _) = app.delete_environment(client, name).await?;
    app.notice(
        client,
        json!({"type": "environment_deleted", "environment": gone.name, "build": gone.build, "reason": "control"}),
    );
    app.audit(
        client,
        None,
        kind::ENVIRONMENT_DELETE,
        None,
        json!({"environment": gone.name, "build": gone.build, "by": "control"}),
    );
    app.metrics.inc("hostside_control_actions_total", &[("action", "environment_delete")]);
    info!(client, environment = %name, build = gone.build, "environment deleted (control)");
    Ok(Json(json!({"client": client, "environment": gone.name, "build": gone.build, "deleted": true})).into_response())
}

/// A sandbox as the control socket shows one.
fn controlled(cfg: &Config, r: &Row) -> Value {
    let mut o = json!({
        "name": r.name,
        "client": r.client,
        "status": r.status,
        // Why it is stopped, as the sandbox object on `/v1` says it: `null` unless `stopped`.
        "stopped_reason": r.stopped_reason.as_deref().filter(|_| r.status == "stopped"),
        "grants": r.grant_names(),
        "persistent": r.persistent,
        "tainted": r.tainted,
        "revoked": r.revoked,
        "held": r.held,
        "protected": r.protected,
        "runner": r.runner,
        // Each size under both its names (2026-12-06), the same value, as every sandbox object on `/v1`.
        "mem_mb": r.mem_mb,
        "disk_mb": r.disk_mb,
        "mem_mib": r.mem_mb,
        "disk_mib": r.disk_mb,
        "created": rfc3339(r.created),
        "last_used": rfc3339(r.last_used),
        "net_since": r.net_since.map(rfc3339),
    });
    // The client's own capabilities the sandbox holds (proposal 0013), running or stopped
    // (proposal 0016, `R-104`): their names, sorted, as the sandbox object on `/v1` and the
    // audit's lines have them; no key when it has none.
    let own = r.own_names();
    if !own.is_empty() {
        o["own"] = json!(own);
    }
    // The whole network, every grant's, by the key rule (SPEC.md, *Profiles that compose*).
    let whole = crate::net_grants::now(cfg, r);
    profiles::with_keys(o, &whole.list, &whole.names)
}

/// A live revoke: the running guest's `hostside-proxy` slammed to deny-all (which
/// kills its open tunnels), and its grants, with the client's own capabilities the
/// session has, taken back by the runner (`"revoke": true`, proposal 0013); or, if the
/// runner refuses either, the guest stopped instead; a stopped one has its stored profile
/// forced closed, so the next resume starts shut, and keeps no own capability names.
async fn revoke(app: &Arc<App>, name: &str, body: Body) -> Result<Response, BrokerError> {
    let row = row_by_name(app, name, body).await?;
    // A call on this sandbox (a resume, a stop, the sweep's own) may be
    // mid-way: take its turn, then act on the row as it then stands. The
    // turn is never held across an exchange whose pace the guest sets
    // (`App::lock`), so this waits for the broker's and the runner's own
    // bounded steps alone.
    let _held = app.lock(row.id).await;
    let row = app.row(row.id)?;
    match row.status.as_str() {
        "deleted" => Err(is_deleted(&row)),
        "starting" => Err(BrokerError::new(
            StatusCode::CONFLICT,
            "broker_conflict",
            "sandbox is still starting; retry",
        )),
        "running" => revoke_running(app, &row, false).await,
        // stopped, gone, failed: no guest to swap; the stored profile closes.
        _ => revoke_stopped(app, &row).await,
    }
}

/// What is owed of a revoke of a running sandbox (`App::revoke_owed`).
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Owed {
    /// The cut, asked of the runner again by the broker's start (HS-208).
    Again,
    /// The cut, by a revoke that failed since, with none applied after (HS-294).
    Failed,
    /// The client's own names, still on the row: the cut is made, recorded and told. Kept in
    /// memory alone, so a broker that starts meanwhile owes the cut [`Owed::Again`] and records
    /// and tells that one too: it cannot know that the last one lived to do so.
    Names,
}

/// Where a revoke of `row` is owed in `App::revoke_owed`: its sandbox and its session.
pub(crate) fn owed_key(row: &Row) -> (i64, String) {
    (row.id, row.session_id.clone().unwrap_or_default())
}

/// How long the broker's start, or a sweep pass, waits for the revokes it applies again.
const OWED_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// At the broker's start, before any socket is bound: the revoke again for every running
/// sandbox marked revoked (HS-208). The mark is written before the runner is asked, so a
/// broker that died between the two left the runner holding what the row says is gone.
pub(crate) async fn revoke_at_start(app: &Arc<App>) -> rusqlite::Result<()> {
    let owing: Vec<(i64, String)> = app
        .db()
        .conn
        .prepare("SELECT id, session_id FROM sandboxes WHERE status = 'running' AND revoked = 1 ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get::<_, Option<String>>(1)?.unwrap_or_default())))?
        .collect::<Result<_, _>>()?;
    app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).extend(owing.iter().map(|k| (k.clone(), Owed::Again)));
    revoke_owed(app, owing).await;
    Ok(())
}

/// Applies owed revokes, all at once, and waits [`OWED_WAIT`] for them at most: what is not
/// done by then goes on by itself, each under its sandbox's lock, to the runner client's own
/// limits. An operator's revoke that fails while the broker runs is owed the same way
/// ([`revoke_running`]). A sandbox's session leaves `App::revoke_owed` only once its revoke is applied
/// (or it owes none), so one that fails, or whose task ends any other way, is there for the next sweep.
pub(crate) async fn revoke_owed(app: &Arc<App>, owing: Vec<(i64, String)>) {
    let mut calls = tokio::task::JoinSet::new();
    for key in owing {
        let app = app.clone();
        let id = key.0;
        calls.spawn(async move {
            // An earlier try may still hold the sandbox: this one gives its turn up, and the
            // id stays owed.
            let Ok(_held) = tokio::time::timeout(OWED_WAIT, app.lock(id)).await else {
                return;
            };
            // Applied by that earlier try, meanwhile.
            if !app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&key) {
                return;
            }
            if revoke_again(&app, &key).await {
                app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
            }
        });
    }
    let all = async {
        while let Some(done) = calls.join_next().await {
            if let Err(e) = done {
                error!(error = %e, "a revoke did not finish; it is still owed");
            }
        }
    };
    if tokio::time::timeout(OWED_WAIT, all).await.is_err() {
        warn!(left = calls.len(), "a runner is slow to answer; these revokes finish by themselves");
        calls.detach_all();
    }
}

/// The revoke of one row once more, by the revoke's own running half; the caller holds the
/// sandbox's lock. `false`: it is still owed. A row no longer running and revoked owes none, and
/// nor does one that runs another session: a revoke is owed of the session it was asked of, whose
/// end took what it held, and a session begun since began closed (the revoked state is the row's).
async fn revoke_again(app: &Arc<App>, key: &(i64, String)) -> bool {
    let row = match app.row(key.0) {
        Ok(row) => row,
        Err(e) => {
            warn!(code = e.code, error = %e.message, "a revoked sandbox's row was not read; its revoke is still owed");
            return false;
        }
    };
    if row.status != "running" || !row.revoked || owed_key(&row) != *key {
        return true;
    }
    if app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).get(key) == Some(&Owed::Names) {
        // The cut stands; only the names are left.
        return match app.db().set_own(row.id, &[]) {
            Ok(()) => true,
            Err(e) => {
                warn!(client = %row.client, sandbox = %row.name, error = %e, "a revoked sandbox's own capability names were not cleared; they are still owed");
                false
            }
        };
    }
    match revoke_running(app, &row, true).await {
        Ok(_) => true,
        Err(e) => {
            warn!(client = %row.client, sandbox = %row.name, code = e.code, error = %e.message, "a revoke was not applied again; the sandbox may still hold what was revoked");
            false
        }
    }
}

/// The running half of a revoke. `retry`: the broker's own later try of one that is owed, whose
/// failure is in the audit already and adds no row; an operator's failed revoke always has one.
async fn revoke_running(app: &Arc<App>, row: &Row, retry: bool) -> Result<Response, BrokerError> {
    // What is owed of this session alone: an earlier session's revoke ended with it.
    let key = owed_key(row);
    let names_owed = app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).get(&key) == Some(&Owed::Names);
    let cleared;
    let row = if names_owed {
        // An earlier revoke made its cut and said so, the names it took with it: they are cleared
        // before anything else, so that no row, notice or answer of this one has them again.
        app.db().set_own(row.id, &[])?;
        app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
        cleared = Row { own: None, ..row.clone() };
        &cleared
    } else {
        row
    };
    // The whole network, every grant's (proposal 0019): a revoke removes them all. Its records
    // by one version, read under the turn.
    let cfg = app.cfg();
    let prev_net = network_before(&cfg, row);
    let prev_grants = row.grant_names();
    // The names of the client's own capabilities the session has (proposal 0013): the runner takes
    // them back with the grants, and the answer and the audit row name them when there were any.
    let prev_own = row.own_names();
    // The revoked state first, in one statement (HS-206): the mark, deny-all and empty grants,
    // before the runner is asked, so no end of this call, a crash between any two steps included,
    // leaves a running, unrevoked row naming a part the runner has dropped. The row's own names
    // stay until the runner confirms (or the guest stops), so a retry still names what it
    // removes; meanwhile they grant nothing: the grants are empty, and a revoked sandbox is
    // granted none of its client's it was not granted already (`own_regrant_after_revoke`).
    app.db().revoked(row.id, false)?;
    let vm_id = row.vm_id.as_deref().unwrap_or("");
    let runner = row.runner.as_deref().and_then(|r| app.runners_map().get(r));
    // The proxy's list is the policy: swapped to deny-all, no readback — as
    // the sweep's cut is. Even off a profile that says deny-all already the
    // swap goes out: applying it is what kills the open tunnels.
    let mut ended = false;
    let cut_net = match runner {
        Some(r) => {
            let swap = r.names(vm_id, &[], false).await;
            ended |= swap.as_ref().is_err_and(crate::api::conflict);
            swap.is_ok()
        }
        None => false,
    };
    let need_cut_caps = row.cap_enabled || !prev_grants.is_empty() || !prev_own.is_empty();
    let cut_caps = if need_cut_caps && !ended {
        // A refusal, including a disagreement about capability registration, fails closed.
        match runner {
            Some(r) => {
                let swap = r.revoke_grants(vm_id).await;
                ended |= cut_net && swap.as_ref().is_err_and(crate::api::conflict);
                swap.is_ok()
            }
            None => false,
        }
    } else {
        true
    };
    // A revoke of this session the audit says failed, and none since that it says was applied.
    let failure = row.session_id.as_deref().and_then(|sid| {
        app.db().revoke_failure_open(&row.client, &row.name, sid).unwrap_or_else(|e| {
            error!(client = %row.client, sandbox = %row.name, error = %e, "the audit was not read for an earlier failed revoke");
            None
        })
    });
    let mut answer = json!({
        "sandbox": row.name, "client": row.client, "status": "running",
        "grants": [], "changed": false, "stopped": false,
    });
    if cut_net && cut_caps {
        // Its failure is answered only once the revoke is recorded and told (HS-286): the row is
        // closed already, so a revoke asked again could not say what it was on. Names left on the
        // row grant nothing, and the sweep, that next revoke or the session's end clears them.
        let names_cleared = app.db().set_own(row.id, &[]);
        // A failure whose row was not stored is known by the owed revoke alone.
        let failed = app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).get(&key) == Some(&Owed::Failed);
        let mut recorded = true;
        let mut record = |kind, details| {
            if let Err(e) = App::audit_row(&app.db(), crate::now_ms(), &row.client, Some(&row.name), kind, None, details) {
                error!(kind, error = %e, "an audit row was not stored");
                recorded = false;
            }
        };
        let changed = prev_net.is_some() || !prev_grants.is_empty() || !prev_own.is_empty() || !row.revoked;
        if failure.is_some() || failed {
            record(kind::PROFILE, revoke_applied(row));
        } else if changed {
            record(kind::PROFILE, revoked_to_deny_all(prev_net.as_ref()));
        }
        if !prev_grants.is_empty() || !prev_own.is_empty() {
            record(kind::GRANTS, revoked_grants(&prev_grants, &prev_own));
        }
        {
            // The names alone are owed only of a cut that is recorded: a database that took
            // neither has the whole revoke again, and its record with it.
            let mut owed = app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner());
            if names_cleared.is_ok() {
                owed.remove(&key);
            } else if recorded {
                owed.insert(key.clone(), Owed::Names);
            } else {
                owed.entry(key.clone()).or_insert(Owed::Again);
            }
        }
        // After a failure the row is closed already: what it was on is in the failure's row, and
        // where that row was not stored, or does not know, the client is not told (HS-300).
        if prev_net.is_some() || failure.as_ref().is_some_and(had_network) {
            let body = json!({"type": "done", "action": "cut_network", "sandbox": row.name, "by": "control"});
            app.notice(&row.client, deny_all_keys(body));
        } else if !prev_grants.is_empty() || !prev_own.is_empty() || failure.as_ref().is_some_and(had_grants) {
            let body = json!({"type": "done", "action": "cut_grants", "sandbox": row.name, "by": "control"});
            app.notice(&row.client, deny_all_keys(body));
        }
        app.metrics.inc("hostside_control_actions_total", &[("action", "revoke")]);
        info!(client = %row.client, sandbox = %row.name, "revoked (network to deny-all)");
        names_cleared?;
        answer["changed"] = json!(changed);
        Ok(with_own_removed(answer, &prev_own))
    } else if ended && crate::sweep::reconcile_ended(app, row.id).await {
        // The runner's `conflict`, and the guest reads ended: its session was over before this
        // call and the sweep had not recorded it (HS-97). Its end is recorded now, as its own,
        // and the revoke is a stopped sandbox's: the revoked state is already written, and the
        // end's own transaction cleared the names (`Db::forget_own_if_revoked`).
        let changed = audit_revoked(app, &cfg, row);
        info!(client = %row.client, sandbox = %row.name, "revoked (the guest had ended before the sweep saw it)");
        answer["status"] = json!("stopped");
        answer["changed"] = json!(changed);
        Ok(with_own_removed(answer, &prev_own))
    } else {
        // Fail closed, as the sweep's cut is: no swap, no network/caps. The revoked state is
        // already written (F-12); bring the guest down, its own capabilities with it.
        warn!(client = %row.client, sandbox = %row.name, "could not cut network/grants on revoke; stopping the guest instead");
        if !app.stop_fail_closed(row, "control").await {
            if app.row(row.id).is_ok_and(|now| now.status != "running") {
                // The runner no longer has the guest (the stop marked it `gone`): nothing holds
                // the access, and the row is closed, as a stopped sandbox's revoke leaves it.
                audit_revoked(app, &cfg, row);
            } else {
                // Still owed, to the sweep: the guest may hold what the row says is gone (HS-294).
                app.revoke_owed.lock().unwrap_or_else(|e| e.into_inner()).insert(key, Owed::Failed);
                if !(retry && failure.is_some()) {
                    app.audit(&row.client, Some(&row.name), kind::PROFILE, None, revoke_failed(&cfg, row));
                }
            }
            return Err(BrokerError::upstream(format!(
                "the runner would not take the swap, and {} could not be stopped",
                row.name
            )));
        }
        // Stopped, the guest holds nothing, and the row names nothing of its client's: the stop's
        // own transaction cleared the names of a revoked row (`Db::forget_own_if_revoked`).
        // `own_revoked`: the client's names the stop took (a record's `own` is what is held
        // after, proposal 0016 `R-104`, and after a revoke nothing is).
        let mut details = json!({"by": "control", "reason": "revoke_fallback"});
        if !prev_own.is_empty() {
            details["own_revoked"] = json!(prev_own);
        }
        app.audit(
            &row.client,
            Some(&row.name),
            kind::STOP,
            None,
            details,
        );
        app.metrics.inc("hostside_control_actions_total", &[("action", "revoke_stop")]);
        answer["status"] = json!("stopped");
        answer["changed"] = json!(true);
        answer["stopped"] = json!(true);
        Ok(with_own_removed(answer, &prev_own))
    }
}

/// A revoke's answer, with the names of the own capabilities it removed (`own_removed`, sorted)
/// when there were any: no key otherwise, as the sandbox object has no `own` then.
fn with_own_removed(mut answer: Value, removed: &[String]) -> Response {
    if !removed.is_empty() {
        answer["own_removed"] = json!(removed);
    }
    Json(deny_all_keys(answer)).into_response()
}

/// A revoke's audit of the grants: what was granted before (the stored grants, the menu's and the
/// client's, proposal 0016, `R-104`), `[]` after, `by: "control"`, and the names of the own
/// capabilities taken with them (`own_revoked`, sorted) when there were any. It has no `own`: a
/// grants row's `own` is the names held after the change, and after a revoke none is.
fn revoked_grants(prev_grants: &[String], prev_own: &[String]) -> Value {
    let mut d = json!({"from": prev_grants, "to": [], "by": "control"});
    if !prev_own.is_empty() {
        d["own_revoked"] = json!(prev_own);
    }
    d
}

/// The stopped half of a revoke: the stored profile is forced to deny-all
/// (`net_since` cleared with it) and stored grants are cleared to `[]`, so the
/// next resume boots shut. One already closed is a no-op, whatever the state was.
async fn revoke_stopped(app: &Arc<App>, row: &Row) -> Result<Response, BrokerError> {
    // A stopped sandbox keeps the names its client sent (proposal 0016, `R-111`); a revoke clears
    // them with its grants, and its row names them as a running one's does.
    let prev_own = row.own_names();
    if !already_revoked(row) {
        app.db().revoked(row.id, true)?;
    }
    // A resume whose answer was lost may have left a guest running with what the row held: it is
    // stopped before this revoke is said to be made.
    let changed = match stop_lost_boot(app, row).await? {
        LostBoot::FailedBefore => {
            app.audit(&row.client, Some(&row.name), kind::PROFILE, None, revoke_applied(row));
            false
        }
        LostBoot::None => audit_revoked(app, &app.cfg(), row),
    };
    // The names it cleared from the row, as a running sandbox's revoke names what it took.
    Ok(with_own_removed(
        json!({
            "sandbox": row.name, "client": row.client, "status": row.status,
            "grants": [], "changed": changed, "stopped": false,
        }),
        &prev_own,
    ))
}

/// What a stopped sandbox's revoke has to record, once no guest of a lost boot runs.
enum LostBoot {
    /// The revoke alone.
    None,
    /// That an earlier revoke, which could not stop that guest, is applied now.
    FailedBefore,
}

/// The guest a boot with no known answer may have left running under this row is stopped. One
/// that can't be is the revoke's failure (HS-294): the row is closed already, the audit says what
/// the guest may still hold, and the boot's mark stays, so each sweep tries the stop again.
async fn stop_lost_boot(app: &Arc<App>, row: &Row) -> Result<LostBoot, BrokerError> {
    if row.boot_asked_ms.is_none() {
        return Ok(LostBoot::None);
    }
    let failed_before = match row.session_id.as_deref() {
        Some(sid) => app.db().revoke_failure_open(&row.client, &row.name, sid)?.is_some(),
        None => false,
    };
    match left_guest(app, row).await {
        LeftGuest::Stopped | LeftGuest::NotRunning => {}
        // No stop was made, so an earlier failure is not recorded as applied.
        LeftGuest::KnownGone => return Ok(LostBoot::None),
        // A runner set up anew may not be the one that booted the guest: the call says that no stop
        // was made, as a running sandbox's does.
        LeftGuest::Missing => {
            audit_revoked(app, &app.cfg(), row);
            return Err(BrokerError::upstream(format!(
                "{} is revoked, but its runner has no guest for it: one its last resume may have left running was not stopped",
                row.name
            )));
        }
        LeftGuest::NotStopped => {
            app.audit(&row.client, Some(&row.name), kind::PROFILE, None, revoke_failed(&app.cfg(), row));
            return Err(BrokerError::upstream(format!(
                "{} is revoked, but a guest its last resume may have left running could not be stopped; the sweep tries again",
                row.name
            )));
        }
    }
    Ok(if failed_before { LostBoot::FailedBefore } else { LostBoot::None })
}

/// What came of the guest a boot with no known answer may have left running.
enum LeftGuest {
    /// It ran, and is stopped now.
    Stopped,
    /// It had ended by itself, or never booted.
    NotRunning,
    /// The row says already that its runner has no such guest (`gone`), and the runner still says so.
    KnownGone,
    /// The runner has no such guest, found out now: the row is `gone`.
    Missing,
    /// It may still run. The boot's mark stays, so each sweep tries the stop again.
    NotStopped,
}

/// Stops the guest a boot with no known answer may have left running under a row that does not run.
/// The caller holds the sandbox's turn.
async fn left_guest(app: &App, row: &Row) -> LeftGuest {
    match crate::sweep::settle_boot_asked(app, row).await {
        Ok(true) => LeftGuest::Stopped,
        Ok(false) => LeftGuest::NotRunning,
        Err(Unsettled::Runner(RunnerError::Refused { code, .. })) if code == "not_found" => match row.status.as_str() {
            "gone" => LeftGuest::KnownGone,
            _ => {
                app.mark_gone(row);
                LeftGuest::Missing
            }
        },
        Err(Unsettled::Busy | Unsettled::Runner(_) | Unsettled::Db) => LeftGuest::NotStopped,
    }
}

/// The row was revoked already and holds nothing a revoke would take.
fn already_revoked(row: &Row) -> bool {
    row.profile == "deny-all" && row.allow.is_none() && row.net_grants.is_none() && row.grant_names().is_empty() && row.own_names().is_empty() && row.revoked
}

/// The audit and the count of a revoke that had no guest to swap, from what the row (`row`, as
/// it was before) held. `false`, and nothing written, for one already revoked.
fn audit_revoked(app: &App, cfg: &Config, row: &Row) -> bool {
    let changed = !already_revoked(row);
    if changed {
        let (prev_grants, prev_own) = (row.grant_names(), row.own_names());
        let prev_net = network_before(cfg, row);
        if prev_net.is_some() {
            app.audit(
                &row.client,
                Some(&row.name),
                kind::PROFILE,
                None,
                revoked_to_deny_all(prev_net.as_ref()),
            );
        }
        if !prev_grants.is_empty() || !prev_own.is_empty() {
            app.audit(&row.client, Some(&row.name), kind::GRANTS, None, revoked_grants(&prev_grants, &prev_own));
        }
        app.metrics.inc("hostside_control_actions_total", &[("action", "revoke")]);
    }
    changed
}

/// A revoke's answer and notice name `deny-all`, the list the sandbox is on after it, by the
/// key rule (SPEC.md, *Profiles that compose*).
fn deny_all_keys(o: Value) -> Value {
    profiles::with_keys(o, &["deny-all".to_string()], &[])
}

/// A revoke's audit of the profile change: the stored list before, `deny-all` after, by the
/// key rule, and `by: "control"`.
fn revoked_to_deny_all(prev: Option<&(Vec<String>, Vec<String>)>) -> Value {
    let deny = vec!["deny-all".to_string()];
    let (list, names) = prev.map(|(l, n)| (l.as_slice(), n.as_slice())).unwrap_or((&deny, &[]));
    let mut d = profiles::change_keys(list, names, &deny, &[]);
    d.insert("by".into(), json!("control"));
    Value::Object(d)
}

/// What a revoke takes of the network: the whole of it, `default` and every named grant, as
/// lists for its records; `None` when the row holds no grant that opens anything.
fn network_before(cfg: &Config, row: &Row) -> Option<(Vec<String>, Vec<String>)> {
    (crate::net_grants::default_open(row) || row.net_grants.is_some()).then(|| {
        let whole = crate::net_grants::now(cfg, row);
        (whole.list, whole.names)
    })
}

/// The audit of a revoke the runner took neither as a cut nor as a stop (HS-294), from the row as
/// it was before: what the guest may still hold, under `from*`, `grants` and `own`, and never a
/// `to`, which would read as a change made. A row an earlier revoke closed says nothing of what
/// the sandbox was on before that one, so its record says `already_revoked` in place of it.
fn revoke_failed(cfg: &Config, row: &Row) -> Value {
    let mut d = json!({"by": "control", "reason": REVOKE_FAILED, "session": row.session_id});
    if row.revoked {
        d["already_revoked"] = json!(true);
    } else {
        let whole = crate::net_grants::now(cfg, row);
        let from = profiles::change_keys(&whole.list, &whole.names, &[], &[]);
        for (k, v) in from.into_iter().filter(|(k, _)| k.starts_with("from")) {
            d[k] = v;
        }
        d["grants"] = json!(row.grant_names());
    }
    let own = row.own_names();
    if !own.is_empty() {
        d["own"] = json!(own);
    }
    d
}

/// Whether a [`revoke_failed`] row says the sandbox had a network: as a first revoke judges it,
/// any list but deny-all alone, or hosts of its own, dropped from the row for their size or not.
fn had_network(failure: &Value) -> bool {
    let has = |k: &str| failure.get(k).is_some();
    (has("from_profiles") || has("from_profiles_truncated"))
        && (failure["from"] != "deny-all" || has("from_allow") || has("from_allow_truncated"))
}

/// Whether a [`revoke_failed`] row says the sandbox held grants, the menu's or its client's own
/// (these dropped from the row for their size or not; `grants` never is).
fn had_grants(failure: &Value) -> bool {
    failure["grants"].as_array().is_some_and(|g| !g.is_empty()) || failure.get("own").is_some() || failure.get("own_truncated").is_some()
}

/// The audit of a revoke applied after one that failed: its row is what says when the access
/// [`revoke_failed`] named ended. What it was is in that row alone.
fn revoke_applied(row: &Row) -> Value {
    json!({"by": "control", "reason": REVOKE_APPLIED, "session": row.session_id, "to_profiles": ["deny-all"], "to": "deny-all"})
}

/// The control stop of the guest a lost resume may have left running: whether one ran that is
/// stopped now. A hold is kept whatever comes of it.
async fn stop_left_guest(app: &App, row: &Row) -> Result<bool, BrokerError> {
    let failed = |said: &str| {
        app.audit(&row.client, Some(&row.name), kind::STOP, None, json!({"by": "control", "was": row.status, "failed": true}));
        BrokerError::upstream(format!("{}: {said}", row.name))
    };
    match left_guest(app, row).await {
        LeftGuest::Stopped => {}
        LeftGuest::NotRunning | LeftGuest::KnownGone => return Ok(false),
        LeftGuest::Missing => return Err(failed("its runner has no guest for it, so one its last resume may have left running was not stopped")),
        LeftGuest::NotStopped => return Err(failed("a guest its last resume may have left running could not be stopped; the sweep tries again")),
    }
    app.audit(&row.client, Some(&row.name), kind::STOP, None, json!({"by": "control", "was": row.status, "left_running": true}));
    app.metrics.inc("hostside_control_actions_total", &[("action", "stop")]);
    info!(client = %row.client, sandbox = %row.name, "stopped (a guest its last resume left running)");
    Ok(true)
}

/// An emergency stop: any running sandbox, from outside the client. A
/// non-persistent one is deleted by `after_stop`, as any stop's is, and is
/// never held. With `stop_holds` (the default) a persistent one is held: its
/// hold is recorded before the runner is asked and kept by the stop's own write.
/// A persistent one already stopped is held as it lies.
async fn stop(app: &Arc<App>, name: &str, body: Body) -> Result<Response, BrokerError> {
    let row = row_by_name(app, name, body).await?;
    let _held = app.lock(row.id).await;
    let row = app.row(row.id)?;
    let holds = app.cfg().control.as_ref().is_none_or(|c| c.stop_holds);
    match row.status.as_str() {
        "deleted" => return Err(is_deleted(&row)),
        "starting" => {
            return Err(BrokerError::new(
                StatusCode::CONFLICT,
                "broker_conflict",
                "sandbox is still starting; retry",
            ))
        }
        "running" => {}
        // stopped, gone, failed: nothing to end, but a guest that a resume with a lost answer may
        // have left running. A kept one is still held, and before that guest's stop is asked for.
        _ => {
            let hold = holds && row.persistent && matches!(row.status.as_str(), "stopped" | "gone");
            if hold && !row.held {
                app.db().set_held(row.id, true)?;
                app.audit(
                    &row.client,
                    Some(&row.name),
                    kind::STOP,
                    None,
                    json!({"by": "control", "was": row.status, "held": true}),
                );
                app.metrics.inc("hostside_control_actions_total", &[("action", "stop")]);
                info!(client = %row.client, sandbox = %row.name, "held (control stop of a stopped sandbox)");
            }
            let changed = row.boot_asked_ms.is_some() && stop_left_guest(app, &row).await?;
            return Ok(Json(json!({
                "sandbox": row.name, "client": row.client, "status": row.status, "changed": changed,
                "held": row.held || hold,
            }))
            .into_response());
        }
    }
    let hold = holds && row.persistent;
    let runner = app.runner_of(&row)?;
    let vm_id = row.vm_id.clone().ok_or_else(BrokerError::internal)?;
    // The hold is recorded before the runner is asked, under the turn, and the
    // stop's own write keeps it: a stop the runner answers with "no such guest"
    // (the row goes `gone`) or not at all still leaves the sandbox held.
    if hold {
        app.db().set_held(row.id, true)?;
    }
    // The stop's failure: if the guest still runs, nothing was stopped, so this stop's hold is
    // taken back (one an earlier stop left stays): the operator retries. Any other state (gone,
    // stopped) stays held, and says so in the audit.
    async fn not_stopped(app: &Arc<App>, row: &Row, hold: bool) -> Result<(), BrokerError> {
        if hold {
            let now = app.row(row.id)?;
            if now.status == "running" {
                if !row.held {
                    app.db().set_held(row.id, false)?;
                }
            } else {
                app.audit(
                    &row.client,
                    Some(&row.name),
                    kind::STOP,
                    None,
                    json!({"by": "control", "was": now.status, "held": true, "failed": true}),
                );
                app.metrics.inc("hostside_control_actions_total", &[("action", "stop")]);
            }
        }
        Ok(())
    }
    // The runner's `conflict` is its word for a guest it will not stop because it is not
    // running (HS-96). One that ended before the sweep saw it (its deadline, a crash: HS-97,
    // SEC-STATE-03) reads back `stopped` from the runner, and its end is recorded here as the
    // sweep records it, with the hold kept: the stop answers 200 `stopped`, never 502, and
    // never takes the hold back from a sandbox whose guest is gone.
    let (guest, already_ended) = match runner.stop(&vm_id).await {
        Ok(g) => (g, false),
        Err(e) => {
            let conflict = matches!(&e, RunnerError::Refused { code, .. } if code == "conflict");
            let seen = if conflict {
                match runner.get(&vm_id).await {
                    Ok(g) => Some(g),
                    Err(read_error) => {
                        // Keep the normal missing-guest transition, including the hold.
                        let _ = app.runner_err(&row, read_error, "a stop");
                        None
                    }
                }
            } else {
                // As in stop_session_held, a missing guest becomes gone before the
                // failure path decides whether the newly set hold may be released.
                let _ = app.runner_err(&row, e, "a stop");
                None
            };
            match seen {
                Some(g) if g.state == "stopped" => (g, true),
                _ => {
                    not_stopped(app, &row, hold).await?;
                    return Err(BrokerError::upstream(format!("{} could not be stopped", row.name)));
                }
            }
        }
    };
    let sid = row.session_id.clone().unwrap_or_default();
    let reason = guest.last_end.as_ref().map(|e| e.reason.clone());
    let connections = app.connections_of(&row, runner, &guest).await;
    // Why the row is stopped, and what the client is told: one word for both. The guest's own
    // end where the runner names one the broker knows (a halt the broker did not make is the
    // sweep's, as the sweep says it), else `control`.
    let why = match already_ended {
        true => App::runner_word(reason.as_deref().unwrap_or_default()).or(Some(end::CONTROL)),
        // The runner took the stop, and the guest may have crashed before it got to it.
        false => App::stopped_word(Some(end::CONTROL), false, Some(&guest)).or(Some(end::CONTROL)),
    };
    if app.stopped_held(&row, &sid, Some(&guest), if already_ended { end::HALT } else { end::CONTROL }, why, hold, connections.as_ref()).is_err() {
        return Err(BrokerError::internal());
    }
    // The notice says the row's word, and no other: the guest's own end (`timeout`, `crash`,
    // `out_of_memory`, `host_restart`, `sweep`) as the sweep says it, else `control`.
    let word = why.unwrap_or(end::CONTROL);
    let mut body = json!({"type": "stopped", "reason": word, "sandbox": row.name,
                          "persistent": row.persistent});
    if hold && word == end::CONTROL {
        body["held"] = json!(true);
    }
    app.notice(&row.client, body);
    app.after_stop(&row).await;
    let mut details = json!({"by": "control"});
    if hold {
        details["held"] = json!(true);
    }
    if already_ended {
        details["was"] = json!("running");
        details["guest_already_stopped"] = json!(true);
        if let Some(r) = &reason {
            details["end_reason"] = json!(crate::agent::word(r));
        }
    }
    app.audit(&row.client, Some(&row.name), kind::STOP, None, details);
    app.metrics.inc("hostside_control_actions_total", &[("action", "stop")]);
    if already_ended {
        info!(client = %row.client, sandbox = %row.name, held = hold, "stopped (control: the guest had ended before the sweep saw it)");
    } else {
        info!(client = %row.client, sandbox = %row.name, held = hold, "stopped (control)");
    }
    Ok(Json(json!({
        "sandbox": row.name, "client": row.client, "status": "stopped", "changed": true,
        "held": hold,
    }))
    .into_response())
}

/// The operator's release of a held sandbox: the client may resume and
/// delete it again, and the sweep's limits apply to it again.
async fn release(app: &Arc<App>, name: &str, body: Body) -> Result<Response, BrokerError> {
    let row = row_by_name(app, name, body).await?;
    let _held = app.lock(row.id).await;
    let row = app.row(row.id)?;
    if row.status == "deleted" {
        return Err(is_deleted(&row));
    }
    let changed = row.held;
    if changed {
        under_limits_again(app, &app.cfg(), &Row { held: false, ..row.clone() }, |db| db.set_held(row.id, false))?;
        app.audit(&row.client, Some(&row.name), kind::RELEASE, None, json!({"by": "control"}));
        app.metrics.inc("hostside_control_actions_total", &[("action", "release")]);
        info!(client = %row.client, sandbox = %row.name, "released (control)");
    }
    Ok(Json(json!({
        "sandbox": row.name, "client": row.client, "status": row.status,
        "held": false, "changed": changed,
    }))
    .into_response())
}

/// The operator's unprotect of a sandbox its client protected: the client's own rules apply
/// to it again (resume, delete, expiry, disk pressure). It is the operator's override, so
/// the client's `max_persistent` is not asked: a client left over it cannot keep another
/// sandbox until it is under. No expiry is restored.
async fn unprotect(app: &Arc<App>, name: &str, body: Body) -> Result<Response, BrokerError> {
    let row = row_by_name(app, name, body).await?;
    let _held = app.lock(row.id).await;
    let row = app.row(row.id)?;
    if row.status == "deleted" {
        return Err(is_deleted(&row));
    }
    let changed = row.protected;
    if changed {
        // A protected sandbox was skipped by the time limits, as a held one was: one that is
        // past its unused days now is given a full warning period first, not deleted unwarned.
        under_limits_again(app, &app.cfg(), &Row { protected: false, ..row.clone() }, |db| db.set_protected(row.id, false))?;
        app.audit(&row.client, Some(&row.name), kind::PROTECT, None, json!({"protected": false, "was": true, "by": "control"}));
        app.metrics.inc("hostside_control_actions_total", &[("action", "unprotect")]);
        info!(client = %row.client, sandbox = %row.name, "unprotected (control)");
    }
    Ok(Json(json!({
        "sandbox": row.name, "client": row.client, "status": row.status,
        "protected": false, "changed": changed,
    }))
    .into_response())
}

/// Puts a sandbox back under the time limits, which skipped it while it was held or protected
/// (or `gone`: `sweep::give_back`): `lift` clears that mark. One that is then due (or within its
/// warning window), where there is a warning period, is given a full warning period first: the warning's time (`delete_warned`) is
/// that far from now, or a later one a warning standing already gave, a stopped one's kept
/// workspace expires no sooner, and the `warning` goes out, as the sweep's would have a day before. The
/// mark and the limits are one transaction (HS-286): where either is not written nothing is, the
/// sandbox stays kept, and its client is not told of a time it would not have.
/// `cfg` is the caller's, read under the row's lock (or the sweep's pass's).
pub(crate) fn under_limits_again<E: From<rusqlite::Error>>(app: &App, cfg: &Config, row: &Row, lift: impl FnOnce(&Db) -> Result<(), E>) -> Result<(), E> {
    let warn = cfg.sweep.persistent_warn_secs;
    let now = crate::now();
    let floor = now.saturating_add(warn);
    let due = {
        let db = app.db();
        let tx = db.conn.unchecked_transaction()?;
        lift(&db)?;
        // Judged on the row as it is here: a use takes no turn, so one may have come since the caller read it.
        let fresh = db.one("id = ?1", [row.id])?;
        let near = |r: &Row| {
            let (unused, snap) = crate::sweep::limits(cfg, r);
            [unused, snap].into_iter().flatten().min().is_some_and(|end| end <= floor)
        };
        let grace = warn > 0 && fresh.is_some_and(|r| !r.held && r.persistent && matches!(r.status.as_str(), "running" | "stopped") && near(&r));
        // The time the row then says, which a warning standing from before may put later still.
        let due = match grace {
            true => {
                db.delete_warned_until(row.id, floor)?;
                db.one("id = ?1", [row.id])?.and_then(|r| crate::sweep::delete_due(cfg, &r, now)).or(Some(floor))
            }
            false => None,
        };
        tx.commit()?;
        due
    };
    if let Some(due) = due {
        let in_min = (due - now).saturating_add(59) / 60;
        app.notice(&row.client, json!({"type": "warning", "action": "delete", "sandbox": row.name, "in_min": in_min}));
    }
    Ok(())
}

/// The body a Part A call takes: empty, or `{}` — nothing else, so a field
/// a later Part adds cannot pass quietly for an old client's no-op.
pub(crate) async fn no_fields(body: Body) -> Result<(), BrokerError> {
    let b = crate::api::body_bytes(body, 4096, "a control call's body is empty or {}").await?;
    if b.is_empty() {
        return Ok(());
    }
    match serde_json::from_slice(&b) {
        Ok(Value::Object(m)) if m.is_empty() => Ok(()),
        _ => Err(BrokerError::bad("body must be empty or {}")),
    }
}

/// Include spent names in the ambiguity check. An old operator command
/// must never start targeting another client after a deletion.
async fn row_by_name(app: &App, name: &str, body: Body) -> Result<Row, BrokerError> {
    if !rules::valid_id(name) {
        return Err(BrokerError::bad("names must match ^[A-Za-z0-9_-]+$"));
    }
    let bad = || BrokerError::bad("body must be empty, {} or an object with just a client name");
    let b = crate::api::body_bytes(body, 4096, "control body too large").await?;
    let client = if b.is_empty() {
        None
    } else {
        #[derive(serde::Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum Selector {
            Empty {},
            Named { client: String },
        }
        if b.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
            return Err(bad());
        }
        match serde_json::from_slice(&b).map_err(|_| bad())? {
            Selector::Empty {} => None,
            Selector::Named { client } if rules::valid_id(&client) => Some(client),
            _ => return Err(bad()),
        }
    };
    let db = app.db();
    let client = match client {
        Some(c) => c,
        None => {
            let mut stmt = db.conn.prepare("SELECT agent FROM sandbox_names WHERE name = ?1 ORDER BY agent")?;
            let clients = stmt.query_map([name], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            match clients.as_slice() {
                [] => return Err(BrokerError::not_found("sandbox")),
                [only] => only.clone(),
                _ => return Err(BrokerError::new(StatusCode::CONFLICT, "broker_conflict",
                    format!("ambiguous sandbox {name}, specify --client from {}", clients.join(", ")))),
            }
        }
    };
    db.one("agent = ?1 AND name = ?2", [&client, name])?
        .ok_or_else(|| BrokerError::not_found("sandbox"))
}

/// A deleted row refuses both calls, with its 409: there is nothing left to
/// revoke or stop, and the name stays spent.
fn is_deleted(row: &Row) -> BrokerError {
    BrokerError::new(
        StatusCode::CONFLICT,
        "broker_conflict",
        format!("{} is deleted", row.name),
    )
}

// -------------------------------------------------------------- the client

pub const USAGE: &str = "usage: hostsided control ls [--config PATH | --socket PATH] [--json] | hostsided control revoke <sandbox> [--client CLIENT] [--config PATH | --socket PATH] | hostsided control stop <sandbox> [--client CLIENT] [--config PATH | --socket PATH] | hostsided control release <sandbox> [--client CLIENT] [--config PATH | --socket PATH] | hostsided control unprotect <sandbox> [--client CLIENT] [--config PATH | --socket PATH] | hostsided control rm-environment <client>/<name> [--config PATH | --socket PATH]";


/// `hostsided control`: the operator's client, over the control socket.
/// The socket comes from `--socket`, or from `[control]` in `--config`
/// (default `/etc/hostside/config.toml`); a config without `[control]`
/// is told apart plainly. Non-zero exit on any 4xx/5xx or a transport
/// failure, the error's message on stderr.
pub async fn cli(args: &[String]) -> Result<String, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    let mut socket = None;
    let mut target = None;
    let mut config = crate::config::DEFAULT_PATH.to_string();
    let mut json = false;
    let mut pos: Vec<&str> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--client" if target.is_none() && matches!(cmd.as_str(), "revoke" | "stop" | "release" | "unprotect") => {
                let client = it.next().filter(|s| rules::valid_id(s)).ok_or(USAGE)?;
                target = Some(json!({"client": client}));
            }
            "--socket" => socket = Some(it.next().ok_or(USAGE)?.clone()),
            "--config" => config = it.next().ok_or(USAGE)?.clone(),
            "--json" if cmd == "ls" => json = true,
            _ if a.starts_with('-') => return Err(USAGE.into()),
            _ => pos.push(a),
        }
    }
    let path = match socket {
        Some(p) => p,
        None => {
            let text = crate::config::read_text(&config)?;
            let cfg = Config::parse_all(&text)
                .map_err(|p| crate::config::problem_lines(&config, &p))?;
            cfg.control
                .ok_or_else(|| format!("{config}: no [control] section: the control socket is not configured"))?
                .listen
                .path
                .display()
                .to_string()
        }
    };
    match (cmd.as_str(), pos.as_slice()) {
        ("ls", []) => {
            let v = call(&path, Method::GET, "/control/v1/sandboxes", None).await?;
            let e = call(&path, Method::GET, "/control/v1/environments", None).await?;
            Ok(if json {
                format!("{}\n", json!({"sandboxes": v["sandboxes"], "environments": e["environments"]}))
            } else {
                ls_table(&v) + &envs_table(&e)
            })
        }
        ("rm-environment", [whose]) => {
            let Some((client, name)) = whose.split_once('/') else {
                return Err(USAGE.into());
            };
            if !rules::valid_id(client) {
                return Err("client names must match ^[A-Za-z0-9_-]+$".into());
            }
            if !rules::valid_env_name(name) {
                return Err("environment names must match ^[a-z0-9][a-z0-9-]{0,39}$".into());
            }
            let v = call(&path, Method::DELETE, &format!("/control/v1/environments/{client}/{name}"), None).await?;
            Ok(format!("deleted environment {client}/{name}, build {}\n", v["build"]))
        }
        ("revoke", [name]) | ("stop", [name]) | ("release", [name]) | ("unprotect", [name]) => {
            if !rules::valid_id(name) {
                return Err("sandbox names must match ^[A-Za-z0-9_-]+$".into());
            }
            let op = cmd.as_str();
            let v = call(
                &path,
                Method::POST,
                &format!("/control/v1/sandboxes/{name}/{op}"),
                target.as_ref(),
            )
            .await?;
            Ok(action_line(op, &v))
        }
        _ => Err(USAGE.into()),
    }
}

/// One call, one connection (the runner client's shape), the answer's JSON
/// back; anything from 400 up is the refusal's message.
async fn call(path: &str, method: Method, uri: &str, body: Option<&Value>) -> Result<Value, String> {
    let io = tokio::net::UnixStream::connect(path)
        .await
        .map_err(|e| format!("{}: {e}", path))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| format!("{}: {e}", path))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut b = hyper::Request::builder().method(method).uri(uri).header("host", "control");
    let full: Full<Bytes> = match body {
        Some(v) => {
            b = b.header("content-type", "application/json");
            Full::new(Bytes::from(v.to_string()))
        }
        None => Full::new(Bytes::new()),
    };
    let req = b.body(full).map_err(|e| e.to_string())?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("{}: {e}", path))?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("{}: {e}", path))?
        .to_bytes();
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    if status.is_success() {
        return Ok(v);
    }
    Err(v["error"]["message"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("the control socket answered {status}")))
}

/// What a revoke or stop did, one line. A revoke that removed own capabilities (proposal 0013)
/// ends with their names, as `hostsided audit`'s lines do.
fn action_line(op: &str, v: &Value) -> String {
    let name = v["sandbox"].as_str().unwrap_or("");
    if op == "revoke" {
        let own = v["own_removed"]
            .as_array()
            .filter(|a| !a.is_empty())
            .map(|a| format!("; own capabilities removed: {}", a.iter().map(|n| n.as_str().unwrap_or("")).collect::<Vec<_>>().join(",")))
            .unwrap_or_default();
        if v["stopped"] == true {
            format!("{name}: stopped (the runner would not take the swap; the guest is down){own}\n")
        } else if v["changed"] == true {
            format!("{name}: revoked, profile deny-all{own}\n")
        } else {
            format!("{name}: already on deny-all{own}\n")
        }
    } else if op == "unprotect" {
        if v["changed"] == true {
            format!("{name}: unprotected\n")
        } else {
            format!("{name}: was not protected\n")
        }
    } else if op == "release" {
        if v["changed"] == true {
            format!("{name}: released\n")
        } else {
            format!("{name}: was not held\n")
        }
    } else {
        let held = if v["held"] == true { ", held" } else { "" };
        if v["changed"] == true {
            format!("{name}: stopped{held}\n")
        } else if v["held"] == true {
            format!("{name}: already stopped{held}\n")
        } else {
            format!("{name}: already stopped\n")
        }
    }
}

/// Every client's environments as a table, after the sandboxes', only when there are any.
fn envs_table(v: &Value) -> String {
    let rows = v["environments"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        return String::new();
    }
    let clean = |v: &Value| crate::admin::clean(v.as_str().unwrap_or("-"));
    let num = |v: &Value| v.as_i64().map(|n| n.to_string()).unwrap_or_else(|| "-".into());
    let lines: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                clean(&r["client"]),
                clean(&r["name"]),
                num(&r["build"]),
                r["built_ms"].as_i64().map(|ms| rfc3339(ms / 1000)).unwrap_or_else(|| "-".into()),
                clean(&r["runner"]),
                num(&r["disk_mib"]),
                r["disk_used_bytes"].as_i64().map(|b| (b >> 20).to_string()).unwrap_or_else(|| "-".into()),
            ]
        })
        .collect();
    "\n".to_string() + &table(&["CLIENT", "ENVIRONMENT", "BUILD", "BUILT", "RUNNER", "DISK_MIB", "USED_MIB"], &lines)
}

/// Lines under a head, each column as wide as its widest cell; the last column unpadded.
fn table(head: &[&str], lines: &[Vec<String>]) -> String {
    let widths: Vec<usize> = (0..head.len())
        .map(|i| {
            lines
                .iter()
                .map(|l| l[i].chars().count())
                .chain([head[i].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let row = |l: &[String]| {
        let mut s = String::new();
        for (i, c) in l.iter().enumerate().take(l.len() - 1) {
            s += &format!("{c:w$}  ", w = widths[i]);
        }
        s + l.last().unwrap() + "\n"
    };
    let head: Vec<String> = head.iter().map(|h| h.to_string()).collect();
    let mut out = String::new();
    for l in std::iter::once(&head).chain(lines.iter()) {
        out += &row(l);
    }
    out
}

/// The fleet as a table, for the person at the terminal: every string of a
/// client's or a sandbox's is printed with its control characters escaped,
/// as `admin` prints the audit's.
fn ls_table(v: &Value) -> String {
    let head = [
        "CLIENT", "SANDBOX", "STATUS", "PROFILE", "PERSIST", "TAINTED", "HELD", "PROTECTED", "MEM_MB", "DISK_MB",
        "RUNNER", "CREATED", "NET SINCE",
    ];
    let clean = |v: &Value| crate::admin::clean(v.as_str().unwrap_or("-"));
    let flag = |v: &Value| if v == true { "yes" } else { "no" };
    let num = |v: &Value| v.as_i64().map(|n| n.to_string()).unwrap_or_else(|| "-".into());
    let rows = v["sandboxes"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        return "no sandboxes\n".into();
    }
    let lines: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                clean(&r["client"]),
                clean(&r["name"]),
                clean(&r["status"]),
                crate::admin::clean(&{
                    let mut shown = profiles::shown(r, "profiles", "profile").unwrap_or_else(|| "-".into());
                    for n in r.get("allow").and_then(Value::as_array).into_iter().flatten() {
                        shown += &format!("+{}", n.as_str().unwrap_or("?"));
                    }
                    shown
                }),
                flag(&r["persistent"]).into(),
                flag(&r["tainted"]).into(),
                flag(&r["held"]).into(),
                flag(&r["protected"]).into(),
                num(&r["mem_mb"]),
                num(&r["disk_mb"]),
                clean(&r["runner"]),
                clean(&r["created"]),
                clean(&r["net_since"]),
            ]
        })
        .collect();
    let widths: Vec<usize> = (0..head.len())
        .map(|i| {
            lines
                .iter()
                .map(|l| l[i].chars().count())
                .chain([head[i].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let row = |l: &[String]| {
        let mut s = String::new();
        for (i, c) in l.iter().enumerate().take(l.len() - 1) {
            s += &format!("{c:w$}  ", w = widths[i]);
        }
        s + l.last().unwrap() + "\n"
    };
    let head: Vec<String> = head.iter().map(|h| h.to_string()).collect();
    let mut out = String::new();
    for l in std::iter::once(&head).chain(lines.iter()) {
        out += &row(l);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fleet_table_shows_each_rows_client() {
        let t = ls_table(&json!({"sandboxes": [{"client": "a", "name": "sw-a-1"}]}));
        assert_eq!(t.lines().nth(1).unwrap().split_whitespace().next(), Some("a"), "{t}");
    }

    #[test]
    fn the_environments_table_follows_only_when_there_are_any() {
        assert_eq!(envs_table(&json!({"environments": []})), "");
        let t = envs_table(&json!({"environments": [
            {"client": "chatbot-a", "name": "rust-web", "build": 7, "built_ms": 1_797_066_720_000_i64,
             "runner": "main", "disk_mib": 8192, "disk_used_bytes": 3_649_999_872_i64},
            {"client": "x\u{1b}y", "name": "b", "build": 9, "built_ms": null, "runner": null,
             "disk_mib": 64, "disk_used_bytes": null},
        ]}));
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], "", "a blank line after the sandboxes' table");
        assert_eq!(
            lines[1].split_whitespace().collect::<Vec<_>>(),
            ["CLIENT", "ENVIRONMENT", "BUILD", "BUILT", "RUNNER", "DISK_MIB", "USED_MIB"]
        );
        assert_eq!(
            lines[2].split_whitespace().collect::<Vec<_>>(),
            ["chatbot-a", "rust-web", "7", &rfc3339(1_797_066_720), "main", "8192", "3480"]
        );
        let odd: Vec<&str> = lines[3].split_whitespace().collect();
        assert!(!odd[0].contains('\u{1b}'), "control characters escaped: {odd:?}");
        assert_eq!(&odd[1..], ["b", "9", "-", "-", "64", "-"]);
    }
}
