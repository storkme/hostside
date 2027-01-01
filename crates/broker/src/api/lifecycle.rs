//! A sandbox's delete, stop, protection and extend.

use super::{audit, fill_legacy_times, lifetime_left, live_of, locked, object, read_json, reply, session, Ctx, Live, Meta};
use crate::audit::kind;
use crate::db::Row;
use crate::error::BrokerError;
use crate::runner::RunnerError;
use crate::{now_ms, rules};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use tracing::{error, warn};

/// `DELETE …/{name}`.
pub(super) async fn delete(ctx: &Ctx, meta: &mut Meta, row: Row) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let (_held, row) = locked(ctx, &row).await?;
    if row.held {
        return Err(BrokerError::held());
    }
    if row.protected {
        return Err(BrokerError::protected(&row.name));
    }
    meta.timings
        .timed("runner", app.delete_row(&row, crate::end::DELETE))
        .await?;
    audit(ctx, meta, kind::DELETE, None, json!({"was": row.status}));
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST …/stop`.
pub(super) async fn stop(ctx: &Ctx, meta: &mut Meta, row: Row) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let (_held, row) = locked(ctx, &row).await?;
    // The sandbox object, plus the stopped session's usage (null
    // fields if it wasn't running).
    let mut usage = crate::App::usage_json(&None);
    let mut live = None;
    let mut failed = false;
    if row.status == "running" {
        // The client's own stop: no notice, and `stop` on its row, unless the guest had ended on its own.
        let (u, why, guest) = meta.timings.timed("runner", app.stop_session(&row, crate::end::STOP, Some(crate::stopped::STOP))).await?;
        usage = u;
        live = Some(Live::of(&guest));
        failed = guest.stop_failed;
        // A guest that this stop did not end (its deadline, a crash, an earlier stop that got no
        // answer) is told of as the sweep would, with the row's word.
        if let Some(word) = why.filter(|w| *w != crate::stopped::STOP) {
            app.notice_stopped(&row, word);
        }
        app.spawn_after_stop(app.row(row.id)?);
    } else if row.status == "stopped" {
        live = Some(live_of(app, &row).await);
    }
    let session = row.session_id.as_deref().filter(|_| row.status == "running");
    audit(ctx, meta, kind::STOP, None, json!({"was": row.status, "session": session}));
    // Stopped and recorded as any stop, and not a success: an import must not take it for one.
    if failed {
        let mut e = BrokerError::runner_failed(500, "internal", "a stop");
        e.message = format!("{} is stopped, but its disk may not be on the host's drive: a power cut there could lose its last changes", row.name);
        return Err(e);
    }
    let stopped_row = app.row(row.id)?;
    let cfg = app.cfg();
    let show_grants = cfg.client(&ctx.client).has_caps() || !stopped_row.grant_names().is_empty();
    let mut o = object(&cfg, &stopped_row, live.as_ref(), show_grants);
    o["usage"] = usage;
    Ok(Json(o).into_response())
}

/// `PUT …/protected`.
pub(super) async fn protected(ctx: &Ctx, meta: &mut Meta, row: Row, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    let on = match (m.len(), m.get("protected")) {
        (1, Some(Value::Bool(b))) => *b,
        _ => return Err(BrokerError::bad("body must be {\"protected\": true} or {\"protected\": false}")),
    };
    // Judged on the row as it stands once this call's turn comes.
    let (_held, row) = locked(ctx, &row).await?;
    let cfg = app.cfg();
    if row.protected != on {
        if on {
            if !row.persistent {
                return Err(BrokerError::refused("only a persistent sandbox can be protected"));
            }
            if row.status != "stopped" || row.vm_id.is_none() {
                return Err(BrokerError::refused("only a stopped sandbox can be protected: stop it first"));
            }
        }
        // Checked and written under one guard: two calls on different sandboxes of the
        // client cannot both take the last place.
        let db = app.db();
        if on {
            crate::App::check_protect_cap(&cfg, &db, &row.client)?;
        } else {
            crate::App::check_unprotect_cap(&cfg, &db, &row.client)?;
        }
        db.set_protected(row.id, on)?;
    }
    audit(ctx, meta, kind::PROTECT, None, json!({"protected": on, "was": row.protected}));
    reply(app, &cfg, row.id).await
}

/// `POST …/extend`, of a running session.
pub(super) async fn extend(ctx: &Ctx, meta: &mut Meta, row: Row, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    let asked = m.get("ms").and_then(Value::as_u64);
    // Judged before the turn, its refusals first; clamped again under it.
    extend_ms(&app.cfg(), &ctx.client, m.len(), asked)?;
    let (_held, row) = locked(ctx, &row).await?;
    // The clamp and the lifetime cap by one version, the one in force under the turn.
    let cfg = app.cfg();
    let ms = extend_ms(&cfg, &ctx.client, m.len(), asked)?;
    // The body was read before the turn came: a stop may have landed meanwhile.
    session(&row)?;
    fill_legacy_times(app, &row).await?;
    // A session with no end has no deadline to move: refused, and the runner is not asked.
    if app.row(row.id)?.no_end_now() {
        return Err(BrokerError::bad(format!("{}'s session has no end: there is none to move; a stop ends it", row.name)));
    }
    // The refresh above may have filled in the expiry from the guest (a row from before
    // the broker kept it): build the deadline from the stored one, not the stale read.
    let expires = app.row(row.id)?.expires_ms.ok_or_else(|| {
        BrokerError::upstream("the runner didn't say when the session started or times out")
    })?;
    // The guest's deadline passed before the sweep marked the row: the session has
    // ended, or is ending, whatever the runner has done about it yet, and an extend does
    // not bring it back. Ask the runner nothing.
    if expires <= now_ms() {
        return Err(BrokerError::not_running(&row));
    }
    // Only now the lifetime cap: a session past its end is not running, whatever room it had.
    // At the cap, a guest that has ended or is ending (the sweep has not marked it) is also
    // not running, which comes first: the runner is asked, on this path only.
    let left = match lifetime_left(app, &cfg, &row).await {
        Ok(left) => left,
        Err(e) => {
            // The read fails as any runner call does (a guest the runner no longer has is
            // broker_not_found, and its row is marked), so a quota is never said in its place.
            if let Some(id) = row.vm_id.as_deref() {
                let g = app
                    .runner_of(&row)?
                    .get(id)
                    .await
                    .map_err(|re| app.runner_err(&row, re, "a read of the session"))?;
                if g.state != "running" {
                    return Err(BrokerError::not_running(&row));
                }
            }
            return Err(e);
        }
    };
    // `left` is `None` for a trusted client with no `timeout_max_ms`.
    let ms = left.map_or(ms, |left| ms.min(left));
    let deadline = i64::try_from(ms)
        .ok()
        .and_then(|ms| expires.checked_add(ms))
        .ok_or_else(|| BrokerError::bad("the new end is too far away to be a time; extend less"))?;
    let r = meta
        .timings
        .timed("runner", app.runner_of(&row)?.deadline(row.vm_id.as_deref().unwrap_or(""), deadline))
        .await;
    match r {
        Ok(g) => {
            let written = app.db().extended(row.id, g.deadline_at());
            if let Err(e) = written {
                // Taken back, so the session ends when its row says (HS-286). Where the runner
                // will not (that time has passed meanwhile, say), the guest is stopped, as
                // wherever a running guest holds what its row does not say (HS-270).
                if let Err(back) = app.runner_of(&row)?.deadline(row.vm_id.as_deref().unwrap_or(""), expires).await {
                    let (category, status) = back.shape();
                    warn!(client = %row.client, sandbox = %row.name, category, status = status.unwrap_or(0), "an extend's row was not written and its deadline not put back; stopping the guest instead");
                    if !app.stop_fail_closed(&row, "sweep").await {
                        error!(client = %row.client, sandbox = %row.name, "an extend's row was not written and its guest could not be stopped: it may run past the expiry its row has");
                    }
                }
                return Err(e.into());
            }
            audit(ctx, meta, kind::EXTEND, None, json!({"asked_ms": asked, "ms": ms, "expires_ms": g.deadline_at()}));
        }
        // The runner moves only a running guest's deadline (docs/runner.md): a guest that
        // has ended, or is ending, is not running.
        Err(RunnerError::Refused { code, .. }) if code == "conflict" => {
            return Err(BrokerError::not_running(&row))
        }
        Err(e) => return Err(app.runner_err(&row, e, "an extend")),
    }
    reply(app, &cfg, row.id).await
}

/// What an extend of `asked` ms moves the end by, before the lifetime cap: the body of `len`
/// keys judged, and clamped to the client's `extend_max_ms`.
fn extend_ms(cfg: &crate::config::Config, client: &str, len: usize, asked: Option<u64>) -> Result<u64, BrokerError> {
    match (len, asked) {
        (1, Some(ms)) if ms > 0 => match cfg.client(client).extend_max_ms() {
            Some(max) => Ok(ms.min(max)),
            // A trusted client with no extend limit: not clamped, and refused only past
            // the broker's ceiling; the runner's `too_long` judges the session's end.
            None if ms > rules::TIME_CEILING_MS => Err(rules::past_ceiling("ms", ms, rules::TIME_CEILING_MS)),
            None => Ok(ms),
        },
        _ => Err(BrokerError::bad("body must be {\"ms\": <positive integer>}")),
    }
}
