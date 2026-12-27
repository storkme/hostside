//! What a running session may reach, changed: its network's profiles and hosts, and its grants.

use super::{audit, change_grants, conflict, grant_end_times, locked, read_json, reply, session, session_takes_grants, Ctx, GrantChange, Meta};
use crate::audit::kind;
use crate::config::Profile;
use crate::db::Row;
use crate::error::BrokerError;
use crate::runner::{self, RunnerError};
use crate::{narrow, now_ms, profiles, rules, sandbox_limits};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value};
use tracing::{error, warn};

/// `PUT …/profile`: the network of a running session.
pub(super) async fn profile(ctx: &Ctx, meta: &mut Meta, row: Row, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let a = app.client(&ctx.client);
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    // Checks 1 and 2 on the body, before the turn (SPEC.md, *Profiles that compose*):
    // one of the two keys and nothing else.
    // `allow` beside them (SPEC.md, *A client's own hosts*): a change states the whole
    // network, profiles and names together.
    let named = profiles::parse(&m, "")?;
    let new_names = profiles::parse_allow(a, &m, "")?;
    let named = match named {
        None if !new_names.is_empty() => vec!["deny-all".to_string()],
        Some(named) => named,
        None => Vec::new(),
    };
    if named.is_empty() || m.keys().any(|k| !matches!(k.as_str(), "profile" | "profiles" | profiles::ALLOW)) {
        // A client that may not name its own hosts is told what it always was.
        return Err(BrokerError::bad(match a.may_name_own() {
            true => "body must be {\"profile\": \"<name>\"} or {\"profiles\": [\"<name>\", ...]}, or {\"allow\": [\"<host>\", ...]}, or a profile key and allow",
            false => "body must be {\"profile\": \"<name>\"} or {\"profiles\": [\"<name>\", ...]}",
        }));
    }
    // Checked against the list as it stands once this call's turn comes.
    let (_held, row) = locked(ctx, &row).await?;
    session(&row)?;
    let (list, new) = profiles::judge(a, &named, &new_names)?;
    // An upload under way on this sandbox (SEC-NET-07): the upload read the row's
    // profile under this lock and is writing to the guest outside it, so the network
    // cannot be made `allow-all` under it until that ends.
    if new == Profile::AllowAll && app.upload_in_flight(row.id) {
        return Err(BrokerError::new(
            StatusCode::CONFLICT,
            "broker_conflict",
            "files are being written to this sandbox; its network cannot be allow-all until that ends",
        ));
    }
    let cur = profiles::now(&app.cfg, &ctx.client, &row.profile, row.allow.as_deref());
    let widened = profiles::judge_switch(a, &cur, &list, &new_names, &new, row.revoked)?;
    let (names, any_name) = new.runner_names();
    let res = meta
        .timings
        .timed("runner", app.runner_of(&row)?.names(row.vm_id.as_deref().unwrap_or(""), &names, any_name))
        .await;
    if let Err(e) = res {
        // The runner's `conflict` to a swap of names is a guest that is not running:
        // its session ended and the sweep has not recorded it (HS-97).
        if conflict(&e) {
            return Err(BrokerError::not_running(&row));
        }
        // The runner refuses a swap it will not make (4xx) before it touches the
        // proxy. Its own failure, or an answer that never came whole, may be a swap
        // the proxy took all the same (its `ok` came late): the row would then say
        // less than the proxy allows, and nothing compares the two afterwards. Fail
        // closed, as a grants change does: the guest is stopped, so no list the row
        // does not record stays in force.
        let applied_maybe = match &e {
            RunnerError::Refused { status, .. } => *status >= 500,
            RunnerError::Unreachable(_) => true,
            // A names swap builds no body over the runner's limit, carries no part, boots nothing.
            RunnerError::TooBig(_) | RunnerError::BeforeOwn | RunnerError::CannotShare | RunnerError::CannotKeepCache => false,
        };
        if applied_maybe {
            warn!(client = %row.client, sandbox = %row.name, "a profile change failed at the runner; stopping the guest to fail closed");
            if app.stop_fail_closed(&row, "sweep").await {
                // Stopped, and the client told.
            } else if let Some(state) = app.runner_of(&row)?.get(row.vm_id.as_deref().unwrap_or("")).await.ok().map(|g| g.state).filter(|s| s != "running") {
                // The runner ends a guest whose proxy did not confirm a swap itself (its
                // proxy killed, the guest with it): the stop found it ended or ending,
                // and its end comes to the row as any end of its own does.
                warn!(client = %row.client, sandbox = %row.name, state = runner::closed_state(&state), "a profile change failed at the runner, which ended the guest itself");
            } else {
                // Neither the swap nor the stop is known to have been made: the guest
                // may run on with the list that was asked for while its row names
                // the one before. Nothing in the row can say so; the operator is told.
                error!(client = %row.client, sandbox = %row.name, row_profile = %profiles::network_text(&cur.list, &cur.names), asked_profile = %profiles::network_text(&list, &new_names),
                       "a profile change failed at the runner and the guest could not be stopped: its proxy may allow what the asked profile does while its row says the other; stop or revoke it by hand");
            }
        }
        return Err(app.runner_err(&row, e, "a profile change"));
    }
    // The clock runs from when the network last left deny-all. The limit it is
    // held against is the sweep's to read from the new list (the smallest of its
    // profiles', `open_secs` else the sweep's), and the warning stays as it was
    // while the network is open: the sweep gives it again when the limit it was
    // given under is not the one in force. Deny-all clears it.
    let since = (new != Profile::DenyAll).then(|| row.net_since.unwrap_or_else(crate::now));
    let written = app.db().network_changed(row.id, &profiles::encode(&list), profiles::encode_names(&new_names).as_deref(), since);
    // The proxy has the new list and the row the one before, whose clock may not run, so
    // the sweep would never close it: fail closed, as a grants change's write does.
    if let Err(e) = written {
        if !app.stop_fail_closed(&row, "sweep").await {
            error!(client = %row.client, sandbox = %row.name, row_profile = %profiles::network_text(&cur.list, &cur.names), asked_profile = %profiles::network_text(&list, &new_names),
                   "a profile change's row was not written and the guest could not be stopped: its proxy allows what the asked profile does while its row says the other; stop or revoke it by hand");
        }
        return Err(e.into());
    }
    if row.tainted && !cur.off_deny_all() && since.is_some() {
        app.tainted_open(&ctx.client, &row.name, &list, &new_names, "moved off deny-all");
    }
    let mut details = profiles::change_keys(&cur.list, &cur.names, &list, &new_names);
    if widened {
        details.insert("widened".into(), json!(true));
    }
    audit(ctx, meta, kind::PROFILE, None, Value::Object(details));
    reply(app, row.id).await
}

/// `PUT …/grants`, of a running session.
pub(super) async fn grants(ctx: &Ctx, meta: &mut Meta, row: Row, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let a = app.client(&ctx.client);
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    if m.is_empty() || m.keys().any(|k| !matches!(k.as_str(), "grants" | "grant_set" | "narrow" | "limits" | "for_ms" | "until")) {
        return Err(BrokerError::bad(
            "body must be {\"grants\": [...]} or {\"grant_set\": \"<name>\"}, and may carry \"narrow\", \"limits\", \"for_ms\" and \"until\"",
        ));
    }
    grant_end_times(&m, now_ms())?;
    // In this sandbox a name its session's own part has is the client's capability
    // (proposal 0016, `R-88`): taken as the client's, never the menu's. Judged on the row
    // as it is now, and again once its turn is held, on the row as it then stands.
    if rules::parse_grant_selection(a, &m, &row.own_names())?.is_none() {
        return Err(BrokerError::bad(
            "body must be {\"grants\": [...]} or {\"grant_set\": \"<name>\"}",
        ));
    }
    let (_held, row) = locked(ctx, &row).await?;
    session(&row)?;
    let at = now_ms();
    let until = grant_end_times(&m, at)?;
    let own = row.own_names();
    let Some((req, req_set)) = rules::parse_grant_selection(a, &m, &own)? else {
        return Err(BrokerError::bad(
            "body must be {\"grants\": [...]} or {\"grant_set\": \"<name>\"}",
        ));
    };
    // The menu's are judged as ever; the client's it names are granted, the rest of the
    // part held (proposal 0016, `R-91`).
    let req_own = rules::own_granted(&m, &own);
    rules::own_regrant_after_revoke(row.revoked, &req_own, &row.own_granted())?;
    let cur = row.menu_grants();
    let cur_scopes = row.grant_scopes()?;
    let scopes = narrow::effective(a, &cur, &req, narrow::parse(&m, &own)?, &cur_scopes)?;
    let cur_limits = row.grant_limits()?;
    let limits = sandbox_limits::effective(a, &cur, &req, sandbox_limits::parse(&m, &own)?, &cur_limits)?;
    let widens = narrow::widens(a, &cur, &cur_scopes, &req, &scopes);
    let (next, widened) = rules::judge_grant_switch(a, &cur, &req, req_set.as_deref(), row.revoked, widens)?;
    session_takes_grants(&row, &next, &req_own)?;
    let change = GrantChange { next, own_granted: req_own, scopes, limits, until, widened, timed_out: false };
    change_grants(app, &row, change, Some(&mut meta.timings)).await?;
    meta.audited = true;
    reply(app, row.id).await
}
