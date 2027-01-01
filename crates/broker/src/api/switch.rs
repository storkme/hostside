//! What a running session may reach, changed: its network's profiles and hosts, and its grants.

use super::{audit, change_grants, grant_end_times, locked, read_json, reply, session, session_takes_grants, Ctx, GrantChange, Meta};
use crate::audit::kind;
use crate::config::Profile;
use crate::db::Row;
use crate::error::BrokerError;
use crate::{narrow, now_ms, profiles, rules, sandbox_limits};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value};

/// `PUT …/profile`: the network of a running session.
pub(super) async fn profile(ctx: &Ctx, meta: &mut Meta, row: Row, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    // The body's shape, by the version in force as it arrives; what it is judged against is
    // read again under the turn.
    let early = app.cfg();
    let a = early.client(&ctx.client);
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
    // Under the turn (`App::cfg`): the network written is of the version in force here, and
    // the body is read by it again, whole.
    let cfg = app.cfg();
    let a = cfg.client(&ctx.client);
    let new_names = profiles::parse_allow(a, &m, "")?;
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
    // Judged against the whole network, every grant's (proposal 0019): it is all replaced.
    let cur = crate::net_grants::now(&cfg, &row);
    let widened = profiles::judge_switch(a, &cur, &list, &new_names, &new, row.revoked)?;
    // The clock runs from when the network last left deny-all. The limit it is
    // held against is the sweep's to read from the new list (the smallest of its
    // profiles', `open_secs` else the sweep's), and the warning stays as it was
    // while the network is open: the sweep gives it again when the limit it was
    // given under is not the one in force. Deny-all clears it. Every named grant goes.
    let since = (new != Profile::DenyAll).then(|| row.net_since.unwrap_or_else(crate::now));
    let (profile_text, names_text) = (profiles::encode(&list), profiles::encode_names(&new_names));
    super::swap_network(app, &cfg, &row, &new, super::Change::Asked, "a profile change", Some(&mut meta.timings), |db| {
        db.network_changed(row.id, &profile_text, names_text.as_deref(), since)
    })
    .await?;
    if row.tainted && !cur.off_deny_all() && since.is_some() {
        app.tainted_open(&ctx.client, &row.name, &list, &new_names, "moved off deny-all");
    }
    let mut details = profiles::change_keys(&cur.list, &cur.names, &list, &new_names);
    if widened {
        details.insert("widened".into(), json!(true));
    }
    audit(ctx, meta, kind::PROFILE, None, Value::Object(details));
    reply(app, &cfg, row.id).await
}

/// `PUT …/grants`, of a running session.
pub(super) async fn grants(ctx: &Ctx, meta: &mut Meta, row: Row, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    // As a profile's: the body's shape first, its judging under the turn.
    let early = app.cfg();
    let a = early.client(&ctx.client);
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
    let cfg = app.cfg();
    let a = cfg.client(&ctx.client);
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
    change_grants(app, &cfg, &row, change, Some(&mut meta.timings)).await?;
    meta.audited = true;
    reply(app, &cfg, row.id).await
}
