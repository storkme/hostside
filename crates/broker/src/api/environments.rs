//! `/v1/environments` (SPEC.md, *Environments*, HS-88): a client's named, sealed disks, the
//! defaults a create from one takes, and the record of the sandbox each was made from.
//!
//! Every call that changes a client's environments (`PUT`, `DELETE`, the operator's delete,
//! the sweep's removals) holds the client's environments lock whole (`App::env_lock`) to its
//! end; a create from one holds it shared until its runner answers. The lock is always taken
//! before any sandbox's turn.

use super::{audit, read_json, Ctx, Meta};
use crate::audit::kind;
use crate::db::{Env, NewEnv};
use crate::error::{cap, scope, BrokerError};
use crate::rules;
use crate::runner::RunnerError;
use crate::sweep::Unsettled;
use crate::{now, now_ms, App};
use tracing::warn;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::params;
use serde_json::{json, Map, Value};
use tracing::{error, info};

fn bad_name() -> BrokerError {
    BrokerError::bad("an environment's name must match ^[a-z0-9][a-z0-9-]{0,39}$")
}

/// The environment object (SPEC.md, *The environment object*).
pub(crate) fn object(app: &App, e: &Env) -> Value {
    let lookup = |name: &str| app.db().env(&e.client, name).ok().flatten();
    let image = |runner: &str| app.runner_image(runner);
    let stale = rules::stale(e, &lookup, &image);
    let mut o = json!({
        "name": e.name,
        "build": e.build,
        "built_ms": e.built_ms,
        "made_from": e.made_from,
        "base": e.base,
        "arch": app.runner_arch(&e.runner),
        "recipe": e.recipe,
        "disk_mib": e.disk_mb,
        "disk_used_bytes": e.disk_used_bytes,
        "stale": stale,
        "sandbox": Value::Object(e.defaults_map()),
    });
    if let Some(from) = &e.from_name {
        o["from"] = json!({"name": from, "build": e.from_build});
    }
    o
}

/// A runner's failure of a call on an environment's disk (the seal, a delete owed): always
/// `broker_upstream`, with the runner's status and code when it answered a refusal. Neither call
/// builds a body over the runner's limit or carries a part, so neither other outcome is made.
pub(crate) fn upstream(e: RunnerError, what: &str) -> BrokerError {
    match e {
        RunnerError::Refused { status, code, .. } => BrokerError::runner_failed(status, &code, what),
        RunnerError::Unreachable(_) => BrokerError::upstream(format!("the runner gave no answer the broker can use to {what}")),
        RunnerError::TooBig(_) | RunnerError::BeforeOwn | RunnerError::CannotShare | RunnerError::CannotKeepCache | RunnerError::CannotKillFirst { .. } => BrokerError::internal(),
    }
}

/// `GET /v1/environments`: the caller's, by name. No lock, no runner call.
pub(super) fn list(ctx: &Ctx) -> Result<Response, BrokerError> {
    let envs = ctx.app.db().envs(&ctx.client)?;
    let all: Vec<Value> = envs.iter().map(|e| object(&ctx.app, e)).collect();
    Ok(Json(json!({"environments": all})).into_response())
}

/// `GET /v1/environments/{name}`.
pub(super) fn get(ctx: &Ctx, name: &str) -> Result<Response, BrokerError> {
    if !rules::valid_env_name(name) {
        return Err(bad_name());
    }
    let env = ctx.app.db().env(&ctx.client, name)?.ok_or_else(|| BrokerError::not_found("environment"))?;
    Ok(Json(object(&ctx.app, &env)).into_response())
}

/// `DELETE /v1/environments/{name}`: 204. A name off its rule is refused before the lock; the
/// row is read under it.
pub(super) async fn delete(ctx: &Ctx, meta: &mut Meta, name: &str) -> Result<Response, BrokerError> {
    if !rules::valid_env_name(name) {
        return Err(bad_name());
    }
    let (gone, took) = ctx.app.delete_environment(&ctx.client, name).await?;
    meta.timings.add("runner", took);
    info!(client = %ctx.client, environment = %name, build = gone.build, "environment deleted");
    audit(ctx, meta, kind::ENVIRONMENT_DELETE, None, json!({"environment": gone.name, "build": gone.build}));
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Whether an environment's defaults ask for the grant `name`: in `grants`, or by a `grant_set`
/// that has it. `wants` does not: each create judges its names alone.
fn names_grant(a: &crate::config::ClientCfg, defaults: &Map<String, Value>, name: &str) -> bool {
    let listed = defaults.get("grants").and_then(Value::as_array).is_some_and(|l| l.iter().any(|g| g.as_str() == Some(name)));
    let set = defaults.get("grant_set").and_then(Value::as_str).and_then(|s| a.grant_sets.get(s));
    listed || set.is_some_and(|l| l.iter().any(|g| g == name))
}

/// `PUT /v1/environments/{name}` (SPEC.md, *Making one*): the checks in their order, then
/// the owed disks, the seal, one transaction, and the replaced disk's delete, all under the
/// client's environments lock whole.
pub(super) async fn put(ctx: &Ctx, meta: &mut Meta, name: &str, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let client = &*ctx.client;
    // Check 1, the request alone, before any lock.
    if !rules::valid_env_name(name) {
        return Err(bad_name());
    }
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    // A refusal's audit row names the sandbox only when it is the caller's (any state).
    if let Some(s) = m.get("source").and_then(|s| s.get("sandbox")).and_then(Value::as_str).filter(|s| rules::valid_id(s)) {
        if app.db().one("agent = ?1 AND name = ?2", params![client, s])?.is_some() {
            meta.sandbox = Some(s.to_string());
        }
    }
    // Check 1 by the version in force as the request arrives.
    let req = rules::parse_env_put(app.cfg().client(client), &m)?;

    // Check 2, under the env lock whole, then the sandbox's turn, its row read again.
    let lock = app.env_lock(client);
    let _whole = lock.write_owned().await;
    let kept = |r: &crate::db::Row| matches!(r.status.as_str(), "starting" | "running" | "stopped") && r.persistent && r.vm_id.is_some();
    let not_owner = || BrokerError::not_owner("source.sandbox is not one of this client's kept sandboxes");
    let found = app.db().one("agent = ?1 AND name = ?2", params![client, req.sandbox])?.filter(kept).ok_or_else(not_owner)?;
    let turn = app.lock(found.id).await;
    // Every check from here, and the grants it ends, by the version in force under the turn.
    let cfg = app.cfg();
    let mut row = app.row(found.id)?;
    if !kept(&row) {
        return Err(not_owner());
    }
    if row.held {
        return Err(BrokerError::held());
    }
    if row.protected {
        return Err(BrokerError::protected(&row.name));
    }
    row = super::source_with_its_end(app, row).await?;
    if row.status != "stopped" {
        return Err(BrokerError::refused(format!("{} is {}: stop it first; an environment is made from a stopped sandbox", row.name, row.status)));
    }
    if row.revoked {
        return Err(BrokerError::refused(format!("{}'s grants were revoked by the operator; it cannot be made an environment", row.name)));
    }
    if row.environment.as_deref() == Some(name) {
        return Err(BrokerError::bad(format!(
            "{} was made from the environment {name}; an environment is not made from a sandbox of its own",
            row.name
        )));
    }

    // A grant whose time has passed goes first, as before a resume: the timer may not have been
    // here yet. One whose time is still to come would lose its limit in an environment, which
    // keeps none (HS-319): defaults that name it are refused, and with none that do it is left
    // out of what later creates are judged by, as if the sandbox had never had it.
    if super::expire_grants(app, &cfg, &row).await? {
        row = app.row(row.id)?;
    }
    let limited = row.grant_until()?;
    if let Some((grant, end)) = limited.iter().find(|(name, _)| names_grant(cfg.client(client), &req.defaults, name)) {
        return Err(BrokerError::refused(format!(
            "{}'s grant {grant} has a time limit ({}), and an environment would keep the grant without it: leave {grant} out of the environment's grants, or send the PUT again once the limit has passed",
            row.name,
            crate::rfc3339_ms(*end)
        )));
    }
    let menu: Vec<String> = row.menu_grants().into_iter().filter(|g| !limited.contains_key(g)).collect();
    let mut scopes = row.grant_scopes()?;
    scopes.retain(|name, _| !limited.contains_key(name));

    // Check 3, the defaults.
    let (defaults, widened) = rules::plan_defaults_judged(&cfg, client, &req.defaults, &row.profile, row.allow.as_deref(), &menu, &scopes)?;

    // Check 4, the quota: a new name only.
    let replacing = app.db().env(client, name)?;
    if replacing.is_none() {
        let (held, max) = (app.db().env_count(client)?, cfg.client(client).environments_max());
        // `None`: a trusted client with no count (SPEC.md, *Trusted clients*).
        if let Some(max) = max.filter(|&max| held >= max) {
            return Err(BrokerError::quota_cap(
                format!("{client} holds {held} environments, its environments_max ({max}); replace or delete one"),
                cap::ENVIRONMENTS,
                Some(scope::CLIENT),
            ));
        }
    }

    // Step 2, the disks the client's earlier calls owe their runners: deleted first.
    let owed = app.db().owed(Some(client), None)?;
    for o in owed {
        if !app.runners_map().contains_key(&o.runner) {
            // Passed over: the sweep leaves it too, and logs it.
            continue;
        }
        match meta.timings.timed("runner", app.delete_env_disk(&o.runner, &o.vm_id, o.logs_until)).await {
            Ok(()) => {
                app.db().drop_owed(&o.vm_id)?;
                app.capacity_freed(&o.runner);
            }
            Err(e) => return Err(upstream(e, "the delete of a disk an earlier environment call left")),
        }
    }

    // HS-251: a boot the broker asked for and never heard back about is settled before the
    // seal, with the row's lock held (the settle's stop waits for a guest that still runs): a
    // seal and the commit below would take this stopped sandbox out of the sweep's reach for
    // ever — no live row, the disk the environment's — its session unrecorded with it. Not
    // settled: the seal's own refusal, and nothing done. The runner not answerable: as the
    // seal's other errors.
    let seal_conflict = || {
        BrokerError::refused(format!(
            "the runner has {}'s guest running or about to run; stop it and send the PUT again",
            row.name
        ))
    };
    let runner = app.runner_of(&row)?;
    match crate::sweep::settle_boot_asked(app, &row).await {
        Ok(_) => {}
        Err(Unsettled::Busy) => return Err(seal_conflict()),
        Err(Unsettled::Db) => return Err(BrokerError::internal()),
        Err(Unsettled::Runner(e)) => return Err(upstream(e, "the seal")),
    }

    // Step 3, the seal: its own three ways.
    let vm_id = row.vm_id.clone().ok_or_else(BrokerError::internal)?;
    let sealed = match meta.timings.timed("runner", runner.seal(&vm_id)).await {
        Ok(g) => g,
        // A slot kept for a process that survived its kill holds the guest on the host:
        // nothing can be saved from it until the operator's restart lifts the hold.
        Err(RunnerError::Refused { status, code, .. }) if code == "slot_kept" => {
            warn!(runner_status = status, client = %row.client, sandbox = %row.name, "the runner refused the seal: a process of a last session survived its kill and holds the slot");
            return Err(crate::runner::slot_kept_seal(&row.name));
        }
        Err(RunnerError::Refused { code, .. }) if code == "conflict" => {
            return Err(seal_conflict());
        }
        Err(e) => return Err(upstream(e, "the seal")),
    };

    // The defaults' own names, for the audit row (host names, not secrets).
    let default_names = defaults.get(crate::profiles::ALLOW).cloned();

    // Step 4, one transaction.
    let new = NewEnv {
        client: client.to_string(),
        name: name.to_string(),
        runner: row.runner.clone().ok_or_else(BrokerError::internal)?,
        vm_id,
        built_ms: now_ms(),
        made_from: row.name.clone(),
        from_name: row.environment.clone(),
        from_build: row.environment_build,
        base: sealed.image.clone(),
        recipe: req.recipe.clone(),
        disk_mb: sealed.disk_size_bytes >> 20,
        disk_used_bytes: Some(sealed.disk_used_bytes),
        defaults: Value::Object(defaults).to_string(),
        profile: row.profile.clone(),
        allow: row.allow.clone(),
        // The host's alone: a client's granted name is the client's in that sandbox, and never a
        // menu grant of the environment's (proposal 0016, `R-90`), against which a create from
        // it is judged.
        grants: row.grants.as_ref().map(|_| serde_json::to_string(&menu).expect("a list of strings")),
        grant_scopes: (!scopes.is_empty()).then(|| Value::Object(scopes).to_string()),
        tainted: row.tainted,
    };
    let logs_at = now().saturating_add(i64::try_from(cfg.logs.retention_secs).unwrap_or(i64::MAX));
    let (made, old) = app.db().put_env(&new, row.id, logs_at, now_ms()).map_err(|e| {
        error!(error = %e, client, environment = %name, "an environment's commit failed after its seal; the guest is sealed");
        BrokerError::internal()
    })?;
    drop(turn);
    let answer = object(app, &made);

    // Step 5, the replaced disk: deleted, or left owed.
    if let Some(old) = &old {
        meta.timings.timed("runner", app.settle_owed(&old.runner, &old.vm_id, old.logs_until)).await;
    }
    info!(client, environment = %name, build = made.build, sandbox = %row.name, replaced = ?old.as_ref().map(|o| o.build), "environment made");
    meta.sandbox = Some(row.name.clone());
    let mut details = Map::new();
    details.insert("environment".into(), json!(name));
    details.insert("build".into(), json!(made.build));
    if let Some(old) = &old {
        details.insert("replaced".into(), json!(old.build));
    }
    if let Some(from) = &made.from_name {
        details.insert("from".into(), json!({"name": from, "build": made.from_build}));
    }
    if let Some(names) = default_names {
        details.insert(crate::profiles::ALLOW.into(), names);
    }
    if made.recipe.is_some() {
        details.insert("recipe".into(), json!(true));
    }
    if widened {
        // A trusted client with no `widen`: defaults tighten-only would have refused.
        details.insert("widened".into(), json!(true));
    }
    audit(ctx, meta, kind::ENVIRONMENT_PUT, None, Value::Object(details));
    let status = if old.is_some() { StatusCode::OK } else { StatusCode::CREATED };
    Ok((status, Json(answer)).into_response())
}
