//! A renewal of a sandbox's own keys (proposal 0016, `R-112`).

use super::{audit, locked, own_row, read_json, session, Ctx, Meta};
use crate::audit::kind;
use crate::error::BrokerError;
use crate::runner::{self, RunnerError};
use crate::rules;
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Map, Value};
use tracing::error;

/// `PUT …/own/keys`: a running sandbox's own part with fresh keys. The body is judged before the
/// sandbox is looked up.
pub(super) async fn own_keys(ctx: &Ctx, meta: &mut Meta, name: &str, body: Body) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let (body, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    // Who may, first, in the create's exact sentence, before the body's shape is judged (`H-62`).
    let mut permission = Map::new();
    permission.insert("own".into(), json!({}));
    // Who may and the part's shape, by one version.
    let cfg = app.cfg();
    rules::take_own(cfg.client(&ctx.client), &mut permission)?;
    // The body is the sandbox's own part as its client sends it now (proposal 0016,
    // `R-112`): every table, the keys fresh. A body that leaves one out (HS-197's `keys`
    // alone among them) is refused, naming what it lacks.
    let missing: Vec<&str> = ["upstreams", "capabilities", "keys"].into_iter().filter(|k| !body.contains_key(*k)).collect();
    if !missing.is_empty() {
        return Err(BrokerError::bad(format!(
            "a renewal's body is the sandbox's own part with fresh keys: upstreams, capabilities and keys; it has no {}",
            missing.join(" and no ")
        )));
    }
    if !body.get("keys").and_then(Value::as_object).is_some_and(|m| m.values().all(Value::is_string)) {
        return Err(BrokerError::bad("a renewal's keys must be an object of strings"));
    }
    // The create's rules for a part.
    let mut given = Map::new();
    given.insert("own".into(), Value::Object(body));
    let part = rules::take_own(cfg.client(&ctx.client), &mut given)?.expect("own given");
    let row = own_row(ctx, meta, name)?;
    let (_held, row) = locked(ctx, &row).await?;
    // A revoked sandbox takes no fresh keys of its client's: a revoke takes them back, and
    // where its call failed, the guest is to stop.
    if row.revoked {
        return Err(BrokerError::refused("this sandbox was revoked by an operator: its client's keys are not renewed"));
    }
    let not_running = || BrokerError::new(StatusCode::CONFLICT, "broker_not_running", format!("{} is not running; a resume carries own capabilities", row.name));
    session(&row).map_err(|_| not_running())?;
    if row.runner.is_none() {
        return Err(not_running());
    }
    let runner = app.runner_of(&row)?;
    let result = meta.timings.timed("runner", runner.own_keys(row.vm_id.as_deref().unwrap_or(""), &part)).await;
    if let Err(e) = result {
        if matches!(e, RunnerError::TooBig(_)) {
            return Err(BrokerError::bad("this request is too big for the host's runner once its keys are written out"));
        }
        if let RunnerError::Refused { status, code, .. } = &e {
            if *status >= 500 {
                return Err(BrokerError::runner_failed(*status, code, "a key renewal"));
            }
        }
        if matches!(&e, RunnerError::Refused { code, .. } if code == "no_own") {
            return Err(BrokerError::refused("this sandbox has no own capabilities to renew"));
        }
        if matches!(&e, RunnerError::Refused { code, .. } if code == "conflict") {
            return Err(not_running());
        }
        if matches!(&e, RunnerError::Refused { code, .. } if code == "not_found") {
            return Err(app.runner_err(&row, e, "a key renewal"));
        }
        if matches!(e, RunnerError::BeforeOwn) {
            // The runner's words are not logged here: a runner from before key renewals
            // answered with its router's 404, and a taken one could say anything.
            error!(client = %ctx.client, sandbox = %row.name, runner = %runner.name, "this host's runner is from before key renewals and has no such call");
            return Err(BrokerError::runner_old_renewal());
        }
        if let Some(refused) = runner::own_refusal(&e, &ctx.client, &row.name, &runner.name, "a key renewal") {
            return Err(refused);
        }
        return Err(match e {
            RunnerError::Refused { status, code, .. } => BrokerError::runner_failed(status, &code, "a key renewal"),
            _ => BrokerError::upstream("the runner did not answer a key renewal"),
        });
    }
    let names = part.key_names();
    audit(ctx, meta, kind::OWN_KEYS, None, json!({"upstreams": names}));
    Ok(StatusCode::NO_CONTENT.into_response())
}
