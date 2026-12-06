//! The operator's control socket (`[control]`, SPEC.md, *Control socket*):
//! the fleet's list, a live network revoke, and an emergency stop, for the
//! operator and the warden. It is a listener of its own, mounted beside the
//! agents' `/v1` and never on an agent's socket (H-10): an agent's or a
//! guest's uid cannot connect (SO_PEERCRED), and nothing here is reachable
//! from `/v1` — a request for `/control/v1/*` on an agent's socket stays
//! with `api::handle` and is refused as an unknown path. Part A only: no
//! `ask` switch rule, no pending grants, no event stream (Part B).
//!
//! This module holds the router the control listener serves, and the
//! `sandbox-broker control` client (`ls`, `revoke`, `stop`), which speaks
//! HTTP/1.1 over that one socket, one call one connection, as the runner
//! client does.

use crate::audit::kind;
use crate::config::Config;
use crate::end;
use crate::error::BrokerError;
use crate::rules;
use crate::{rfc3339, App, Row};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rusqlite::params;
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::{error, info, warn};

/// The control socket's router. Mounted on the control listener alone; an
/// agent's socket keeps `api::handle` and answers `/control/v1/*` with its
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
    let res = match (method, segs.as_slice()) {
        (Method::GET, ["control", "v1", "sandboxes"]) => list(&app).await,
        (Method::POST, ["control", "v1", "sandboxes", name, "revoke"]) => {
            let (app, name) = (app.clone(), name.to_string());
            to_its_end(async move { revoke(&app, &name, body).await }).await
        }
        (Method::POST, ["control", "v1", "sandboxes", name, "stop"]) => {
            let (app, name) = (app.clone(), name.to_string());
            to_its_end(async move { stop(&app, &name, body).await }).await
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

/// The fleet, over all agents, newest first: the table, nothing of the
/// runner's or the guest's side.
async fn list(app: &Arc<App>) -> Result<Response, BrokerError> {
    let rows = app.db().list_active_all()?;
    let all: Vec<Value> = rows.iter().map(controlled).collect();
    Ok(Json(json!({"sandboxes": all})).into_response())
}

/// A sandbox as the control socket shows one.
fn controlled(r: &Row) -> Value {
    json!({
        "name": r.name,
        "agent": r.agent,
        "status": r.status,
        "profile": r.profile,
        "grants": r.grant_names(),
        "persistent": r.persistent,
        "tainted": r.tainted,
        "revoked": r.revoked,
        "runner": r.runner,
        "mem_mb": r.mem_mb,
        "disk_mb": r.disk_mb,
        "created": rfc3339(r.created),
        "last_used": rfc3339(r.last_used),
        "net_since": r.net_since.map(rfc3339),
    })
}

/// A live revoke: the running guest's `sb-proxy` slammed to deny-all (which
/// kills its open tunnels), or, if the runner refuses the swap, the guest
/// stopped instead; a stopped one has its stored profile forced closed, so
/// the next resume starts shut.
async fn revoke(app: &Arc<App>, name: &str, body: Body) -> Result<Response, BrokerError> {
    no_fields(body).await?;
    let row = row_by_name(app, name)?;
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
        "running" => revoke_running(app, &row).await,
        // stopped, gone, failed: no guest to swap; the stored profile closes.
        _ => revoke_stopped(app, &row).await,
    }
}

/// The running half of a revoke.
async fn revoke_running(app: &Arc<App>, row: &Row) -> Result<Response, BrokerError> {
    let prev = row.profile.clone();
    let prev_grants = row.grant_names();
    let vm_id = row.vm_id.as_deref().unwrap_or("");
    let runner = row.runner.as_deref().and_then(|r| app.runners_map().get(r));
    // The proxy's list is the policy: swapped to deny-all, no readback — as
    // the sweep's cut is. Even off a profile that says deny-all already the
    // swap goes out: applying it is what kills the open tunnels.
    let cut_net = match runner {
        Some(r) => r.names(vm_id, &[], false).await.is_ok(),
        None => false,
    };
    let need_cut_caps = row.cap_enabled || !prev_grants.is_empty();
    let cut_caps = if need_cut_caps {
        match runner {
            Some(r) => match r.grants(vm_id, &json!({})).await {
                Ok(_) => true,
                Err(crate::runner::RunnerError::Refused { status: 409, message, .. })
                    if message.contains("not enabled") =>
                {
                    true
                }
                Err(_) => false,
            },
            None => false,
        }
    } else {
        true
    };
    if cut_net && cut_caps {
        set_revoked(app, row)?;
        let changed = prev != "deny-all" || !prev_grants.is_empty() || !row.revoked;
        if changed {
            app.audit(
                &row.agent,
                Some(&row.name),
                kind::PROFILE,
                None,
                json!({"from": prev, "to": "deny-all", "by": "control"}),
            );
        }
        if !prev_grants.is_empty() {
            app.audit(
                &row.agent,
                Some(&row.name),
                kind::GRANTS,
                None,
                json!({"from": prev_grants, "to": [], "by": "control"}),
            );
        }
        if prev != "deny-all" {
            let body = json!({"type": "done", "action": "cut_network", "sandbox": row.name,
                              "profile": "deny-all", "by": "control"});
            app.notice(&row.agent, body);
        } else if !prev_grants.is_empty() {
            let body = json!({"type": "done", "action": "cut_grants", "sandbox": row.name,
                              "profile": "deny-all", "by": "control"});
            app.notice(&row.agent, body);
        }
        app.metrics.inc("sandbox_broker_control_actions_total", &[("action", "revoke")]);
        info!(agent = %row.agent, sandbox = %row.name, "revoked (network to deny-all)");
        Ok(Json(json!({
            "sandbox": row.name, "agent": row.agent, "status": "running",
            "profile": "deny-all", "grants": [], "changed": changed, "stopped": false,
        }))
        .into_response())
    } else {
        // Fail closed, as the sweep's cut is: no swap, no network/caps — persist the
        // revoked state unconditionally (F-12) and bring the guest down.
        warn!(sandbox = %row.name, "could not cut network/grants on revoke; stopping the guest instead");
        set_revoked(app, row)?;
        if !app.stop_row(row, end::CUT_NETWORK).await {
            return Err(BrokerError::upstream(format!(
                "the runner would not take the swap, and {} could not be stopped",
                row.name
            )));
        }
        let body = json!({"type": "stopped", "reason": "control", "sandbox": row.name,
                          "persistent": row.persistent});
        app.notice(&row.agent, body);
        app.after_stop(row).await;
        app.audit(
            &row.agent,
            Some(&row.name),
            kind::STOP,
            None,
            json!({"by": "control", "reason": "revoke_fallback"}),
        );
        app.metrics.inc("sandbox_broker_control_actions_total", &[("action", "revoke_stop")]);
        Ok(Json(json!({
            "sandbox": row.name, "agent": row.agent, "status": "stopped",
            "profile": "deny-all", "grants": [], "changed": true, "stopped": true,
        }))
        .into_response())
    }
}

/// The stopped half of a revoke: the stored profile is forced to deny-all
/// (`net_since` cleared with it) and stored grants are cleared to `[]`, so the
/// next resume boots shut. One already closed is a no-op, whatever the state was.
async fn revoke_stopped(app: &Arc<App>, row: &Row) -> Result<Response, BrokerError> {
    let prev = row.profile.clone();
    let prev_grants = row.grant_names();
    let changed = prev != "deny-all" || !prev_grants.is_empty() || !row.revoked;
    if changed {
        set_revoked(app, row)?;
        if prev != "deny-all" {
            app.audit(
                &row.agent,
                Some(&row.name),
                kind::PROFILE,
                None,
                json!({"from": prev, "to": "deny-all", "by": "control"}),
            );
        }
        if !prev_grants.is_empty() {
            app.audit(
                &row.agent,
                Some(&row.name),
                kind::GRANTS,
                None,
                json!({"from": prev_grants, "to": [], "by": "control"}),
            );
        }
        app.metrics.inc("sandbox_broker_control_actions_total", &[("action", "revoke")]);
    }
    Ok(Json(json!({
        "sandbox": row.name, "agent": row.agent, "status": row.status,
        "profile": "deny-all", "grants": [], "changed": changed, "stopped": false,
    }))
    .into_response())
}

/// An emergency stop: any running sandbox, from outside the agent. A
/// non-persistent one is deleted by `after_stop`, as any stop's is.
async fn stop(app: &Arc<App>, name: &str, body: Body) -> Result<Response, BrokerError> {
    no_fields(body).await?;
    let row = row_by_name(app, name)?;
    let _held = app.lock(row.id).await;
    let row = app.row(row.id)?;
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
        // stopped, gone, failed: nothing to end.
        _ => {
            return Ok(Json(json!({
                "sandbox": row.name, "agent": row.agent, "status": row.status, "changed": false,
            }))
            .into_response())
        }
    }
    if !app.stop_row(&row, end::CONTROL).await {
        return Err(BrokerError::upstream(format!("{} could not be stopped", row.name)));
    }
    let body = json!({"type": "stopped", "reason": "control", "sandbox": row.name,
                      "persistent": row.persistent});
    app.notice(&row.agent, body);
    app.after_stop(&row).await;
    app.audit(&row.agent, Some(&row.name), kind::STOP, None, json!({"by": "control"}));
    app.metrics.inc("sandbox_broker_control_actions_total", &[("action", "stop")]);
    info!(agent = %row.agent, sandbox = %row.name, "stopped (control)");
    Ok(Json(json!({
        "sandbox": row.name, "agent": row.agent, "status": "stopped", "changed": true,
    }))
    .into_response())
}

/// The body a Part A call takes: empty, or `{}` — nothing else, so a field
/// a later Part adds cannot pass quietly for an old client's no-op.
async fn no_fields(body: Body) -> Result<(), BrokerError> {
    let b = crate::api::body_bytes(body, 4096, "a control call's body is empty or {}").await?;
    if b.is_empty() {
        return Ok(());
    }
    match serde_json::from_slice(&b) {
        Ok(Value::Object(m)) if m.is_empty() => Ok(()),
        _ => Err(BrokerError::bad("body must be empty or {}")),
    }
}

/// The row a control call names, whatever agent owns it: the name must be a
/// sandbox's shape, the sandbox must exist (404) and not be deleted (409).
/// The state is judged again once the call holds the sandbox's lock.
fn row_by_name(app: &App, name: &str) -> Result<Row, BrokerError> {
    if !rules::valid_id(name) {
        return Err(BrokerError::bad("names must match ^[A-Za-z0-9_-]+$"));
    }
    app.db()
        .by_name_any(name)?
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

/// The stored profile to deny-all, open-network bookkeeping cleared, stored grants cleared to `[]`,
/// and the sticky `revoked` mark set (`F-7`).
fn set_revoked(app: &App, row: &Row) -> Result<(), BrokerError> {
    let db = app.db();
    db.conn.execute(
        "UPDATE sandboxes SET profile = 'deny-all', net_since = NULL, net_warned = 0, revoked = 1 WHERE id = ?1",
        params![row.id],
    )?;
    db.set_grants(row.id, &[])?;
    Ok(())
}

// -------------------------------------------------------------- the client

pub const USAGE: &str = "usage: sandbox-broker control ls [--config PATH | --socket PATH] [--json] | sandbox-broker control revoke <sandbox> [--config PATH | --socket PATH] | sandbox-broker control stop <sandbox> [--config PATH | --socket PATH]";

const DEFAULT_CONFIG: &str = "/etc/sandbox-broker/config.toml";

/// `sandbox-broker control`: the operator's client, over the control socket.
/// The socket comes from `--socket`, or from `[control]` in `--config`
/// (default `/etc/sandbox-broker/config.toml`); a config without `[control]`
/// is told apart plainly. Non-zero exit on any 4xx/5xx or a transport
/// failure, the error's message on stderr.
pub async fn cli(args: &[String]) -> Result<String, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    let mut socket = None;
    let mut config = DEFAULT_CONFIG.to_string();
    let mut json = false;
    let mut pos: Vec<&str> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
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
            let text = std::fs::read_to_string(&config).map_err(|e| format!("{config}: {e}"))?;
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
            Ok(if json { format!("{v}\n") } else { ls_table(&v) })
        }
        ("revoke", [name]) | ("stop", [name]) => {
            if !rules::valid_id(name) {
                return Err("sandbox names must match ^[A-Za-z0-9_-]+$".into());
            }
            let op = if cmd == "revoke" { "revoke" } else { "stop" };
            let v = call(
                &path,
                Method::POST,
                &format!("/control/v1/sandboxes/{name}/{op}"),
                None,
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

/// What a revoke or stop did, one line.
fn action_line(op: &str, v: &Value) -> String {
    let name = v["sandbox"].as_str().unwrap_or("");
    if op == "revoke" {
        if v["stopped"] == true {
            format!("{name}: stopped (the runner would not take the swap; the guest is down)\n")
        } else if v["changed"] == true {
            format!("{name}: revoked, profile deny-all\n")
        } else {
            format!("{name}: already on deny-all\n")
        }
    } else if v["changed"] == true {
        format!("{name}: stopped\n")
    } else {
        format!("{name}: already stopped\n")
    }
}

/// The fleet as a table, for the person at the terminal: every string of an
/// agent's or a sandbox's is printed with its control characters escaped,
/// as `admin` prints the audit's.
fn ls_table(v: &Value) -> String {
    let head = [
        "AGENT", "SANDBOX", "STATUS", "PROFILE", "PERSIST", "TAINTED", "MEM_MB", "DISK_MB",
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
                clean(&r["agent"]),
                clean(&r["name"]),
                clean(&r["status"]),
                clean(&r["profile"]),
                flag(&r["persistent"]).into(),
                flag(&r["tainted"]).into(),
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
