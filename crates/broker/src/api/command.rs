//! A sandbox's commands: running one, reading its status and waiting on it, the list, its logs.

use super::lines::{lines, Kind};
use super::{on_guest, open_agent_raw, read_json, session, streamed, Ctx, Finish, Meta, Query, LOG};
use crate::agent::{self, Agent, AgentError};
use crate::audit::kind;
use crate::db::{CmdRow, CommandEnd, Db, Row};
use crate::error::BrokerError;
use crate::runner::RunnerError;
use crate::rules::{self, CommandPlan};
use crate::{now, rfc3339_ms, App, WatchSlot};
use axum::body::Body;
use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use axum::Json;
use hostside_proto::proto::{self, ty};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::OwnedMutexGuard;
use tracing::error;

/// `?wait=<s>` on a command: at most this many seconds.
const CMD_WAIT_MAX: u64 = 20;

/// `POST …/commands`: every command is a detached agent command, so one
/// whose client hangs up runs on, and any command can be listed, waited on,
/// read and killed by id. An attached call streams the exec connection's
/// frames as ND-JSON lines; `detach: true` answers at once and sends a
/// `done` notice at the end.
pub(super) async fn command(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    body: Body,
) -> Result<Response, BrokerError> {
    let (m, n) = read_json(body, false).await?;
    meta.bytes_in = n;
    loop {
        // The body was read off the socket, which may have taken a while: the row and its session
        // are read again before anything is written or the agent is opened (SEC-STATE-01), so a
        // command is never attributed to a row's earlier session (a resume's, a delete's).
        let row = ctx.app.own(&ctx.client, &row.name)?;
        if let Some(answer) = command_in(ctx, meta, &row, &m).await? {
            return Ok(answer);
        }
    }
}

/// The command, in the session `row` has. `None`: the sandbox left that session while its agent
/// was being opened, so nothing was sent, and the command is judged anew on the row as it now
/// stands (stopped, deleted, or in a session of its own again).
///
/// The agent is opened first, and only then is the sandbox's turn taken, to see that it still
/// runs that session and to write the command's row. The connection is to the guest that ran
/// when it was made (the runner holds it to that guest's process), so an exec sent on it later
/// reaches that session's guest or none, though a resumed guest has the same id (SEC-STATE-01).
/// The turn is not held while the agent opens or answers: the guest sets the pace of both, and
/// a stop or a revoke would wait for it (`App::lock`).
async fn command_in(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    m: &serde_json::Map<String, Value>,
) -> Result<Option<Response>, BrokerError> {
    let app = &ctx.app;
    // The plan and the CPU allowance by one version, read as the command arrives: what the turn
    // below orders is the row's write, which judges nothing of the config.
    let cfg = app.cfg();
    let a = cfg.client(&ctx.client);
    let n = meta.bytes_in;
    let sid = session(row)?;
    let plan = rules::plan_command(a, &app.secrets, m)?;
    crate::App::check_cpu(&cfg, &app.db(), &ctx.client)?;
    // As the exec below has it: a guest whose workspace is not known to be `rw` (none
    // recorded, as an older row) runs a plain exec, which keeps no log to detach from.
    if plan.detach && row.work.as_deref() != Some("rw") {
        return Err(BrokerError::workspace_unavailable(
            "the sandbox's workspace is not writable (the guest found it damaged, or has none), so a detached command cannot keep its log; run it attached",
        ));
    }
    // A command the agent keeps (a workspace that is `rw`) is watched, and a sandbox's
    // watchers are at most `proto::DETACHED_MAX` (`App::watch_slot`): the agent's own bound on
    // what it runs detached, held here from the broker's count, since what speaks as the agent
    // may be the guest's root and never say `too_many`. At the bound the agent is not asked and
    // the command goes exactly as if it had said `too_many` (below).
    let rw = row.work.as_deref() == Some("rw");
    let mut watch = if rw { app.watch_slot(row.id, false) } else { None };
    let at_bound = rw && watch.is_none();
    // Attached, the stream lasts as long as the command: a long call, its
    // slot taken before the agent is asked so a stream never runs uncounted.
    // Detached, nothing is held: the broker's watcher takes no slot.
    let slot = if plan.detach { None } else { Some(app.long_call(&ctx.client)?) };
    let cwd = plan.cwd.clone().unwrap_or_else(|| row.cwd.clone().unwrap_or_else(|| rules::SANDBOX_CWD.into()));
    // How it runs, which is how it is waited on and killed: a plain exec has no id the agent
    // knows. (A detach at the bound is refused below.)
    let kind = match (plan.detach, rw && !at_bound) {
        (true, _) => "detached",
        (false, true) => "attached",
        (false, false) => "plain",
    };
    // A detach at the bound is refused without asking the agent, and without the turn: it holds
    // no slot, so a client's many would queue for the turn ahead of a stop or a revoke.
    let opened = match plan.detach && at_bound {
        true => None,
        false => Some(meta.timings.timed("exec", open_agent_raw(app, row)).await),
    };
    let (cid, _starting, ag) = {
        let _held = match &opened {
            None => None,
            Some(_) => match turn_in(app, row.id, &sid).await? {
                None => return Ok(None),
                held => held,
            },
        };
        let ag = opened.transpose().map_err(|e| on_guest(app, e, row, "a command"))?;
        let mut db = app.db();
        // Under the table's own lock, for the one that has no turn.
        if !runs_in(&db, row.id, &sid)? {
            return Ok(None);
        }
        let cid = format!("c-{}", db.next_cmd_id()?);
        // Before anyone can read the row; until this call has its answer.
        let starting = app.start_begins(row.id, &cid);
        let started_ms = crate::now_ms();
        let timeout_at = plan.timeout_ms.map(|t| started_ms + t as i64);
        db.insert_command(&cid, row.id, &sid, now(), started_ms, timeout_at, kind)?;
        (cid, starting, ag)
    };
    // A guest whose workspace is not rw takes a plain exec (attached only).
    let mut exec = exec_of(row, &plan, &cwd, (rw && !at_bound).then(|| cid.clone()));
    let start = Start { ctx, row, plan: &plan, cid: &cid, cwd: &cwd, sent: AtomicBool::new(false) };
    start.write_row();
    meta.audited = true;
    let too_many = || AgentError::Refused { code: proto::code::TOO_MANY.into(), message: String::new() };
    let mut started = match ag {
        Some(ag) => meta.timings.timed("exec", start.send(ag, &exec)).await,
        // Recorded and answered as the agent's own refusal is.
        None => Err(too_many()),
    };
    // Eight detached commands run in the guest already: an attached command
    // still runs, as a plain exec (its connection is its life, so a client
    // that hangs up on it ends it). Only a `/v1` detach meets `cap: "detached"`.
    if !plan.detach
        && exec.detach
        && matches!(&started, Err(AgentError::Refused { code, .. }) if code == proto::code::TOO_MANY)
    {
        exec.id = None;
        exec.detach = false;
        watch = None;
        start.sent.store(false, Ordering::SeqCst);
        if kind != "plain" {
            if let Err(e) = app.db().mark_plain(&cid, row.id) {
                error!(target: LOG, error = %e, cmd = %cid, "a plain command was not recorded as one");
            }
        }
        // A second connection, held to the session as the first was.
        let opened = meta.timings.timed("exec", open_agent_raw(app, row)).await;
        let held = match turn_in(app, row.id, &sid).await {
            Ok(Some(held)) => held,
            left => {
                // This try's record is the agent's refusal, which is all that came of it; what
                // the call comes to has a record of its own.
                start.not_started(too_many(), false, &mut watch);
                meta.audited = false;
                return left.map(|_| None);
            }
        };
        started = match opened {
            Ok(ag) => {
                drop(held);
                meta.timings.timed("exec", start.send(ag, &exec)).await
            }
            Err(e) => return Err(start.not_started(e, false, &mut watch)),
        };
    }
    let ag = match started {
        Ok(ag) => ag,
        // The agent could not spawn the command: the command's exit (a null
        // code, `finished`), not a refusal.
        Err(AgentError::Refused { code, .. }) if code == proto::code::SPAWN => {
            return Ok(Some(with_command_id(start.not_spawned(n, slot), &cid)));
        }
        Err(e) => return Err(start.not_started(e, exec.detach, &mut watch)),
    };
    // The agent took the command: its timeout is armed, and one the agent keeps is watched.
    let cmd = app.db().command_on(&cid, row.id)?.ok_or_else(BrokerError::internal)?;
    if let Some(at) = cmd.timeout_at {
        app.arm_timeout(&cid, row.id, at, !exec.detach);
    }
    if exec.detach {
        if let Some(w) = watch.take() {
            app.spawn_watcher(ctx.client.to_string(), row.clone(), cid.clone(), plan.detach, w);
        }
        if plan.detach {
            // The agent's connection is an attach from the first byte:
            // closing it ends nothing, and the broker reads no output it is
            // not streaming.
            ag.close();
            return Ok(Some(with_command_id(Json(json!({"id": cid, "status": "running"})).into_response(), &cid)));
        }
    }
    Ok(Some(with_command_id(lines(ctx, row, &cid, ag, n, slot.unwrap(), Kind::Cmd { plain: !exec.detach }, None), &cid)))
}

/// The sandbox's turn, if it still runs the session `sid`: asked for once an open has come to
/// something, whatever that is, since a failed one too says nothing of a session begun since.
async fn turn_in(app: &App, id: i64, sid: &str) -> Result<Option<OwnedMutexGuard<()>>, BrokerError> {
    let held = app.lock(id).await;
    Ok(runs_in(&app.db(), id, sid)?.then_some(held))
}

pub(super) fn runs_in(db: &Db, id: i64, sid: &str) -> rusqlite::Result<bool> {
    let now = db.one("id = ?1", rusqlite::params![id])?;
    Ok(now.is_some_and(|r| r.status == "running" && r.session_id.as_deref() == Some(sid)))
}

/// A command's start, from its row in the table to the agent's answer.
struct Start<'a> {
    ctx: &'a Ctx,
    row: &'a Row,
    plan: &'a CommandPlan,
    cid: &'a str,
    cwd: &'a str,
    /// The exec was sent: the agent may have spawned it.
    sent: AtomicBool,
}

impl Start<'_> {
    /// Its audit row, written once the guest's agent is open and before the
    /// exec is sent: the broker's own checks have passed by then (a
    /// secret-shaped argument was refused by `plan_command`, and a guest that
    /// would not open leaves only the refusal's code, `serve`), and from the
    /// first byte sent a command that may have run is recorded. Its env by its
    /// names; what a client supplies is bounded (`audit::argv`, `audit::put`).
    /// An end already recorded (a stop raced it) is in it from the first; a
    /// later one is filled in by `App::end_command`, under the same lock. The
    /// agent's answer sets the outcome (`not_started`) if it is a refusal or never
    /// came whole.
    fn write_row(&self) {
        let mut details = serde_json::Map::new();
        details.insert("cmd".into(), json!(self.cid));
        match &self.plan.secret {
            Some(found) => {
                // A trusted client's shape: each matching span of `argv` is `[secret]`
                // before the row is cut to its bound, so the audit holds none.
                let argv = self.ctx.app.secrets.redact_argv(&self.plan.argv);
                details.extend(crate::audit::argv(&argv));
                crate::audit::secret_found(&mut details, found);
            }
            None => details.extend(crate::audit::argv(&self.plan.argv)),
        }
        crate::audit::put(&mut details, "cwd", self.cwd);
        details.insert("root".into(), json!(self.plan.sudo));
        crate::audit::env_names(self.plan.env.keys(), &mut details);
        if !self.plan.secret_env_used.is_empty() {
            // Names only: the value of an exempt name is never kept.
            details.insert("secret_env_allowed".into(), json!(self.plan.secret_env_used));
        }
        details.insert("detach".into(), json!(self.plan.detach));
        details.insert("timeout_ms".into(), json!(self.plan.timeout_ms));
        let db = self.ctx.app.db();
        if let Some(c) = db.command_on(self.cid, self.row.id).ok().flatten().filter(|c| c.status != "running") {
            details.extend(crate::audit::command_end(&c));
        }
        App::audit_in(&db, &self.ctx.client, Some(&self.row.name), kind::COMMAND, Some(self.cid), Value::Object(details));
    }

    /// The open agent asked to run it, up to its `started`. A command being started changes
    /// something: never raced with a hang-up (the stream is dropped with the client; the watcher
    /// keeps the record).
    async fn send(&self, mut ag: Agent, exec: &proto::Exec) -> Result<Agent, AgentError> {
        // From here the agent may have spawned it, whatever comes back.
        self.sent.store(true, Ordering::SeqCst);
        ag.send_json(ty::EXEC, exec).await?;
        ag.expect_within(crate::agent::ANSWER_TIMEOUT, ty::STARTED, |_, _| Ok(())).await?;
        Ok(ag)
    }

    /// The answer to a command the agent could not spawn: its end, a null exit code.
    fn not_spawned(&self, bytes_in: u64, slot: Option<crate::places::Place>) -> Response {
        let (ctx, cid) = (self.ctx, self.cid);
        ctx.app.end_command(cid, &CommandEnd::NotSpawned);
        let line = exit_line(None, None, Some(0));
        if self.plan.detach {
            ctx.app.notice(&ctx.client, json!({"type": "done", "action": "cmd_finished", "sandbox": self.row.name, "cmd": cid, "exit_code": null, "timed_out": false}));
            return Json(json!({"id": cid, "status": "finished", "exit_code": null, "timed_out": false})).into_response();
        }
        one_line(ctx, self.row, bytes_in, slot.unwrap(), line)
    }

    /// What is kept of a command whose start failed, and the caller's refusal.
    ///
    /// Nothing ran if the exec was never sent (a plain exec whose guest would
    /// not open again: the command is forgotten, whatever a stop has said of
    /// it since, and its id is not given out again), or if the agent refused
    /// it (eight run already, the guest went): the audit row says
    /// `refused: <code>`. Any other failure after the exec
    /// was sent (the connection broke, a frame was bad) leaves it unknown
    /// whether it ran: the row says `unknown`, never that nothing did.
    fn not_started(&self, e: AgentError, kept_by_agent: bool, watch: &mut Option<WatchSlot>) -> BrokerError {
        let app = &self.ctx.app;
        let by_agent = match &e {
            AgentError::Refused { code, .. } => Some(crate::audit::refused(code)),
            _ => None,
        };
        // A frame the broker could not even build (the request's command does not fit in
        // one frame) wrote no byte to the guest: nothing can have run.
        let may_have_run = self.sent.load(Ordering::SeqCst) && !matches!(e, AgentError::OutgoingTooLarge);
        // The exec was sent and the agent never said `started`: the guest may have run it
        // (a slow start, or an agent that starts it and says nothing). A kept command
        // (the agent's own, with an id) is not forgotten: it is watched and its timeout
        // armed like any other, and the broker asks the agent to end it (SIGKILL), best
        // effort. The row says what happened to it (`running` until the watcher hears
        // its exit, `finished` by SIGKILL, or `lost`), and its audit outcome is `unknown`.
        // A plain exec has no id to keep: its connection is dropped here, which ends it.
        let kept = may_have_run && kept_by_agent && matches!(e, AgentError::TimedOut(_));
        let err = on_guest(app, e, self.row, "a command");
        if kept {
            if let Ok(Some(cmd)) = app.db().command_on(self.cid, self.row.id) {
                if let Some(at) = cmd.timeout_at {
                    app.arm_timeout(self.cid, self.row.id, at, false);
                }
            }
            if let Some(w) = watch.take() {
                app.spawn_watcher(self.ctx.client.to_string(), self.row.clone(), self.cid.to_string(), false, w);
            }
            kill_quietly(app, self.row, self.cid);
        }
        {
            let db = app.db();
            if !kept {
                if let Err(e) = db.forget_command(self.cid, self.row.id, !may_have_run) {
                    error!(target: LOG, error = %e, cmd = %self.cid, "a refused command was not forgotten");
                }
            }
            let outcome = by_agent.unwrap_or_else(|| {
                if may_have_run { crate::audit::UNKNOWN.to_string() } else { crate::audit::refused(err.code) }
            });
            let mut end = serde_json::Map::new();
            end.insert("outcome".into(), json!(outcome));
            if let Err(e) = db.audit_end(self.cid, &end) {
                error!(target: LOG, kind = kind::COMMAND, error = %e, "an audit row's outcome was not stored");
            }
        }
        err
    }
}

/// The command as the agent is asked to run it: the create's env under the command's. With
/// an `id` the agent keeps it.
fn exec_of(row: &Row, plan: &CommandPlan, cwd: &str, id: Option<String>) -> proto::Exec {
    let mut env = row.env_map();
    for (k, v) in &plan.env {
        env.insert(k.clone(), json!(v));
    }
    let env: std::collections::BTreeMap<String, String> =
        env.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect();
    let detach = id.is_some();
    proto::Exec { argv: plan.argv.clone(), env, cwd: cwd.to_string(), uid: if plan.sudo { 0 } else { 1000 }, id, detach }
}

/// Every successful `POST …/commands` answer names the command it started in
/// `Broker-Command-Id`, so an attached stream's client has the id from the head.
fn with_command_id(mut resp: Response, cid: &str) -> Response {
    resp.headers_mut().insert(
        "broker-command-id",
        HeaderValue::from_str(cid).expect("command id is ASCII"),
    );
    resp
}

/// Asks the guest's agent, in the background and without caring how it goes, to SIGKILL a
/// command whose start it never confirmed.
fn kill_quietly(app: &Arc<App>, row: &Row, cid: &str) {
    let (app, row, cid) = (app.clone(), row.clone(), cid.to_string());
    tokio::spawn(async move {
        let go = async {
            let mut ag = open_agent_raw(&app, &row).await?;
            let k = proto::CmdKill { id: cid, signal: "SIGKILL".into() };
            ag.roundtrip::<_, proto::Ok>(ty::CMD_KILL, &k, ty::OK).await.map(|_| ())
        };
        let _ = go.await;
    });
}

/// A command stream of one line: the exit of a command that never ran.
fn one_line(
    ctx: &Ctx,
    row: &Row,
    bytes_in: u64,
    slot: crate::places::Place,
    line: Value,
) -> Response {
    let fin = Arc::new(Finish::new(ctx, "cmd", row, bytes_in, slot));
    let body = format!("{line}\n");
    let mut r = streamed(Body::from(body), "application/x-ndjson");
    r.extensions_mut().insert(fin);
    r
}

/// `GET …/commands/{id}`: from the table if it has ended; otherwise the
/// agent's `wait`, to the end (`?wait=true`) or for `?wait=<s>` (1 to 20,
/// clamped), answering the status at the end of the wait. The command runs
/// on whatever the wait does.
pub(super) async fn command_get(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    cid: String,
    q: &Query,
) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    // `None`: no wait; `Some(None)`: to the end; `Some(Some(s))`: s seconds.
    let wait: Option<Option<u64>> = match q.get("wait") {
        None | Some("false") | Some("0") => None,
        Some("true") => Some(None),
        Some(s) => Some(Some(
            s.parse::<u64>()
                .map_err(|_| BrokerError::bad("wait is true or whole seconds (1 to 20)"))?
                .clamp(1, CMD_WAIT_MAX),
        )),
    };
    let c = app.db().command_on(&cid, row.id)?.ok_or_else(|| BrokerError::not_found("command"))?;
    let Some(secs) = wait.filter(|_| c.status == "running" && row.status == "running") else {
        return Ok(Json(command_object(&c)).into_response());
    };
    // While it waits, the sandbox is in use and the client holds a long
    // call's slot, given back when the answer comes or the client hangs up
    // (it only reads; the command runs on).
    let _slot = app.long_call(&ctx.client)?;
    app.begin_use(row.id);
    let (app2, row2, cid2) = (app.clone(), row.clone(), cid.clone());
    let waited = async move {
        let began = Instant::now();
        // The table alone, for the rest of the time: the end written there releases this wait
        // (`while_running`, below).
        let on_the_table = || async move {
            match secs {
                None => std::future::pending::<()>().await,
                Some(s) => tokio::time::sleep(Duration::from_secs(s).saturating_sub(began.elapsed())).await,
            }
            Ok(None)
        };
        // The agent cannot be asked about a plain exec: its stream records its end.
        if c.kind == "plain" {
            return on_the_table().await;
        }
        let mut ag = open_agent_raw(&app2, &row2).await?;
        ag.send_json(ty::WAIT, &proto::Wait { id: cid2.clone() }).await?;
        // Only the command's `exit` ends the wait (SEC-BOUND-01): any other frame is a guest
        // speaking out of turn, and the wait fails rather than reading on past its time.
        let exit = ag.expect(ty::EXIT, |_, _| Err(AgentError::Bad("a frame on a wait that is not its exit")));
        let r = match secs {
            None => exit.await.map(Some),
            Some(s) => match tokio::time::timeout(Duration::from_secs(s), exit).await {
                Ok(r) => r.map(Some),
                Err(_) => Ok(None),
            },
        };
        match r {
            // Not yet (its start is under way, or goes on as a plain exec), or no more (the
            // guest ended under it): its watcher or its stream says which, never this wait.
            Err(AgentError::Refused { code, .. }) if code == proto::code::NO_SUCH_COMMAND => on_the_table().await,
            r => r,
        }
    };
    // For as long as the command's row says `running` (`while_running`, SEC-BOUND-01): its end
    // written by another hand (the watcher's `lost` after a SIGKILL, a stop) ends the wait here
    // and now, never `timeout_ms` and `KILL_END_WAIT` past it.
    let mut rx = meta.hangup.clone();
    let r: Option<Option<Result<Option<Vec<u8>>, AgentError>>> = tokio::select! {
        // `Some(None)`: the row's end was written by another hand meanwhile; the table answers.
        r = app.while_running(&cid, row.id, meta.timings.timed("exec", waited)) => Some(r),
        _ = async { while rx.changed().await.is_ok() {} } => None,
    };
    app.end_use(row.id);
    let Some(r) = r else {
        return Err(BrokerError::client_gone());
    };
    let r = r.unwrap_or(Ok(None));
    match r {
        Ok(Some(payload)) => {
            if let Some(e) = proto::parse::<proto::Exit>(&payload) {
                if app.end_command(&cid, &crate::command_end(&e)) {
                    app.touch(row.id);
                }
            }
        }
        Ok(None) => {}
        // The guest went meanwhile (a stop, a deadline): the table says what
        // is known, and the stop or the sweep says the rest.
        Err(AgentError::Gone) => {}
        Err(AgentError::Runner(RunnerError::Refused { code, .. })) if code == "conflict" || code == "not_found" => {}
        Err(e) => return Err(agent::map_refusal(e, "a wait")),
    }
    let c = app.db().command_on(&cid, row.id)?.ok_or_else(BrokerError::internal)?;
    Ok(Json(command_object(&c)).into_response())
}

/// A command object, as `GET …/commands/{id}` and the list answer. `timed_out` is there,
/// `true` or `false`, once the command has ended; a running command's object has no
/// `timed_out` (its `exit_code` is null).
fn command_object(c: &CmdRow) -> Value {
    let mut v = json!({
        "id": c.id, "status": c.status, "exit_code": c.exit_code, "signal": c.signal,
        "capped": c.capped, "log_full": c.log_full, "oom": c.oom,
        "started_at": c.started_ms.map(rfc3339_ms), "ended_at": c.ended_ms.map(rfc3339_ms),
    });
    if c.status != "running" {
        v["timed_out"] = json!(ended_timed_out(c));
    }
    v
}

/// Whether a command's end says `timed_out`: it still ran, as far as the broker knew, when
/// its `timeout_ms` passed (`App::mark_timed_out`), and its end is written now. The mark
/// does not say what wrote the end, which is reported as always: SIGKILL's, the main
/// process's own exit code if only its output was held open (by a child), or `lost`.
pub(crate) fn ended_timed_out(c: &CmdRow) -> bool {
    c.timed_out && c.status != "running"
}

/// A command's last stream line; `timed_out` is always on it, `true` or `false`.
pub(super) fn exit_line(c: Option<&CmdRow>, code: Option<i64>, duration_ms: Option<i64>) -> Value {
    json!({"exit_code": code, "duration_ms": duration_ms, "timed_out": c.is_some_and(ended_timed_out)})
}

pub(super) fn command_list(app: &App, row: &Row) -> Result<Response, BrokerError> {
    let cmds = app.db().commands_of(row.id)?;
    let all: Vec<Value> = cmds.iter().map(command_object).collect();
    Ok(Json(json!({"commands": all})).into_response())
}

/// `GET …/commands/{id}/logs`: `attach` from 0 or the last `tail_bytes`,
/// streamed as ND-JSON lines, then the exit line if it ended (while it runs,
/// the stream follows it).
pub(super) async fn logs(
    ctx: &Ctx,
    meta: &mut Meta,
    row: &Row,
    cid: String,
    q: &Query,
) -> Result<Response, BrokerError> {
    let app = &ctx.app;
    let tail = match q.get("tail_bytes") {
        None => None,
        Some(s) => Some(s.parse::<u64>().map_err(|_| BrokerError::bad("tail_bytes is a whole number of bytes"))?),
    };
    // `follow=false` (HS-169): what there is now, then the end of the stream. Anything but
    // `true` and `false` is a bad request; no key is `true`, today's behaviour.
    let follow = match q.get("follow") {
        None | Some("true") => true,
        Some("false") => false,
        Some(_) => return Err(BrokerError::bad("follow is true or false")),
    };
    let attach = proto::Attach { id: cid.clone(), offset: tail.is_none().then_some(0), tail };
    // Streamed until the command ends: a long call. It only reads, so a
    // hang-up before the client answers drops it.
    let slot = app.long_call(&ctx.client)?;
    let app2 = app.clone();
    let row2 = row.clone();
    let opened = async move {
        // Opened by the guest's id, which a resume keeps. A command's log is on the disk, which
        // the resumed guest has too; the daemon's is whichever boot runs, as for a read asked for
        // then. It only reads, so it is not held to the session.
        let mut ag = open_agent_raw(&app2, &row2).await?;
        let attached: proto::Attached = ag.roundtrip(ty::ATTACH, &attach, ty::ATTACHED).await?;
        Ok::<_, AgentError>((ag, attached))
    };
    let mut rx = meta.hangup.clone();
    let r: Option<Result<(Agent, proto::Attached), AgentError>> = tokio::select! {
        r = meta.timings.timed("exec", opened) => Some(r),
        _ = async { while rx.changed().await.is_ok() {} } => None,
    };
    let (ag, attached) = match r {
        Some(Ok(v)) => v,
        // The daemon's log is the guest's alone: no daemon configured, none started (or a
        // guest from before the daemon's log, which has no such id) is a command unknown.
        Some(Err(AgentError::Refused { code, .. })) if code == proto::code::NO_SUCH_COMMAND && cid == proto::DAEMON_ID => {
            return Err(BrokerError::no_daemon())
        }
        // Logs the agent pruned (or never kept: a plain exec's) are gone;
        // the command's object stays in the table.
        Some(Err(AgentError::Refused { code, .. })) if code == proto::code::NO_SUCH_COMMAND => {
            return Err(BrokerError::logs_gone(
                "the guest no longer keeps this command's logs (it keeps the 64 most recent, and 256 MiB of them)",
            ))
        }
        Some(Err(e)) => return Err(on_guest(app, e, row, "a logs read")),
        // The hang-up: no answer to give.
        None => return Err(BrokerError::client_gone()),
    };
    // A snapshot of a command that still runs ends once the bytes the agent said it had at the
    // attach have come (`size` less where they start), with `{"running": true}`; one that has
    // ended is read as always, and ends with its exit line.
    let snapshot = (!follow && attached.running).then(|| attached.size.saturating_sub(attached.offset));
    Ok(lines(ctx, row, &cid, ag, 0, slot, Kind::Logs { follow }, snapshot))
}
