//! `POST …/resume`: a resume, from its body to its answer.

use super::boot::{opened, Boot, Call};
use super::{
    audit, conflict, expire_grants, grant_end_times, locked, own_row, parse_wait_ms, read_json, reply, runner_grants, session_takes_grants, swap_grants, with_own,
    Ctx, GrantCall, Meta, RoomWait,
};
use crate::audit::kind;
use crate::config::{ClientCfg, Config, Profile};
use crate::db::{Resumed, Row};
use crate::error::BrokerError;
use crate::runner::{self, RunnerError};
use crate::sweep::Unsettled;
use crate::{narrow, now, now_ms, profiles, rules, sandbox_limits, App};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use tracing::{error, info, warn};

/// `POST …/resume`. The body, `wait_ms` in it, is judged before the sandbox is looked up or
/// touched, and every later attempt reads the row again.
pub(super) async fn resume(ctx: &Ctx, meta: &mut Meta, name: &str, body: Body) -> Result<Response, BrokerError> {
    let (mut m, n) = read_json(body, true).await?;
    meta.bytes_in = n;
    let wait_ms = parse_wait_ms(&m)?;
    m.remove("wait_ms");
    // The client's own capabilities (proposal 0013): taken out of the body here and judged
    // once for the whole call, as a create's is; held in memory alone, per attempt (H-56).
    let own_part = rules::take_own(ctx.app.cfg().client(&ctx.client), &mut m)?;
    let row = own_row(ctx, meta, name)?;
    resume_wait(ctx, meta, row, m, wait_ms, own_part.as_ref()).await
}

async fn resume_wait(
    ctx: &Ctx,
    meta: &mut Meta,
    mut row: Row,
    mut m: Map<String, Value>,
    wait_ms: Option<u64>,
    own_part: Option<&runner::OwnBody>,
) -> Result<Response, BrokerError> {
    // A sandbox stays on the runner that has its disk, and keeps its name.
    let runner = row.runner.clone().unwrap_or_else(|| ctx.app.runner(&ctx.client).name.clone());
    let kind = crate::waiting::Kind::Resume(row.name.clone());
    // Kept from one attempt to the next: the audit row names the size, whichever attempt grew it.
    let mut grew_disk = None;
    let mut room = RoomWait::new(ctx, wait_ms, kind, &runner);
    loop {
        room.attempt_begins(meta);
        let (result, call) = {
            let (_held, fresh) = locked(ctx, &row).await?;
            row = fresh;
            // Read under the sandbox's turn, after the queue's wait: the network rules and grants
            // the attempt writes are of the version in force there.
            let call = Call { ctx, cfg: ctx.app.cfg(), arrival: room.arrival, waiting: wait_ms.is_some(), own_part, swapped: Default::default() };
            (resume_attempt(&call, meta, row.clone(), m.clone(), &mut grew_disk).await, call)
        };
        // The sandbox's turn is given up: other calls on it go ahead while this one waits.
        let Err(e) = result else {
            return result;
        };
        if grew_disk.is_some() {
            // Growth is durable even when start has no room. The next attempt
            // must skip the same disk request instead of trying to grow twice.
            m.remove("disk_mib");
            m.remove("disk_mb");
        }
        if call.was_swapped() {
            continue;
        }
        room.wait(&call.cfg, meta, e).await?;
    }
}

fn nothing_to_resume() -> BrokerError {
    BrokerError::refused("a non-persistent sandbox has nothing to resume")
}

/// One attempt of a resume ([`resume_wait`], which holds the sandbox's turn over it). Its place in
/// `Db::resuming` ([`Resuming`]) is held from the count to the row that says `running`, or, when it
/// fails, to its end.
async fn resume_attempt(call: &Call<'_>, meta: &mut Meta, row: Row, m: Map<String, Value>, grew_disk: &mut Option<i64>) -> Result<Response, BrokerError> {
    let Call { ctx, own_part, .. } = *call;
    let (app, a) = (&ctx.app, call.a());
    may_resume(&row)?;
    let row = with_its_end(app, row).await?;
    let vm_id = row.vm_id.clone().ok_or_else(|| BrokerError::no_guest(&row))?;
    let runner = app.runner_of(&row)?;
    settle_lost_boot(app, &row, "a resume").await?;
    // Read again: a grant's end below settles a boot the row still has the mark of.
    let row = app.row(row.id)?;

    let Asked { session, grants: requested_until, task } = judge_body(call, &row, &m)?;
    let row = without_overdue_grants(app, &call.cfg, row, &m).await?;
    let running = row.status == "running";
    let until = if names_grants(&m) { requested_until.clone() } else { row.grant_until()? };
    // Both names of the size: one field, so one of them. The size is judged after the grants.
    let disk = rules::either(&m, "disk_mb", "disk_mib")?;
    let grants = Grants::judge(a, &row, &m, own_part, until)?;
    let grow_to = disk.map(|v| judge_growth(a, &row, &m, v)).transpose()?;

    #[cfg(feature = "test-hooks")]
    if !running {
        app.before_admission().await;
    }
    let mut slot = if running { None } else { Some(take_place(call, meta, &row, &runner.name)?) };
    if let Some(mb) = grow_to {
        let grown = meta.timings.timed("runner", runner.disk(&vm_id, mb)).await;
        if let Err(e) = grown {
            keeps_capacity(&mut slot, call, &e);
            return Err(resume_refused(app, meta, &row, runner, &vm_id, e, "a growth of its disk", None).await);
        }
        app.db().disk_grown(row.id, mb)?;
        *grew_disk = Some(mb);
    }
    let network = Network::now(&call.cfg, &row);
    let next = if running { Session::of(&row) } else { Session::asked(app, &call.cfg, &row, own_part)? };
    let guest = if running {
        match set_again(call, meta, &row, runner, &vm_id, &network, &grants).await? {
            Some(g) => g,
            // Made again, of a stopped sandbox. Nothing of this one is written.
            None => {
                if !row.persistent {
                    return Err(nothing_to_resume());
                }
                let row = app.row(row.id)?;
                return Box::pin(resume_attempt(call, meta, row, m, grew_disk)).await;
            }
        }
    } else {
        match start(call, meta, &row, runner, &vm_id, &network, &grants, &next, session).await {
            Ok(g) => g,
            Err(e) => {
                keeps_capacity(&mut slot, call, &e);
                settle_refused_start(app, &row, &e);
                // A session with no end on a runner whose max_lifetime_secs is a number.
                if session.or(row.length()) == Some(rules::Length::NoEnd) {
                    if let Some(words) = runner::no_end_refused(&e) {
                        return Err(words);
                    }
                }
                return Err(resume_refused(app, meta, &row, runner, &vm_id, e, "a start", own_part).await);
            }
        }
    };
    if let Err(e) = write_resumed(app, &row, &grants, &next, &network, &guest, session, task.as_deref()) {
        // A write the database did not take leaves the row as it was, and the guest is stopped
        // (fail closed): a booted session never runs on a row that does not say it.
        let stopped = if running {
            app.stop_fail_closed(&row, "sweep").await
        } else {
            runner.stop(&vm_id).await.is_ok()
        };
        if !stopped {
            error!(client = %row.client, sandbox = %row.name, "the resume's row was not written and its guest could not be stopped: stop or revoke it by hand");
        }
        return Err(e.into());
    }
    if !grants.until.is_empty() || row.net_grants.is_some() { app.grant_due.notify_one(); }
    meta.admit(app, 2);
    if let Some(slot) = slot.as_mut() {
        slot.written = true;
    }
    drop(slot);
    if row.tainted && !running {
        if let Some(how) = opened(a, &network.whole, &grants.active, "resumed off deny-all", "resumed with egress grants") {
            let shown = crate::net_grants::now(&call.cfg, &row);
            app.tainted_open(&row.client, &row.name, &shown.list, &shown.names, how);
        }
    }
    info!(client = %row.client, sandbox = %row.name, profile = %profiles::network_text(&network.list, &network.hosts), "resumed");
    let mut details = profiles::with_keys(json!({"was": row.status, "disk_mb": grow_to.or(*grew_disk)}), &network.list, &network.hosts);
    grants.audit(&mut details, next.cap_enabled);
    if !requested_until.is_empty() { details["until"] = json!(requested_until); }
    if let Some(task) = &task { details["task"] = json!(task); }
    audit(ctx, meta, kind::RESUME, None, details);
    reply(app, &call.cfg, row.id).await
}

/// Whether the row's state lets its client resume it at all.
fn may_resume(row: &Row) -> Result<(), BrokerError> {
    if row.held {
        return Err(BrokerError::held());
    }
    if row.protected {
        return Err(BrokerError::protected(&row.name));
    }
    match row.status.as_str() {
        "gone" | "starting" => Err(BrokerError::not_running(row)),
        "stopped" if !row.persistent => Err(nothing_to_resume()),
        _ => Ok(()),
    }
}

/// A session that ended by itself leaves its row `running` until a sweep pass: the end is
/// recorded first, so that the path after it is chosen from what the runner says now.
async fn with_its_end(app: &App, row: Row) -> Result<Row, BrokerError> {
    if row.status == "running" && crate::sweep::reconcile_ended(app, row.id).await {
        if !row.persistent {
            return Err(nothing_to_resume());
        }
        return app.row(row.id);
    }
    Ok(row)
}

/// HS-251: a boot an earlier resume asked for, whose answer the broker never heard, is
/// settled before this one writes its own session id and mark over it: a retry after the
/// crash must not lose the session the crashed one booted. Not settled yet: this resume is
/// refused here, as its own start would be, with the mark left as it is. So is one whose guest
/// the runner no longer has: the row is `gone`, the mark still that boot's, to be settled should
/// the guest be found again.
pub(super) async fn settle_lost_boot(app: &App, row: &Row, what: &str) -> Result<(), BrokerError> {
    match crate::sweep::settle_boot_asked(app, row).await {
        Ok(_) => Ok(()),
        Err(Unsettled::Runner(e)) => Err(app.runner_err(row, e, what)),
        Err(Unsettled::Busy | Unsettled::Db) => Err(BrokerError::internal()),
    }
}

/// [`settle_lost_boot`] for a change that a stopped row takes alone: its guest may run, and would
/// keep what the row no longer says.
pub(super) async fn settle_stopped(app: &App, row: &Row, what: &str) -> Result<(), BrokerError> {
    match row.status.as_str() {
        "stopped" => settle_lost_boot(app, row, what).await,
        _ => Ok(()),
    }
}

/// What a resume's body gives: its session's length, its grants' ends, and the sandbox's label.
struct Asked {
    session: Option<rules::Length>,
    grants: BTreeMap<String, i64>,
    task: Option<String>,
}

/// The body's keys, label and times, and whether this sandbox can take what goes with a boot alone.
fn judge_body(call: &Call, row: &Row, m: &Map<String, Value>) -> Result<Asked, BrokerError> {
    // `disk_mib` is the name since 2026-12-06; `disk_mb` the old one, kept for now.
    if m.keys().any(|k| !matches!(k.as_str(), "disk_mb" | "disk_mib" | "timeout_ms" | "grants" | "grant_set" | "narrow" | "limits" | "for_ms" | "until" | "task")) {
        return Err(BrokerError::bad(
            "body may only contain disk_mib (disk_mb), timeout_ms, grants, grant_set, narrow, limits, for_ms, until, or task",
        ));
    }
    let task = rules::opt_task(m)?;
    // The client's own capabilities (proposal 0013) go to a resume that boots, never to one of a
    // sandbox already running: its guest was booted with what it has, and a registration is the
    // boot's. Refused here, before anything is written.
    if call.own_part.is_some() && row.status == "running" {
        return Err(BrokerError::new(
            StatusCode::CONFLICT,
            "broker_not_running",
            format!("{}: a resume of a running sandbox boots nothing, so its own capabilities are given when a resume boots it, from stopped", row.name),
        ));
    }
    // H-63: a sandbox an operator revoked gains nothing new, at a resume no more than at a copy:
    // a widening's refusal (`broker_widen`), as every other way to add to one is.
    if call.own_part.is_some() && row.revoked {
        return Err(rules::own_after_revoke(
            "this sandbox was revoked by an operator: a resume may not give it the client's own capabilities",
        ));
    }
    // The session's length, judged as a create judges its `timeout_ms` (HS-169): the same type
    // check, the clamp to the client's `timeout_max_ms`, a refusal past the ceiling where a trusted
    // client has no cap (the runner's `too_long` judges the rest at the boot). It becomes the
    // stored number once the boot has succeeded. A running guest boots nothing, so it has no
    // session to give a length to: refused, as its `disk_mib` is.
    let session = rules::opt_length(call.a(), m)?;
    if session.is_some() && row.status == "running" {
        return Err(BrokerError::new(
            StatusCode::CONFLICT,
            "broker_not_running",
            format!("{}: a session's length is given when a resume boots it, so a timeout_ms goes with a resume of a stopped sandbox", row.name),
        ));
    }
    // A stored "none" is judged again against the config in force: a client that may no longer
    // ask for no end is refused, never given some other length.
    if session.is_none() && row.status != "running" && row.length() == Some(rules::Length::NoEnd) && !call.a().no_end() {
        return Err(BrokerError::bad(format!(
            "{}'s stored session length is \"none\" (no end), which needs timeout_max_ms = \"none\" for this client, and it no longer has it; resume it with a timeout_ms",
            row.name
        )));
    }
    Ok(Asked { session, grants: grant_end_times(m, now_ms())?, task })
}

/// Whether the resume says which grants it wants; one that does not keeps the stored ones.
fn names_grants(m: &Map<String, Value>) -> bool {
    m.contains_key("grants") || m.contains_key("grant_set")
}

/// A boot, and a running resume which keeps the stored list, must not carry an
/// already expired grant into the resumed session. A running resume that names its grants
/// states the capabilities alone, so a named network grant that is over ends here too.
/// The caller owns the turn.
async fn without_overdue_grants(app: &App, cfg: &Config, row: Row, m: &Map<String, Value>) -> Result<Row, BrokerError> {
    let was_running = row.status == "running";
    let ended = match was_running && names_grants(m) {
        true => super::net::expire_net_grants(app, cfg, &row).await?,
        false => expire_grants(app, cfg, &row).await?,
    };
    if !ended {
        return Ok(row);
    }
    let row = app.row(row.id)?;
    if was_running && row.status != "running" {
        return Err(BrokerError::not_running(&row));
    }
    Ok(row)
}

/// The grants a sandbox has after a resume, judged against the ones it has stored.
struct Grants {
    /// The host's menu's.
    active: Vec<String>,
    /// The client's capabilities granted after this resume (proposal 0016, `R-111`): the ones a
    /// `grants` written out names; with none written out, the stored ones, each only where the
    /// session's part has it. A grant set selects none of them (`R-90`).
    own_active: Vec<String>,
    /// Both, as the row has them.
    granted: Vec<String>,
    /// The names of the session's own part: the part this resume boots with, or, for a resume of
    /// a running sandbox (which boots nothing), the part its session has. In this sandbox each is
    /// the client's capability (proposal 0016, `R-88`).
    session_own: Vec<String>,
    scopes: narrow::Scopes,
    limits: sandbox_limits::Limits,
    until: BTreeMap<String, i64>,
    /// The resume wrote its grants out, or named a set.
    named: bool,
    /// A trusted client went past what is stored.
    widened: bool,
    scopes_changed: bool,
    limits_changed: bool,
    /// The grants after this resume are other than the row's: what a running guest is then sent.
    changed: bool,
}

impl Grants {
    fn judge(a: &ClientCfg, row: &Row, m: &Map<String, Value>, own_part: Option<&runner::OwnBody>, mut until: BTreeMap<String, i64>) -> Result<Grants, BrokerError> {
        // The stored grants of the host's menu: what a resume's own are judged against.
        let cur_grants = row.menu_grants();
        let session_own = match own_part {
            Some(part) => rules::own_names(part.get()),
            None if row.status == "running" => row.own_names(),
            None => Vec::new(),
        };
        let selected = rules::parse_grant_selection(a, m, &session_own)?;
        let named = selected.is_some();
        let mut own_active = rules::own_granted(m, &session_own);
        let (active, mut widened) = match selected {
            // Its own rule, not a create's or a grants change's (`judge_grant_switch`): under
            // `own-profiles` too, a resume names no grant past the stored ones.
            Some((asked, _)) => rules::judge_grant_narrow(a, &cur_grants, &asked, row.revoked)?,
            None => {
                let stored: Vec<String> = cur_grants.iter().filter(|g| a.grants.contains_key(*g)).cloned().collect();
                // The stored grants of the menu's: one the part has a name of is refused, as a grant
                // set's would be (it was the host's); a resume that means the client's writes grants out.
                rules::own_in_stored(&stored, &session_own)?;
                // The stored client's that were granted: granted again where the part has them, and
                // refused, by name, where it does not. One only held is not granted (the part replaces
                // the held names whole).
                for name in row.own_granted() {
                    if !session_own.contains(&name) {
                        return Err(rules::own_not_sent(&name));
                    }
                    own_active.push(name);
                }
                (stored, false)
            }
        };
        // A revoked sandbox (running: a revoke whose stop failed) is given none of its client's it
        // was not granted already.
        rules::own_regrant_after_revoke(row.revoked, &own_active, &row.own_granted())?;
        // The stored scopes stay unless a narrow takes keys of them further in; it may not
        // take a key past what is stored.
        let cur_scopes = row.grant_scopes()?;
        let scopes = narrow::effective(a, &cur_grants, &active, narrow::parse(m, &session_own)?, &cur_scopes)?;
        // The sandbox's own limits: kept unless the request gives them, and judged again against the
        // client's grant now. Raising or removing one is not a widen (SPEC.md, *Limits for one sandbox*).
        let cur_limits = row.grant_limits()?;
        let limits = sandbox_limits::effective(a, &cur_grants, &active, sandbox_limits::parse(m, &session_own)?, &cur_limits)?;
        if narrow::widens(a, &cur_grants, &cur_scopes, &active, &scopes) {
            // A trusted client with no `widen` may; a revoked sandbox never.
            if row.revoked || a.widen_rule().is_some() {
                return Err(BrokerError::new(
                    StatusCode::FORBIDDEN,
                    "broker_widen",
                    "resume may not widen a grant's scope past its stored scope",
                ));
            }
            widened = true;
        }
        // A running resume that names grants is judged as a grants change is, whether or not they
        // differ from the row's, here, before anything is written or sent. One that names none
        // asks for nothing new.
        if row.status == "running" && named {
            session_takes_grants(row, &active, &own_active)?;
        }
        let granted = with_own(&active, &own_active);
        until.retain(|name, _| granted.contains(name));
        let (scopes_changed, limits_changed) = (scopes != cur_scopes, limits != cur_limits);
        let changed = granted != row.grant_names() || scopes_changed || limits_changed;
        Ok(Grants { active, own_active, granted, session_own, scopes, limits, until, named, widened, scopes_changed, limits_changed, changed })
    }

    /// Their part of the resume's audit row.
    fn audit(&self, details: &mut Value, cap_enabled: bool) {
        if cap_enabled || !self.granted.is_empty() || self.named {
            details["grants"] = json!(self.granted);
        }
        if self.scopes_changed {
            details["scopes"] = Value::Object(self.scopes.clone());
        }
        if self.limits_changed {
            details["limits"] = Value::Object(self.limits.clone());
        }
        if self.widened {
            details["widened"] = json!(true);
        }
        // The client's own capabilities the sandbox holds after this resume, the part it booted
        // with or its running session's (proposal 0016, `R-104`): their names on the row.
        if !self.session_own.is_empty() {
            details["own"] = json!(self.session_own);
        }
    }
}

/// An optional body grows the stopped workspace first: the runner's disk
/// grows (grow only), and the agent grows the filesystem at the boot.
fn judge_growth(a: &ClientCfg, row: &Row, m: &Map<String, Value>, size: &Value) -> Result<i64, BrokerError> {
    let k = if m.contains_key("disk_mb") { "disk_mb" } else { "disk_mib" };
    let mb = size
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or_else(|| BrokerError::bad(format!("{k} must be a positive integer")))?;
    rules::size_within(&row.client, "disk", mb, a.disk_mib_max(), rules::DISK_MIB_CEILING)?;
    if mb <= row.disk_mb.unwrap_or(0) {
        return Err(BrokerError::bad(format!("{k} can only grow")));
    }
    if row.status != "stopped" {
        return Err(BrokerError::disk_needs_stopped(row));
    }
    Ok(mb)
}

/// A resume in flight counts against the caps until its row says running.
fn take_place<'a>(call: &Call<'a>, meta: &Meta, row: &Row, runner: &str) -> Result<Resuming<'a>, BrokerError> {
    let Call { ctx, arrival, .. } = *call;
    let app = &ctx.app;
    // Checked and claimed under one guard: between the two, another resume (or a
    // create) of the same cap group would pass the same check.
    let mut db = app.db();
    // Under the guard that orders the claim: the version judged by is the one in force, or the
    // attempt begins again on the new one, nothing claimed.
    if !call.still_in_force() {
        return Err(BrokerError::internal());
    }
    app.check_resume_caps(&call.cfg, &db, &row.client, row.runner.as_deref().unwrap_or(runner), arrival)?;
    #[cfg(feature = "test-hooks")]
    app.resume_pause();
    #[cfg(feature = "test-hooks")]
    app.admission_gate();
    db.resuming.insert(row.id, (row.client.clone(), row.vcpus));
    drop(db);
    meta.admit(app, 1);
    Ok(Resuming { app, id: row.id, arrival, runner: row.runner.clone(), written: false, frees_capacity: true })
}

/// A waiting resume the runner refused for want of room frees none there when it gives its place up.
fn keeps_capacity(slot: &mut Option<Resuming>, call: &Call, e: &RunnerError) {
    if let (true, Some(slot)) = (call.waits_for_room(e), slot) {
        slot.frees_capacity = false;
    }
}

/// The network a resume sets, as the row's stored list reads now.
struct Network {
    /// When it was read: the resume's own time, on its row.
    now: i64,
    list: Vec<String>,
    /// The client's own hosts beside the profiles.
    hosts: Vec<String>,
    profile: Profile,
    /// The whole network it boots on: `default` and every named grant that holds (proposal 0019).
    whole: Profile,
    /// What the runner is told of it.
    names: Vec<String>,
    any_name: bool,
}

impl Network {
    /// A stored list that would now fail the list's rules (a profile since
    /// removed from config, one that now stands alone, a union past 100) is deny-all, the whole
    /// list (SPEC.md, *A stored list, under the config as it is now*).
    fn now(cfg: &Config, row: &Row) -> Network {
        let now = now();
        let (list, hosts, profile) = profiles::now(cfg, &row.client, &row.profile, row.allow.as_deref()).booted();
        // `default` as it boots, beside the named grants that have not ended: one that has is
        // never booted, whether the timer has been at the row or not.
        let whole = crate::net_grants::now(cfg, row).union;
        let (names, any_name) = whole.runner_names();
        Network { now, list, hosts, profile, whole, names, any_name }
    }
}

/// The session a sandbox runs after its resume: the one it has, or the one this resume boots.
struct Session {
    /// The new session's; none for a sandbox already running.
    sid: Option<String>,
    started_ms: Option<i64>,
    cap_enabled: bool,
    audit_asked: bool,
}

impl Session {
    /// A resume of a running guest boots nothing: its session, and what that was asked, stand.
    fn of(row: &Row) -> Session {
        Session { sid: None, started_ms: row.started_ms, cap_enabled: row.cap_enabled, audit_asked: row.audit_asked }
    }

    /// A new session, written on the row before the runner is asked for it.
    fn asked(app: &App, cfg: &Config, row: &Row, own_part: Option<&runner::OwnBody>) -> Result<Session, BrokerError> {
        let a = cfg.client(&row.client);
        // Capabilities are on when the client has grants, or when the call carries the client's
        // own: the runner takes `own` only with `cap_enabled`.
        let cap_enabled = a.has_caps() || own_part.is_some();
        // Its lifetime runs from here, on the broker's clock.
        let started_ms = Some(now_ms());
        let sid = format!("s-{}", app.db().next_id()?);
        // HS-111: the operator's ask is the row's own to remember before the boot, whether or not
        // this runner can be sent the field (a runner from before is not, and the session is then
        // off and lost at its end, never a complete empty record).
        let audit_asked = App::asks_connections(cfg, &row.client);
        // F-17 & F-6: record the pending session id and boot-time cap_enabled before
        // runner.start, so a timed-out boot that leaves a running guest is stopped under
        // the new sid matching the capability service's audit principal. HS-111: the ask is
        // written with them, so that guest ends, when the sweep stops it, under the setting
        // its boot was asked, never the earlier session's.
        // HS-251: with them, the mark that this boot was asked, a time read just now: the
        // broker asked the runner to boot this session and has not yet settled what came of
        // it. The start's answer lost, or the write that would record the boot failed,
        // the sweep, the next resume and a delete settle the mark; a start the runner refused
        // leaves it, to be cleared as one that never ran.
        let boot_asked = now_ms();
        app.db().boot_asked(row.id, &sid, cap_enabled, audit_asked, boot_asked)?;
        Ok(Session { sid: Some(sid), started_ms, cap_enabled, audit_asked })
    }
}

/// Already running: the proxy's list is the policy, so it is set again
/// and nothing is booted; and its grants, when they change.
/// `None`: the guest had ended since it was asked for, and its end is now recorded.
/// Only the runner's `conflict` says it may have: after any other failure a guest found
/// down may be one this resume stopped.
async fn set_again(call: &Call<'_>, meta: &mut Meta, row: &Row, runner: &runner::Runner, vm_id: &str, network: &Network, to: &Grants) -> Result<Option<runner::Guest>, BrokerError> {
    let app = &call.ctx.app;
    let g = match meta.timings.timed("runner", runner.names(vm_id, &network.names, network.any_name)).await {
        Ok(g) => g,
        Err(e) if conflict(&e) && crate::sweep::reconcile_ended(app, row.id).await => return Ok(None),
        Err(e) => return Err(app.runner_err(row, e, "a resume")),
    };
    if !(row.cap_enabled && to.changed) {
        return Ok(Some(g));
    }
    // As a grants change: a refusal of a grant of this resume applied nothing, so the
    // guest keeps running and its grants, and the row (no write has been made for an
    // already-running resume) is as it was.
    let grants = runner_grants(call.a(), &to.active, &to.scopes, &to.limits);
    let change = GrantCall { what: "a resume", refused: "the gateway refused a grant of a resume", record_ended: true };
    swap_grants(app, row, &to.active, &grants, &to.own_active, false, change, Some(&mut meta.timings)).await
}

/// The runner boots the stopped guest: `next`, for as long as `length` or the row says.
#[allow(clippy::too_many_arguments)]
async fn start(call: &Call<'_>, meta: &mut Meta, row: &Row, runner: &runner::Runner, vm_id: &str, network: &Network, grants: &Grants, next: &Session, length: Option<rules::Length>) -> Result<runner::Guest, RunnerError> {
    let Call { ctx, own_part, .. } = *call;
    let a = call.a();
    // A new lifetime: now plus the row's timeout, capped at timeout_max_ms from now (a trusted
    // client with none: not capped; the runner's `too_long` judges it).
    let cap = a.timeout_max_ms().unwrap_or(rules::TIME_CEILING_MS);
    // A stored "none" was judged against the config in force (`judge_body`).
    let start_ms = next.started_ms.unwrap_or_else(now_ms);
    let deadline_ms = match length.or(row.length()) {
        Some(rules::Length::NoEnd) => runner::Deadline::NoEnd,
        Some(rules::Length::Ms(ms)) => runner::Deadline::At(start_ms + i64::try_from(ms).unwrap_or(i64::MAX).max(1).min(cap as i64)),
        None => runner::Deadline::At(start_ms + 1),
    };
    // A resume that boots takes the client's own; the runner client writes the body
    // once and measures it against the runner's limit before it is sent
    // ([`runner::Runner::boot`]).
    let guest_opts = Boot {
        client: &row.client,
        sandbox: &row.name,
        session: next.sid.as_deref().unwrap_or(""),
        cap_enabled: next.cap_enabled,
        grants: &grants.active,
        scopes: &grants.scopes,
        limits: &grants.limits,
        own_granted: &grants.own_active,
        // The field goes only to a runner whose health said it keeps records.
        audit_connections: next.audit_asked && ctx.app.runner_audit(&runner.name),
        own_part,
        // The sandbox's client's setting now, whatever it was at the create.
        share_base_image: App::asks_shared_image(&call.cfg, &row.client),
        guest_cache_keep_mib: App::cache_keep_of(&call.cfg, &row.client),
        // The client's setting now, or the sandbox's own create asked (its row).
        killed_first: App::kills_first_of(&call.cfg, &row.client) || row.killed_first,
    }
    .opts(a);
    let by_create = row.killed_first && !App::kills_first_of(&call.cfg, &row.client);
    // As a create: refused rather than booted without it, the runner not asked.
    if guest_opts.share_base_image.is_some() && !ctx.app.runner_shares(&runner.name) {
        return Err(RunnerError::CannotShare);
    }
    if guest_opts.guest_cache_keep_mib.is_some() && !ctx.app.runner_keeps_cache(&runner.name) {
        return Err(RunnerError::CannotKeepCache);
    }
    if guest_opts.killed_first && !ctx.app.runner_kills_first(&runner.name) {
        return Err(RunnerError::CannotKillFirst { by_create });
    }
    meta
        .timings
        .timed_both(
            "runner",
            "boot",
            runner.start(vm_id, row.vcpus, row.mem_mb.unwrap_or(1024), &network.names, network.any_name, deadline_ms, guest_opts),
        )
        .await
        .map_err(|e| match e {
            RunnerError::CannotKillFirst { .. } => RunnerError::CannotKillFirst { by_create },
            e => e,
        })
}

/// HS-251: a start refused before it booted anything needs no mark: cleared here,
/// so that a guest whose `started_ms` stands at the mark (the same millisecond, a
/// runner's clock a hair ahead) is never taken for this boot, and the session
/// before it charged again. Every 4xx of the runner's `start` comes before its
/// `boot` (runtime.rs). Not a `conflict`: it says the guest runs, or is sealed
/// (`resume_refused` tells the two apart). After a 5xx or no answer it may have
/// booted: the mark stays, to be settled.
fn settle_refused_start(app: &App, row: &Row, e: &RunnerError) {
    let refused_before_boot = match e {
        RunnerError::TooBig(_) | RunnerError::BeforeOwn | RunnerError::CannotShare | RunnerError::CannotKeepCache | RunnerError::CannotKillFirst { .. } => true,
        RunnerError::Refused { status, code, .. } => *status < 500 && code != "conflict",
        RunnerError::Unreachable(_) => false,
    };
    if refused_before_boot {
        if let Err(db) = app.db().boot_settled(row.id) {
            error!(error = %db, client = %row.client, sandbox = %row.name, "a refused start's boot mark was not cleared; the sweep settles it");
        }
    }
}

/// The resumed row in one transaction (HS-206): running, the session, the label, the grants and the
/// client's names together, so no request reads a running row whose `own` or grants are another
/// session's. The place in `Db::resuming` goes under the same guard, once it is committed.
#[allow(clippy::too_many_arguments)]
fn write_resumed(app: &App, row: &Row, grants: &Grants, next: &Session, network: &Network, guest: &runner::Guest, length: Option<rules::Length>, task: Option<&str>) -> rusqlite::Result<()> {
    let booted = next.sid.is_some();
    // A resume of a session already running keeps its network clock, so
    // resuming can't hold a network open past the sweep's limit. It keeps the
    // warning too, which the sweep then judges against the limit in force.
    let (since, warned) = match (network.profile == Profile::DenyAll, booted) {
        (true, _) => (None, 0),
        (false, false) => (Some(row.net_since.unwrap_or(network.now)), row.net_warned),
        (false, true) => (Some(network.now), 0),
    };
    let mut db = app.db();
    let tx = db.conn.unchecked_transaction()?;
    db.resumed(row.id, &Resumed {
        sid: next.sid.as_deref(),
        profile: &profiles::encode(&network.list),
        names: profiles::encode_names(&network.hosts).as_deref(),
        now: network.now,
        net_since: since,
        net_warned: warned,
        started_ms: next.started_ms.or(guest.started_ms),
        expires_ms: guest.deadline_at(),
        expires_none: guest.no_end(),
        work: guest.work.as_deref(),
        audit_asked: next.audit_asked,
        timeout: length,
        task,
    })?;
    db.set_grants_scoped(row.id, &grants.granted, &grants.scopes, &grants.limits, &grants.until)?;
    // A resume that booted keeps the own capability names it gave the session, or none when it
    // gave none: the part replaces the stored names whole (proposal 0016, `R-111`); a resume
    // of a running sandbox booted nothing, and the session's names stand as they are.
    if booted {
        db.set_own(row.id, &grants.session_own)?;
        // The image this boot ran on (HS-257); a running sandbox's resume boots nothing.
        db.set_base(row.id, guest.image.as_deref())?;
    }
    tx.commit()?;
    db.resuming.remove(&row.id);
    Ok(())
}

/// A resume's growth or start the runner refused. Its `conflict` may be a guest an
/// environment's `PUT` sealed and never committed (K-97): the reason `sealed` says so and makes
/// the resume `broker_refused` (HS-272). At any other reason, or none, the guest is asked for,
/// under the resume's turn, and only a guest that says `sealed` does. Any other end of that
/// ask leaves the conflict's own mapping (`broker_internal`); a `not_found` of the ask marks
/// nothing gone. A start that carried the client's own capabilities
/// (`own_part`) has the gateway's refusal of them as its own answer
/// ([`runner::own_refusal`]), as a refused grant's is; every other answer is mapped as ever.
#[allow(clippy::too_many_arguments)]
async fn resume_refused(app: &App, meta: &mut Meta, row: &Row, runner: &runner::Runner, vm_id: &str, e: RunnerError, what: &'static str, own_part: Option<&runner::OwnBody>) -> BrokerError {
    if own_part.is_some() {
        if let Some(e) = runner::own_refusal(&e, &row.client, &row.name, &runner.name, "a resume") {
            return e;
        }
    }
    if let RunnerError::Refused { status, code, over, .. } = &e {
        // A disk grown past the host's limit outside the runner (or under a higher limit
        // before): the guest cannot boot here. The broker's own refusal, with the numbers.
        if code == "disk_too_big" {
            warn!(runner_status = status, code = "disk_too_big", what, "the runner refused a start whose disk is over the host's limit for a disk");
            return runner::disk_too_big_refusal(&row.name, over.as_deref());
        }
        // A process of the last session survived SIGKILL and holds the slot: only the
        // operator's restart lifts it. The sentence says which act was refused.
        if code == "slot_kept" {
            warn!(runner_status = status, what, "the runner refused the call: a process of a last session survived its kill and holds the slot");
            return match what {
                "a growth of its disk" => runner::slot_kept_grow(&row.name),
                _ => runner::slot_kept_start(&row.name),
            };
        }
    }
    if conflict(&e) {
        let sealed = e.conflict_reason() == Some(runner::RefusalReason::Sealed)
            || matches!(meta.timings.timed("runner", runner.get(vm_id)).await, Ok(g) if g.sealed);
        if sealed {
            // Never started again: no boot to settle (HS-251).
            let _ = app.db().boot_settled(row.id);
            return BrokerError::refused(format!(
                "{}'s guest was sealed by an environment PUT that did not finish; send the PUT again, or delete the sandbox",
                row.name
            ));
        }
    }
    // The row as it now is, under the resume's lock: a start wrote its own session before it asked.
    let now = app.row(row.id);
    app.runner_err(now.as_ref().unwrap_or(row), e, "a resume")
}

/// A resume's place in `Db::resuming`, given up when this is dropped, however
/// the resume ends (an error, a panic, or its row written).
struct Resuming<'a> {
    app: &'a App,
    id: i64,
    /// The call's arrival number: its own end does not wake it.
    arrival: u64,
    runner: Option<String>,
    /// The row says `running`: the place was taken up, and frees no room.
    written: bool,
    /// Its end frees room on the runner too: not when the runner refused it for having none.
    frees_capacity: bool,
}

impl Drop for Resuming<'_> {
    fn drop(&mut self) {
        let client = {
            let mut db = self.app.db();
            db.resuming.remove(&self.id).map(|(client, _)| client)
        };
        if let (Some(client), false) = (client, self.written) {
            if self.frees_capacity {
                self.app.room_freed_by(&client, self.runner.as_deref(), Some(self.arrival));
            } else {
                let cfg = self.app.cfg();
                if cfg.clients.contains_key(&client) {
                    let budget = cfg.budget_name(&client);
                    self.app.waiting.wake_head(&crate::waiting::WaitFor::Running(budget.to_string()), Some(self.arrival));
                }
            }
        }
    }
}
