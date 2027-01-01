//! `POST /v1/sandboxes`: a create, from its body to its answer.

use super::boot::{opened, Boot, Call};
use super::{audit, grant_end_times, object, parse_wait_ms, pong, read_json, with_own, Ctx, Live, Meta, RoomWait, PONG_TIMEOUT, TAIL};
use crate::agent::{self, Agent, AgentError};
use crate::audit::kind;
use crate::config::{ClientCfg, Profile};
use crate::db::{CommandEnd, Db, Env, Row, LIVE};
use crate::error::BrokerError;
use crate::runner::{self, Guest, RunnerError};
use crate::{narrow, now, now_ms, profiles, rules, App, Creating};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use hostside_proto::proto::{self, ty};
use rusqlite::params;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::{OwnedMutexGuard, OwnedRwLockReadGuard};
use tracing::{error, info, warn};

/// The tail of git's stderr `broker_clone_failed` carries.
const CLONE_TAIL: usize = 2048;

pub(super) async fn create(ctx: &Ctx, meta: &mut Meta, body: Body) -> Result<Response, BrokerError> {
    let (mut m, bytes) = read_json(body, true).await?;
    let wait_ms = parse_wait_ms(&m)?;
    m.remove("wait_ms");
    // The client's own capabilities (proposal 0013), taken out of the body here, before it is
    // echoed or logged by anything below, and held apart from the body every attempt re-reads
    // (H-56): who may send it and its shape are judged here, once for the whole call.
    let own_part = rules::take_own(ctx.app.cfg().client(&ctx.client), &mut m)?;
    meta.bytes_in = bytes;
    let payload = serde_json::to_vec(&Value::Object(m)).map_err(|_| BrokerError::internal())?;
    // A client's runner needs a restart to change: every version names the same.
    let runner = ctx.app.runner(&ctx.client).name.clone();
    let mut room = RoomWait::new(ctx, wait_ms, crate::waiting::Kind::Create, &runner);
    loop {
        // Each attempt reads the config in force when it begins: one queued is judged by what
        // is in force when its turn comes.
        let call = Call { ctx, cfg: ctx.app.cfg(), arrival: room.arrival, waiting: wait_ms.is_some(), own_part: own_part.as_ref(), swapped: Default::default() };
        room.attempt_begins(meta);
        let body = Body::from(payload.clone());
        let result = create_attempt(&call, meta, body).await;
        // What the client sent, not the size of the attempt's copy of it.
        meta.bytes_in = bytes;
        let Err(e) = result else {
            return result;
        };
        if call.was_swapped() {
            continue;
        }
        room.wait(&call.cfg, meta, e).await?;
    }
}

/// One attempt of a create. Three guards outlive a step: the environment's shared hold and the
/// source's turn, until the runner has answered the copy, and the new sandbox's turn, to the end.
async fn create_attempt(call: &Call<'_>, meta: &mut Meta, body: Body) -> Result<Response, BrokerError> {
    let (ctx, a) = (call.ctx, call.a());
    meta.sandbox = None;
    // `hostside_create_seconds`: from here to the guest running.
    let began = Instant::now();
    let app = &ctx.app;
    let (mut m, n) = read_json(body, true).await?;
    meta.bytes_in = n;

    time_limits_have_a_list(&m)?;
    let from_env = environment_asked(call, &mut m).await?;
    let mut asked = Asked::read(call, m)?;
    if let Some(from) = &from_env {
        asked.judge_environment(call, &from.env)?;
    }
    let runner = app.runner(&ctx.client);
    let src_held = source_turn(ctx, &asked.plan).await?;
    #[cfg(feature = "test-hooks")]
    app.before_admission().await;
    let mut new = write_starting(call, &mut asked, from_env.as_ref().map(|from| &from.env), &runner.name)?;
    meta.sandbox = Some(new.name.clone());
    // The budget's running place is taken (a `starting` row counts): this call no longer waits for it.
    meta.admit(app, 1);
    let _held = app.lock(new.id).await;

    let (started_ms, made) = make_guest(call, meta, &asked, &new, from_env.as_ref().map(|from| &from.env), runner).await;
    drop(src_held);
    if let Some(from) = &from_env {
        environment_still_there(call, &from.env, new.id, &runner.name, &made)?;
    }
    // The environment's lines for its names (proposal 0016, `R-108`), kept for the row below.
    let env_describe = from_env.as_ref().and_then(|from| from.env.defaults_map().get("describe").and_then(Value::as_object).cloned()).unwrap_or_default();
    let origin = from_env.map(|FromEnv { env, hold }| {
        drop(hold);
        (env.name, env.build)
    });
    let row = app.row(new.id)?;
    let guest = running_guest(call, meta, &asked.plan, &new, &row, &runner.name, made).await?;
    let written = write_running(app, &asked, &new, env_describe, started_ms, &guest);
    if !matches!(written, Ok(true)) {
        return Err(not_recorded(call, &mut new, &row, written).await);
    }
    if !asked.until.is_empty() || asked.net.values().any(|g| g.until.is_some()) { app.grant_due.notify_one(); }
    app.observe_create(&ctx.client, began.elapsed().as_secs_f64());
    let row = app.row(new.id)?;

    // Then over `open`: the sandbox's directory, and the clone.
    make_directory(app, meta, &row).await?;
    if let Some(git) = &asked.plan.source_git {
        clone_source(app, meta, &row, git).await?;
    }
    let row = app.row(new.id)?;
    let plan = &asked.plan;
    info!(client = %ctx.client, sandbox = %new.name, profile = %profiles::network_text(&plan.profiles, &plan.names), persistent = plan.persistent, "created");
    if new.tainted {
        if let Some(how) = opened(a, &asked.whole, &plan.grants, "created off deny-all from a tainted sandbox", "created with egress grants from a tainted sandbox") {
            let shown = crate::net_grants::now(&call.cfg, &row);
            app.tainted_open(&ctx.client, &new.name, &shown.list, &shown.names, how);
        }
    }
    let (live, undone) = live_or_undone(app, meta, &row, &guest).await;
    audit(ctx, meta, kind::CREATE, None, audit_details(a, &asked, new.disk_mb, origin.as_ref(), undone));
    if undone {
        undo_create(app, &ctx.client, &new.name, &row).await;
    }
    Ok((StatusCode::CREATED, Json(answer(&call.cfg, a, asked, &row, &live))).into_response())
}

/// `for_ms` and `until` go beside a stated list of grants alone, judged on the body as sent: an
/// environment's defaults, merged after this, may bring a list ([`grant_end_times`] judges the
/// rest, and all of a resume's). A stated `wants` names a list too (HS-216).
fn time_limits_have_a_list(m: &Map<String, Value>) -> Result<(), BrokerError> {
    if !m.get("grants").is_some_and(Value::is_array) && !m.contains_key("wants") || m.contains_key("grant_set") {
        if let Some(key) = ["for_ms", "until"].into_iter().find(|k| m.contains_key(*k)) {
            return Err(BrokerError::bad(format!("{key} limits names of a grants list, and this request has none")));
        }
    }
    Ok(())
}

/// The environment a create copies, under the client's environments lock, shared.
struct FromEnv {
    env: Env,
    hold: OwnedRwLockReadGuard<()>,
}

/// A create from an environment (SPEC.md, *A create from an environment*): its `source`
/// alone first, then the client's environments lock shared, held until the runner answers
/// the copy, then the environment read, its runner, its defaults merged by group.
async fn environment_asked(call: &Call<'_>, m: &mut Map<String, Value>) -> Result<Option<FromEnv>, BrokerError> {
    let (ctx, app) = (call.ctx, &call.ctx.app);
    let Some(Value::Object(source)) = m.get("source") else { return Ok(None) };
    if !source.contains_key("environment") {
        return Ok(None);
    }
    let env_name = match source.get("environment").and_then(Value::as_str) {
        Some(n) if source.len() == 1 && rules::valid_env_name(n) => n.to_string(),
        _ => {
            return Err(BrokerError::refused(
                "source.environment is {\"environment\": \"<name>\"}, a name matching ^[a-z0-9][a-z0-9-]{0,39}$, alone",
            ))
        }
    };
    let hold = app.env_lock(&ctx.client).read_owned().await;
    let env = app.db().env(&ctx.client, &env_name)?.ok_or_else(|| BrokerError::not_found("environment"))?;
    if env.runner != call.cfg.runner(&ctx.client) {
        return Err(BrokerError::refused(
            "this environment's disk is on another host than the one this client's sandboxes now run on; a disk is not copied between hosts",
        ));
    }
    rules::apply_defaults(m, &env.defaults_map());
    Ok(Some(FromEnv { env, hold }))
}

/// What a create asks for, its environment's defaults in it: read from the body, then judged
/// against what it copies ([`judge_against`](Self::judge_against)).
struct Asked {
    plan: rules::CreatePlan,
    /// In this sandbox a name its own part has is the client's capability (proposal 0016, `R-88`).
    own_names: Vec<String>,
    /// The body, or the environment's defaults, says a disk size.
    disk_stated: bool,
    until: BTreeMap<String, i64>,
    /// A `wants` was read (HS-216): its names on the menu, still to be judged alone, and the
    /// names left out so far, each with its reason.
    wants_read: bool,
    wanted: Vec<String>,
    left_out: Vec<(String, String)>,
    /// A trusted client with no `widen`: a change `tighten-only` would have refused.
    widened: bool,
    /// The named network grants the create states (proposal 0019), and the network they make with
    /// `default` (the plan's profile).
    net: crate::net_grants::Grants,
    whole: Profile,
}

/// What a copy is judged against: its environment's record, or its source as it stands.
enum Record<'a> {
    Environment(&'a Env),
    Sandbox(&'a Row),
}

impl Asked {
    fn read(call: &Call, mut m: Map<String, Value>) -> Result<Asked, BrokerError> {
        let app = &call.ctx.app;
        let disk_stated = m.contains_key("disk_mb") || m.contains_key("disk_mib");
        let own_names = call.own_part.map(|own| rules::own_names(own.get())).unwrap_or_default();
        // A create's `wants` (HS-216), its own field as sent or the environment's stored one, which
        // a create that states no list reads as its own (`R-106`, merged by the group's rule in
        // `apply_defaults` above): each wanted name granted where the create's own part or the
        // client's menu has it, left out with a reason where neither does. What the create states
        // is `grants`, judged as ever; the names the menu has among the kept ones are judged alone
        // against the create's limit, at its judging place (`judge_against`).
        let (cfg, a) = (&*call.cfg, call.a());
        let rules::Wants { menu: wanted, left_out, read: wants_read } = rules::take_wants(a, &mut m, &own_names)?;
        let net = match m.remove("network") {
            Some(v) => crate::net_grants::parse_create(a, &v, now_ms(), cfg.sweep.network_warn_secs * 1000)?,
            None => crate::net_grants::Grants::new(),
        };
        let plan = rules::plan_create(cfg, &call.ctx.client, &app.secrets, &m, &own_names)?;
        crate::net_grants::within_limits(a, &net, &plan.profile)?;
        let whole = crate::net_grants::union_with(a, &plan.profile, &net);
        // The time limits are judged over every name the create listed, the ones left out above too:
        // a bad entry is refused whoever it is for. Then those names' go with them.
        if let Some(Value::Array(names)) = m.get_mut("grants") {
            names.extend(left_out.iter().map(|(name, _)| json!(name)));
        }
        let mut until = grant_end_times(&m, now_ms())?;
        until.retain(|name, _| !left_out.iter().any(|(gone, _)| gone == name));
        Ok(Asked { plan, own_names, disk_stated, until, wants_read, wanted, left_out, widened: false, net, whole })
    }

    fn judge_environment(&mut self, call: &Call, env: &Env) -> Result<(), BrokerError> {
        // A copy is never smaller than its environment's disk.
        if self.disk_stated && self.plan.disk_mb < env.disk_mb {
            return Err(BrokerError::bad(format!(
                "disk_mib {} is below the environment's disk ({} MiB); a copy is never smaller",
                self.plan.disk_mb, env.disk_mb
            )));
        }
        self.judge_against(call, Record::Environment(env))
    }

    /// The one rule for a create that copies: its network, then each wanted name alone, then the
    /// grants that remain, each no wider than the record allows this client. A copy takes the
    /// scopes this create gives it, not the record's.
    fn judge_against(&mut self, call: &Call, record: Record) -> Result<(), BrokerError> {
        let a = call.a();
        let (profile, allow, revoked) = match record {
            Record::Environment(env) => (&env.profile, env.allow.as_deref(), false),
            Record::Sandbox(src) => (&src.profile, src.allow.as_deref(), src.revoked),
        };
        // Against what the source may reach now, every grant's: an environment keeps `default`
        // alone. The copy's own network is its `default` and the grants its create states.
        let now = match record {
            Record::Environment(_) => profiles::now(&call.cfg, &call.ctx.client, profile, allow),
            Record::Sandbox(src) => crate::net_grants::now(&call.cfg, src),
        };
        self.widened |= profiles::judge_switch(a, &now, &self.plan.profiles, &self.plan.names, &self.whole, revoked)?;
        let (grants, scopes) = match record {
            Record::Environment(env) => (env.grant_names(), env.grant_scopes()?),
            // Without a grant whose time has passed (HS-319): the timer may not have been at the
            // source yet.
            Record::Sandbox(src) => {
                let over = src.overdue_grants(now_ms())?;
                (src.menu_grants().into_iter().filter(|g| !over.contains(g)).collect(), src.grant_scopes()?)
            }
        };
        self.judge_wanted(a, &grants, &scopes, revoked)?;
        let plan = &self.plan;
        let widens = narrow::widens(a, &grants, &scopes, &plan.grants, &plan.scopes);
        self.widened |= rules::judge_grant_switch(a, &grants, &plan.grants, plan.grant_set.as_deref(), revoked, widens)?.1;
        Ok(())
    }

    /// Each wanted name on the menu, judged alone (`HS-216`): the same functions, against the same
    /// limit, at the same place, as the create's whole list of grants is judged — one name at a
    /// time, so that one a `broker_widen` refuses is left out where any other refusal is the
    /// create's, as ever. A name left out takes its scope, its limits and its time limit with it:
    /// nothing of it is stored, sent to the runner or counted as a widening. What stays is judged
    /// with the rest of the list by the caller, as today.
    fn judge_wanted(&mut self, a: &ClientCfg, cur: &[String], cur_scopes: &narrow::Scopes, revoked: bool) -> Result<(), BrokerError> {
        let Asked { plan, until, wanted, left_out, .. } = self;
        for name in wanted.iter() {
            let one = std::slice::from_ref(name);
            match rules::judge_grant_switch(a, cur, one, None, revoked, narrow::widens(a, cur, cur_scopes, one, &plan.scopes)) {
                Err(e) if e.code == "broker_widen" => {
                    // The refusal's own message, shown to clients today, is the reason.
                    left_out.push((name.clone(), format!("not allowed on this sandbox: {}", e.message)));
                    plan.grants.retain(|g| g != name);
                    plan.scopes.remove(name);
                    plan.limits.remove(name);
                    until.remove(name);
                }
                Err(e) => return Err(e),
                Ok(_) => {}
            }
        }
        Ok(())
    }
}

/// The sandbox `source.from` names: one of the client's, kept, with a guest.
fn copy_source(db: &Db, client: &str, from: &str) -> Result<Row, BrokerError> {
    let cond = format!("agent = ?1 AND name = ?2 AND {LIVE} AND persistent = 1 AND vm_id IS NOT NULL");
    db.one(&cond, params![client, from])?
        .ok_or_else(|| BrokerError::not_owner("source.from is not one of this client's persistent sandboxes"))
}

/// F-22: take the source sandbox's turn lock before reading its state so a
/// concurrent `PUT /grants`, `control revoke`, or `resume` cannot race.
async fn source_turn(ctx: &Ctx, plan: &rules::CreatePlan) -> Result<Option<OwnedMutexGuard<()>>, BrokerError> {
    let Some(from) = &plan.source_from else { return Ok(None) };
    let src = copy_source(&ctx.app.db(), &ctx.client, from)?;
    let turn = ctx.app.lock(src.id).await;
    // Read again under the turn. Held sources retain their existing refusal.
    let src = ctx.app.row(src.id)?;
    if !src.held {
        super::source_with_its_end(&ctx.app, src).await?;
    }
    Ok(Some(turn))
}

/// What the new sandbox's disk is a copy of, if anything, and what comes with it.
struct Copied {
    /// The guest whose disk it is.
    of: Option<String>,
    tainted: bool,
    revoked: bool,
    disk_mb: i64,
}

/// `source.from`, judged as it is now, under its turn. A copy's workspace is the source's size.
fn judge_source(call: &Call, db: &Db, asked: &mut Asked, from: &str) -> Result<Copied, BrokerError> {
    let src = copy_source(db, &call.ctx.client, from)?;
    // Under the source's turn: a copy of a held workspace would be a
    // sandbox the operator does not hold.
    if src.held {
        return Err(BrokerError::source_held());
    }
    if src.status != "stopped" {
        return Err(BrokerError::refused(
            "source.from must name a stopped sandbox: stop it first",
        ));
    }
    asked.judge_against(call, Record::Sandbox(&src))?;
    // H-63: a sandbox an operator revoked gains nothing new, and a copy of it is
    // its client's way to the same network otherwise. A copy carries only what its
    // own create sends, so a part sent here is refused, before a row is written: a
    // widening's refusal, as any other way to add to a revoked sandbox is.
    if src.revoked && call.own_part.is_some() {
        return Err(rules::own_after_revoke(
            "source.from is a sandbox an operator revoked: a copy of it may not carry the client's own capabilities",
        ));
    }
    Ok(Copied { of: src.vm_id, tainted: src.tainted, revoked: src.revoked, disk_mb: src.disk_mb.unwrap_or(asked.plan.disk_mb) })
}

/// The sandbox a create has written, `starting`.
struct Starting {
    id: i64,
    name: String,
    vm_id: String,
    sid: String,
    copy_of: Option<String>,
    tainted: bool,
    disk_mb: i64,
    /// Whether the call's guest is booted with capabilities.
    cap_enabled: bool,
    /// The create in flight, as the sweep sees it: to the end of the create, unless
    /// [`not_recorded`] gives it up first.
    creating: Option<Creating>,
}

/// Judges what the source is now and the client's counts, and writes the `starting` row, all under
/// one database guard: no other call takes the place, or changes the source, in between.
fn write_starting(call: &Call, asked: &mut Asked, env: Option<&Env>, runner: &str) -> Result<Starting, BrokerError> {
    let Call { ctx, arrival, own_part, .. } = *call;
    let (app, a) = (&ctx.app, call.a());
    let mut db = app.db();
    // Under the guard that orders the row's write: the version judged by is the one in force,
    // or the attempt begins again on the new one, nothing written.
    if !call.still_in_force() {
        return Err(BrokerError::internal());
    }
    let copied = match (asked.plan.source_from.clone(), env) {
        (Some(from), _) => judge_source(call, &db, asked, &from)?,
        // The copy is the environment's size, or larger when the create says so.
        (None, Some(env)) => Copied {
            of: Some(env.vm_id.clone()),
            tainted: env.tainted,
            revoked: false,
            disk_mb: if asked.disk_stated { asked.plan.disk_mb.max(env.disk_mb) } else { env.disk_mb },
        },
        (None, None) => Copied { of: None, tainted: false, revoked: false, disk_mb: asked.plan.disk_mb },
    };
    let plan = &asked.plan;
    // Capabilities are on when the client has grants, or when the call carries the client's
    // own: the runner takes `own` only with `cap_enabled`.
    let cap_enabled = a.has_caps() || own_part.is_some();
    if let Some(name) = &plan.name {
        if db.name_taken(&ctx.client, name)? {
            return Err(BrokerError::new(StatusCode::CONFLICT, "broker_conflict",
                format!("Sandbox name {name} was already used by this client; names stay reserved after deletion")));
        }
    }
    app.check_caps(&call.cfg, &db, &ctx.client, plan.persistent, arrival)?;
    #[cfg(feature = "test-hooks")]
    app.admission_gate();
    let n = db.next_id()?;
    let vm_id = format!("v-{}-{n}", db.tag());
    let s = db.next_id()?;
    let sid = format!("s-{s}");
    let vars: Value = plan.env.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<Map<_, _>>().into();
    let (id, name) = db.insert_starting(
        &ctx.client,
        plan.name.as_deref(),
        env.map(|e| e.name.as_str()),
        plan.task.as_deref(),
        &sid,
        &profiles::encode(&plan.profiles),
        profiles::encode_names(&plan.names).as_deref(),
        plan.persistent,
        plan.vcpus,
        now(),
        &vm_id,
        runner,
        plan.timeout_ms,
        &vars.to_string(),
        plan.mem_mb,
        copied.disk_mb,
        plan.snapshot_expiry_ms as i64,
        &plan.grants,
        cap_enabled,
        copied.revoked,
        // HS-111: the operator's ask for this session's boot (the client's setting alone),
        // remembered apart from whether the field can be sent to this runner, as the guest
        // options (`make_guest`) say it.
        App::asks_connections(&call.cfg, &ctx.client),
        // HS-360: the create's own ask alone; the client's setting is read at each boot.
        plan.killed_first,
    )?;
    // Register while the database lock still protects the newly inserted row from the sweep.
    let creating = app.creating(id);
    if !plan.scopes.is_empty() || !plan.limits.is_empty() {
        db.set_grants_scoped(id, &plan.grants, &plan.scopes, &plan.limits, &BTreeMap::new())?;
    }
    // What the source was given travels in its workspace.
    if copied.tainted {
        db.taint(id)?;
    }
    if let Some(env) = env {
        db.set_origin(id, &env.name, env.build)?;
        db.set_last_create(&ctx.client, &env.name, env.build, now_ms())?;
    }
    Ok(Starting { id, name, vm_id, sid, copy_of: copied.of, tainted: copied.tainted, disk_mb: copied.disk_mb, cap_enabled, creating: Some(creating) })
}

/// The runner makes the disk and boots, and answers once the agent said
/// ready: 201 only once the guest runs. With its answer, when the session started.
async fn make_guest(call: &Call<'_>, meta: &mut Meta, asked: &Asked, new: &Starting, env: Option<&Env>, runner: &runner::Runner) -> (i64, Result<Guest, RunnerError>) {
    let Call { ctx, own_part, .. } = *call;
    let a = call.a();
    let plan = &asked.plan;
    let (names, any_name) = asked.whole.runner_names();
    let disk = match &new.copy_of {
        // A grown copy of an environment's disk: only when the create asks for more.
        Some(src) if env.is_some_and(|env| new.disk_mb > env.disk_mb) => json!({"copy_of": src, "new_mib": new.disk_mb}),
        Some(src) => json!({"copy_of": src}),
        None => json!({"new_mib": plan.disk_mb}),
    };
    // The session's lifetime runs from here, on the broker's clock: the
    // deadline's base, and the start its extends are measured from.
    let started_ms = now_ms();
    let deadline_ms = plan.timeout_ms.deadline_from(started_ms);
    let guest_opts = Boot {
        client: &ctx.client,
        sandbox: &new.name,
        session: &new.sid,
        cap_enabled: new.cap_enabled,
        grants: &plan.grants,
        scopes: &plan.scopes,
        limits: &plan.limits,
        own_granted: &plan.own_granted,
        // HS-111: the client's setting, to a runner whose health said it keeps records.
        audit_connections: ctx.app.audits_connections(&call.cfg, &ctx.client, &runner.name),
        own_part,
        share_base_image: App::asks_shared_image(&call.cfg, &ctx.client),
        guest_cache_keep_mib: App::cache_keep_of(&call.cfg, &ctx.client),
        killed_first: App::kills_first_of(&call.cfg, &ctx.client) || plan.killed_first,
    }
    .opts(a);
    // Whose ask it is, for a refusal's words: the create's, when the client's setting is off.
    let by_create = plan.killed_first && !App::kills_first_of(&call.cfg, &ctx.client);
    // Refused rather than booted without it: a runner whose health did not say it can boot
    // from a shared image (one from before the setting, a Mac's) is not asked at all.
    if guest_opts.share_base_image.is_some() && !ctx.app.runner_shares(&runner.name) {
        return (started_ms, Err(RunnerError::CannotShare));
    }
    // The same for `guest_cache_keep_mib`: never booted without it.
    if guest_opts.guest_cache_keep_mib.is_some() && !ctx.app.runner_keeps_cache(&runner.name) {
        return (started_ms, Err(RunnerError::CannotKeepCache));
    }
    // And for `killed_first`: never booted at the default level instead.
    if guest_opts.killed_first && !ctx.app.runner_kills_first(&runner.name) {
        return (started_ms, Err(RunnerError::CannotKillFirst { by_create }));
    }
    let made = meta
        .timings
        .timed_both("runner", "boot", runner.create(&new.vm_id, plan.vcpus, plan.mem_mb, disk, &names, any_name, deadline_ms, guest_opts))
        .await
        .map_err(|e| match e {
            RunnerError::CannotKillFirst { .. } => RunnerError::CannotKillFirst { by_create },
            e => e,
        });
    (started_ms, made)
}

/// The environment's disk gone from its runner (SPEC.md, *A disk gone*): the create removes
/// it under its own shared hold, by the build it read, and is `broker_not_found`.
fn environment_still_there(call: &Call, env: &Env, id: i64, runner: &str, made: &Result<Guest, RunnerError>) -> Result<(), BrokerError> {
    let app = &call.ctx.app;
    let client = &call.ctx.client;
    if !matches!(made, Err(RunnerError::Refused { status: 404, code, .. }) if code == "not_found") {
        return Ok(());
    }
    app.db().set_status(id, "failed")?;
    app.room_freed_by(client, Some(runner), Some(call.arrival));
    if app.db().remove_env_build(client, &env.name, env.build)? {
        warn!(client = %client, environment = %env.name, build = env.build, "the runner no longer has this environment's disk; the environment is removed");
        let body = json!({"type": "environment_deleted", "environment": env.name, "build": env.build, "reason": "sweep"});
        app.notice(client, body);
    }
    Err(BrokerError::not_found("environment"))
}

/// The guest the runner made, running. One that is not, or a refusal, fails the row and frees its
/// place; a refusal for room, of a call that waits, leaves no trace of the attempt.
async fn running_guest(call: &Call<'_>, meta: &mut Meta, plan: &rules::CreatePlan, new: &Starting, row: &Row, runner: &str, made: Result<Guest, RunnerError>) -> Result<Guest, BrokerError> {
    let Call { ctx, arrival, .. } = *call;
    let app = &ctx.app;
    match made {
        Ok(g) if g.running() => {
            // The runner has room for it: nothing is waited for any more, whatever the clone does.
            meta.admit(app, 2);
            Ok(g)
        }
        Ok(_) => {
            app.db().set_status(new.id, "failed")?;
            app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
            abandon(app, row, "the runner made the guest but it is not running").await;
            Err(BrokerError::upstream("the runner made the sandbox's guest but it is not running"))
        }
        Err(e) => {
            app.db().set_status(new.id, "failed")?;
            if call.waits_for_room(&e) {
                // The probe's name goes back with its row: no guest was ever made under it.
                app.db().discard_failed_create(new.id, plan.name.is_none())?;
                meta.sandbox = None;
                // The probe row held one of the budget's running places while the runner was asked:
                // calls waiting for that place are woken now, whatever this call does next.
                if call.cfg.clients.contains_key(&*ctx.client) {
                    let budget = call.cfg.budget_name(&ctx.client).to_string();
                    app.waiting.wake_head(&crate::waiting::WaitFor::Running(budget), Some(arrival));
                }
            } else {
                app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
            }
            Err(refusal(call, plan, new, runner, e))
        }
    }
}

/// The runner's refusal of a create, in the client's words.
fn refusal(call: &Call, plan: &rules::CreatePlan, new: &Starting, runner: &str, e: RunnerError) -> BrokerError {
    let client = &*call.ctx.client;
    let name = &new.name;
    // A slot kept for a process of a last session that survived SIGKILL (a create's
    // copy of its source, or an earlier guest of this id): only the operator's restart
    // lifts it, so the broker's own refusal, the act in the client's words.
    if matches!(&e, RunnerError::Refused { code, .. } if code == "slot_kept") {
        warn!(what = "a create", "the runner refused the create: a process of a last session survived its kill and holds the slot");
        return match plan.source_from.as_deref() {
            Some(from) => runner::slot_kept_copy(name, Some(from)),
            None if new.copy_of.is_some() => runner::slot_kept_copy(name, None),
            None => runner::slot_kept_create(name),
        };
    }
    // A call that carried the client's own: the gateway's refusal of it is the
    // client's to know; every other answer is mapped as ever.
    call.own_part
        .and_then(|_| runner::own_refusal(&e, client, name, runner, "a create"))
        // A session with no end on a runner whose max_lifetime_secs is a number: in its own words.
        .or_else(|| (plan.timeout_ms == rules::Length::NoEnd).then(|| runner::no_end_refused(&e)).flatten())
        .unwrap_or_else(|| runner::map_create_err(e, client, name, &plan.grants, runner))
}

/// The session's row in one transaction (HS-206): running, its session, its client's names and
/// its grants together, so no request reads a running row whose `own` or grants are not this
/// session's. `false`: the row was not `starting` any more, and nothing is written.
fn write_running(app: &App, asked: &Asked, new: &Starting, env_describe: Map<String, Value>, started_ms: i64, guest: &Guest) -> rusqlite::Result<bool> {
    let Asked { plan, own_names, until, .. } = asked;
    let t = now();
    let db = app.db();
    let tx = db.conn.unchecked_transaction()?;
    // The promotion finds the row `starting` or not at all (HS-224): a row failed meanwhile
    // (a create given up on) is never made `running` again by this write.
    if !db.create_running(new.id, &new.sid, t, (plan.profile != Profile::DenyAll).then_some(t), started_ms, guest)? {
        // Rolled back with the transaction: nothing of this session is written to a row
        // that is no longer the create's `starting` one.
        return Ok(false);
    }
    // The session's own capability names (proposal 0013, stage 2) are kept once the boot that
    // carried them succeeded, and never before: the names alone, sorted. The ones granted join
    // the row's grants then too (proposal 0016, `R-111`), so a row the runner refused stores
    // the menu's alone, and a stored granted name is the client's exactly when `own` has it.
    db.set_own(new.id, own_names)?;
    db.set_net_grants(new.id, crate::net_grants::encode(&asked.net).as_deref())?;
    // The environment's lines for the names this sandbox has, granted or held (`R-108`).
    let has: Vec<&String> = plan.grants.iter().chain(own_names).collect();
    db.set_describe(new.id, &env_describe.into_iter().filter(|(n, _)| has.contains(&n)).collect())?;
    db.set_grants_scoped(new.id, &with_own(&plan.grants, &plan.own_granted), &plan.scopes, &plan.limits, until)?;
    tx.commit()?;
    Ok(true)
}

/// A running row the database did not take is undone as any create that failed after the
/// guest was made: the guest stopped and the row deleted, failed if that cannot be written.
async fn not_recorded(call: &Call<'_>, new: &mut Starting, row: &Row, written: rusqlite::Result<bool>) -> BrokerError {
    let Call { ctx, arrival, .. } = *call;
    let app = &ctx.app;
    if let Err(e) = written {
        let _ = app.db().set_status(new.id, "failed");
        app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
        abandon(app, row, "the database did not take the running row").await;
        return e.into();
    }
    // The row is no longer `starting` (HS-224): failed, or deleted, by another hand
    // while the runner made the guest. The guest is let go and the row is left as it
    // stands: a failed create is not resurrected, and a deleted one stays deleted.
    drop(new.creating.take());
    if let Ok(now) = app.row(new.id) {
        app.room_freed_by(&ctx.client, now.runner.as_deref(), Some(arrival));
        abandon(app, &now, "the row left 'starting' while the runner made its guest").await;
    } else {
        app.room_freed_by(&ctx.client, row.runner.as_deref(), Some(arrival));
        abandon(app, row, "the row was deleted while the runner made its guest").await;
    }
    match app.row(new.id) {
        Ok(_) => BrokerError::new(StatusCode::CONFLICT, "broker_conflict", "the sandbox's create did not complete; retry"),
        Err(e) => e,
    }
}

/// One of the broker's own programs in the new guest, as its client's user.
fn guest_exec(argv: Vec<String>) -> proto::Exec {
    proto::Exec { argv, env: Default::default(), cwd: rules::WORK.into(), uid: 1000, id: None, detach: false }
}

async fn make_directory(app: &App, meta: &mut Meta, row: &Row) -> Result<(), BrokerError> {
    let mkdir = guest_exec(vec!["mkdir".into(), "-p".into(), rules::SANDBOX_CWD.into()]);
    let made_dir = meta
        .timings
        .timed("exec", exec_plain(app, row, mkdir, Duration::from_secs(30)))
        .await;
    match made_dir {
        Ok(d) if d.code == Some(0) => Ok(()),
        Ok(_) => {
            abandon(app, row, "the sandbox's directory could not be made").await;
            Err(BrokerError::upstream("the sandbox's workspace could not be prepared"))
        }
        Err(e) => {
            abandon(app, row, "the sandbox's guest did not answer").await;
            Err(agent::map_refusal(e, "the sandbox's directory"))
        }
    }
}

/// `source.git`, cloned in the guest.
async fn clone_source(app: &App, meta: &mut Meta, row: &Row, git: &rules::GitSource) -> Result<(), BrokerError> {
    // One budget for every step (the clone alone, or the four of a commit id: `GitSource::steps`),
    // so a create from a commit takes no longer than one from a branch.
    // Read as the clone begins, after the boot's wait.
    let until = Instant::now() + Duration::from_secs(app.cfg().limits.clone_secs);
    // A step's answer when the budget before it was spent: as one that ran out of it.
    let spent = || {
        Ok(PlainExit { code: None, signal: None, spawn_failed: false, stdout_tail: vec![], stderr_tail: vec![], timed_out: true })
    };
    let mut r = spent();
    for argv in git.steps(rules::SANDBOX_CWD) {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            r = spent();
            break;
        }
        r = meta.timings.timed("clone", exec_plain(app, row, guest_exec(argv), left)).await;
        if !matches!(&r, Ok(c) if c.code == Some(0)) {
            break;
        }
    }
    match r {
        Ok(c) if c.code == Some(0) => Ok(()),
        Ok(c) => {
            // git's own words go back to the caller and are never logged.
            abandon(app, row, "the clone failed").await;
            Err(clone_failed(git, c.code, c.stderr_tail))
        }
        Err(e) => {
            abandon(app, row, "the clone could not run").await;
            Err(match e {
                AgentError::Refused { code, .. } if code == proto::code::SPAWN => clone_failed(git, None, vec![]),
                e => agent::map_refusal(e, "the clone"),
            })
        }
    }
}

fn clone_failed(git: &rules::GitSource, code: Option<i64>, tail: Vec<u8>) -> BrokerError {
    // Git's words from the guest, bounded as before and blanked as every guest text is.
    let stderr_tail = {
        let text = String::from_utf8_lossy(&tail);
        let mut from = text.len().saturating_sub(CLONE_TAIL);
        while !text.is_char_boundary(from) {
            from += 1;
        }
        crate::agent::shown_lines(&text[from..])
    };
    let mut e = BrokerError::clone_failed(code, stderr_tail);
    // A revision shaped like a short commit id was cloned as a name, and git found
    // none (its own exit): say what a commit takes.
    if let (Some(128), Some(hint)) = (code, git.revision.as_deref().and_then(rules::abbreviated_hint)) {
        e.message = format!("{}; {hint}", e.message);
    }
    e
}

/// The new sandbox's live fields, and whether its client hung up before it could hear the name.
/// Such a client can't know this sandbox exists: deleted, rather than left to idle and (if
/// persistent) be kept. The lock is still held. A hang-up not seen yet is
/// waited for through the pong's round-trip, and the flag is read again
/// when it returns (HS-230); one seen already skips the pong.
async fn live_or_undone(app: &App, meta: &Meta, row: &Row, guest: &Guest) -> (Live, bool) {
    let gone_already = meta.gone.load(Ordering::SeqCst);
    let mut live = Live::of(guest);
    if gone_already {
        return (live, true);
    }
    if let Some(p) = pong(app, row, PONG_TIMEOUT).await {
        live.work_free_bytes = p.work_free_bytes;
        live.mem_available_bytes = p.mem_available_bytes;
        live.mem_peak_bytes = p.mem_peak_bytes;
    }
    // The pong's round-trip may be when the client hung up (HS-230): the flag is read once
    // more, so a sandbox is never left running and budget-counted for a client that never
    // heard its name, and its audit row carries `undone`. A client that stays connected is
    // answered as before.
    let undone = meta.gone.load(Ordering::SeqCst);
    (live, undone)
}

/// The create's audit row. What a client supplies as a string is cut (`audit::put`): the row is
/// bounded.
fn audit_details(a: &ClientCfg, asked: &Asked, disk_mb: i64, origin: Option<&(String, i64)>, undone: bool) -> Value {
    let Asked { plan, own_names, until, widened, .. } = asked;
    let mut details = profiles::with_keys(
        json!({
            "persistent": plan.persistent, "vcpus": plan.vcpus,
            "mem_mb": plan.mem_mb, "disk_mb": disk_mb, "timeout_ms": plan.timeout_ms,
        }),
        &plan.profiles,
        &plan.names,
    );
    if let Some(o) = details.as_object_mut() {
        // The named network grants given with it (proposal 0019), each as the sandbox object shows it.
        if !asked.net.is_empty() {
            let shown: Map<String, Value> = asked.net.iter().map(|(n, g)| {
                let mut m = crate::net_grants::grant_keys(g);
                m.insert("until".into(), crate::net_grants::until_shown(g.until));
                (n.clone(), Value::Object(m))
            }).collect();
            o.insert("network".into(), Value::Object(shown));
        }
        crate::audit::put_opt(o, "task", plan.task.as_deref());
        crate::audit::env_names(plan.env.keys(), o);
        if let Some(found) = &plan.secret {
            // A trusted client's shape, named and not refused; never the value.
            crate::audit::secret_found(o, found);
        }
        if *widened {
            o.insert("widened".into(), json!(true));
        }
        let git = plan.source_git.as_ref().map(|g| {
            let mut m = serde_json::Map::new();
            crate::audit::put(&mut m, "url", &g.url);
            crate::audit::put_opt(&mut m, "revision", g.revision.as_deref());
            m.insert("depth".into(), json!(g.depth));
            Value::Object(m)
        });
        o.insert("git".into(), json!(git));
        crate::audit::put_opt(o, "from", plan.source_from.as_deref());
        if let Some((env, build)) = origin {
            o.insert("environment".into(), json!({"name": env, "build": build}));
        }
        let granted = with_own(&plan.grants, &plan.own_granted);
        if a.has_caps() || !granted.is_empty() {
            o.insert("grants".into(), json!(granted));
        }
        if !plan.scopes.is_empty() {
            o.insert("scopes".into(), Value::Object(plan.scopes.clone()));
        }
        if !until.is_empty() { o.insert("until".into(), json!(until)); }
        if !plan.limits.is_empty() {
            o.insert("limits".into(), Value::Object(plan.limits.clone()));
        }
        // The client's own capabilities the sandbox was made with: their names, sorted, and
        // nothing else of the part (H-56). At most eight, of at most 68 bytes each, by the
        // field's own check: no cap of its own.
        if !own_names.is_empty() {
            o.insert("own".into(), json!(own_names));
        }
    }
    if undone {
        details["undone"] = json!(true);
    }
    details
}

/// The create's answer: the sandbox object, and, when a `wants` was read, what was left out, its
/// names in order (HS-216): the key is this answer's alone — not stored, and in no other
/// sandbox object.
fn answer(cfg: &crate::config::Config, a: &ClientCfg, asked: Asked, row: &Row, live: &Live) -> Value {
    let show_grants = a.has_caps() || !row.grant_names().is_empty();
    let mut answer = object(cfg, row, Some(live), show_grants);
    if asked.wants_read {
        let mut left_out = asked.left_out;
        left_out.sort();
        answer["left_out"] = json!(left_out.iter().map(|(name, reason)| json!({"name": name, "reason": reason})).collect::<Vec<_>>());
    }
    answer
}

/// A plain exec on the row's guest: the connection is the command's life.
/// Output is kept only as tails (stdout and stderr), for the clone's answer.
struct PlainExit {
    code: Option<i64>,
    signal: Option<String>,
    spawn_failed: bool,
    stdout_tail: Vec<u8>,
    stderr_tail: Vec<u8>,
    timed_out: bool,
}

async fn exec_plain(
    app: &App,
    row: &Row,
    exec: proto::Exec,
    budget: Duration,
) -> Result<PlainExit, AgentError> {
    let id = row.vm_id.clone().ok_or(AgentError::Gone)?;
    let runner = app.runner_of(row).map_err(|_| AgentError::Gone)?;
    let mut a = Agent::open(runner, &id).await?;
    a.send_json(ty::EXEC, &exec).await?;
    a.expect_within(crate::agent::ANSWER_TIMEOUT, ty::STARTED, |_, _| Ok(())).await?;
    let mut out = PlainExit {
        code: None,
        signal: None,
        spawn_failed: false,
        stdout_tail: vec![],
        stderr_tail: vec![],
        timed_out: false,
    };
    let r = tokio::time::timeout(budget, a.expect(ty::EXIT, |t, payload| {
        let tail = if t == ty::STDOUT { &mut out.stdout_tail } else { &mut out.stderr_tail };
        tail.extend_from_slice(&payload);
        if tail.len() > TAIL {
            let cut = tail.len() - TAIL;
            tail.drain(..cut);
        }
        Ok(())
    }))
    .await;
    match r {
        Ok(Ok(payload)) => {
            if let Some(e) = proto::parse::<proto::Exit>(&payload) {
                // As every command's end is read: a signal's exit is 128 + n.
                if let CommandEnd::Exited { code, signal, .. } = crate::command_end(&e) {
                    out.code = code;
                    out.signal = signal;
                }
                out.spawn_failed = e.error.as_deref() == Some("spawn");
            }
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            // The budget is spent: closing the connection ends the command.
            a.close();
            out.timed_out = true;
        }
    }
    Ok(out)
}

/// Undo a create that failed after the guest was made: stopped (its usage
/// ledgered) and deleted, like any non-persistent sandbox.
async fn abandon(app: &App, row: &Row, why: &str) {
    error!(client = %row.client, sandbox = %row.name, why, "create abandoned");
    let row = app.row(row.id).unwrap_or_else(|_| row.clone());
    if let Err(e) = app.delete_row(&row, crate::end::CREATE_FAILED).await {
        warn!(client = %row.client, sandbox = %row.name, code = e.code, "an abandoned create could not be deleted; the sweep deletes it once its row says the create failed, or that it was deleted");
    }
}

/// The delete of a create whose client hung up before the answer could say the name: counted,
/// its event, the row deleted and its guest with it, under `end::CREATE_UNDONE`. Taken once,
/// when either read of the flag saw the hang-up: the one before the pong and the one after it
/// (HS-230) — the hang-up may land in either.
async fn undo_create(app: &App, client: &str, name: &str, row: &Row) {
    warn!(client = %client, sandbox = %name, "created, but the client had hung up before the answer; deleting it");
    let l = [("client", client)];
    app.metrics.inc("hostside_creates_undone_total", &l);
    app.event(client, "create_undone", Some(name), 200, None, 0, 0);
    if let Err(e) = app.delete_row(row, crate::end::CREATE_UNDONE).await {
        warn!(client, sandbox = %name, code = e.code, "could not delete it; the sweep stops it once idle");
    }
}
