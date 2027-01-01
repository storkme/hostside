//! `GET /v1/status`.

use super::{live_map, object, Ctx};
use crate::config::{Config, Profile};
use crate::db::{Row, VISIBLE};
use crate::error::BrokerError;
use crate::{day, month, now, rfc3339, App};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rusqlite::params;
use serde_json::{json, Map, Value};

/// `/v1/status`, with the spec's stable keys. Caps that don't apply are null.
pub(super) async fn status(ctx: &Ctx) -> Result<Response, BrokerError> {
    let (app, client) = (&ctx.app, &*ctx.client);
    // The whole answer by one version, read as the call begins.
    let cfg = app.cfg();
    let a = cfg.client(client);
    let held = Held::read(app, &cfg, client)?;
    let live = live_map(app.as_ref(), &held.rows).await;
    let profiles = a.profile_names();
    // `None` for a trusted client that wrote no `widen`: no rule judges it, so none is shown.
    let rule = a.widen_rule().map(|w| match w {
        crate::config::Widen::TightenOnly => "tighten-only",
        crate::config::Widen::OwnProfiles => "own-profiles",
    });
    // The client's profiles that allow every host (BTreeMap keys: sorted). `deny-all` is none.
    let allow_all: Vec<&String> = a.profiles.keys().filter(|n| a.profile(n) == Some(Profile::AllowAll)).collect();
    let mut answer = json!({
        // What the host runs, the broker's own: its version and, if the build was stamped, the
        // commit it was built from (null if not). Both keys are always there, for every client.
        "version": crate::build_stamp::VERSION,
        "commit": crate::build_stamp::commit(),
        // What its sandboxes run on (HS-257), as the sweep last read the runner's health: the
        // architecture, the image's hash and what it was built without, null without a reading.
        "arch": app.runner_arch(cfg.runner(client)),
        "base": app.runner_image(cfg.runner(client)),
        "base_without": app.runner_without(cfg.runner(client)),
        "client": client,
        // The stable key keeps its name; a client with no budget has none.
        // `budget` is the config's word (2026-12-06), beside it, the same value.
        "cap_group": a.budget,
        "budget": a.budget,
        "profile_rule": rule,
        "profiles": profiles,
        "allow_all_profiles": allow_all,
        "profile_networks": profile_networks(&cfg, client),
        // Names only: a grant's scope and limits are the gateway's to show.
        // BTreeMap keys are sorted; a set's list is sorted and deduplicated.
        "grants": a.grants.keys().collect::<Vec<_>>(),
        "grant_sets": a.grant_sets.iter().map(|(set, names)| {
            let mut names: Vec<&String> = names.iter().collect();
            names.sort();
            names.dedup();
            (set.clone(), json!(names))
        }).collect::<serde_json::Map<String, Value>>(),
        "default_grant_set": a.default_grant_set,
        "usage": {
            "cpu_ms": held.cpu,
            "group_cpu_ms": held.group_cpu,
            "group_cpu_ms_today": held.today,
            "pool_cpu_ms": held.pool,
            "disk_bytes": held.disk_bytes,
            "workspaces": held.workspaces,
            "protected": held.protected,
            "environments": held.environments,
        },
        "caps": caps(&cfg, client),
        "waiting": waiting_calls(app, client),
        // The operator's drain, for every client: null when off (SPEC.md, *Draining a host*).
        "draining": crate::drain::status_value(app),
        "sandboxes": held.rows.iter().map(|r| object(&cfg, r, live.get(&r.id), a.has_caps() || !r.grant_names().is_empty())).collect::<Vec<_>>(),
    });
    if a.trusted {
        as_trusted(app, &cfg, client, &mut answer);
    }
    Ok(Json(answer).into_response())
}

/// What the client holds and has used, read at one moment.
struct Held {
    rows: Vec<Row>,
    disk_bytes: i64,
    workspaces: usize,
    protected: usize,
    environments: i64,
    /// CPU milliseconds: the client's this month, its budget's this month and today, everyone's
    /// this month.
    cpu: i64,
    group_cpu: i64,
    today: i64,
    pool: i64,
}

impl Held {
    fn read(app: &App, cfg: &Config, client: &str) -> Result<Held, BrokerError> {
        let members = cfg.budget_clients(client);
        let all: Vec<&str> = cfg.clients.keys().map(String::as_str).collect();
        let t = now();
        let (m, d) = (month(t), day(t));
        let db = app.db();
        // An environment holds a disk too: it counts in the workspaces and their bytes
        // (SPEC.md, *Caps and accounting*); a disk awaiting deletion counts in neither.
        let environments = db.env_count(client)?;
        let env_bytes = db.env_disk_mb(client)? << 20;
        let rows = db.rows(&format!("agent = ?1 AND {VISIBLE}"), params![client])?;
        let workspaces = rows
            .iter()
            .filter(|r| matches!(r.status.as_str(), "starting" | "running" | "stopped") && r.vm_id.is_some())
            .count();
        let protected = rows
            .iter()
            .filter(|r| r.protected && matches!(r.status.as_str(), "starting" | "running" | "stopped"))
            .count();
        let disk_bytes: i64 = rows
            .iter()
            .filter(|r| matches!(r.status.as_str(), "starting" | "running" | "stopped") && r.vm_id.is_some())
            .filter_map(|r| r.disk_mb)
            .map(|mb| mb << 20)
            .sum::<i64>()
            + env_bytes;
        Ok(Held {
            rows,
            disk_bytes,
            workspaces: workspaces + environments as usize,
            protected,
            cpu: db.usage(&[client], &m)?,
            group_cpu: db.usage(&members, &m)?,
            today: db.usage(&members, &d)?,
            pool: db.usage(&all, &m)?,
            environments,
        })
    }
}

/// What the config says of each profile the client may name (`profiles`), in the config's
/// words: `allow` (the hosts, sorted), or `mode`; and `open_secs`, how long a sandbox on it may
/// keep the network open (the profile's own, else `[sweep] network_open_secs`), only where a limit is
/// enforced: not for a profile whose mode is `deny-all` (no network to close), and not at all when
/// the sweep does not run (`[sweep] interval_secs = 0`), which is what cuts a network.
fn profile_networks(cfg: &Config, client: &str) -> Map<String, Value> {
    let a = cfg.client(client);
    a.profile_names()
        .iter()
        .filter_map(|name| {
            let mut entry = serde_json::Map::new();
            match a.profile(name)? {
                Profile::DenyAll => {
                    entry.insert("mode".into(), json!("deny-all"));
                }
                Profile::AllowAll => {
                    entry.insert("mode".into(), json!("allow-all"));
                }
                Profile::Allow(hosts) => {
                    entry.insert("allow".into(), json!(hosts));
                }
            }
            if cfg.sweep.interval_secs > 0 && !entry.get("mode").is_some_and(|m| m == "deny-all") {
                entry.insert("open_secs".into(), json!(cfg.open_limit(client, name)));
            }
            Some((name.clone(), Value::Object(entry)))
        })
        .collect()
}

/// The client's caps, as the config has them.
fn caps(cfg: &Config, client: &str) -> Value {
    let (a, b) = (cfg.client(client), cfg.budget(client));
    json!({
        "cpu_ms_month": b.cpu_ms_month,
        "cpu_ms_day": b.cpu_ms_day,
        // No pool on the runner: reserved, always null.
        "cpu_ms_month_pool": Value::Null,
        "running": b.max_running,
        "vcpus_per_sandbox": b.vcpus(),
        // For a trusted client, a limit it left out is taken out again (`as_trusted`).
        "timeout_max_ms": a.timeout_max_ms,
        "extend_max_ms": a.extend_max_ms,
        "upload_max_bytes": cfg.limits.upload_max_bytes,
        "stream_byte_cap": cfg.limits.stream_byte_cap,
        "persistent_allowed": a.persistent_allowed,
        "max_persistent": a.persistent_allowed.then_some(a.max_persistent),
        "protected_max": a.persistent_allowed.then_some(a.protected_max),
        // Each size under both its names (2026-12-06), the same value.
        "mem_mb_max": a.mem_mib_max,
        "disk_mb_max": a.disk_mib_max,
        "mem_mib_max": a.mem_mib_max,
        "disk_mib_max": a.disk_mib_max,
        "workspaces_max": cfg.workspaces_max(client),
        "environments_max": a.persistent_allowed.then(|| a.environments_max()),
    })
}

/// SPEC.md, *Trusted clients*, "What it shows": `trusted`, no `profile_rule` unless `widen`
/// is written, and each cap the client has no limit of its own for left out (a `null`
/// keeps its meaning: a cap that does not apply). A client without the key gets none of
/// this: its answer is as it was.
fn as_trusted(app: &App, cfg: &Config, client: &str, answer: &mut Value) {
    let a = cfg.client(client);
    let Value::Object(o) = answer else { unreachable!("json! of an object") };
    o.insert("trusted".into(), json!(true));
    // Whether it may name host names of its own (SPEC.md, *A client's own hosts*).
    o.insert("own_hosts".into(), json!(a.may_name_own()));
    // How busy the host is, everything on it counted: other clients' work and the operator's
    // own show in it, so a client without the key is not told.
    o.insert("host_cpu_wait_percent".into(), json!(app.host_cpu_wait(cfg.runner(client))));
    if a.widen_rule().is_none() {
        o.remove("profile_rule");
    }
    if let Some(Value::Object(caps)) = o.get_mut("caps") {
        let keeps = a.persistent_allowed;
        let left_out: [(&[&str], bool); 9] = [
            (&["vcpus_per_sandbox"], cfg.vcpus_max(client).is_none()),
            (&["mem_mib_max", "mem_mb_max"], a.mem_mib_max().is_none()),
            (&["disk_mib_max", "disk_mb_max"], a.disk_mib_max().is_none()),
            (&["timeout_max_ms"], a.timeout_max_ms().is_none()),
            (&["extend_max_ms"], a.extend_max_ms().is_none()),
            (&["max_persistent"], keeps && a.max_persistent().is_none()),
            (&["protected_max"], keeps && a.protected_max().is_none()),
            (&["environments_max"], keeps && a.environments_max().is_none()),
            (&["workspaces_max"], cfg.workspaces_cap(client).is_none()),
        ];
        for (keys, out) in left_out {
            if out {
                keys.iter().for_each(|k| drop(caps.remove(*k)));
            }
        }
    }
}

/// `GET /v1/status`'s `waiting`: the client's own creates and resumes waiting for room, in
/// the order they arrived, each with how many calls are ahead of it in its queue.
fn waiting_calls(app: &App, client: &str) -> Vec<Value> {
    let at = |t: std::time::SystemTime| {
        rfc3339(t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64))
    };
    app.waiting
        .of_client(client)
        .into_iter()
        .map(|(e, ahead)| {
            // `wait_until` is the arrival plus `wait_ms` (kept on the monotonic clock).
            let wait = e.wait_until.saturating_duration_since(e.arrived_at);
            let mut o = Map::new();
            match &e.kind {
                crate::waiting::Kind::Create => o.insert("kind".into(), json!("create")),
                crate::waiting::Kind::Resume(name) => {
                    o.insert("kind".into(), json!("resume"));
                    o.insert("sandbox".into(), json!(name))
                }
            };
            o.insert("waits_for".into(), json!(e.waits_word()));
            o.insert("arrived_at".into(), json!(at(e.arrived_wall)));
            o.insert("wait_until".into(), json!(at(e.arrived_wall + wait)));
            o.insert("ahead".into(), json!(ahead));
            Value::Object(o)
        })
        .collect()
}
