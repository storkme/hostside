//! SQLite state. One connection behind the App's mutex; nothing here awaits.

use rusqlite::{params, Connection, OptionalExtension, Row as SqlRow, TransactionBehavior};
use std::collections::HashMap;
use crate::drain::Drain;
use std::path::Path;

const PRAGMAS: &str = "
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
-- A commit returns once it is on the disk (SQLite's default, said here): what the audit and
-- the state need. `Unwaited` is the one exception.
PRAGMA synchronous = FULL;
-- A deleted row's bytes are overwritten, not left in a free page of the
-- file (the WAL is another matter: `audit_prune` truncates it, ADR-0009).
PRAGMA secure_delete = ON;
";

const SCHEMA: &str = "
-- This database's own: its tag (the runner's ids are v-<tag>-<n>), and two
-- counters that never go back: `counter` for a sandbox's guest and a session,
-- `cmd_counter` for a command, so no id is ever reused.
-- HS-86: the configured identity is a client, and the Rust side says so, but
-- every `agent` column below keeps its name, with no migration: a renamed
-- column would make a rollback to the previous release fail on this database.
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sandboxes (
    id               INTEGER PRIMARY KEY AUTOINCREMENT, -- never given again: locks, timers and a create's hold are kept by it
    name             TEXT,
    agent            TEXT NOT NULL,
    task             TEXT,
    session_id       TEXT,            -- s-<n>: one boot
    profile          TEXT NOT NULL,
    persistent       INTEGER NOT NULL,
    vcpus            INTEGER NOT NULL,
    created          INTEGER NOT NULL,
    last_used        INTEGER NOT NULL,
    -- starting | running | stopped | failed | deleted | gone
    status           TEXT NOT NULL,
    net_since        INTEGER,         -- when the network last left deny-all
    net_warned       INTEGER NOT NULL DEFAULT 0,
    delete_warned    INTEGER NOT NULL DEFAULT 0,
    reminded         INTEGER NOT NULL,
    snapshot_size    INTEGER,         -- the kept workspace's disk_used_bytes at the stop
    snapshot_expires INTEGER,         -- unix ms: the stop's time + snapshot_expiry_ms
    cwd              TEXT,            -- /work/sandbox
    expires_ms       INTEGER,         -- unix ms the running session times out
    started_ms       INTEGER,         -- unix ms the running session started
    tainted          INTEGER NOT NULL DEFAULT 0,  -- has had an upload from its client; never cleared
    vm_id            TEXT,            -- v-<tag>-<n>, the guest on the runner
    runner           TEXT,            -- which runner
    timeout_ms       INTEGER,         -- the create's, or the last resume's that gave one, clamped: a resume's new lifetime
    env              TEXT,            -- the create's env, JSON, under every command's
    mem_mb           INTEGER,
    disk_mb          INTEGER,
    snapshot_expiry_ms INTEGER,       -- the create's, clamped (persistent only)
    work             TEXT,            -- the workspace at the last boot: rw | ro | none
    grants           TEXT,            -- active capability grant names, JSON array of strings
    cap_enabled      INTEGER NOT NULL DEFAULT 0, -- whether the guest booted with capabilities enabled
    revoked          INTEGER NOT NULL DEFAULT 0, -- sticky operator revoke: never widens again
    held             INTEGER NOT NULL DEFAULT 0, -- an operator's stop holds it: no resume or delete by the client, no sweep
    protected        INTEGER NOT NULL DEFAULT 0, -- the client protected it (a template): no resume or delete by the client, no time expiry, reclaimed last
    logs_until       INTEGER,         -- unix s: its console is served until then once it has ended (SPEC.md, *The console*); set once
    network          TEXT,            -- its last session's names and caps counts as JSON, as its end gave them (bounded as the audit's): served for a sandbox gone or deleted, until logs_until (SPEC.md, *The network counts*)
    own              TEXT,            -- the client's own capabilities its last boot sent (proposal 0013; kept when the session ends, proposal 0016 R-111): their names alone, a JSON array of strings sorted; NULL for none, and after a revoke
    describe         TEXT,            -- the environment's lines for the names it was made with (proposal 0016 R-108): a JSON object, name to line; NULL for none
    boot_asked_ms    INTEGER,         -- HS-251: unix ms a resume asked the runner to boot this row's session_id, its answer not settled; 1 where that session ran when its guest was lost, or as a stray (HS-320); NULL otherwise
    base             TEXT,            -- the image its last boot ran on, as the runner named it (HS-257); NULL when it named none
    net_grants       TEXT,            -- named network grants (proposal 0019): JSON object, name to {profiles, allow, until (unix ms or null), warned}; NULL for none
    timeout_none     INTEGER NOT NULL DEFAULT 0, -- 1: the stored session length is none, a session with no end; read only where timeout_ms is NULL
    no_end_sid       TEXT,            -- the session whose runner said it has no end (its deadline_ms is none); of any other session it says nothing
    cpu_charged_sid  TEXT,            -- the session cpu_charged_ms is of; NULL before any charge
    cpu_charged_ms   INTEGER,         -- active CPU ms of that session already in the ledger, at the sweep's charges and its end (SPEC.md, *Budgets and caps*)
    killed_first     INTEGER NOT NULL DEFAULT 0, -- 1: its create asked killed_first true; each boot is killed first then, whatever the client's setting (the setting is read at each boot, never stored)
    UNIQUE(agent, name)
);
-- Outlives every sandbox and every retention policy. Only generated names
-- advance a base's counter, even when a chosen name ends in digits.
CREATE TABLE IF NOT EXISTS sandbox_names (
    agent TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(name, agent)
);
CREATE TABLE IF NOT EXISTS sandbox_counters (
    agent TEXT NOT NULL, base TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(agent, base)
);
-- Commands the broker started, by the agent's id (c-<n>), on their sandbox.
CREATE TABLE IF NOT EXISTS commands (
    id TEXT PRIMARY KEY, sandbox INTEGER NOT NULL, session TEXT NOT NULL, created INTEGER NOT NULL,
    status TEXT,                      -- running | finished | lost
    started_ms INTEGER, ended_ms INTEGER, exit_code INTEGER, signal TEXT,
    capped INTEGER, log_full INTEGER, oom INTEGER,
    timeout_at INTEGER,               -- unix ms the broker kills it at
    kind TEXT,                        -- attached | detached | plain (attached, as a plain exec)
    timed_out INTEGER                 -- 1: it still ran, as the table had it, when its timeout_at passed
);
CREATE INDEX IF NOT EXISTS sandboxes_session ON sandboxes(session_id);
CREATE INDEX IF NOT EXISTS commands_sandbox ON commands(sandbox);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, time INTEGER NOT NULL, agent TEXT NOT NULL, op TEXT NOT NULL,
    sandbox TEXT, status INTEGER, exit_code INTEGER, bytes_in INTEGER, bytes_out INTEGER
);
-- Per client per UTC day; months are sums of days.
CREATE TABLE IF NOT EXISTS usage (
    agent TEXT NOT NULL, day TEXT NOT NULL, cpu_ms INTEGER NOT NULL, PRIMARY KEY (agent, day)
);
CREATE TABLE IF NOT EXISTS notices (
    id INTEGER PRIMARY KEY, agent TEXT NOT NULL, created INTEGER NOT NULL, acked INTEGER,
    body TEXT NOT NULL, stale_logged INTEGER NOT NULL DEFAULT 0
);
-- The private audit (ADR-0009): what the clients asked of the broker, never
-- logged and never over /v1, pruned after audit.retention_days. Never output,
-- file contents or env values.
CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY,
    at      INTEGER NOT NULL,         -- unix ms
    agent   TEXT NOT NULL,
    sandbox TEXT,                     -- within agent; null where the call had none
    -- command | files_put | files_get | profile | create | stop | resume |
    -- delete | extend | session
    kind    TEXT NOT NULL,
    cmd     TEXT,                     -- a command's row: c-<n>, its end filled in by it
    details TEXT NOT NULL             -- JSON
);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
CREATE INDEX IF NOT EXISTS audit_cmd ON audit(cmd);
-- A session's end, looked for by a sweep that may write it (HS-111): by sandbox and kind.
CREATE INDEX IF NOT EXISTS audit_sandbox_kind ON audit(sandbox, kind);
-- A client's environments (SPEC.md, *Environments*, HS-88): a named, sealed
-- disk on a runner, the defaults a create from it takes, and the record of
-- the sandbox it was made from. `build` comes from meta's `build_counter`,
-- which never goes back.
CREATE TABLE IF NOT EXISTS environments (
    id              INTEGER PRIMARY KEY,
    client          TEXT NOT NULL,
    name            TEXT NOT NULL,
    runner          TEXT NOT NULL,
    vm_id           TEXT NOT NULL,
    build           INTEGER NOT NULL,
    built_ms        INTEGER NOT NULL,
    made_from       TEXT NOT NULL,
    from_name       TEXT,
    from_build      INTEGER,
    base            TEXT,
    recipe          TEXT,
    disk_mb         INTEGER NOT NULL,
    disk_used_bytes INTEGER,
    defaults        TEXT NOT NULL,
    profile         TEXT NOT NULL,
    grants          TEXT,
    grant_scopes    TEXT,
    tainted         INTEGER NOT NULL DEFAULT 0,
    logs_until      INTEGER,
    last_create_ms  INTEGER,
    UNIQUE (client, name)
);
-- An environment's disk the broker owes its runner a delete of: the old disk
-- of a replaced environment, or a deleted one's, until the runner's delete
-- answers 204 or not_found. Counts against no cap of the client's.
CREATE TABLE IF NOT EXISTS disks_to_delete (
    vm_id      TEXT PRIMARY KEY,
    client     TEXT NOT NULL,
    runner     TEXT NOT NULL,
    since_ms   INTEGER NOT NULL,
    logs_until INTEGER
);
-- The operator's drain switch (SPEC.md, *Draining a host*): at most one row. Unix seconds. The
-- switch is on while now is before `until`; a row past its time is as good as none.
CREATE TABLE IF NOT EXISTS drain (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    since  INTEGER NOT NULL,
    until  INTEGER NOT NULL,
    reason TEXT
);
";

/// Columns of `sandboxes` and `commands` added since their first versions
/// (`CREATE TABLE IF NOT EXISTS` leaves an older table as it was). Added to
/// an existing database at open.
const ADDED: &[(&str, &str, &str)] = &[
    ("sandboxes", "started_ms", "INTEGER"),
    ("sandboxes", "tainted", "INTEGER NOT NULL DEFAULT 0"),
    ("sandboxes", "vm_id", "TEXT"),
    ("sandboxes", "runner", "TEXT"),
    ("sandboxes", "timeout_ms", "INTEGER"),
    ("sandboxes", "env", "TEXT"),
    ("sandboxes", "mem_mb", "INTEGER"),
    ("sandboxes", "disk_mb", "INTEGER"),
    ("sandboxes", "snapshot_expiry_ms", "INTEGER"),
    ("sandboxes", "work", "TEXT"),
    ("sandboxes", "grants", "TEXT"),
    ("sandboxes", "cap_enabled", "INTEGER NOT NULL DEFAULT 0"),
    ("sandboxes", "revoked", "INTEGER NOT NULL DEFAULT 0"),
    ("sandboxes", "held", "INTEGER NOT NULL DEFAULT 0"),
    ("sandboxes", "logs_until", "INTEGER"),
    ("sandboxes", "network", "TEXT"),
    ("sandboxes", "grant_scopes", "TEXT"),
    ("sandboxes", "protected", "INTEGER NOT NULL DEFAULT 0"),
    ("sandboxes", "environment", "TEXT"),
    ("sandboxes", "environment_build", "INTEGER"),
    ("sandboxes", "audit_asked", "INTEGER NOT NULL DEFAULT 0"),
    ("sandboxes", "grant_limits", "TEXT"),
    ("sandboxes", "grant_until", "TEXT"),
    // A sandbox's own host names (HS-157): a JSON array, NULL for none.
    ("sandboxes", "names", "TEXT"),
    // An environment's kept names: its build sandbox's last, judged at the PUT (HS-157).
    ("environments", "names", "TEXT"),
    // The running session's own capabilities, names alone (proposal 0013, the broker's part,
    // stage 2): a JSON array of strings sorted; NULL for none. A database from before it has
    // none anywhere, which reads as no names.
    ("sandboxes", "own", "TEXT"),
    // The environment's lines for the names a sandbox was made with (proposal 0016, `R-108`): a
    // JSON object; NULL for none, as every row from before it reads.
    ("sandboxes", "describe", "TEXT"),
    // HS-251: unix ms a resume asked the runner to boot this row's session_id and the broker has
    // not settled what came of it; NULL otherwise. The mark alone is the trigger that records a
    // boot whose answer was lost: the audit's rows are pruned, so its silence proves nothing.
    ("sandboxes", "boot_asked_ms", "INTEGER"),
    ("sandboxes", "base", "TEXT"),
    // Why a `stopped` row is stopped: the `reason` of its `stopped` notice, or `stop` for the
    // client's own. NULL for every other status, and for a row a broker from before the column
    // stopped, as it is for an end the broker has no word for.
    ("sandboxes", "stopped_reason", "TEXT"),
    // Named network grants (proposal 0019): a JSON object by name; NULL for none.
    ("sandboxes", "net_grants", "TEXT"),
    // A session with no end: the stored length is "none", and the running session's runner said
    // it has none (`no_end_sid`, that session's id). 0 and NULL in every row from before. A broker
    // from before reads neither column: it sees such a row's timeout_ms and expires_ms, both NULL.
    ("sandboxes", "timeout_none", "INTEGER NOT NULL DEFAULT 0"),
    ("sandboxes", "no_end_sid", "TEXT"),
    // The CPU already charged to a session, and which session that is: a figure of another
    // session reads as none, so a session started by a broker from before (or one that went
    // back to it) is charged from 0.
    ("sandboxes", "cpu_charged_sid", "TEXT"),
    ("sandboxes", "cpu_charged_ms", "INTEGER"),
    // The create asked `"killed_first": true` (HS-360). 0 in every row from before: such a
    // sandbox is killed first only while its client's setting says so, as one that left it out.
    ("sandboxes", "killed_first", "INTEGER NOT NULL DEFAULT 0"),
    ("commands", "status", "TEXT"),
    ("commands", "started_ms", "INTEGER"),
    ("commands", "ended_ms", "INTEGER"),
    ("commands", "exit_code", "INTEGER"),
    ("commands", "signal", "TEXT"),
    ("commands", "capped", "INTEGER"),
    ("commands", "log_full", "INTEGER"),
    ("commands", "oom", "INTEGER"),
    ("commands", "timeout_at", "INTEGER"),
    ("commands", "kind", "TEXT"),
    ("commands", "timed_out", "INTEGER"),
];

/// Statuses that mean "this name is ours and may have a guest on a runner".
pub const LIVE: &str = "status IN ('starting','running','stopped')";
/// Statuses a client can see: LIVE, plus `gone`.
pub const VISIBLE: &str = "status IN ('starting','running','stopped','gone')";
/// Statuses that count against running caps.
pub const ACTIVE: &str = "status IN ('starting','running')";

#[derive(Debug, Clone)]
pub struct Row {
    pub id: i64,
    pub name: String,
    pub client: String,
    pub task: Option<String>,
    pub session_id: Option<String>,
    pub profile: String,
    /// The sandbox's own host names (HS-157; the column `names`, the key `allow`): a JSON array; NULL for none ([`crate::profiles::decode_names`]).
    pub allow: Option<String>,
    pub persistent: bool,
    pub vcpus: i64,
    pub created: i64,
    pub last_used: i64,
    pub status: String,
    pub net_since: Option<i64>,
    /// The limit, in seconds, the last warning was given under; 0 for none.
    pub net_warned: i64,
    /// The time (unix s) the warning of its deletion for its unused time gave; 0 while no
    /// warning stands. A 1 written by an older broker, which stored only that it warned, is a
    /// time long past: warned, and judged by the limit alone.
    pub delete_warned: i64,
    pub reminded: i64,
    pub snapshot_size: Option<i64>,
    pub snapshot_expires: Option<i64>,
    pub cwd: Option<String>,
    pub expires_ms: Option<i64>,
    /// The runner said the running session has no end (`expires_ms` is then NULL).
    pub expires_none: bool,
    pub started_ms: Option<i64>,
    pub tainted: bool,
    pub vm_id: Option<String>,
    pub runner: Option<String>,
    pub timeout_ms: Option<i64>,
    /// The stored session length is `"none"`: [`Row::length`].
    pub timeout_none: bool,
    pub env: Option<String>,
    pub mem_mb: Option<i64>,
    pub disk_mb: Option<i64>,
    pub snapshot_expiry_ms: Option<i64>,
    pub work: Option<String>,
    pub grants: Option<String>,
    pub cap_enabled: bool,
    pub revoked: bool,
    pub held: bool,
    /// Unix s: once the sandbox has ended for good (a non-persistent one's stop, any one's
    /// delete), its console is served until then. Set once, never moved.
    pub logs_until: Option<i64>,
    /// The effective scopes of the grants narrowed on this sandbox (JSON object, capability to
    /// scope); a grant not in it has its configured scope (HS-64).
    pub grant_scopes: Option<String>,
    /// The client protected this (stopped, persistent) sandbox: it is a template. Its client may
    /// neither resume nor delete it until it unprotects it; no time limit deletes it, and
    /// disk pressure reclaims it last (SPEC.md, *Protected sandboxes*).
    pub protected: bool,
    /// The environment this sandbox was made from, and its build (HS-88): its origin, kept
    /// after the environment is replaced or deleted.
    pub environment: Option<String>,
    pub environment_build: Option<i64>,
    /// HS-111: whether the current session's boot was asked `audit_connections` (the client's
    /// setting, to a runner whose health said it keeps records). The session's end compares it
    /// with what the guest object reports: asked and not kept is a session the setting could
    /// not be honored for, recorded off and lost.
    pub audit_asked: bool,
    /// The `per_minute` and `concurrent` this sandbox's own request gave its grants (JSON object,
    /// capability to `{per_minute?, concurrent?}`); a grant not in it has the client's (HS-159).
    pub grant_limits: Option<String>,
    pub grant_until: Option<String>,
    /// The names of the client's own capabilities the running session has (proposal 0013, stage 2):
    /// a JSON array of strings, sorted; NULL when it has none or has been revoked
    /// ([`Row::own_names`]). The names remain after a session stops. The names alone: no definition and no key is kept anywhere
    /// (H-56).
    pub own: Option<String>,
    /// The lines the environment it was made from gave its names (proposal 0016, `R-108`), as at
    /// the create: a JSON object, name to line, for the names granted or held then; NULL for none.
    /// Kept across every end, as the names are.
    pub describe: Option<String>,
    /// HS-251: unix ms a resume asked the runner to boot this row's `session_id`, its answer not
    /// settled; NULL otherwise, as every row from before the column reads. Set with the pending
    /// session id before `runner.start`, cleared when the row is written `running`, and settled
    /// by [`crate::sweep::settle_boot_asked`]: a boot whose answer was lost is charged and
    /// audited once, from this mark alone.
    pub boot_asked_ms: Option<i64>,
    /// The image its last boot ran on (HS-257), as the runner's guest object named it.
    pub base: Option<String>,
    /// Why it is `stopped` ([`crate::stopped`]): the `reason` of its `stopped` notice, `stop` for
    /// the client's own stop, which sends none. Read only of a `stopped` row ([`crate::api::object`]):
    /// a row that runs again clears it ([`Db::resumed`]), and one a broker from before the column
    /// stopped has none.
    pub stopped_reason: Option<String>,
    /// The named network grants (proposal 0019; [`crate::net_grants::decode`]); the row's
    /// `profile`, `allow`, `net_since` and `net_warned` are the grant `default`.
    pub net_grants: Option<String>,
    /// Its create asked `"killed_first": true` (HS-360): every boot of it is killed first,
    /// whatever its client's setting then. False for a create that left it out (the client's
    /// setting, read at each boot, decides) and for every row from before the column.
    pub killed_first: bool,
}

impl Row {
    /// The stored session length, which a resume that asks for none reuses: `"none"`, or the
    /// number, or none stored.
    pub fn length(&self) -> Option<crate::rules::Length> {
        if self.timeout_none {
            return Some(crate::rules::Length::NoEnd);
        }
        self.timeout_ms.and_then(|ms| u64::try_from(ms).ok()).map(crate::rules::Length::Ms)
    }

    /// What the sandbox object's `expires_at` says of a running session: `"none"` when its
    /// runner said it has no end, else its time; null when not running.
    pub fn no_end_now(&self) -> bool {
        self.status == "running" && self.expires_none
    }

    /// When a kept workspace whose sandbox stops at `at` (unix ms) expires; `None`: never.
    pub fn expiry_from(&self, at: i64) -> Option<i64> {
        self.snapshot_expiry_ms.filter(|ms| *ms > 0).map(|ms| at.saturating_add(ms))
    }

    /// [`Row::describe`]'s lines for the names it has now, granted or held.
    pub fn describe_now(&self) -> serde_json::Map<String, serde_json::Value> {
        let names: Vec<String> = self.grant_names().into_iter().chain(self.own_names()).collect();
        self.describe
            .as_deref()
            .and_then(|d| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(d).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|(n, _)| names.contains(n))
            .collect()
    }
    /// The create's `env`, parsed.
    pub fn env_map(&self) -> serde_json::Map<String, serde_json::Value> {
        self.env
            .as_deref()
            .and_then(|e| serde_json::from_str(e).ok())
            .unwrap_or_default()
    }

    /// The limits this sandbox holds for its grants, parsed. Fails closed like
    /// [`Self::grant_scopes`]: stored limits that cannot be read are `broker_internal`, never the
    /// client's (higher) numbers.
    pub fn grant_limits(&self) -> Result<crate::sandbox_limits::Limits, crate::error::BrokerError> {
        match self.grant_limits.as_deref() {
            None => Ok(Default::default()),
            Some(g) => serde_json::from_str(g).map_err(|_| {
                tracing::error!(client = %self.client, sandbox = %self.name, "the stored grant limits are unreadable");
                crate::error::BrokerError::new(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "broker_internal",
                    "the stored limits of this sandbox's grants are unreadable; see the broker's log",
                )
            }),
        }
    }

    pub fn grant_until(&self) -> Result<std::collections::BTreeMap<String, i64>, crate::error::BrokerError> {
        match self.grant_until.as_deref() {
            None => Ok(Default::default()),
            Some(g) => serde_json::from_str(g).map_err(|_| {
                tracing::error!(client = %self.client, sandbox = %self.name, "the stored grant end times are unreadable");
                crate::error::BrokerError::internal()
            }),
        }
    }

    /// The narrowed grants' effective scopes, parsed.
    /// Fails closed: stored scopes that cannot be read are `broker_internal`, never the
    /// (wider) configured scopes.
    pub fn grant_scopes(&self) -> Result<crate::narrow::Scopes, crate::error::BrokerError> {
        match self.grant_scopes.as_deref() {
            None => Ok(Default::default()),
            Some(g) => serde_json::from_str(g).map_err(|_| {
                tracing::error!(client = %self.client, sandbox = %self.name, "the stored grant scopes are unreadable");
                crate::error::BrokerError::new(
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "broker_internal",
                    "the stored scopes of this sandbox's grants are unreadable; see the broker's log",
                )
            }),
        }
    }

    /// Active capability grant names, parsed from the stored JSON array of strings.
    pub fn grant_names(&self) -> Vec<String> {
        self.grants
            .as_deref()
            .and_then(|g| serde_json::from_str::<Vec<String>>(g).ok())
            .unwrap_or_default()
    }

    /// The names of the client's own capabilities the sandbox holds: the part its last boot
    /// carried, sorted as they were kept, kept across a stop (proposal 0016, `R-111`); none for a
    /// row that keeps none, and for a value that cannot be read (the broker wrote it).
    pub fn own_names(&self) -> Vec<String> {
        self.own
            .as_deref()
            .and_then(|g| serde_json::from_str::<Vec<String>>(g).ok())
            .unwrap_or_default()
    }

    /// The stored grants that are the host's: every granted name its `own` does not have
    /// (proposal 0016, `R-111`). A stored granted name is the client's exactly when `own` has it.
    pub fn menu_grants(&self) -> Vec<String> {
        let own = self.own_names();
        self.grant_names().into_iter().filter(|g| !own.contains(g)).collect()
    }

    /// The names among `grants` whose time limit (*A grant with a time limit*) had passed at `at`,
    /// unix ms: over, whether or not the timer has taken them from the row yet.
    pub fn overdue_grants(&self, at: i64) -> Result<Vec<String>, crate::error::BrokerError> {
        Ok(self.grant_until()?.into_iter().filter(|(_, end)| *end <= at).map(|(name, _)| name).collect())
    }

    /// The stored grants that are the client's: every granted name its `own` has.
    pub fn own_granted(&self) -> Vec<String> {
        let own = self.own_names();
        self.grant_names().into_iter().filter(|g| own.contains(g)).collect()
    }
}

const COLS: &str = "id, name, agent, task, session_id, profile, persistent, vcpus, created, last_used, \
                    status, net_since, net_warned, delete_warned, reminded, snapshot_size, \
                    snapshot_expires, cwd, expires_ms, started_ms, tainted, vm_id, runner, timeout_ms, \
                    env, mem_mb, disk_mb, snapshot_expiry_ms, work, grants, cap_enabled, revoked, held, logs_until, grant_scopes, protected, \
                    environment, environment_build, grant_limits, names, audit_asked, own, describe, grant_until, boot_asked_ms, base, stopped_reason, net_grants, timeout_none, no_end_sid, killed_first";

fn row(r: &SqlRow) -> rusqlite::Result<Row> {
    Ok(Row {
        id: r.get(0)?,
        name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        client: r.get(2)?,
        task: r.get(3)?,
        session_id: r.get(4)?,
        profile: r.get(5)?,
        persistent: r.get(6)?,
        vcpus: r.get(7)?,
        created: r.get(8)?,
        last_used: r.get(9)?,
        status: r.get(10)?,
        net_since: r.get(11)?,
        net_warned: r.get(12)?,
        delete_warned: r.get(13)?,
        reminded: r.get(14)?,
        snapshot_size: r.get(15)?,
        snapshot_expires: r.get(16)?,
        cwd: r.get(17)?,
        expires_ms: r.get(18)?,
        started_ms: r.get(19)?,
        tainted: r.get(20)?,
        vm_id: r.get(21)?,
        runner: r.get(22)?,
        timeout_ms: r.get(23)?,
        env: r.get(24)?,
        mem_mb: r.get(25)?,
        disk_mb: r.get(26)?,
        snapshot_expiry_ms: r.get(27)?,
        work: r.get(28)?,
        grants: r.get(29)?,
        cap_enabled: r.get(30)?,
        revoked: r.get(31)?,
        held: r.get(32)?,
        logs_until: r.get(33)?,
        grant_scopes: r.get(34)?,
        protected: r.get(35)?,
        environment: r.get(36)?,
        environment_build: r.get(37)?,
        grant_limits: r.get(38)?,
        grant_until: r.get(43)?,
        allow: r.get(39)?,
        audit_asked: r.get(40)?,
        own: r.get(41)?,
        describe: r.get(42)?,
        boot_asked_ms: r.get(44)?,
        base: r.get(45)?,
        stopped_reason: r.get(46)?,
        net_grants: r.get(47)?,
        // A number beside a "none" was written by a broker from before the "none" columns, after
        // it: the number is the newer. The session's own "none" is kept with the session's id,
        // which that broker's next boot changes.
        timeout_none: r.get::<_, bool>(48)? && r.get::<_, Option<i64>>("timeout_ms")?.is_none(),
        expires_none: r.get::<_, Option<String>>(49)?.is_some_and(|sid| r.get::<_, Option<String>>("session_id").is_ok_and(|now| now == Some(sid)))
            && r.get::<_, Option<i64>>("expires_ms")?.is_none(),
        killed_first: r.get(50)?,
    })
}

/// An environment's row (SPEC.md, *Environments*).
#[derive(Debug, Clone, PartialEq)]
pub struct Env {
    pub id: i64,
    pub client: String,
    pub name: String,
    /// The runner its disk is on: the build sandbox's.
    pub runner: String,
    /// Its disk: the build sandbox's guest, sealed.
    pub vm_id: String,
    pub build: i64,
    pub built_ms: i64,
    /// The sandbox it was made from, by name.
    pub made_from: String,
    /// The environment that sandbox was made from, and its build then.
    pub from_name: Option<String>,
    pub from_build: Option<i64>,
    /// The image the runner booted its build sandbox from, as the seal said; null when the
    /// runner reported none.
    pub base: Option<String>,
    pub recipe: Option<String>,
    pub disk_mb: i64,
    pub disk_used_bytes: Option<i64>,
    /// The `sandbox` defaults, as JSON (an object, `{}` for none), clamped as a create's.
    pub defaults: String,
    /// The build sandbox's profile and grants at the `PUT`: what a create from it is judged
    /// against, as a `source.from` create against its source.
    pub profile: String,
    /// The build sandbox's own names at the `PUT` (a JSON array; NULL for none), kept as its profile is.
    pub allow: Option<String>,
    pub grants: Option<String>,
    pub grant_scopes: Option<String>,
    pub tainted: bool,
    /// Unix s: the build sandbox's console is kept until then (its `logs_until`).
    pub logs_until: Option<i64>,
    /// Unix ms of the last create from it; null for none yet.
    pub last_create_ms: Option<i64>,
}

impl Env {
    /// The stored defaults, parsed (`{}` when unreadable: they were written by the broker).
    pub fn defaults_map(&self) -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_str(&self.defaults).unwrap_or_default()
    }

    /// The record's grant names.
    pub fn grant_names(&self) -> Vec<String> {
        self.grants
            .as_deref()
            .and_then(|g| serde_json::from_str::<Vec<String>>(g).ok())
            .unwrap_or_default()
    }

    /// The record's narrowed scopes; unreadable ones are `broker_internal`, never wider.
    pub fn grant_scopes(&self) -> Result<crate::narrow::Scopes, crate::error::BrokerError> {
        match self.grant_scopes.as_deref() {
            None => Ok(Default::default()),
            Some(g) => serde_json::from_str(g).map_err(|_| {
                tracing::error!(environment = %self.name, client = %self.client, "the stored grant scopes are unreadable");
                crate::error::BrokerError::internal()
            }),
        }
    }

    /// Its use (SPEC.md, *Environments under disk pressure*): the later of its build and its
    /// last create, one time for the disk pressure's order and its minimum age.
    pub fn last_use_ms(&self) -> i64 {
        self.last_create_ms.unwrap_or(self.built_ms).max(self.built_ms)
    }

    /// [`Self::last_use_ms`] in whole Unix seconds, the unit of the sweep's clock: the minimum
    /// age is judged in one unit, so one built earlier in the pass's own second is 0 s old.
    pub fn last_use_secs(&self) -> i64 {
        self.last_use_ms().div_euclid(1000)
    }
}

const ECOLS: &str = "id, client, name, runner, vm_id, build, built_ms, made_from, from_name, from_build, base, \
                     recipe, disk_mb, disk_used_bytes, defaults, profile, grants, grant_scopes, tainted, logs_until, \
                     last_create_ms, names";

fn env_row(r: &SqlRow) -> rusqlite::Result<Env> {
    Ok(Env {
        id: r.get(0)?,
        client: r.get(1)?,
        name: r.get(2)?,
        runner: r.get(3)?,
        vm_id: r.get(4)?,
        build: r.get(5)?,
        built_ms: r.get(6)?,
        made_from: r.get(7)?,
        from_name: r.get(8)?,
        from_build: r.get(9)?,
        base: r.get(10)?,
        recipe: r.get(11)?,
        disk_mb: r.get(12)?,
        disk_used_bytes: r.get(13)?,
        defaults: r.get(14)?,
        profile: r.get(15)?,
        grants: r.get(16)?,
        grant_scopes: r.get(17)?,
        tainted: r.get(18)?,
        logs_until: r.get(19)?,
        last_create_ms: r.get(20)?,
        allow: r.get(21)?,
    })
}

/// A disk awaiting deletion (`disks_to_delete`).
#[derive(Debug, Clone, PartialEq)]
pub struct Owed {
    pub vm_id: String,
    pub client: String,
    pub runner: String,
    pub since_ms: i64,
    pub logs_until: Option<i64>,
}

fn owed_row(r: &SqlRow) -> rusqlite::Result<Owed> {
    Ok(Owed { vm_id: r.get(0)?, client: r.get(1)?, runner: r.get(2)?, since_ms: r.get(3)?, logs_until: r.get(4)? })
}

/// What a `PUT` commits: the new environment's row but for its `build`, `logs_until` and
/// `id`, which the commit gives it.
#[derive(Debug, Clone)]
pub struct NewEnv {
    pub client: String,
    pub name: String,
    pub runner: String,
    pub vm_id: String,
    pub built_ms: i64,
    pub made_from: String,
    pub from_name: Option<String>,
    pub from_build: Option<i64>,
    pub base: Option<String>,
    pub recipe: Option<String>,
    pub disk_mb: i64,
    pub disk_used_bytes: Option<i64>,
    pub defaults: String,
    pub profile: String,
    pub allow: Option<String>,
    pub grants: Option<String>,
    pub grant_scopes: Option<String>,
    pub tainted: bool,
}

/// How a command ended, as the table keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandEnd {
    /// The agent said its exit: the code (128 + n for a signal), the signal's name.
    Exited { code: Option<i64>, signal: Option<String>, capped: bool, log_full: bool, oom: bool },
    /// The agent could not spawn it: `finished`, with a null code.
    NotSpawned,
    /// Its end was not heard: the guest went, or did not say it when it was due.
    Lost,
}

impl CommandEnd {
    pub fn code(&self) -> Option<i64> {
        match self {
            CommandEnd::Exited { code, .. } => *code,
            CommandEnd::NotSpawned | CommandEnd::Lost => None,
        }
    }

    /// Whether the agent cut its log at the agent's own cap.
    pub fn capped(&self) -> bool {
        matches!(self, CommandEnd::Exited { capped: true, .. })
    }
}


/// A command as the table keeps it: the broker's record, which outlives the
/// agent's pruning.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CmdRow {
    pub id: String,
    pub sandbox: i64,
    pub session: String,
    pub created: i64,
    pub status: String,
    pub started_ms: Option<i64>,
    pub ended_ms: Option<i64>,
    pub exit_code: Option<i64>,
    pub signal: Option<String>,
    pub capped: bool,
    pub log_full: bool,
    pub oom: bool,
    pub timeout_at: Option<i64>,
    pub kind: String,
    /// The table still had it running when its `timeout_at` passed (`Db::mark_timed_out`).
    pub timed_out: bool,
}

const CCOLS: &str = "id, sandbox, session, created, COALESCE(status, 'lost'), started_ms, ended_ms, exit_code, \
                    signal, COALESCE(capped, 0), COALESCE(log_full, 0), COALESCE(oom, 0), timeout_at, \
                    COALESCE(kind, 'attached'), COALESCE(timed_out, 0)";

fn cmd_row(r: &SqlRow) -> rusqlite::Result<CmdRow> {
    Ok(CmdRow {
        id: r.get(0)?,
        sandbox: r.get(1)?,
        session: r.get(2)?,
        created: r.get(3)?,
        status: r.get(4)?,
        started_ms: r.get(5)?,
        ended_ms: r.get(6)?,
        exit_code: r.get(7)?,
        signal: r.get(8)?,
        capped: r.get(9)?,
        log_full: r.get(10)?,
        oom: r.get(11)?,
        timeout_at: r.get(12)?,
        kind: r.get(13)?,
        timed_out: r.get(14)?,
    })
}

/// What a resume writes to its row ([`Db::resumed`]).
pub struct Resumed<'a> {
    /// The new session, when the resume booted one; else the row keeps the one it runs.
    pub sid: Option<&'a str>,
    /// The profiles and the client's own hosts, as their columns hold them.
    pub profile: &'a str,
    pub names: Option<&'a str>,
    pub now: i64,
    pub net_since: Option<i64>,
    pub net_warned: i64,
    pub started_ms: Option<i64>,
    pub expires_ms: Option<i64>,
    /// The runner said the session has no end.
    pub expires_none: bool,
    pub work: Option<&'a str>,
    pub audit_asked: bool,
    /// The resume's own timeout, else the row's stays.
    pub timeout: Option<crate::rules::Length>,
    /// The resume's own label, else the row's stays.
    pub task: Option<&'a str>,
}

pub struct Db {
    pub conn: Connection,
    /// Resumes in flight: row id -> (client, vcpus). They count against caps.
    pub resuming: HashMap<i64, (String, i64)>,
    /// Open streams per row; a sandbox with any is not idle.
    pub inflight: HashMap<i64, u32>,
    /// The drain switch's row, kept beside the table so that an admission, under this lock, reads
    /// no file (`drain_on`). Written only with the table (`set_drain`, `clear_drain`).
    drain: Option<Drain>,
    /// Counts the times the switch went on: the same number twice says it was never off between.
    drain_epoch: u64,
    /// A truncate of the write-ahead log after an env was cleared could not finish (a reader
    /// held the log): the sweep tries again each pass ([`Db::wipe_wal_owed`]).
    pub wal_owed: std::sync::atomic::AtomicBool,
    /// When a touch was last waited for and put what came before it on the disk; none since the
    /// start at first ([`Db::touch_by`]).
    touch_waited: std::cell::Cell<Option<std::time::Instant>>,
    /// For the tests: the next `put_env` fails before its commit, and rolls back.
    #[cfg(feature = "test-hooks")]
    pub fail_env_commit: bool,
    /// Set: the next read of an environment `put_env` has just written fails.
    #[cfg(feature = "test-hooks")]
    pub fail_env_readback: bool,
}

/// `PRAGMA synchronous` as SQLite reads it back: FULL.
const FULL: i64 = 2;

fn synchronous(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("PRAGMA synchronous", [], |r| r.get(0))
}

/// How old (s) the stored `last_used` may be for a touch to go unwaited ([`Unwaited`]), and how
/// long ago the last touch that was waited for ([`Db::touch_waited`]). Together they bound what a
/// power cut takes back, whenever the kernel writes. The waited one put every write before it on
/// the disk, so those lost all came in the 60 s after it, and the use left is under 60 s older
/// than the first of them: a last use goes back by two minutes at most. The sweep goes by that
/// use (deletion for being unused, reclaim under disk pressure). The cost is one waited touch a
/// minute for the whole host, and one for a sandbox's first use after a quiet minute.
const UNWAITED_TOUCH_SECS: i64 = 60;

/// While this lives, a commit does not wait for the disk (`synchronous = NORMAL`): for the
/// request log's rows and `last_used` alone, which every call writes and a slow disk made every
/// call wait for (HS-273). A touch that takes back a warning, or comes after a quiet minute, is
/// waited for, and so is one a minute for the whole host ([`Db::touch_by`]). Such a commit is in
/// the log's file, so a broker that dies loses nothing. A host that does may lose the newest
/// request-log rows, and set a last use back by two minutes at most; never a warning's answer,
/// the audit or the state, nor one of these that a later commit of those followed, since that
/// one's sync is of the whole log.
///
/// Made and dropped inside one method of [`Db`], so under one hold of the App's mutex: no other
/// write runs meanwhile. A broker that cannot set the connection back stops, rather than go on
/// writing its audit this way; the next one opens it anew.
struct Unwaited<'a>(&'a Connection);

impl<'a> Unwaited<'a> {
    fn on(conn: &'a Connection) -> Self {
        // Refused inside a transaction, for one: the write is then made as any other.
        if let Err(e) = conn.execute_batch("PRAGMA synchronous = NORMAL") {
            tracing::warn!(error = %e, "a request-log or last-used write waits for the disk: synchronous was not set");
        }
        Unwaited(conn)
    }
}

impl Drop for Unwaited<'_> {
    fn drop(&mut self) {
        // The level read back decides: inside a transaction the set is refused though it is FULL.
        let set = self.0.execute_batch("PRAGMA synchronous = FULL");
        let level = synchronous(self.0);
        if !matches!(level, Ok(FULL)) {
            tracing::error!(?set, ?level, "the database was not set back to synchronous = FULL: the broker stops, so that no audit row is written without it");
            std::process::exit(1);
        }
    }
}

/// `PRAGMA wal_checkpoint(TRUNCATE)`, best effort: whether it finished. A reader holding the
/// log keeps it from finishing (SQLite answers `busy` in the row, not an error); the wait for
/// one is 100 ms, not the connection's `busy_timeout` (5 s, restored after), since the caller
/// holds the broker's database lock and every other call waits behind it.
fn truncate_wal(conn: &Connection) -> bool {
    let was: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap_or(5000);
    let _ = conn.busy_timeout(std::time::Duration::from_millis(100));
    let r = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0));
    let _ = conn.busy_timeout(std::time::Duration::from_millis(u64::try_from(was).unwrap_or(5000)));
    match r {
        Ok(0) => true,
        Ok(_) => {
            tracing::warn!("the write-ahead log was not truncated: a reader held it; the sweep tries again");
            false
        }
        Err(e) => {
            tracing::warn!(error = %e, "the write-ahead log was not truncated; the sweep tries again");
            false
        }
    }
}

/// `meta`'s key for an environment's disk its runner no longer had ([`Db::remove_env_build`]).
fn lost_disk_key(vm_id: &str) -> String {
    format!("lost_disk:{vm_id}")
}

/// What the table knows of the end of a guest that nothing live names ([`Db::ended`]).
pub enum EndRecord {
    /// Its row is `deleted`, or `failed`: a create the broker gave up on.
    Decided(Box<Row>),
    /// Its row says neither: the runner had lost it (`gone`).
    Undecided(Box<Row>),
    /// The disk of an environment that was removed because its runner no longer had it:
    /// `<client>/<name> build <n>`.
    LostDisk(String),
    NoRecord,
}

/// The next number of a counter in `meta`.
fn bump_in(conn: &Connection, key: &str) -> rusqlite::Result<i64> {
    let n: i64 = conn.query_row(
        "SELECT CAST(value AS INTEGER) FROM meta WHERE key = ?1",
        params![key],
        |r| r.get(0),
    )?;
    conn.execute("UPDATE meta SET value = ?1 WHERE key = ?2", params![(n + 1).to_string(), key])?;
    Ok(n + 1)
}

impl Db {
    fn schema(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(SCHEMA)?;
        for (table, col, decl) in ADDED {
            let have: Vec<String> = conn
                .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            if !have.iter().any(|h| h == col) {
                conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {decl}"))?;
            }
        }
        Ok(())
    }

    pub fn open(path: &Path) -> rusqlite::Result<Db> {
        let mut conn = Connection::open(path)?;
        private(path);
        conn.execute_batch(PRAGMAS)?;
        // One transaction, so an upgrade interrupted at any point leaves the database as it
        // was (the journal undoes what was written). IMMEDIATE takes the write lock at once,
        // where the busy timeout applies, not at the first write of a deferred transaction,
        // where another's write in between fails it at once.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::schema(&tx)?;
        // SQLite cannot drop a UNIQUE column constraint. Rebuild once, after
        // ADDED, copying by column name (old databases have different orders).
        // Keep row ids, command references and live runner/session ids intact.
        let global: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_index_list('sandboxes') i
             WHERE i.[unique] AND (SELECT group_concat(name) FROM pragma_index_info(i.name)) = 'name')",
            [], |r| r.get(0),
        )?;
        if global {
            tx.execute_batch("ALTER TABLE sandboxes RENAME TO old_sandboxes;
                              DROP INDEX IF EXISTS sandboxes_session;")?;
            Self::schema(&tx)?;
            // Every column the two have, from the tables themselves: a list kept here would
            // lose what it leaves out (COLS does: `network`).
            let cols: String = tx.query_row(
                "SELECT group_concat(name, ', ') FROM pragma_table_info('sandboxes')
                 WHERE name IN (SELECT name FROM pragma_table_info('old_sandboxes'))",
                [], |r| r.get(0),
            )?;
            tx.execute_batch(&format!(
                "INSERT INTO sandboxes ({cols}) SELECT {cols} FROM old_sandboxes;
                 DROP TABLE old_sandboxes;"
            ))?;
        }
        // Every name a row has is spent for its client ([`Db::name_taken`]): the upgrade's
        // rows, and those of a release before the names table, should one have run on this
        // database in between and made its own.
        tx.execute(
            "INSERT OR IGNORE INTO sandbox_names (agent, name) SELECT agent, name FROM sandboxes WHERE name IS NOT NULL",
            [],
        )?;
        tx.commit()?;
        // A create's env is read only to run a command in a live sandbox; one that is deleted,
        // gone or failed keeps none (a row from before this was cleared at the end).
        conn.execute("UPDATE sandboxes SET env = NULL WHERE env IS NOT NULL AND status IN ('deleted', 'gone', 'failed')", [])?;
        // Whether or not this cleared anything: a broker stopped between a clearing and its
        // truncate left the value in the log. Best effort, as in `wipe_wal_if`: a truncate that
        // cannot finish never keeps the broker from starting; the sweep tries again.
        let wal_owed = !truncate_wal(&conn);
        // Commands from before their status was kept: their guests are gone.
        conn.execute("UPDATE commands SET status = 'lost' WHERE status IS NULL", [])?;
        // The seven-day default's rows, from a binary before the default
        // became "never expire" (2026-11-29): a persistent create without an
        // explicit `snapshot_expiry_ms` stored the config max (7 days), so
        // every workspace of such a database carries the implicit clock,
        // renewed at every stop. The fingerprint is exact: an explicit ask
        // was clamped to 604800000 only when it wanted 7 days or more, and
        // shorter asks kept their value. Clearing it takes the implicit
        // clock off the workspaces an upgrade means to keep; an explicit
        // "exactly 7 days" loses its ask to the new default. Once, by its
        // meta key.
        let zeroed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM meta WHERE key = 'legacy_snapshot_expiry_zeroed'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if zeroed == 0 {
            conn.execute(
                "UPDATE sandboxes SET snapshot_expiry_ms = 0, snapshot_expires = NULL
                 WHERE persistent = 1 AND snapshot_expiry_ms = 604800000",
                [],
            )?;
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('legacy_snapshot_expiry_zeroed', '2026-11-29')
                 ON CONFLICT (key) DO NOTHING",
                [],
            )?;
        }
        // This database's tag, made once; the counter starts at zero.
        let tag: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key = 'tag'", [], |r| r.get(0))
            .optional()?;
        if tag.is_none() {
            let tag = crate::hex(&crate::sha256(&random_bytes()))[..6].to_string();
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('tag', ?1), ('counter', '0')
                 ON CONFLICT (key) DO NOTHING",
                params![tag],
            )?;
        }
        // Commands count on their own, so a client's first command on a fresh
        // database is `c-1` (a create's own steps are plain execs, no id).
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('cmd_counter', '0') ON CONFLICT (key) DO NOTHING",
            [],
        )?;
        // Environments' builds count on their own, from 1 (HS-88).
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('build_counter', '0') ON CONFLICT (key) DO NOTHING",
            [],
        )?;
        let drain = conn
            .query_row("SELECT since, until, reason FROM drain WHERE id = 1", [], |r| {
                Ok(Drain { since: r.get(0)?, until: r.get(1)?, reason: r.get(2)? })
            })
            .optional()?;
        Ok(Db {
            conn,
            resuming: HashMap::new(),
            inflight: HashMap::new(),
            drain,
            drain_epoch: 0,
            wal_owed: std::sync::atomic::AtomicBool::new(wal_owed),
            touch_waited: std::cell::Cell::new(None),
            #[cfg(feature = "test-hooks")]
            fail_env_commit: false,
            #[cfg(feature = "test-hooks")]
            fail_env_readback: false,
        })
    }

    /// This database's tag.
    pub fn tag(&self) -> String {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = 'tag'", [], |r| r.get(0))
            .unwrap_or_default()
    }

    /// The next number of the never-reused counter: a sandbox's guest
    /// (`v-<tag>-<n>`) and a session (`s-<n>`) each take one, so no id ever
    /// names two things.
    pub fn next_id(&mut self) -> rusqlite::Result<i64> {
        self.bump("counter")
    }

    /// The next number of the commands' own never-reused counter (`c-<n>`,
    /// also the agent's id of the command).
    pub fn next_cmd_id(&mut self) -> rusqlite::Result<i64> {
        self.bump("cmd_counter")
    }

    fn bump(&mut self, key: &str) -> rusqlite::Result<i64> {
        bump_in(&self.conn, key)
    }

    pub fn rows(&self, cond: &str, p: impl rusqlite::Params) -> rusqlite::Result<Vec<Row>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {COLS} FROM sandboxes WHERE {cond} ORDER BY id"
        ))?;
        let out = st.query_map(p, row)?.collect();
        out
    }

    pub fn one(&self, cond: &str, p: impl rusqlite::Params) -> rusqlite::Result<Option<Row>> {
        self.conn
            .query_row(
                &format!("SELECT {COLS} FROM sandboxes WHERE {cond}"),
                p,
                row,
            )
            .optional()
    }

    pub fn name_taken(&self, client: &str, name: &str) -> rusqlite::Result<bool> {
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sandbox_names WHERE agent = ?1 AND name = ?2)",
            params![client, name], |r| r.get(0),
        )
    }

    /// Every sandbox but a deleted one, over all clients, newest first: the
    /// control socket's list of the fleet.
    pub fn list_active_all(&self) -> rusqlite::Result<Vec<Row>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {COLS} FROM sandboxes WHERE status != 'deleted' ORDER BY created DESC, id DESC"
        ))?;
        let out = st.query_map([], row)?.collect();
        out
    }

    /// Reserve and write together under the broker database guard, before
    /// asking the runner. Even an abandoned boot spends its name.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_starting(
        &self,
        client: &str,
        chosen: Option<&str>,
        environment: Option<&str>,
        task: Option<&str>,
        session_id: &str,
        profile: &str,
        allow: Option<&str>,
        persistent: bool,
        vcpus: i64,
        now: i64,
        vm_id: &str,
        runner: &str,
        timeout: crate::rules::Length,
        env: &str,
        mem_mb: i64,
        disk_mb: i64,
        snapshot_expiry_ms: i64,
        grants: &[String],
        cap_enabled: bool,
        revoked: bool,
        audit_asked: bool,
        killed_first: bool,
    ) -> rusqlite::Result<(i64, String)> {
        let grants_json = serde_json::to_string(grants).unwrap_or_else(|_| "[]".into());
        // A create with no env stores NULL (`Row::env_map` reads it as empty): a row that holds
        // an env is one a clearing must take out of the write-ahead log too (`wipe_wal_if`).
        let env: Option<&str> = (env != "{}").then_some(env);
        let tx = self.conn.unchecked_transaction()?;
        let name = if let Some(name) = chosen {
            name.to_owned()
        } else {
            let base = environment.unwrap_or(client);
            loop {
                let n: i64 = tx.query_row(
                    "INSERT INTO sandbox_counters VALUES (?1, ?2, 1)
                     ON CONFLICT(agent, base) DO UPDATE SET n = n + 1 RETURNING n",
                    params![client, base], |r| r.get(0),
                )?;
                let candidate = format!("{base}-{n}");
                if !self.name_taken(client, &candidate)? {
                    break candidate;
                }
            }
        };
        tx.execute("INSERT INTO sandbox_names VALUES (?1, ?2)", params![client, name])?;
        tx.execute(
            "INSERT INTO sandboxes (agent, task, session_id, profile, persistent, vcpus, created, last_used, status, reminded,
                                    vm_id, runner, timeout_ms, env, mem_mb, disk_mb, snapshot_expiry_ms, grants, cap_enabled, revoked, names, audit_asked, name, timeout_none, killed_first)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 'starting', ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
            params![client, task, session_id, profile, persistent, vcpus, now, vm_id, runner,
                    match timeout { crate::rules::Length::Ms(ms) => i64::try_from(ms).ok(), crate::rules::Length::NoEnd => None }, env,
                    mem_mb, disk_mb, snapshot_expiry_ms, grants_json, cap_enabled, revoked, allow, audit_asked, name, timeout == crate::rules::Length::NoEnd, killed_first],
        )?;
        let id = self.conn.last_insert_rowid();
        tx.commit()?;
        Ok((id, name))
    }

    /// Sets the grants, the effective scopes of those narrowed and the limits the sandbox
    /// itself holds for them (HS-159).
    pub fn set_grants_scoped(
        &self,
        id: i64,
        grants: &[String],
        scopes: &crate::narrow::Scopes,
        limits: &crate::sandbox_limits::Limits,
        until: &std::collections::BTreeMap<String, i64>,
    ) -> rusqlite::Result<()> {
        let json = serde_json::to_string(grants).unwrap_or_else(|_| "[]".into());
        let scopes = (!scopes.is_empty()).then(|| serde_json::Value::Object(scopes.clone()).to_string());
        let limits = (!limits.is_empty()).then(|| serde_json::Value::Object(limits.clone()).to_string());
        let until = (!until.is_empty()).then(|| serde_json::to_string(until).unwrap());
        self.conn.execute(
            "UPDATE sandboxes SET grants = ?1, grant_scopes = ?2, grant_limits = ?3, grant_until = ?4 WHERE id = ?5",
            params![json, scopes, limits, until, id],
        )?;
        Ok(())
    }

    /// The names of the client's own capabilities the sandbox's session was booted with (proposal
    /// 0013, stage 2), kept once the boot that carried them succeeded; none (NULL) for a session
    /// booted without them. Sorted as the caller kept them. They stay when the session ends, by a
    /// stop or any other end (proposal 0016, `R-111`), so a stopped row's stored grants keep
    /// their supplier; the next boot writes its own over them, and an operator's revoke clears them.
    pub fn set_own(&self, id: i64, names: &[String]) -> rusqlite::Result<()> {
        let kept = (!names.is_empty()).then(|| serde_json::to_string(names).unwrap_or_else(|_| "[]".into()));
        self.conn.execute("UPDATE sandboxes SET own = ?1 WHERE id = ?2", params![kept, id])?;
        Ok(())
    }

    /// The environment's lines for the names a sandbox was made with (proposal 0016, `R-108`);
    /// none (NULL) for an empty map.
    pub fn set_describe(&self, id: i64, lines: &serde_json::Map<String, serde_json::Value>) -> rusqlite::Result<()> {
        let kept = (!lines.is_empty()).then(|| serde_json::Value::Object(lines.clone()).to_string());
        self.conn.execute("UPDATE sandboxes SET describe = ?1 WHERE id = ?2", params![kept, id])?;
        Ok(())
    }

    /// `starting` -> `running`, the guest made: what the row says of its first session. Whether
    /// this call moved the row (HS-224): one no longer `starting` is left as it stands. Its
    /// caller's transaction holds the session's names and grants too (HS-206).
    pub fn create_running(&self, id: i64, sid: &str, now: i64, net_since: Option<i64>, started_ms: i64, guest: &crate::runner::Guest) -> rusqlite::Result<bool> {
        let n = self.conn.execute(
            "UPDATE sandboxes SET status = 'running', session_id = ?1, last_used = ?2, net_since = ?3, reminded = ?2,
             started_ms = ?4, expires_ms = ?5, work = ?6, cwd = ?7, base = ?9, no_end_sid = CASE WHEN ?10 THEN ?1 END WHERE id = ?8 AND status = 'starting'",
            params![sid, now, net_since, started_ms, guest.deadline_at(), guest.work, crate::rules::SANDBOX_CWD, id, guest.image, guest.no_end()],
        )?;
        Ok(n == 1)
    }

    /// `starting` -> `failed`: a create the broker never heard back from. How many rows moved: 0
    /// for one no longer `starting`. The env is cleared; the caller truncates the log after its
    /// last one ([`Db::wipe_wal_if`]).
    pub fn create_abandoned(&self, id: i64) -> rusqlite::Result<usize> {
        self.conn.execute(
            "UPDATE sandboxes SET status = 'failed', env = NULL WHERE id = ?1 AND status = 'starting'",
            params![id],
        )
    }

    /// A resume is about to ask the runner to boot session `sid`: the session, what its boot is
    /// asked with, and the mark that it was asked at `at` and is not settled (HS-251).
    pub fn boot_asked(&self, id: i64, sid: &str, cap_enabled: bool, audit_asked: bool, at: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET session_id = ?1, cap_enabled = ?2, audit_asked = ?4, boot_asked_ms = ?5 WHERE id = ?3",
            params![sid, cap_enabled, id, audit_asked, at],
        )?;
        Ok(())
    }

    /// A guest runs that the row does not count as running, and is about to be stopped: the row
    /// has the mark of a session not settled, as [`Db::mark_gone`] leaves it, unless it has one.
    /// The end is then recorded also if the stop's answer is lost.
    pub fn stray_found(&self, id: i64) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET boot_asked_ms = 1 WHERE id = ?1 AND boot_asked_ms IS NULL", params![id])?;
        Ok(())
    }

    /// The boot asked for never ran, or never will: its mark goes and nothing else changes
    /// (HS-251). One that ran is settled by [`Db::resumed`] or [`Db::stray_boot_settled`].
    pub fn boot_settled(&self, id: i64) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET boot_asked_ms = NULL WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// A stray guest's end is recorded in the caller's transaction: the row has the image the
    /// guest names (HS-257), a boot's mark, if there is one, goes (HS-251), and the row keeps why
    /// that end stopped it ([`Row::stopped_reason`]): the stray's is its last session, a `gone`
    /// row's included, for when it comes back `stopped` ([`Db::come_back`]).
    pub fn stray_boot_settled(&self, id: i64, image: Option<&str>, reason: Option<&str>) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET boot_asked_ms = NULL, base = ?2, stopped_reason = ?3 WHERE id = ?1", params![id, image, reason])?;
        Ok(())
    }

    /// A resume's guest runs, booted or running already: the row says so, and a boot's mark is
    /// settled (HS-251). Its caller's transaction holds the names and grants too (HS-206). The row
    /// is not stopped, so it has no word for why ([`Row::stopped_reason`]). A resume is a use, so it
    /// takes back a warning of the sandbox's deletion, one given while it waited for room included.
    pub fn resumed(&self, id: i64, r: &Resumed) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET status = 'running', session_id = COALESCE(?1, session_id), profile = ?2, last_used = ?3, delete_warned = 0,
             net_since = ?4, net_warned = ?5, started_ms = ?6, expires_ms = ?7, work = ?8, names = ?10, audit_asked = ?11,
             timeout_ms = CASE WHEN ?14 = 1 THEN NULL ELSE COALESCE(?12, timeout_ms) END, task = COALESCE(?13, task), boot_asked_ms = NULL, stopped_reason = NULL,
             timeout_none = COALESCE(?14, timeout_none), no_end_sid = CASE WHEN ?15 THEN COALESCE(?1, session_id) END WHERE id = ?9",
            params![
                r.sid, r.profile, r.now, r.net_since, r.net_warned, r.started_ms, r.expires_ms, r.work, id, r.names, r.audit_asked,
                r.timeout.and_then(|t| match t { crate::rules::Length::Ms(ms) => i64::try_from(ms).ok(), crate::rules::Length::NoEnd => None }),
                r.task,
                r.timeout.map(|t| t == crate::rules::Length::NoEnd),
                r.expires_none
            ],
        )?;
        Ok(())
    }

    /// The image the row's session booted on (HS-257).
    pub fn set_base(&self, id: i64, image: Option<&str>) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET base = ?1 WHERE id = ?2", params![image, id])?;
        Ok(())
    }

    /// The runner grew the sandbox's disk. Never to a smaller size than the row's: the sweep's
    /// may be from a list read before a growth.
    pub fn disk_grown(&self, id: i64, mb: i64) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET disk_mb = ?1 WHERE id = ?2 AND (disk_mb IS NULL OR disk_mb < ?1)", params![mb, id])?;
        Ok(())
    }

    /// The runner moved the session's deadline.
    pub fn extended(&self, id: i64, expires_ms: Option<i64>) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET expires_ms = ?1 WHERE id = ?2", params![expires_ms, id])?;
        Ok(())
    }

    /// The start and expiry of a session from before the broker kept them, as its guest has them.
    pub fn set_session_times(&self, id: i64, started_ms: Option<i64>, expires_ms: Option<i64>, expires_none: bool) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET started_ms = ?1, expires_ms = ?2, no_end_sid = CASE WHEN ?4 THEN session_id END WHERE id = ?3",
            params![started_ms, expires_ms, id, expires_none],
        )?;
        Ok(())
    }

    /// The runner took a client's change of the network (`PUT …/profile`): the profiles, the
    /// client's own hosts (as their columns hold them) and the clock, `None` on deny-all, which
    /// also clears the warning. It states the whole network, so every named grant goes.
    pub fn network_changed(&self, id: i64, profile: &str, names: Option<&str>, net_since: Option<i64>) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET profile = ?1, names = ?4, net_since = ?2,
             net_warned = CASE WHEN ?2 IS NULL THEN 0 ELSE net_warned END, net_grants = NULL
             WHERE id = ?3",
            params![profile, net_since, id, names],
        )?;
        Ok(())
    }

    /// The sweep cut the network at its time limit: deny-all, the clock and the warning cleared.
    /// An operator's revoke is [`Db::revoked`].
    pub fn network_closed(&self, id: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET profile = 'deny-all', names = NULL, net_since = NULL, net_warned = 0 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    /// The named network grants, as [`crate::net_grants::encode`] gives them (proposal 0019).
    pub fn set_net_grants(&self, id: i64, grants: Option<&str>) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET net_grants = ?2 WHERE id = ?1", params![id, grants])?;
        Ok(())
    }

    /// The client was warned that its network will be cut; `limit` is the one it was warned under.
    pub fn network_warned(&self, id: i64, limit: i64) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET net_warned = ?2 WHERE id = ?1", params![id, limit])?;
        Ok(())
    }

    /// The stored profile to deny-all, open-network bookkeeping cleared, stored grants cleared to `[]`,
    /// and the sticky `revoked` mark set (`F-7`), in one statement (HS-206). Own names go in the
    /// same statement with `own_too` (a stopped sandbox: nothing to confirm), and otherwise remain
    /// until the runner confirms the removal or the guest stops.
    pub fn revoked(&self, id: i64, own_too: bool) -> rusqlite::Result<()> {
        let own = if own_too { ", own = NULL" } else { "" };
        self.conn.execute(
            &format!("UPDATE sandboxes SET profile = 'deny-all', names = NULL, net_since = NULL, net_warned = 0, revoked = 1, grants = '[]', grant_scopes = NULL, grant_limits = NULL, grant_until = NULL, net_grants = NULL{own} WHERE id = ?1"),
            params![id],
        )?;
        Ok(())
    }

    /// The operator's hold, set or released.
    pub fn set_held(&self, id: i64, held: bool) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET held = ?1 WHERE id = ?2", params![held, id])?;
        Ok(())
    }

    /// The client is to be warned that its sandbox will be deleted, at `until` (unix s), as judged
    /// on a row last used at `last_used`. `false`, and nothing written, for one used, warned, held
    /// or protected since, or no longer kept: a use takes no turn, so it can come in between.
    pub fn delete_warned(&self, id: i64, until: i64, last_used: i64) -> rusqlite::Result<bool> {
        let n = self.conn.execute(
            "UPDATE sandboxes SET delete_warned = ?1
             WHERE id = ?2 AND last_used = ?3 AND delete_warned = 0 AND held = 0 AND protected = 0 AND status IN ('running', 'stopped')",
            params![until, id, last_used],
        )?;
        Ok(n == 1)
    }

    /// A warning that the sandbox is not deleted before `floor` (unix s), nor before what a
    /// warning standing already gave: its unused time ends then at the earliest, and so does a
    /// stopped one's kept workspace.
    pub fn delete_warned_until(&self, id: i64, floor: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET delete_warned = MAX(delete_warned, ?1),
                    snapshot_expires = CASE WHEN status = 'stopped' AND snapshot_expires > 0 AND snapshot_expires < ?3
                                            THEN ?3 ELSE snapshot_expires END
             WHERE id = ?2",
            params![floor, id, floor.saturating_mul(1000)],
        )?;
        Ok(())
    }

    /// The client was reminded of its kept sandbox.
    pub fn reminded(&self, id: i64, now: i64) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET reminded = ?1 WHERE id = ?2", params![now, id])?;
        Ok(())
    }

    /// What a session's end leaves of the workspace: its size (`None` keeps the one stored) and
    /// its expiry. In the end's transaction, after [`Db::mark_stopped`].
    pub fn workspace_left(&self, id: i64, size: Option<i64>, expires: Option<i64>) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET snapshot_size = COALESCE(?1, snapshot_size),
             snapshot_expires = ?2 WHERE id = ?3",
            params![size, expires, id],
        )?;
        Ok(())
    }

    /// A kept workspace's size, as its runner reads it now.
    pub fn set_workspace_size(&self, id: i64, size: i64) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET snapshot_size = ?1 WHERE id = ?2", params![size, id])?;
        Ok(())
    }

    /// The command the broker started, by the agent's id on its sandbox.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_command(
        &self,
        id: &str,
        sandbox: i64,
        session: &str,
        now: i64,
        started_ms: i64,
        timeout_at: Option<i64>,
        kind: &str,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO commands (id, sandbox, session, created, status, started_ms, timeout_at, kind)
             VALUES (?1, ?2, ?3, ?4, 'running', ?5, ?6, ?7)",
            params![id, sandbox, session, now, started_ms, timeout_at, kind],
        )?;
        Ok(())
    }

    /// A command by id, on that sandbox alone.
    pub fn command_on(&self, id: &str, sandbox: i64) -> rusqlite::Result<Option<CmdRow>> {
        self.conn
            .query_row(
                &format!("SELECT {CCOLS} FROM commands WHERE id = ?1 AND sandbox = ?2"),
                params![id, sandbox],
                cmd_row,
            )
            .optional()
    }

    /// A sandbox's commands, newest first (by when the row was written: an
    /// id's text does not sort, `c-10` before `c-9`).
    pub fn commands_of(&self, sandbox: i64) -> rusqlite::Result<Vec<CmdRow>> {
        let mut st = self.conn.prepare(&format!(
            "SELECT {CCOLS} FROM commands WHERE sandbox = ?1 ORDER BY rowid DESC"
        ))?;
        let out = st.query_map(params![sandbox], cmd_row)?.collect();
        out
    }

    /// Every command the table has as running.
    pub fn running_commands(&self) -> rusqlite::Result<Vec<CmdRow>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {CCOLS} FROM commands WHERE status = 'running' ORDER BY id"))?;
        let out = st.query_map([], cmd_row)?.collect();
        out
    }

    /// A command the agent never took (it refused the exec): no record, as
    /// nothing ran. Its id is not given out again. One whose end is written already
    /// (a stop's `lost`) stays, unless it was `never_sent`.
    pub fn forget_command(&self, id: &str, sandbox: i64, never_sent: bool) -> rusqlite::Result<()> {
        self.conn.execute(
            "DELETE FROM commands WHERE id = ?1 AND sandbox = ?2 AND (status = 'running' OR ?3)",
            params![id, sandbox, never_sent],
        )?;
        Ok(())
    }

    /// How many of a sandbox's commands still run.
    pub fn running_count(&self, sandbox: i64) -> rusqlite::Result<i64> {
        self.conn.query_row(
            "SELECT COUNT(*) FROM commands WHERE sandbox = ?1 AND status = 'running'",
            params![sandbox],
            |r| r.get(0),
        )
    }

    /// Record a running command's end. Returns whether this call did it (a
    /// watcher and a stream may both see one exit).
    pub fn finish_command(&self, id: &str, ended_ms: i64, end: &CommandEnd) -> rusqlite::Result<bool> {
        let status = if matches!(end, CommandEnd::Lost) { "lost" } else { "finished" };
        let (exit_code, signal, capped, log_full, oom) = match end {
            CommandEnd::Exited { code, signal, capped, log_full, oom } => (*code, signal.as_deref(), *capped, *log_full, *oom),
            CommandEnd::NotSpawned | CommandEnd::Lost => (None, None, false, false, false),
        };
        let n = self.conn.execute(
            "UPDATE commands SET status = ?1, ended_ms = ?2, exit_code = ?3, signal = ?4, capped = ?5,
             log_full = ?6, oom = ?7 WHERE id = ?8 AND status = 'running'",
            params![status, ended_ms, exit_code, signal, capped, log_full, oom, id],
        )?;
        Ok(n == 1)
    }

    /// This command runs as a plain exec after all: the agent, full, would not keep it.
    pub fn mark_plain(&self, id: &str, sandbox: i64) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE commands SET kind = 'plain' WHERE id = ?1 AND sandbox = ?2", params![id, sandbox])?;
        Ok(())
    }

    /// The mark of a command that reached its `timeout_ms` (`timed_out`): written on a row
    /// still `running`, and never taken back. A command whose end the table already has is
    /// not marked, however it ended. Returns whether the row was running.
    pub fn mark_timed_out(&self, id: &str, sandbox: i64) -> rusqlite::Result<bool> {
        let n = self.conn.execute(
            "UPDATE commands SET timed_out = 1 WHERE id = ?1 AND sandbox = ?2 AND status = 'running'",
            params![id, sandbox],
        )?;
        Ok(n == 1)
    }

    /// A stop ends every command of the session still running: `lost`, as
    /// the agent's halt killed them before their exit was written.
    pub fn lose_commands(&self, sandbox: i64, session: &str, ended_ms: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE commands SET status = 'lost', ended_ms = ?1 WHERE sandbox = ?2 AND session = ?3 AND status = 'running'",
            params![ended_ms, sandbox, session],
        )?;
        Ok(())
    }

    /// Mark a sandbox tainted; it never comes clear. Returns whether it is newly so.
    pub fn taint(&self, id: i64) -> rusqlite::Result<bool> {
        let n = self.conn.execute(
            "UPDATE sandboxes SET tainted = 1 WHERE id = ?1 AND tainted = 0",
            params![id],
        )?;
        Ok(n == 1)
    }

    /// The row's `logs_until`: the one it has, or `at` now (unix s), written once. Whichever
    /// comes first of the notice that names it and the delete that keeps the console sets it,
    /// and the other reads it.
    pub fn logs_until(&self, id: i64, at: i64) -> rusqlite::Result<Option<i64>> {
        self.conn.execute(
            "UPDATE sandboxes SET logs_until = ?1 WHERE id = ?2 AND logs_until IS NULL",
            params![at, id],
        )?;
        self.conn
            .query_row("SELECT logs_until FROM sandboxes WHERE id = ?1", params![id], |r| r.get(0))
            .optional()
            .map(Option::flatten)
    }

    /// The row's last session's network counts, `{"names","caps"}` as JSON, as its end gave
    /// them; `None` for an end that gave none, which replaces an earlier session's.
    pub fn set_network(&self, id: i64, network: Option<&str>) -> rusqlite::Result<()> {
        self.conn.execute("UPDATE sandboxes SET network = ?1 WHERE id = ?2", params![network, id])?;
        Ok(())
    }

    pub fn network_of(&self, id: i64) -> rusqlite::Result<Option<String>> {
        self.conn
            .query_row("SELECT network FROM sandboxes WHERE id = ?1", params![id], |r| r.get(0))
            .optional()
            .map(Option::flatten)
    }

    /// The network counts past their time go: of sandboxes gone or deleted whose `logs_until`
    /// has passed (it is set once), of deleted ones that have none, and of gone ones that have
    /// none `retention_secs` after their last use. The row keeps no time of its going gone, and
    /// its last use is no later than its last session's end by more than that session's idle
    /// stop or timeout, so a gone sandbox keeps its hostnames about `[logs] retention_secs`
    /// after it was last used, never for ever. How many rows.
    pub fn drop_network_past(&self, now: i64, retention_secs: i64) -> rusqlite::Result<usize> {
        self.conn.execute(
            "UPDATE sandboxes SET network = NULL WHERE network IS NOT NULL
             AND ((status = 'deleted' AND (logs_until IS NULL OR logs_until <= ?1))
                  OR (status = 'gone' AND logs_until <= ?1)
                  OR (status = 'gone' AND logs_until IS NULL AND last_used + ?2 <= ?1))",
            params![now, retention_secs],
        )
    }

    pub fn set_status(&self, id: i64, status: &str) -> rusqlite::Result<()> {
        let held = self.env_held(id);
        let tx = self.conn.unchecked_transaction()?;
        self.conn.execute(
            "UPDATE sandboxes SET status = ?1, env = CASE WHEN ?1 IN ('deleted', 'gone', 'failed') THEN NULL ELSE env END WHERE id = ?2",
            params![status, id],
        )?;
        if matches!(status, "stopped" | "deleted" | "gone" | "failed") {
            self.forget_own_if_revoked(id)?;
        }
        tx.commit()?;
        self.wipe_wal_if(held && matches!(status, "deleted" | "gone" | "failed"))
    }

    /// Whether the sandbox's row holds a create's env: a value that clearing must then take out
    /// of the write-ahead log too ([`Db::wipe_wal_if`]). A create with no env stores NULL.
    pub fn env_held(&self, id: i64) -> bool {
        self.conn
            .query_row("SELECT env IS NOT NULL FROM sandboxes WHERE id = ?1", params![id], |r| r.get(0))
            .unwrap_or(false)
    }

    /// After an env was cleared (`held`: the row had one), checkpoint and truncate the log, so the
    /// value does not linger in `broker.db-wal`, whose frames hold the row's earlier pages
    /// (`secure_delete` zeroes the database file's freed cells, not the log): what
    /// [`Db::audit_prune`] does for a pruned row. One helper for every clearing. A reader holding
    /// the log at that moment keeps the truncate from finishing: it is owed, and the sweep's
    /// next pass tries again ([`Db::wipe_wal_owed`]). Never inside a transaction.
    pub fn wipe_wal_if(&self, held: bool) -> rusqlite::Result<()> {
        // Best effort: the row is already cleared, and a truncate that cannot finish must not
        // undo or fail the call that cleared it.
        if held && !truncate_wal(&self.conn) {
            self.wal_owed.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    }

    /// The sweep's retry of a truncate [`Db::wipe_wal_if`] (or the open) could not finish.
    pub fn wipe_wal_owed(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        if self.wal_owed.swap(false, Relaxed) && !truncate_wal(&self.conn) {
            self.wal_owed.store(true, Relaxed);
        }
    }

    /// A wait-enabled create that the runner refused for capacity was only
    /// an admission probe; its row is removed, as no guest was made for it, and its name
    /// goes with it (`generated`: its number too, when no later create of the same base has
    /// taken one since), so the call's next attempt takes the same name again. Without this,
    /// a client waiting through a full host would spend a name per attempt.
    pub fn discard_failed_create(&self, id: i64, generated: bool) -> rusqlite::Result<()> {
        let held = self.env_held(id);
        let tx = self.conn.unchecked_transaction()?;
        let spent: Option<(String, String)> = tx
            .query_row(
                "SELECT agent, name FROM sandboxes WHERE id = ?1 AND status = 'failed'",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((agent, name)) = spent {
            // It ran no command (the runner made no guest), so nothing refers to the row.
            tx.execute("DELETE FROM commands WHERE sandbox = ?1", params![id])?;
            tx.execute("DELETE FROM sandboxes WHERE id = ?1 AND status = 'failed'", params![id])?;
            tx.execute("DELETE FROM sandbox_names WHERE agent = ?1 AND name = ?2", params![agent, name])?;
            if let Some(n) = generated.then(|| generated_number(&name)).flatten() {
                tx.execute(
                    "UPDATE sandbox_counters SET n = n - 1 WHERE agent = ?1 AND base = ?2 AND n = ?3",
                    params![agent, n.0, n.1],
                )?;
                tx.execute("DELETE FROM sandbox_counters WHERE n <= 0", [])?;
            }
        }
        tx.commit()?;
        self.wipe_wal_if(held)
    }

    /// running -> stopped, once per session. Returns whether this call made the
    /// transition, so usage is recorded exactly once whoever notices the stop.
    /// With `hold`, the operator's hold is set in the same statement. The client's capability
    /// names are kept (proposal 0016, `R-111`). `reason` is why it is stopped ([`Row::stopped_reason`]),
    /// written with the status, in the same statement: a `stopped` row never lacks its word while
    /// the end is told of, nor carries the one before.
    pub fn mark_stopped(&self, id: i64, sid: &str, ended_ms: i64, hold: bool, reason: Option<&str>) -> rusqlite::Result<bool> {
        let n = self.conn.execute(
            "UPDATE sandboxes SET status = 'stopped', net_since = NULL, net_warned = 0,
                    held = held OR ?3, stopped_reason = ?4
             WHERE id = ?1 AND session_id = ?2 AND status = 'running'",
            params![id, sid, hold, reason],
        )?;
        if n == 1 {
            self.lose_commands(id, sid, ended_ms)?;
            self.forget_own_if_revoked(id)?;
        }
        Ok(n == 1)
    }

    /// A `gone` row whose guest its runner has again: `stopped`, with its workspace's expiry (unix
    /// ms), and nothing a resume that names nothing would take up: no network, own hosts, grants
    /// (their scopes, limits and ends), or names of its client's own capabilities. A hold, a
    /// protection and a revoke stay. Its client is due a reminder, and any warning anew. The
    /// commands it ran are `lost`: their ids.
    pub fn come_back(&self, id: i64, expires: Option<i64>) -> rusqlite::Result<Vec<String>> {
        self.conn.execute(
            "UPDATE sandboxes SET status = 'stopped', snapshot_expires = ?2, delete_warned = 0, reminded = 0, logs_until = NULL,
                    profile = 'deny-all', names = NULL, net_since = NULL, net_warned = 0,
                    grants = '[]', grant_scopes = NULL, grant_limits = NULL, grant_until = NULL, own = NULL, net_grants = NULL
             WHERE id = ?1 AND status = 'gone'",
            params![id, expires],
        )?;
        let mut st = self.conn.prepare("UPDATE commands SET status = 'lost', ended_ms = ?2 WHERE sandbox = ?1 AND status = 'running' RETURNING id")?;
        let lost = st.query_map(params![id, crate::now_ms()], |r| r.get(0))?.collect();
        lost
    }

    /// Mark a missing guest gone and clear revoked supplier names atomically. A session that ran
    /// ends with no record of it: the row keeps the mark of a session not settled
    /// (`boot_asked_ms`, HS-251), so that its end is recorded, once, should the guest be found
    /// again (HS-320). A row that was stopped has no such mark, its last session's end recorded at
    /// the stop. The mark's time is before any boot's: whatever the guest ran last is that session.
    /// A row of another session than `sid` (resumed, or being resumed, since the runner was asked)
    /// is left be.
    pub fn mark_gone(&self, id: i64, sid: Option<&str>) -> rusqlite::Result<(usize, usize)> {
        let held = self.env_held(id);
        let tx = self.conn.unchecked_transaction()?;
        let ran = self.conn.execute("UPDATE sandboxes SET status = 'gone', env = NULL, network = NULL, boot_asked_ms = 1 WHERE id = ?1 AND status = 'running' AND session_id IS ?2", params![id, sid])?;
        let marked = if ran == 1 { 0 } else {
            self.conn.execute(&format!("UPDATE sandboxes SET status = 'gone', env = NULL WHERE id = ?1 AND {LIVE} AND session_id IS ?2"), params![id, sid])?
        };
        if ran + marked > 0 { self.forget_own_if_revoked(id)?; }
        tx.commit()?;
        self.wipe_wal_if(held && ran + marked > 0)?;
        Ok((ran, marked))
    }

    /// A revoked sandbox keeps nothing of its client's once it stops, whatever stopped it (a
    /// revoke's own stop, or a later stop, deadline, failure, loss of its guest or delete after a
    /// revoke whose stop failed: every move of a row off `running` calls this): its
    /// `own` is cleared, and any of those names among its grants go with it, so none is read
    /// as the menu's later (proposal 0016, `R-111`).
    pub fn forget_own_if_revoked(&self, id: i64) -> rusqlite::Result<()> {
        let (revoked, grants, own): (bool, Option<String>, Option<String>) =
            self.conn.query_row("SELECT revoked, grants, own FROM sandboxes WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let Some(own) = own.filter(|_| revoked) else { return Ok(()) };
        let own: Vec<String> = serde_json::from_str(&own).unwrap_or_default();
        let grants = grants.map(|g| {
            let kept: Vec<String> = serde_json::from_str::<Vec<String>>(&g).unwrap_or_default().into_iter().filter(|n| !own.contains(n)).collect();
            serde_json::to_string(&kept).expect("a list of strings")
        });
        self.conn.execute("UPDATE sandboxes SET own = NULL, grants = ?2 WHERE id = ?1", params![id, grants])?;
        Ok(())
    }

    /// A touch at `now`, made by `write` (how many rows). It goes unwaited ([`Unwaited`]) only when
    /// the stored `last_used` is under [`UNWAITED_TOUCH_SECS`] old and not in the future (a clock
    /// set back), the last waited touch is no older than that, and no warning of the sandbox's
    /// deletion stands. The touch takes that back, and a power cut that lost it would leave the
    /// row warned: deleted at the old time, with no new warning.
    fn touch_by(&self, id: i64, now: i64, write: impl FnOnce() -> rusqlite::Result<usize>) -> rusqlite::Result<usize> {
        let was: Option<(i64, bool)> = self
            .conn
            .query_row("SELECT last_used, delete_warned FROM sandboxes WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok();
        let synced = self.touch_waited.get().is_some_and(|t| t.elapsed().as_secs() < UNWAITED_TOUCH_SECS as u64);
        let unwaited = synced && was.is_some_and(|(used, warned)| !warned && used <= now && now - used < UNWAITED_TOUCH_SECS);
        let n = {
            let _unwaited = unwaited.then(|| Unwaited::on(&self.conn));
            write()?
        };
        // Only a commit that wrote syncs the log, and with it all that was written before. SQLite
        // writes nothing for a row set to what it held (a second touch in one second), and in a
        // caller's transaction nothing is committed yet.
        let wrote = n > 0 && was.is_some_and(|(used, warned)| warned || used != now);
        if !unwaited && wrote && self.conn.is_autocommit() {
            self.touch_waited.set(Some(std::time::Instant::now()));
        }
        Ok(n)
    }

    pub fn touch(&self, id: i64, now: i64) -> rusqlite::Result<()> {
        self.touch_by(id, now, || {
            self.conn.execute("UPDATE sandboxes SET last_used = ?1, delete_warned = 0 WHERE id = ?2", params![now, id])
        })?;
        Ok(())
    }

    /// A touch for one session of a sandbox, made only while the row still runs it (the
    /// sweep's touch from a network read, made under no row lock): `false` when the row stopped
    /// or took another session meanwhile, and nothing was changed.
    pub fn touch_session(&self, id: i64, sid: &str, now: i64) -> rusqlite::Result<bool> {
        let n = self.touch_by(id, now, || {
            self.conn.execute(
                "UPDATE sandboxes SET last_used = ?1, delete_warned = 0
                 WHERE id = ?2 AND session_id = ?3 AND status = 'running'",
                params![now, id, sid],
            )
        })?;
        Ok(n == 1)
    }

    /// Running sandboxes and their vCPUs among `clients` (all if `None`),
    /// counting resumes in flight.
    pub fn active(&self, clients: Option<&[&str]>) -> rusqlite::Result<(i64, i64)> {
        let mut st = self.conn.prepare(&format!(
            "SELECT agent, vcpus FROM sandboxes WHERE {ACTIVE}"
        ))?;
        let rows: Vec<(String, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mine = |a: &str| clients.is_none_or(|list| list.contains(&a));
        let all = rows
            .iter()
            .map(|(a, v)| (a.as_str(), *v))
            .chain(self.resuming.values().map(|(a, v)| (a.as_str(), *v)));
        Ok(all
            .filter(|(a, _)| mine(a))
            .fold((0, 0), |(n, s), (_, v)| (n + 1, s + v)))
    }

    /// The sandboxes that run or boot now, by runner (`""` for a row with none): the rows that
    /// say `starting` or `running`, and the resumes in flight whose rows do not say so yet. What
    /// `active` counts, but for the runner and for every client.
    pub fn active_by_runner(&self) -> rusqlite::Result<std::collections::BTreeMap<String, i64>> {
        let mut out = std::collections::BTreeMap::new();
        let mut st = self.conn.prepare(&format!("SELECT COALESCE(runner, '') FROM sandboxes WHERE {ACTIVE}"))?;
        for runner in st.query_map([], |r| r.get::<_, String>(0))? {
            *out.entry(runner?).or_insert(0) += 1;
        }
        for id in self.resuming.keys() {
            let found: Option<(String, bool)> = self
                .conn
                .query_row(&format!("SELECT COALESCE(runner, ''), {ACTIVE} FROM sandboxes WHERE id = ?1"), params![id], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            // A resume whose row already says running is counted once, as a row.
            if let Some((runner, false)) = found {
                *out.entry(runner).or_insert(0) += 1;
            }
        }
        Ok(out)
    }

    /// Whether a boot was asked of a runner for a sandbox the table has `stopped`, with no resume
    /// in flight, and what came of it is not settled (HS-251): the runner may still boot it. The
    /// sweep settles it.
    pub fn boot_unsettled(&self) -> rusqlite::Result<bool> {
        let mut st = self.conn.prepare("SELECT id FROM sandboxes WHERE status = 'stopped' AND boot_asked_ms IS NOT NULL")?;
        for id in st.query_map([], |r| r.get::<_, i64>(0))? {
            if !self.resuming.contains_key(&id?) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The drain switch, if it is on at `now` (Unix seconds): its row, and `now` before its end.
    pub fn drain_on(&self, now: i64) -> Option<&Drain> {
        self.drain.as_ref().filter(|d| now < d.until)
    }

    /// Which switching-on the switch that is on at `now` belongs to. A PUT that replaces the end
    /// or the reason goes on with the same one.
    pub fn drain_epoch_on(&self, now: i64) -> Option<u64> {
        self.drain_on(now).map(|_| self.drain_epoch)
    }

    /// Turns the switch on, or replaces its end and reason. The row and what `drain_on` reads
    /// change together: the cache only once the row is written.
    pub fn set_drain(&mut self, d: Drain) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO drain (id, since, until, reason) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT (id) DO UPDATE SET since = ?1, until = ?2, reason = ?3",
            params![d.since, d.until, d.reason],
        )?;
        // A switch that stays on keeps its `since`. One that was off, or ran out, has another
        // row or none here.
        if self.drain.as_ref().map(|was| was.since) != Some(d.since) {
            self.drain_epoch += 1;
        }
        self.drain = Some(d);
        Ok(())
    }

    /// Turns the switch off, and takes a row that ran out out of the table too.
    pub fn clear_drain(&mut self) -> rusqlite::Result<()> {
        self.conn.execute("DELETE FROM drain WHERE id = 1", [])?;
        self.drain = None;
        Ok(())
    }

    /// The client's kept sandboxes that count against `max_persistent`: a protected one counts
    /// against `protected_max` instead.
    pub fn persistent_count(&self, client: &str) -> rusqlite::Result<i64> {
        self.conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM sandboxes WHERE {LIVE} AND persistent = 1 AND protected = 0 AND agent = ?1"
            ),
            params![client],
            |r| r.get(0),
        )
    }

    /// The client's protected sandboxes (`protected_max` counts them).
    pub fn protected_count(&self, client: &str) -> rusqlite::Result<i64> {
        self.conn.query_row(
            &format!("SELECT COUNT(*) FROM sandboxes WHERE {LIVE} AND protected = 1 AND agent = ?1"),
            params![client],
            |r| r.get(0),
        )
    }

    /// Protect or unprotect a row. Protecting also clears its time expiry (the create's
    /// `snapshot_expiry_ms` and the expiry it set); unprotecting restores none.
    pub fn set_protected(&self, id: i64, on: bool) -> rusqlite::Result<()> {
        if on {
            self.conn.execute(
                "UPDATE sandboxes SET protected = 1, snapshot_expiry_ms = 0, snapshot_expires = NULL,
                 delete_warned = 0 WHERE id = ?1",
                params![id],
            )?;
        } else {
            self.conn.execute("UPDATE sandboxes SET protected = 0 WHERE id = ?1", params![id])?;
        }
        Ok(())
    }

    /// The client's sandboxes that hold a disk on a runner (running or kept), and its
    /// environments (SPEC.md, *Caps and accounting*). Disks awaiting deletion count in neither.
    pub fn workspaces(&self, client: &str) -> rusqlite::Result<i64> {
        let sandboxes: i64 = self.conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM sandboxes WHERE {LIVE} AND vm_id IS NOT NULL AND agent = ?1"
            ),
            params![client],
            |r| r.get(0),
        )?;
        Ok(sandboxes + self.env_count(client)?)
    }

    // ------------------------------------------------------------ environments

    /// The next build number: from a counter that never goes back (SPEC.md, *Stale*). A `PUT`'s
    /// commit takes its own inside its transaction (`put_env`).
    #[allow(dead_code)]
    pub fn next_build(&mut self) -> rusqlite::Result<i64> {
        self.bump("build_counter")
    }

    /// The client's environment by name.
    pub fn env(&self, client: &str, name: &str) -> rusqlite::Result<Option<Env>> {
        self.conn
            .query_row(
                &format!("SELECT {ECOLS} FROM environments WHERE client = ?1 AND name = ?2"),
                params![client, name],
                env_row,
            )
            .optional()
    }

    /// The client's environments, by name.
    pub fn envs(&self, client: &str) -> rusqlite::Result<Vec<Env>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {ECOLS} FROM environments WHERE client = ?1 ORDER BY name"))?;
        let rows = st.query_map(params![client], env_row)?.collect();
        rows
    }

    /// Every environment, by client then name.
    pub fn envs_all(&self) -> rusqlite::Result<Vec<Env>> {
        let mut st = self
            .conn
            .prepare(&format!("SELECT {ECOLS} FROM environments ORDER BY client, name"))?;
        let rows = st.query_map([], env_row)?.collect();
        rows
    }

    /// How many environments the client holds.
    pub fn env_count(&self, client: &str) -> rusqlite::Result<i64> {
        self.conn.query_row(
            "SELECT COUNT(*) FROM environments WHERE client = ?1",
            params![client],
            |r| r.get(0),
        )
    }

    /// The sizes of the client's environments' disks, in MiB, summed.
    pub fn env_disk_mb(&self, client: &str) -> rusqlite::Result<i64> {
        self.conn.query_row(
            "SELECT COALESCE(SUM(disk_mb), 0) FROM environments WHERE client = ?1",
            params![client],
            |r| r.get(0),
        )
    }

    /// A `PUT`'s commit, one transaction: the environment's row made or replaced (a new build,
    /// no creates from it yet), the replaced one's disk owed to its runner, the build sandbox's
    /// `logs_until` set as a delete sets it (once, to `logs_at` unless it has one), and the
    /// build sandbox deleted (its guest is the environment's disk now). Returns the new row
    /// and the one it replaced.
    pub fn put_env(&mut self, new: &NewEnv, sandbox: i64, logs_at: i64, now_ms: i64) -> rusqlite::Result<(Env, Option<Env>)> {
        let held = self.env_held(sandbox);
        let tx = self.conn.unchecked_transaction()?;
        let old = self.env(&new.client, &new.name)?;
        let build = bump_in(&self.conn, "build_counter")?;
        let logs_until = self.logs_until(sandbox, logs_at)?;
        self.conn.execute(
            "INSERT INTO environments (client, name, runner, vm_id, build, built_ms, made_from, from_name, from_build,
                                       base, recipe, disk_mb, disk_used_bytes, defaults, profile, grants, grant_scopes,
                                       tainted, logs_until, last_create_ms, names)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, NULL, ?20)
             ON CONFLICT (client, name) DO UPDATE SET
                 runner = excluded.runner, vm_id = excluded.vm_id, build = excluded.build,
                 built_ms = excluded.built_ms, made_from = excluded.made_from, from_name = excluded.from_name,
                 from_build = excluded.from_build, base = excluded.base, recipe = excluded.recipe,
                 disk_mb = excluded.disk_mb, disk_used_bytes = excluded.disk_used_bytes,
                 defaults = excluded.defaults, profile = excluded.profile, grants = excluded.grants,
                 grant_scopes = excluded.grant_scopes, tainted = excluded.tainted,
                 logs_until = excluded.logs_until, last_create_ms = NULL, names = excluded.names",
            params![
                new.client, new.name, new.runner, new.vm_id, build, new.built_ms, new.made_from, new.from_name,
                new.from_build, new.base, new.recipe, new.disk_mb, new.disk_used_bytes, new.defaults, new.profile,
                new.grants, new.grant_scopes, new.tainted, logs_until, new.allow
            ],
        )?;
        if let Some(old) = &old {
            self.conn.execute(
                "INSERT INTO disks_to_delete (vm_id, client, runner, since_ms, logs_until) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (vm_id) DO NOTHING",
                params![old.vm_id, old.client, old.runner, now_ms, old.logs_until],
            )?;
        }
        // Its own invariant, whatever the caller held: the build sandbox is there and stopped,
        // else nothing is written (its disk is the environment's now, never owed).
        let n = self.conn.execute("UPDATE sandboxes SET status = 'deleted', env = NULL WHERE id = ?1 AND status = 'stopped'", params![sandbox])?;
        if n != 1 {
            return Err(rusqlite::Error::StatementChangedRows(n));
        }
        // The answer read inside the transaction: once it commits, nothing that can fail is
        // left, so an `Err` here is always a `PUT` that changed nothing.
        #[cfg(feature = "test-hooks")]
        if std::mem::take(&mut self.fail_env_readback) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let made = self.env(&new.client, &new.name)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        #[cfg(feature = "test-hooks")]
        if std::mem::take(&mut self.fail_env_commit) {
            // Dropped uncommitted: everything above rolls back.
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.commit()?;
        // The build sandbox's env is cleared in this transaction: out of the log too.
        let _ = self.wipe_wal_if(held);
        Ok((made, old))
    }

    /// A delete of the client's environment, one transaction: its row removed and its disk
    /// owed to its runner (with the build sandbox's `logs_until`). None when it has none by
    /// that name.
    pub fn delete_env(&self, client: &str, name: &str, now_ms: i64) -> rusqlite::Result<Option<Env>> {
        let tx = self.conn.unchecked_transaction()?;
        let Some(env) = self.env(client, name)? else {
            return Ok(None);
        };
        self.conn.execute("DELETE FROM environments WHERE id = ?1", params![env.id])?;
        self.conn.execute(
            "INSERT INTO disks_to_delete (vm_id, client, runner, since_ms, logs_until) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (vm_id) DO NOTHING",
            params![env.vm_id, env.client, env.runner, now_ms, env.logs_until],
        )?;
        tx.commit()?;
        Ok(Some(env))
    }

    /// The removal of an environment whose disk is gone (SPEC.md, *A disk gone*), by its build:
    /// true when it removed it. Nothing is owed: there is no disk. In the same transaction the
    /// disk is noted as lost: its build sandbox's row says `deleted` (its `PUT` did that), and
    /// nobody decided to delete the disk, should its runner list it again ([`Db::ended`]).
    pub fn remove_env_build(&self, client: &str, name: &str, build: i64) -> rusqlite::Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let Some(env) = self.env(client, name)?.filter(|e| e.build == build) else {
            return Ok(false);
        };
        self.conn.execute("DELETE FROM environments WHERE id = ?1", params![env.id])?;
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO NOTHING",
            params![lost_disk_key(&env.vm_id), format!("{client}/{name} build {build}")],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Whether the table says that the broker or a client decided to end the guest `vm_id`, one
    /// that no live row, environment or owed disk names: what the sweep may delete by.
    pub fn ended(&self, vm_id: &str) -> rusqlite::Result<EndRecord> {
        let lost: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![lost_disk_key(vm_id)], |r| r.get(0))
            .optional()?;
        if let Some(environment) = lost {
            return Ok(EndRecord::LostDisk(environment));
        }
        Ok(match self.one("vm_id = ?1", params![vm_id])? {
            Some(row) if matches!(row.status.as_str(), "deleted" | "failed") => EndRecord::Decided(Box::new(row)),
            Some(row) => EndRecord::Undecided(Box::new(row)),
            None => EndRecord::NoRecord,
        })
    }

    /// A create from the environment, at `ms`.
    pub fn set_last_create(&self, client: &str, name: &str, build: i64, ms: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE environments SET last_create_ms = ?1 WHERE client = ?2 AND name = ?3 AND build = ?4",
            params![ms, client, name, build],
        )?;
        Ok(())
    }

    /// The disks awaiting deletion: the client's, a runner's, or every one (oldest first).
    pub fn owed(&self, client: Option<&str>, runner: Option<&str>) -> rusqlite::Result<Vec<Owed>> {
        let mut st = self.conn.prepare(
            "SELECT vm_id, client, runner, since_ms, logs_until FROM disks_to_delete
             WHERE (?1 IS NULL OR client = ?1) AND (?2 IS NULL OR runner = ?2) ORDER BY since_ms, vm_id",
        )?;
        let rows = st.query_map(params![client, runner], owed_row)?.collect();
        rows
    }

    /// A disk the runner deleted (or no longer had): no longer owed.
    pub fn drop_owed(&self, vm_id: &str) -> rusqlite::Result<()> {
        self.conn.execute("DELETE FROM disks_to_delete WHERE vm_id = ?1", params![vm_id])?;
        Ok(())
    }

    /// A create from an environment: the new sandbox's origin.
    pub fn set_origin(&self, id: i64, environment: &str, build: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "UPDATE sandboxes SET environment = ?1, environment_build = ?2 WHERE id = ?3",
            params![environment, build, id],
        )?;
        Ok(())
    }

    /// Active CPU ms for `clients` over days starting with `prefix`
    /// (`YYYY-MM` for a month, `YYYY-MM-DD` for a day).
    pub fn usage(&self, clients: &[&str], prefix: &str) -> rusqlite::Result<i64> {
        let mut total = 0;
        for a in clients {
            total += self.conn.query_row(
                "SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = ?1 AND substr(day, 1, length(?2)) = ?2",
                params![a, prefix],
                |r| r.get::<_, i64>(0),
            )?;
        }
        Ok(total)
    }

    /// Charges session `sid` of sandbox `id` up to `total_ms` of active CPU in all, in the
    /// caller's transaction: what is over the CPU already charged to that session goes into
    /// `client`'s row for `day`, and the row then holds `total_ms` as charged. A figure no
    /// higher charges nothing and takes nothing back. A row whose figure is another session's
    /// (one before, or one a broker from before this ran) has charged none of this one. The ms
    /// charged now.
    pub fn charge_cpu(&self, id: i64, sid: &str, client: &str, day: &str, total_ms: i64) -> rusqlite::Result<i64> {
        let charged: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(cpu_charged_ms, 0) FROM sandboxes WHERE id = ?1 AND cpu_charged_sid = ?2",
                params![id, sid],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let more = total_ms - charged;
        if more <= 0 {
            return Ok(0);
        }
        self.add_usage(client, day, more)?;
        self.conn.execute(
            "UPDATE sandboxes SET cpu_charged_sid = ?2, cpu_charged_ms = ?3 WHERE id = ?1",
            params![id, sid, total_ms],
        )?;
        Ok(more)
    }

    /// [`Db::charge_cpu`] for the sweep, of a session that runs: only while the row still runs
    /// `sid`, judged in the same transaction as the charge, so one that has ended since (its end
    /// charges the rest) or runs another session is charged nothing.
    pub fn charge_running(&self, id: i64, sid: &str, client: &str, day: &str, total_ms: i64) -> rusqlite::Result<i64> {
        let tx = self.conn.unchecked_transaction()?;
        let runs: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sandboxes WHERE id = ?1 AND session_id = ?2 AND status = 'running')",
            params![id, sid],
            |r| r.get(0),
        )?;
        let charged = if runs { self.charge_cpu(id, sid, client, day, total_ms)? } else { 0 };
        tx.commit()?;
        Ok(charged)
    }

    pub fn add_usage(&self, client: &str, day: &str, ms: i64) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO usage (agent, day, cpu_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT (agent, day) DO UPDATE SET cpu_ms = cpu_ms + excluded.cpu_ms",
            params![client, day, ms],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn event(
        &self,
        now: i64,
        client: &str,
        op: &str,
        sandbox: Option<&str>,
        status: u16,
        exit_code: Option<i64>,
        bytes_in: u64,
        bytes_out: u64,
    ) -> rusqlite::Result<()> {
        let _unwaited = Unwaited::on(&self.conn);
        self.conn.execute(
            "INSERT INTO events (time, agent, op, sandbox, status, exit_code, bytes_in, bytes_out)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                now,
                client,
                op,
                sandbox,
                status,
                exit_code,
                bytes_in as i64,
                bytes_out as i64
            ],
        )?;
        Ok(())
    }

    pub fn insert_notice(&self, client: &str, now: i64, body: &Value) -> rusqlite::Result<i64> {
        self.conn.execute(
            "INSERT INTO notices (agent, created, body) VALUES (?1, ?2, ?3)",
            params![client, now, body.to_string()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Unacked notices, oldest first, with their stable IDs merged in.
    pub fn unacked(&self, client: &str) -> rusqlite::Result<Vec<Value>> {
        let mut st = self.conn.prepare(
            "SELECT id, body FROM notices WHERE agent = ?1 AND acked IS NULL ORDER BY id",
        )?;
        let out = st
            .query_map(params![client], |r| {
                let (id, body): (i64, String) = (r.get(0)?, r.get(1)?);
                let mut v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                if let Some(o) = v.as_object_mut() {
                    o.insert("id".into(), id.into());
                }
                Ok(v)
            })?
            .collect();
        out
    }

    /// An audit row (ADR-0009). Its details are broker-built: never output,
    /// file contents or env values.
    pub fn audit(&self, at_ms: i64, client: &str, sandbox: Option<&str>, kind: &str, cmd: Option<&str>, details: &Value) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO audit (at, agent, sandbox, kind, cmd, details) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![at_ms, client, sandbox, kind, cmd, details.to_string()],
        )?;
        Ok(())
    }

    /// Whether the audit holds the `session` row of a session's end (HS-111): the row written
    /// under the sandbox's name with this session id. A stray's end makes no transition a
    /// retry could be told by, so it is written only where this says it is not there yet.
    pub fn session_end_recorded(&self, client: &str, sandbox: &str, sid: &str) -> rusqlite::Result<bool> {
        self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM audit WHERE agent = ?3 AND sandbox = ?1 AND kind = 'session' AND json_extract(details, '$.session') = ?2)",
            params![sandbox, sid, client],
            |r| r.get(0),
        )
    }

    /// The audit's first failed revoke of this session with none applied after it (HS-294): its
    /// details, or none when the audit's last word is not a failure.
    pub fn revoke_failure_open(&self, client: &str, sandbox: &str, sid: &str) -> rusqlite::Result<Option<Value>> {
        let of = "FROM audit WHERE agent = ?5 AND sandbox = ?1 AND kind = 'profile' AND json_extract(details, '$.session') = ?2 AND json_extract(details, '$.reason')";
        let first: Option<String> = self
            .conn
            .query_row(
                &format!("SELECT details {of} = ?3 AND id > (SELECT COALESCE(MAX(id), 0) {of} = ?4) ORDER BY id LIMIT 1"),
                params![sandbox, sid, crate::audit::REVOKE_FAILED, crate::audit::REVOKE_APPLIED, client],
                |r| r.get(0),
            )
            .optional()?;
        Ok(first.map(|d| serde_json::from_str(&d).unwrap_or_default()))
    }

    /// A command's row, its end merged into its details.
    pub fn audit_end(&self, cmd: &str, end: &serde_json::Map<String, Value>) -> rusqlite::Result<()> {
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT id, details FROM audit WHERE cmd = ?1 AND kind = 'command' ORDER BY id DESC LIMIT 1",
                params![cmd],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((id, details)) = row else { return Ok(()) };
        let mut v: Value = serde_json::from_str(&details).unwrap_or_else(|_| Value::Object(Default::default()));
        if let Some(o) = v.as_object_mut() {
            o.extend(end.iter().map(|(k, x)| (k.clone(), x.clone())));
        }
        self.conn.execute("UPDATE audit SET details = ?1 WHERE id = ?2", params![v.to_string(), id])?;
        Ok(())
    }

    /// Rows older than `before_ms`, gone; how many. `secure_delete` zeroes
    /// the freed cells of the database file but not the write-ahead log,
    /// whose frames still hold the pruned rows' earlier pages: after a prune
    /// that deleted something, the log is checkpointed and truncated, so
    /// they do not linger in `broker.db-wal`. (A reader holding the log, the
    /// `audit` command mid-read, keeps the truncate from finishing: it is
    /// owed ([`Db::wal_owed`]) and the sweep's next pass tries again.)
    pub fn audit_prune(&self, before_ms: i64) -> rusqlite::Result<usize> {
        let n = self.conn.execute("DELETE FROM audit WHERE at < ?1", params![before_ms])?;
        // As `wipe_wal_if`: a reader holding the log leaves the truncate owed, not a 5 s wait.
        // As `wipe_wal_if`: a reader holding the log leaves the truncate owed, not a 5 s wait.
        if n > 0 && !truncate_wal(&self.conn) {
            self.wal_owed.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(n)
    }

    /// The ids of a session's commands still running.
    pub fn running_of_session(&self, sandbox: i64, session: &str) -> rusqlite::Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT id FROM commands WHERE sandbox = ?1 AND session = ?2 AND status = 'running'")?;
        let out = st.query_map(params![sandbox, session], |r| r.get(0))?.collect();
        out
    }

    /// A command and the client whose sandbox it ran on.
    pub fn command_and_client(&self, id: &str) -> rusqlite::Result<Option<(CmdRow, String)>> {
        let owner: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT c.sandbox, s.agent FROM commands c JOIN sandboxes s ON s.id = c.sandbox WHERE c.id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((sandbox, client)) = owner else { return Ok(None) };
        Ok(self.command_on(id, sandbox)?.map(|c| (c, client)))
    }

    pub fn ack(&self, client: &str, id: i64, now: i64) -> rusqlite::Result<bool> {
        let n = self.conn.execute(
            "UPDATE notices SET acked = COALESCE(acked, ?1) WHERE id = ?2 AND agent = ?3",
            params![now, id, client],
        )?;
        Ok(n == 1)
    }
}

use serde_json::Value;

/// The database and its WAL files, the broker's user's alone (0600): the
/// audit is in it (ADR-0009). SQLite makes the WAL and shm files with the
/// database's own mode, so they follow it once it is set.
/// A generated name's base and number (`<base>-<n>`, `n` at least 1): what
/// [`Db::discard_failed_create`] gives back. A chosen name that happens to look like one is
/// never passed here.
fn generated_number(name: &str) -> Option<(String, i64)> {
    let (base, n) = name.rsplit_once('-')?;
    let n = n.parse::<i64>().ok().filter(|n| *n >= 1)?;
    (!base.is_empty()).then(|| (base.to_owned(), n))
}

fn private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let p = Path::new(&name);
        if p.is_file() {
            if let Err(e) = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)) {
                tracing::warn!(error = %e, "the database's mode could not be set to 0600");
            }
        }
    }
}

/// Sixteen bytes for the tag, from the system's randomness.
fn random_bytes() -> Vec<u8> {
    use std::io::Read;
    let mut raw = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut raw);
    } else {
        let nanos: u128 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        raw = nanos.to_le_bytes();
    }
    raw.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sandboxes` as the first deployed broker made it (commit fd3f7d9),
    /// with a running sandbox in it, and `commands` with a Vercel command.
    const FIRST: &str = "
CREATE TABLE sandboxes (
    id               INTEGER PRIMARY KEY,
    name             TEXT UNIQUE,
    agent            TEXT NOT NULL,
    task             TEXT,
    session_id       TEXT,
    profile          TEXT NOT NULL,
    persistent       INTEGER NOT NULL,
    vcpus            INTEGER NOT NULL,
    created          INTEGER NOT NULL,
    last_used        INTEGER NOT NULL,
    status           TEXT NOT NULL,
    net_since        INTEGER,
    net_warned       INTEGER NOT NULL DEFAULT 0,
    delete_warned    INTEGER NOT NULL DEFAULT 0,
    reminded         INTEGER NOT NULL,
    snapshot_id      TEXT,
    snapshot_size    INTEGER,
    snapshot_expires INTEGER,
    cwd              TEXT,
    expires_ms       INTEGER
);
CREATE TABLE commands (
    id TEXT PRIMARY KEY, sandbox INTEGER NOT NULL, session TEXT NOT NULL, created INTEGER NOT NULL
);
INSERT INTO sandboxes (name, agent, session_id, profile, persistent, vcpus, created, last_used,
                       status, reminded, expires_ms, snapshot_id)
VALUES ('sw-assistant-1', 'assistant', 'sbx_1', 'deps-npm', 1, 2, 10, 20, 'running', 10, 99000, 'snap_1');
INSERT INTO commands (id, sandbox, session, created) VALUES ('cmd_old', 1, 'sbx_1', 30);
";

    /// SQLite takes several words as one column's type, so a comma missing from `SCHEMA` is
    /// no error: the next column and the comment between them become part of the type.
    #[test]
    fn a_new_database_has_every_column_with_a_plain_type() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let columns: Vec<(String, String, String)> = conn
            .prepare("SELECT m.name, c.name, c.type FROM sqlite_master m, pragma_table_info(m.name) c WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for (table, column, kind) in &columns {
            assert!(matches!(kind.as_str(), "INTEGER" | "TEXT" | "REAL" | "BLOB"), "{table}.{column}: {kind:?}");
        }
    }

    /// A database from before the charged figure opens with none: its running session is
    /// charged from 0, and each session by its own figure alone.
    #[test]
    fn a_session_is_charged_past_its_own_figure_alone() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        Connection::open(&path).unwrap().execute_batch(FIRST).unwrap();
        let db = Db::open(&path).unwrap();
        let id = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().id;
        let charge = |sid: &str, ms: i64| db.charge_running(id, sid, "assistant", "2026-12-30", ms).unwrap();
        assert_eq!(charge("sbx_1", 500), 500, "a session from before: from 0");
        assert_eq!(charge("sbx_1", 400), 0, "lower: nothing, and nothing back");
        assert_eq!(charge("sbx_1", 700), 200);
        assert_eq!(charge("s-2", 300), 0, "not the session the row runs");
        db.conn.execute("UPDATE sandboxes SET session_id = 's-2' WHERE id = ?1", [id]).unwrap();
        assert_eq!(charge("s-2", 300), 300, "the session before's figure is not this one's");
        db.conn.execute("UPDATE sandboxes SET status = 'stopped' WHERE id = ?1", [id]).unwrap();
        assert_eq!(charge("s-2", 900), 0, "ended: its end charges the rest");
        assert_eq!(db.charge_cpu(id, "s-2", "assistant", "2026-12-31", 900).unwrap(), 600, "as it does");
        assert_eq!((db.usage(&["assistant"], "2026-12-30").unwrap(), db.usage(&["assistant"], "2026-12-31").unwrap()), (1000, 600));
        drop(db);
    }

    #[test]
    fn a_database_from_before_a_column_gains_it_at_open() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        Connection::open(&path)
            .unwrap()
            .execute_batch(FIRST)
            .unwrap();
        let mut tag = String::new();
        for _ in 0..2 {
            // Opening twice: the second open finds nothing left to add, and
            // the tag and the counter are made once.
            let db = Db::open(&path).unwrap();
            let r = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
            assert_eq!(
                (
                    r.status.as_str(),
                    r.profile.as_str(),
                    r.expires_ms,
                    r.started_ms,
                    r.tainted,
                    r.cap_enabled,
                    r.revoked,
                    r.held,
                    r.protected,
                    r.vm_id.as_deref(),
                    r.boot_asked_ms,
                    r.base.as_deref()
                ),
                ("running", "deps-npm", Some(99000), None, false, false, false, false, false, None, None, None)
            );
            // A row a broker from before `stopped_reason` (HS-340) stopped reads as saying nothing of why.
            assert_eq!(r.stopped_reason, None);
            // A row from before `killed_first` (HS-360) asked nothing: its client's setting alone decides.
            assert!(!r.killed_first);
            assert_eq!(db.tag().len(), 6);
            if tag.is_empty() {
                tag = db.tag();
            } else {
                assert_eq!(db.tag(), tag);
            }
            let c = db.command_on("cmd_old", 1).unwrap().unwrap();
            assert_eq!((c.status.as_str(), c.kind.as_str()), ("lost", "attached"));
        }
        let mut db = Db::open(&path).unwrap();
        assert_eq!(db.tag(), tag, "the same tag");
        assert_eq!(db.next_id().unwrap(), 1);
        assert_eq!(db.next_id().unwrap(), 2, "the counter never goes back");
        assert_eq!(db.next_id().unwrap(), 3);
        assert_eq!(db.next_cmd_id().unwrap(), 1, "commands count on their own");
        assert_eq!(db.next_cmd_id().unwrap(), 2);
        assert_eq!(db.next_id().unwrap(), 4);
        db.conn
            .execute("UPDATE sandboxes SET started_ms = 5", [])
            .unwrap();
        assert_eq!(db.rows("1", []).unwrap()[0].started_ms, Some(5));
        assert_eq!((db.taint(1).unwrap(), db.taint(1).unwrap()), (true, false));
        assert!(db.rows("1", []).unwrap()[0].tainted);
        drop(db);
    }

    /// A database of the release before `killed_first` (HS-360), past the rebuild for names and
    /// with every other column, gains it at open (by `ADDED`: the schema's own `CREATE` does not
    /// touch a table that is there): its rows read as asking nothing, and a new row's ask is kept
    /// and read back, across an open too.
    #[test]
    fn a_database_from_before_killed_first_gains_it_and_keeps_a_creates_ask() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        let start = |db: &Db, sid: &str, vm: &str, first: bool| {
            db.insert_starting("assistant", None, None, None, sid, "deny-all", None, false, 1, 1, vm, "host1", crate::rules::Length::Ms(1), "{}", 1, 1, 0, &[], false, false, false, first).unwrap().0
        };
        let old = {
            // Today's shape, less the one column: the release before.
            let db = Db::open(&path).unwrap();
            let old = start(&db, "s-0", "v-0", false);
            db.conn.execute_batch("ALTER TABLE sandboxes DROP COLUMN killed_first").unwrap();
            let has: bool = db.conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('sandboxes') WHERE name = 'killed_first')", [], |r| r.get(0)).unwrap();
            assert!(!has, "the old shape has no such column");
            old
        };
        let db = Db::open(&path).unwrap();
        let first = |db: &Db, id: i64| db.one("id = ?1", [id]).unwrap().unwrap().killed_first;
        assert!(!first(&db, old), "an old row asked nothing");
        let (asked, not) = (start(&db, "s-1", "v-1", true), start(&db, "s-2", "v-2", false));
        drop(db);
        let db = Db::open(&path).unwrap();
        assert_eq!((first(&db, old), first(&db, asked), first(&db, not)), (false, true, false));
        drop(db);
    }

    /// A runner's word that it has no such guest, heard late, is of the session it was asked in: a
    /// row of a later one, booting or running, stays as it is.
    #[test]
    fn a_late_not_found_leaves_a_later_session_be() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        Connection::open(&path).unwrap().execute_batch(FIRST).unwrap();
        let db = Db::open(&path).unwrap();
        let r = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
        db.conn.execute("UPDATE sandboxes SET status = 'running', session_id = 's-9' WHERE id = ?1", params![r.id]).unwrap();
        for status in ["stopped", "running"] {
            db.set_status(r.id, status).unwrap();
            for seen in [Some("s-8"), None] {
                assert_eq!(db.mark_gone(r.id, seen).unwrap(), (0, 0), "{status}");
            }
            assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().status, status);
        }
        assert_eq!(db.mark_gone(r.id, Some("s-9")).unwrap(), (1, 0));
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().status, "gone");
    }

    /// A stopped row keeps why, in the write that stops it, once per session: a second
    /// `mark_stopped` of the same session writes nothing, not the word either. It stays across an
    /// open, goes when the row runs again, and a `gone` row that comes back `stopped` keeps it.
    #[test]
    fn a_stopped_row_keeps_why_once_and_loses_it_when_it_runs_again() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        Connection::open(&path).unwrap().execute_batch(FIRST).unwrap();
        let db = Db::open(&path).unwrap();
        let r = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
        assert!(db.mark_stopped(r.id, "sbx_1", 40, false, Some("crash")).unwrap());
        assert!(!db.mark_stopped(r.id, "sbx_1", 41, false, Some("stop")).unwrap(), "once per session");
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().stopped_reason.as_deref(), Some("crash"));
        drop(db);
        let db = Db::open(&path).unwrap();
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().stopped_reason.as_deref(), Some("crash"), "across an open");
        // Gone and back: the word stays, as the row does.
        assert_eq!(db.mark_gone(r.id, r.session_id.as_deref()).unwrap(), (0, 1));
        assert!(db.come_back(r.id, None).unwrap().is_empty());
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().stopped_reason.as_deref(), Some("crash"));
        // A stray's end is the row's last session: the row says so, stopped or gone.
        db.stray_boot_settled(r.id, None, Some("sweep")).unwrap();
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().stopped_reason.as_deref(), Some("sweep"));
        // Running again, the row has no word; stopping it once more writes the new end's.
        db.set_status(r.id, "running").unwrap();
        let resumed = Resumed {
            sid: Some("sbx_2"), profile: "deny-all", names: None, now: 50, net_since: None, net_warned: 0, started_ms: Some(50),
            expires_ms: Some(99000), work: Some("rw"), audit_asked: false, timeout: None, task: None, expires_none: false,
        };
        db.resumed(r.id, &resumed).unwrap();
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().stopped_reason, None);
        assert!(db.mark_stopped(r.id, "sbx_2", 60, false, Some("stop")).unwrap());
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().stopped_reason.as_deref(), Some("stop"));
        drop(db);
    }

    /// A database from before the `own` column (proposal 0013, stage 2) opens with it, and a row
    /// that ran then reads as keeping no names; a row's names are kept across an open; and every
    /// way a row leaves `running` keeps them (`stopped` by [`Db::mark_stopped`], the others by
    /// [`Db::set_status`]: proposal 0016, `R-111`).
    #[test]
    fn a_database_from_before_the_own_column_reads_no_names_and_an_end_keeps_them() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        Connection::open(&path).unwrap().execute_batch(FIRST).unwrap();
        let db = Db::open(&path).unwrap();
        let r = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
        assert!((r.own.is_none(), r.own_names().is_empty()) == (true, true), "a row from before the column keeps no names: {:?}", r.own);
        // The column holds what it was given and reads it back; the caller sorts (the names are
        // written sorted, and shown as kept).
        let names = vec!["own.weather".to_string(), "own.search".to_string()];
        db.set_own(r.id, &names).unwrap();
        let kept = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
        assert_eq!((kept.own.as_deref(), kept.own_names()), (Some(r#"["own.weather","own.search"]"#), names.clone()));
        // The names stay with a running row that is marked stopped (proposal 0016, `R-111`).
        assert!(db.mark_stopped(r.id, "sbx_1", 40, false, None).unwrap());
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().own_names(), names);
        // And with every other status a row leaves running for.
        for status in ["deleted", "gone", "failed", "stopped"] {
            db.set_status(r.id, "running").unwrap();
            db.set_status(r.id, status).unwrap();
            let row = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
            assert!((row.status.as_str(), row.own_names()) == (status, names.clone()), "{status}: {:?}", row.own);
        }
        // And across an open, running or not.
        db.set_status(r.id, "running").unwrap();
        drop(db);
        let db = Db::open(&path).unwrap();
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().own_names(), names);
        db.conn.execute("UPDATE sandboxes SET status = 'stopped' WHERE id = ?1", params![r.id]).unwrap();
        drop(db);
        let db = Db::open(&path).unwrap();
        assert_eq!(db.one("name = 'sw-assistant-1'", []).unwrap().unwrap().own_names(), names, "kept at the open");
        // A revoked row keeps none of them once it leaves running, by any status, and those
        // names leave its grants with them; a menu grant stays.
        db.conn.execute("UPDATE sandboxes SET revoked = 1 WHERE id = ?1", params![r.id]).unwrap();
        for status in ["deleted", "gone", "failed", "stopped"] {
            db.set_own(r.id, &names).unwrap();
            db.conn.execute("UPDATE sandboxes SET status = 'running', grants = '[\"a.read\",\"own.weather\"]' WHERE id = ?1", params![r.id]).unwrap();
            db.set_status(r.id, status).unwrap();
            let row = db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
            assert_eq!((row.own.as_deref(), row.grants.as_deref()), (None, Some(r#"["a.read"]"#)), "{status}");
        }
        drop(db);
    }

    const NORMAL: i64 = 1;

    /// Triggers on every table that record the level each write is made under ([`seen`]).
    fn record_levels(db: &Db) {
        let tables: Vec<String> = {
            let mut st = db.conn.prepare("SELECT name FROM main.sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").unwrap();
            let names = st.query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
            names
        };
        db.conn.execute_batch("CREATE TEMP TABLE seen (level INTEGER)").unwrap();
        for t in &tables {
            for on in ["INSERT", "UPDATE", "DELETE"] {
                db.conn
                    .execute_batch(&format!("CREATE TEMP TRIGGER {t}_{on} AFTER {on} ON main.{t} BEGIN INSERT INTO seen SELECT synchronous FROM pragma_synchronous('main'); END"))
                    .unwrap();
            }
        }
    }

    /// The levels of the writes since the last look, each once.
    fn seen(db: &Db, what: &str) -> Vec<i64> {
        assert_eq!(synchronous(&db.conn).unwrap(), FULL, "after {what}");
        let mut st = db.conn.prepare("SELECT DISTINCT level FROM seen").unwrap();
        let levels = st.query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        db.conn.execute("DELETE FROM seen", []).unwrap();
        levels
    }

    /// The `synchronous` each write is made under, by a trigger on every table; and FULL is back
    /// after each.
    #[test]
    fn only_the_request_log_and_last_used_are_not_waited_for() {
        let mut db = Db::open(Path::new(":memory:")).unwrap();
        assert_eq!(synchronous(&db.conn).unwrap(), FULL);
        record_levels(&db);
        db.next_id().unwrap();
        assert_eq!(seen(&db, "a counter"), [FULL]);
        let id = db
            .insert_starting("assistant", None, None, None, "s-1", "deny-all", None, true, 1, 0, "v-x-1", "r", crate::rules::Length::Ms(1000), "{}", 1024, 2048, 0, &[], false, false, false, false)
            .unwrap()
            .0;
        assert_eq!(seen(&db, "a sandbox"), [FULL]);
        db.conn.execute("UPDATE sandboxes SET status = 'running' WHERE id = ?1", params![id]).unwrap();
        assert_eq!(seen(&db, "its state"), [FULL]);

        db.event(1, "assistant", "status", None, 200, None, 0, 0).unwrap();
        assert_eq!(seen(&db, "a request-log row"), [NORMAL]);
        db.touch(id, 4).unwrap();
        assert_eq!(seen(&db, "the first touch since the start"), [FULL]);
        db.touch(id, 5).unwrap();
        assert_eq!(seen(&db, "a touch"), [NORMAL]);
        assert!(db.touch_session(id, "s-1", 6).unwrap());
        assert_eq!(seen(&db, "a session's touch"), [NORMAL]);
        // One that takes back a warning of the sandbox's deletion is waited for; the next is not.
        assert!(!db.delete_warned(id, 100, 5).unwrap(), "judged on a row used since");
        seen(&db, "a warning not taken");
        assert!(db.delete_warned(id, 100, 6).unwrap());
        assert_eq!(seen(&db, "a warning"), [FULL]);
        assert!(!db.delete_warned(id, 200, 6).unwrap(), "warned already");
        seen(&db, "a warning given twice");
        db.touch(id, 7).unwrap();
        assert_eq!(seen(&db, "a warned row's touch"), [FULL]);
        db.touch(id, 8).unwrap();
        assert_eq!(seen(&db, "the touch after it"), [NORMAL]);
        assert!(db.delete_warned(id, 100, 8).unwrap());
        seen(&db, "a second warning");
        assert!(db.touch_session(id, "s-1", 9).unwrap());
        assert_eq!(seen(&db, "a warned row's session's touch"), [FULL]);
        assert!(db.touch_session(id, "s-1", 10).unwrap());
        assert_eq!(seen(&db, "the session's touch after it"), [NORMAL]);
        // So is one after a quiet minute, and one when the stored time is in the future.
        db.touch(id, 69).unwrap();
        assert_eq!(seen(&db, "a touch after 59 s"), [NORMAL]);
        db.touch(id, 129).unwrap();
        assert_eq!(seen(&db, "a touch after 60 s"), [FULL]);
        db.touch(id, 190).unwrap();
        assert_eq!(seen(&db, "a touch after 61 s"), [FULL]);
        db.touch(id, 190).unwrap();
        assert_eq!(seen(&db, "the touch right after it"), [NORMAL]);
        db.touch(id, 189).unwrap();
        assert_eq!(seen(&db, "a touch with the stored time in the future"), [FULL]);
        assert!(db.touch_session(id, "s-1", 250).unwrap());
        assert_eq!(seen(&db, "a session's touch after 61 s"), [FULL]);
        assert!(db.touch_session(id, "s-1", 250).unwrap());
        assert_eq!(seen(&db, "the session's touch right after it"), [NORMAL]);
        assert!(db.touch_session(id, "s-1", 249).unwrap());
        assert_eq!(seen(&db, "a session's touch with the stored time in the future"), [FULL]);

        db.insert_command("c-1", id, "s-1", 1, 1, None, "attached").unwrap();
        assert_eq!(seen(&db, "a command"), [FULL]);
        db.audit(1, "assistant", None, "command", Some("c-1"), &serde_json::json!({})).unwrap();
        assert_eq!(seen(&db, "an audit row"), [FULL]);
        assert!(db.finish_command("c-1", 2, &CommandEnd::Lost).unwrap());
        assert_eq!(seen(&db, "a command's end"), [FULL]);
        db.audit_end("c-1", &serde_json::Map::from_iter([("outcome".into(), "lost".into())])).unwrap();
        assert_eq!(seen(&db, "an audit row's end"), [FULL]);
        db.add_usage("assistant", "2026-12-24", 5).unwrap();
        assert_eq!(seen(&db, "usage"), [FULL]);
        db.insert_notice("assistant", 1, &serde_json::json!({})).unwrap();
        assert_eq!(seen(&db, "a notice"), [FULL]);
        db.set_status(id, "deleted").unwrap();
        assert_eq!(seen(&db, "a delete"), [FULL]);

        // Inside a transaction SQLite takes no change of it: the write is one of the
        // transaction's, waited for as they are.
        let tx = db.conn.unchecked_transaction().unwrap();
        db.touch(id, 249).unwrap();
        tx.commit().unwrap();
        assert_eq!(seen(&db, "a touch in a transaction"), [FULL]);
    }

    /// Touches that each follow another within the minute: one is waited for at least every 60 s
    /// all the same, on one sandbox and on two in turn. It shows the level each commit is made
    /// under, not what a power cut leaves.
    #[test]
    fn a_chain_of_touches_is_waited_for_every_minute() {
        for (sandboxes, step) in [(1, 30), (2, 15)] {
            let db = Db::open(Path::new(":memory:")).unwrap();
            let ids: Vec<i64> = (1..=sandboxes).map(|n| stopped_sandbox(&db, n)).collect();
            record_levels(&db);
            let (mut waited, mut unwaited) = (vec![], 0);
            for (at, id) in (0..=600).step_by(step).zip(ids.iter().cycle()) {
                db.touch_waited.set(db.touch_waited.get().map(|t| t - std::time::Duration::from_secs(step as u64)));
                db.touch(*id, 1000 + at).unwrap();
                match seen(&db, "a touch")[..] {
                    [FULL] => waited.push(at),
                    [NORMAL] => unwaited += 1,
                    ref other => panic!("{other:?}"),
                }
            }
            assert_eq!(waited[0], 0);
            // The first touch of the second sandbox is waited for too: its stored time is 0.
            assert!(waited.windows(2).all(|w| w[1] - w[0] <= 60) && waited.last() >= Some(&540), "{sandboxes}: {waited:?}");
            assert!(unwaited >= waited.len() - 2, "{sandboxes}: {unwaited} not waited for, {waited:?}");
        }
    }

    /// Only a waited touch that put something on the disk starts the minute.
    #[test]
    fn a_touch_that_synced_nothing_does_not_count_as_waited() {
        let db = Db::open(Path::new(":memory:")).unwrap();
        let id = stopped_sandbox(&db, 1);
        assert!(db.touch_waited.get().is_none(), "none since the start");
        assert!(!db.touch_session(id, "s-other", 100).unwrap());
        assert!(db.touch_waited.get().is_none(), "no row was its session's");
        let tx = db.conn.unchecked_transaction().unwrap();
        db.touch(id, 100).unwrap();
        assert!(db.touch_waited.get().is_none(), "not committed yet");
        tx.commit().unwrap();
        db.touch(id, 100).unwrap();
        assert!(db.touch_waited.get().is_none(), "the row held that time already, so nothing was written");
        db.conn.execute_batch("CREATE TEMP TRIGGER no BEFORE UPDATE ON main.sandboxes BEGIN SELECT RAISE(ABORT, 'no'); END").unwrap();
        assert!(db.touch(id, 101).is_err());
        assert!(db.touch_waited.get().is_none(), "it failed");
        db.conn.execute_batch("DROP TRIGGER no").unwrap();
        db.touch(id, 101).unwrap();
        let first = db.touch_waited.get();
        assert!(first.is_some());
        db.touch(id, 102).unwrap();
        assert_eq!(db.touch_waited.get(), first, "an unwaited touch does not count");
    }

    #[test]
    fn full_is_back_after_a_failed_write_and_after_a_panic() {
        let db = Db::open(Path::new(":memory:")).unwrap();
        db.conn.execute_batch("ALTER TABLE events RENAME TO e; ALTER TABLE sandboxes RENAME TO s").unwrap();
        assert!(db.event(1, "assistant", "status", None, 200, None, 0, 0).is_err());
        assert_eq!(synchronous(&db.conn).unwrap(), FULL);
        assert!(db.touch(1, 5).is_err());
        assert_eq!(synchronous(&db.conn).unwrap(), FULL);
        assert!(db.touch_session(1, "s-1", 5).is_err());
        assert_eq!(synchronous(&db.conn).unwrap(), FULL);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _unwaited = Unwaited::on(&db.conn);
            assert_ne!(synchronous(&db.conn).unwrap(), FULL);
            panic!("in between");
        }));
        assert!(unwound.is_err());
        assert_eq!(synchronous(&db.conn).unwrap(), FULL);
    }

    /// A connection that cannot be set back ends the process. This test runs itself again as the
    /// process that ends: a transaction left open is what refuses the change there.
    #[test]
    fn a_broker_that_cannot_set_full_back_stops() {
        const CHILD: &str = "HOSTSIDE_TEST_NOT_SET_BACK";
        if std::env::var_os(CHILD).is_some() {
            let conn = Connection::open_in_memory().unwrap();
            let unwaited = Unwaited::on(&conn);
            conn.execute_batch("BEGIN").unwrap();
            drop(unwaited);
            std::process::exit(42);
        }
        let end = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "db::tests::a_broker_that_cannot_set_full_back_stops"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert_eq!(end.status.code(), Some(1), "{end:?}");
    }

    /// A build sandbox as a `PUT` finds one: kept and stopped.
    fn stopped_sandbox(db: &Db, n: i64) -> i64 {
        let id = db
            .insert_starting("assistant", None, None, None, &format!("s-{n}"), "deny-all", None, true, 1, 0, &format!("v-x-{n}"), "r", crate::rules::Length::Ms(1000), "{}", 1024, 2048, 0, &[], false, false, false, false)
            .unwrap()
            .0;
        db.conn.execute("UPDATE sandboxes SET status = 'stopped' WHERE id = ?1", params![id]).unwrap();
        id
    }

    fn new_env(vm: &str) -> NewEnv {
        NewEnv {
            client: "assistant".into(),
            name: "rust".into(),
            runner: "r".into(),
            vm_id: vm.into(),
            built_ms: 5,
            made_from: "sw-assistant-1".into(),
            from_name: None,
            from_build: None,
            base: Some("img".into()),
            recipe: None,
            disk_mb: 2048,
            disk_used_bytes: Some(7),
            defaults: "{}".into(),
            profile: "deny-all".into(),
            allow: None,
            grants: Some("[]".into()),
            grant_scopes: None,
            tainted: false,
        }
    }

    /// R4: a `PUT`'s commit holds its own invariant: the sandbox it deletes is there and stopped,
    /// else the transaction fails and nothing is written (never a live disk owed, never an
    /// environment with no build sandbox).
    #[test]
    fn put_env_needs_its_stopped_sandbox() {
        let mut db = Db::open(Path::new(":memory:")).unwrap();
        let a = stopped_sandbox(&db, 1);
        db.conn.execute("UPDATE sandboxes SET status = 'running' WHERE id = ?1", params![a]).unwrap();
        assert!(db.put_env(&new_env("v-x-1"), a, 100, 1_000).is_err(), "a running one");
        assert!(db.put_env(&new_env("v-x-9"), 999, 100, 1_000).is_err(), "none by that id");
        assert_eq!(db.env_count("assistant").unwrap(), 0);
        let row = db.one("id = ?1", params![a]).unwrap().unwrap();
        assert_eq!((row.status.as_str(), row.logs_until), ("running", None), "rolled back whole");
        db.conn.execute("UPDATE sandboxes SET status = 'stopped' WHERE id = ?1", params![a]).unwrap();
        let (one, _) = db.put_env(&new_env("v-x-1"), a, 100, 1_000).unwrap();
        // The same sandbox again, deleted now: its disk is the environment's, never owed.
        assert!(db.put_env(&new_env("v-x-1"), a, 100, 2_000).is_err(), "a deleted one");
        assert_eq!(db.env("assistant", "rust").unwrap().map(|e| e.build), Some(one.build));
        assert!(db.owed(None, None).unwrap().is_empty());
    }

    /// HS-88: builds come from a counter that never goes back: a replacement takes a new one,
    /// and a name deleted and made again does not take its old build back. A replacement's old
    /// disk is owed, a delete's too, each with the build sandbox's `logs_until`; the build
    /// sandboxes are deleted with their `logs_until` set once.
    #[test]
    fn builds_never_repeat() {
        let mut db = Db::open(Path::new(":memory:")).unwrap();
        let sandbox = stopped_sandbox;
        let new = new_env;
        let a = sandbox(&db, 1);
        let (one, old) = db.put_env(&new("v-x-1"), a, 100, 1_000).unwrap();
        assert_eq!((one.build, one.logs_until, old), (1, Some(100), None));
        assert_eq!(db.one("id = ?1", params![a]).unwrap().unwrap().status, "deleted");
        db.set_last_create("assistant", "rust", 1, 3_000).unwrap();
        let b = sandbox(&db, 2);
        db.conn.execute("UPDATE sandboxes SET logs_until = 50 WHERE id = ?1", params![b]).unwrap();
        let (two, old) = db.put_env(&new("v-x-2"), b, 100, 2_000).unwrap();
        assert_eq!((two.build, two.logs_until, two.last_create_ms), (2, Some(50), None), "a logs_until is set once; a new build has no creates");
        assert_eq!(old.map(|o| (o.build, o.vm_id, o.last_create_ms)), Some((1, "v-x-1".into(), Some(3_000))));
        assert_eq!(
            db.owed(None, None).unwrap(),
            vec![Owed { vm_id: "v-x-1".into(), client: "assistant".into(), runner: "r".into(), since_ms: 2_000, logs_until: Some(100) }]
        );
        let gone = db.delete_env("assistant", "rust", 4_000).unwrap().unwrap();
        assert_eq!(gone.build, 2);
        assert_eq!(db.env("assistant", "rust").unwrap(), None);
        assert_eq!(db.owed(Some("assistant"), Some("r")).unwrap().len(), 2, "both disks owed");
        assert_eq!(db.delete_env("assistant", "rust", 4_000).unwrap(), None, "nothing left to delete");
        let c = sandbox(&db, 3);
        let (three, old) = db.put_env(&new("v-x-3"), c, 100, 5_000).unwrap();
        assert_eq!((three.build, old), (3, None), "the name made again takes a new build");
        assert_eq!(db.next_build().unwrap(), 4, "the counter never goes back");
        assert!(!db.remove_env_build("assistant", "rust", 2).unwrap(), "another build is left alone");
        assert!(db.remove_env_build("assistant", "rust", 3).unwrap());
        assert_eq!(db.env_count("assistant").unwrap(), 0);
        let vms: Vec<String> = db.owed(None, None).unwrap().into_iter().map(|o| o.vm_id).collect();
        assert_eq!(vms, ["v-x-1", "v-x-2"], "the owed disks, oldest first; the removed one's not (it had none)");
        db.drop_owed("v-x-1").unwrap();
        assert_eq!(db.owed(None, None).unwrap().len(), 1);
    }

    #[test]
    fn commands_are_kept_by_sandbox_and_end_once() {
        let db = Db::open(Path::new(":memory:")).unwrap();
        let tag = db.tag();
        db.insert_starting(
            "assistant", None, None,
            None,
            "s-3",
            "deny-all",
            None,
            false,
            1,
            0,
            &format!("v-{tag}-1"),
            "r",
            crate::rules::Length::Ms(1000),
            "{}",
            1024,
            2048,
            0,
            &[],
            false,
            false,
            false,
            false,
        )
        .unwrap();
        db.conn.execute("UPDATE sandboxes SET status = 'running', session_id = 's-3' WHERE id = 1", []).unwrap();
        db.insert_command("c-2", 1, "s-3", 0, 0, Some(5000), "detached")
            .unwrap();
        db.insert_command("c-4", 1, "s-3", 1, 1, None, "attached").unwrap();
        let all = db.commands_of(1).unwrap();
        assert_eq!(
            all.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
            ["c-4", "c-2"],
            "newest first"
        );
        assert_eq!(db.running_count(1).unwrap(), 2);
        assert_eq!(db.running_commands().unwrap().len(), 2);
        // The timeout's mark: on a running row of this sandbox.
        assert!(!db.mark_timed_out("c-4", 2).unwrap(), "another sandbox's");
        assert!(!db.command_on("c-4", 1).unwrap().unwrap().timed_out);
        assert!(db.mark_timed_out("c-4", 1).unwrap());
        assert!(db.command_on("c-4", 1).unwrap().unwrap().timed_out);
        assert!(db
            .finish_command("c-2", 9, &CommandEnd::Exited { code: Some(0), signal: None, capped: false, log_full: false, oom: true })
            .unwrap());
        assert!(!db.mark_timed_out("c-2", 1).unwrap(), "one that ended before its timeout is never marked");
        assert!(!db.command_on("c-2", 1).unwrap().unwrap().timed_out);
        assert!(
            !db.finish_command("c-2", 10, &CommandEnd::Lost)
                .unwrap(),
            "once"
        );
        let c = db.command_on("c-2", 1).unwrap().unwrap();
        assert_eq!(
            (c.status.as_str(), c.exit_code, c.oom, c.ended_ms),
            ("finished", Some(0), true, Some(9))
        );
        assert!(db.mark_stopped(1, "s-3", 11, false, None).unwrap());
        let c = db.command_on("c-4", 1).unwrap().unwrap();
        assert_eq!((c.status.as_str(), c.ended_ms), ("lost", Some(11)));
        assert!(c.timed_out, "an end another hand writes keeps the mark");
        assert!(db.command_on("c-2", 2).unwrap().is_none(), "another sandbox's");
        assert_eq!(db.workspaces("assistant").unwrap(), 1);
    }

    /// A wait-enabled create's refused probe gives its name back ([`Db::discard_failed_create`]):
    /// a chosen one, and a generated one with its number, so the call's next attempt has them.
    /// A number a later create of the same base has moved past is not given back: the count
    /// only ever moves on.
    #[test]
    fn a_refused_probe_gives_its_name_back() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("broker.db")).unwrap();
        let starting = |db: &Db, client: &str, chosen: Option<&str>, env: Option<&str>| {
            db.insert_starting(client, chosen, env, None, "s-1", "deny-all", None, false, 1, 1, "v-1", "host1", crate::rules::Length::Ms(1), "{}", 1, 1, 0, &[], false, false, false, false)
                .unwrap()
        };
        // A chosen name.
        let (id, name) = starting(&db, "assistant", Some("mine"), None);
        assert_eq!(name, "mine");
        assert!(db.name_taken("assistant", "mine").unwrap());
        db.set_status(id, "failed").unwrap();
        db.discard_failed_create(id, false).unwrap();
        assert!(!db.name_taken("assistant", "mine").unwrap());
        assert!(db.one("id = ?1", params![id]).unwrap().is_none(), "the row is gone");
        let (_, again) = starting(&db, "assistant", Some("mine"), None);
        assert_eq!(again, "mine");
        // A generated one: the client's next create has the number the probe took.
        let (probe, name) = starting(&db, "assistant", None, Some("my-project"));
        assert_eq!(name, "my-project-1");
        db.set_status(probe, "failed").unwrap();
        db.discard_failed_create(probe, true).unwrap();
        let (probe, name) = starting(&db, "assistant", None, Some("my-project"));
        assert_eq!(name, "my-project-1", "the number is the probe's again");
        db.set_status(probe, "failed").unwrap();
        // Another create of the base took the next number while this probe was refused: the
        // count has moved past the probe's, and stays where it is.
        let (_, name) = starting(&db, "assistant", None, Some("my-project"));
        assert_eq!(name, "my-project-2");
        db.discard_failed_create(probe, true).unwrap();
        let (_, name) = starting(&db, "assistant", None, Some("my-project"));
        assert_eq!(name, "my-project-3");
        // A number a chosen name takes is skipped when the count reaches it.
        let (_, name) = starting(&db, "assistant", Some("my-project-4"), None);
        assert_eq!(name, "my-project-4");
        let (_, name) = starting(&db, "assistant", None, Some("my-project"));
        assert_eq!(name, "my-project-5");
        drop(db);
    }

    /// A row's id is never another sandbox's: locks, timers and a create's hold on its row
    /// are kept by it, and one of a discarded probe may outlive the row.
    #[test]
    fn a_discarded_probes_id_is_not_used_again() {
        let db = Db::open(Path::new(":memory:")).unwrap();
        let starting = |client: &str| {
            db.insert_starting(client, None, None, None, "s-1", "deny-all", None, false, 1, 1, "v-1", "host1", crate::rules::Length::Ms(1), "{}", 1, 1, 0, &[], false, false, false, false)
                .unwrap()
                .0
        };
        let probe = starting("assistant");
        db.set_status(probe, "failed").unwrap();
        db.discard_failed_create(probe, true).unwrap();
        assert!(starting("other") > probe);
    }

    /// The rebuild that lets two clients share a name copies every column there is, and a
    /// row's id keeps its place in the count.
    #[test]
    fn the_rebuild_for_names_copies_every_column() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        let columns = |conn: &Connection| -> Vec<String> {
            conn.prepare("SELECT name FROM pragma_table_info('sandboxes')")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        {
            // The old shape, with every column a release has added since.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(FIRST).unwrap();
            for (_, col, decl) in ADDED.iter().filter(|(table, ..)| *table == "sandboxes") {
                conn.execute_batch(&format!("ALTER TABLE sandboxes ADD COLUMN {col} {decl}")).unwrap();
            }
            for (i, col) in columns(&conn).iter().enumerate().filter(|(_, col)| *col != "id") {
                conn.execute(&format!("UPDATE sandboxes SET {col} = ?1"), params![format!("{}", 1000 + i)]).unwrap();
            }
            conn.execute("UPDATE sandboxes SET id = 41, status = 'stopped', name = 'sw-1000-41'", []).unwrap();
        }
        let all = |conn: &Connection, of: &[String]| -> Vec<rusqlite::types::Value> {
            conn.query_row(&format!("SELECT {} FROM sandboxes", of.join(", ")), [], |r| (0..of.len()).map(|i| r.get(i)).collect()).unwrap()
        };
        let (cols, before) = {
            let conn = Connection::open(&path).unwrap();
            let mut cols = columns(&conn);
            // The first release's, which nothing has read since.
            cols.retain(|c| c != "snapshot_id");
            let before = all(&conn, &cols);
            (cols, before)
        };
        let db = Db::open(&path).unwrap();
        for ((col, was), is) in cols.iter().zip(&before).zip(&all(&db.conn, &cols)) {
            assert_eq!(is, was, "{col}");
        }
        db.conn.execute("DELETE FROM sandboxes", []).unwrap();
        let (id, _) = db
            .insert_starting("assistant", None, None, None, "s-1", "deny-all", None, false, 1, 1, "v-1", "host1", crate::rules::Length::Ms(1), "{}", 1, 1, 0, &[], false, false, false, false)
            .unwrap();
        assert_eq!(id, 42);
        drop(db);
    }

    #[test]
    fn a_generated_name_splits_at_its_last_dash() {
        assert_eq!(generated_number("my-project-12").unwrap(), ("my-project".to_string(), 12));
        assert_eq!(generated_number("dev-2-1").unwrap(), ("dev-2".to_string(), 1), "a base may end in a number");
        assert_eq!(generated_number("assistant-1").unwrap(), ("assistant".to_string(), 1));
        assert_eq!(generated_number("mine"), None);
        assert_eq!(generated_number("mine-0"), None);
        assert_eq!(generated_number("mine-x"), None);
        assert_eq!(generated_number("-1"), None, "a base is at least one character");
    }

    /// A release from before the names table, run on this database in between, makes no
    /// reservation for the names it gives: the next open reserves every name a row has, so a
    /// client cannot take one of those again either.
    #[test]
    fn an_open_reserves_the_names_an_earlier_release_made() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        let db = Db::open(&path).unwrap();
        let (id, name) = db
            .insert_starting("assistant", None, None, None, "s-1", "deny-all", None, false, 1, 1, "v-1", "host1", crate::rules::Length::Ms(1), "{}", 1, 1, 0, &[], false, false, false, false)
            .unwrap();
        assert_eq!(name, "assistant-1");
        drop(db);
        // The earlier release, on the same database: a row with a name of its own, which it
        // does not reserve.
        let old = Connection::open(&path).unwrap();
        old.execute("INSERT INTO sandboxes (agent, task, session_id, profile, persistent, vcpus, created, last_used, status, reminded, vm_id, runner, timeout_ms, env, mem_mb, disk_mb, snapshot_expiry_ms, grants, cap_enabled, revoked, names, audit_asked, name)
                     VALUES ('assistant', NULL, 's-9', 'deny-all', 0, 1, 9, 9, 'deleted', 9, 'v-9', 'host1', 1, NULL, 1, 1, 0, '[]', 0, 0, NULL, 0, 'sw-assistant-9')", [])
            .unwrap();
        drop(old);
        let db = Db::open(&path).unwrap();
        assert!(db.name_taken("assistant", "sw-assistant-9").unwrap(), "reserved by the open");
        let _ = db.set_status(id, "deleted");
        drop(db);
        let db = Db::open(&path).unwrap();
        assert!(db.name_taken("assistant", "assistant-1").unwrap(), "a deleted row's name stays spent across an open");
    }

    /// A broker from before the "none" columns writes numbers beside a "none" it does not know:
    /// the number, the newer, holds. And a "none" given after a number leaves no number behind.
    #[test]
    fn a_number_an_older_broker_stored_is_never_read_as_no_end() {
        use crate::rules::Length;
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        Connection::open(&path).unwrap().execute_batch(FIRST).unwrap();
        let db = Db::open(&path).unwrap();
        let row = || db.one("name = 'sw-assistant-1'", []).unwrap().unwrap();
        let id = row().id;
        let none = Resumed {
            sid: None, profile: "deny-all", now: 1, net_since: None, net_warned: 0, names: None, started_ms: Some(1),
            expires_ms: None, work: None, audit_asked: false, timeout: Some(Length::NoEnd), task: None, expires_none: true,
        };
        db.conn.execute("UPDATE sandboxes SET timeout_ms = 5000 WHERE id = ?1", [id]).unwrap();
        db.resumed(id, &none).unwrap();
        assert_eq!((row().timeout_ms, row().length(), row().no_end_now()), (None, Some(Length::NoEnd), true));
        // The older broker's resume with a length.
        db.conn.execute("UPDATE sandboxes SET timeout_ms = 7000, expires_ms = 99000 WHERE id = ?1", [id]).unwrap();
        assert_eq!((row().length(), row().no_end_now(), row().expires_ms), (Some(Length::Ms(7000)), false, Some(99000)));
        // Its next session, of which the runner gave no deadline: not known, never no end.
        db.conn.execute("UPDATE sandboxes SET session_id = 's-next', expires_ms = NULL WHERE id = ?1", [id]).unwrap();
        assert!(!row().no_end_now());
        drop(db);
    }
}

    /// A reader holding the log when an env is cleared: the clearing does not wait out the 5 s
    /// `busy_timeout` under the broker's database lock, the truncate is owed, and the sweep's
    /// retry does it once the reader is gone (whole-change review r3, findings 1 and 2).
    #[test]
    fn a_truncate_a_reader_blocks_is_owed_and_done_later_without_stalling_the_clearing() {
        use std::sync::atomic::Ordering::Relaxed;
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        let wal = dir.join("broker.db-wal");
        let db = Db::open(&path).unwrap();
        assert!(!db.wal_owed.load(Relaxed), "a fresh open truncates");
        let tag = db.tag();
        let (id, _) = db
            .insert_starting("bot", None, None, None, "s-1", "deny-all", None, false, 1, crate::now(), &format!("v-{tag}-1"), "r", crate::rules::Length::Ms(60000), r#"{"PROBE":"wal-owed-value"}"#, 512, 2048, 0, &[], false, false, false, false)
            .unwrap();
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader.query_row("SELECT COUNT(*) FROM sandboxes", [], |r| r.get(0)).unwrap();
        let t = std::time::Instant::now();
        db.set_status(id, "deleted").unwrap();
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "the clearing waited {:?}", t.elapsed());
        assert!(db.wal_owed.load(Relaxed), "a truncate a reader blocked is owed");
        assert!(std::fs::metadata(&wal).unwrap().len() > 0);
        // Still held: still owed.
        db.wipe_wal_owed();
        assert!(db.wal_owed.load(Relaxed));
        reader.execute_batch("COMMIT").unwrap();
        // The sweep's retry, with the reader gone.
        db.wipe_wal_owed();
        assert!(!db.wal_owed.load(Relaxed));
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0, "the log is truncated");
        let bt: i64 = db.conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap();
        assert_eq!(bt, 5000, "the connection's own wait is back");
        drop(reader);
        drop(db);
    }

    /// The audit's prune, with a reader holding the log: the prune that deletes does not wait out
    /// the 5 s `busy_timeout` under the database lock, its truncate is owed, and the sweep's
    /// retry does it once the reader is gone; the pruned row's bytes are then in neither file.
    #[test]
    fn a_prune_a_reader_blocks_is_owed_and_done_later_without_stalling() {
        use std::sync::atomic::Ordering::Relaxed;
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        let wal = dir.join("broker.db-wal");
        let db = Db::open(&path).unwrap();
        let marker = "PRUNED-AUDIT-MARKER-7f3a";
        db.audit(1, "bot", None, "probe", None, &serde_json::json!({ "m": marker })).unwrap();
        db.audit(i64::MAX / 2, "bot", None, "probe", None, &serde_json::json!({ "m": "kept" })).unwrap();
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader.query_row("SELECT COUNT(*) FROM audit", [], |r| r.get(0)).unwrap();
        let t = std::time::Instant::now();
        assert_eq!(db.audit_prune(1000).unwrap(), 1);
        // The old path waited out the 5 s busy timeout here; this one waits about 100 ms an attempt. The limit sits
        // between the two with room for a loaded machine: one second failed nobody yet, and would have.
        assert!(t.elapsed() < std::time::Duration::from_secs(4), "the prune waited {:?}", t.elapsed());
        assert!(db.wal_owed.load(Relaxed), "a truncate a reader blocked is owed");
        reader.execute_batch("COMMIT").unwrap();
        db.wipe_wal_owed();
        assert!(!db.wal_owed.load(Relaxed));
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0, "the log is truncated");
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()), "the pruned row is in broker.db");
        let bt: i64 = db.conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0)).unwrap();
        assert_eq!(bt, 5000, "the connection's own wait is back");
        drop(reader);
        drop(db);
    }

    /// A database of the seven-day-default binary: its persistent rows carry
    /// the implicit 604800000 (renewed at every stop). The open clears that
    /// clock once — and only the implicit one: a shorter explicit ask and
    /// every non-persistent row are left alone, a second open does nothing,
    /// and a fresh database gets the key without the write.
    #[test]
    fn a_database_of_the_seven_day_default_loses_its_implicit_expiry() {
        let _guard = tempfile::tempdir().unwrap();
        let dir = _guard.path().join("d");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broker.db");
        let db = Db::open(&path).unwrap();
        let tag = db.tag();
        let now = crate::now();
        let seven = |client: &str, persistent: bool| {
            let (_, name) = db
                .insert_starting(client, None, None, None, "s-1", "deny-all", None, persistent, 1, now, &format!("v-{tag}-{client}"), "r", crate::rules::Length::Ms(60000), "{}", 1024, 2048, 604800000, &[], false, false, false, false)
                .unwrap();
            db.conn
                .execute(
                    "UPDATE sandboxes SET status = 'stopped', snapshot_expiry_ms = 604800000,
                     snapshot_expires = ?2 WHERE name = ?1",
                    rusqlite::params![name, (now + 3 * 86_400) * 1000],
                )
                .unwrap();
            name
        };
        let implicit = seven("assistant", true);
        let asked = seven("bot", true);
        let (_, plain) = db
            .insert_starting("assistant", None, None, None, "s-2", "deny-all", None, false, 1, now, &format!("v-{tag}-np"), "r", crate::rules::Length::Ms(60000), "{}", 1024, 2048, 604800000, &[], false, false, false, false)
            .unwrap();
        // An explicit ask under the old clamp: three days, kept.
        db.conn
            .execute(
                "UPDATE sandboxes SET snapshot_expiry_ms = ?2 WHERE name = ?1",
                rusqlite::params![asked, 3 * 86_400_000],
            )
            .unwrap();
        // Rows made by the old binary, then: the first open above had no
        // rows to migrate and set its key, so take the key back off — the
        // second open is the upgrade.
        db.conn
            .execute("DELETE FROM meta WHERE key = 'legacy_snapshot_expiry_zeroed'", [])
            .unwrap();
        drop(db);
        let db = Db::open(&path).unwrap();
        {
        let expiry = |name: &str| {
            db.one(&format!("name = '{name}'"), [])
                .unwrap()
                .unwrap()
                .snapshot_expiry_ms
        };
        let expires = |name: &str| {
            db.one(&format!("name = '{name}'"), [])
                .unwrap()
                .unwrap()
                .snapshot_expires
        };
        assert_eq!(expiry(&implicit), Some(0), "the implicit clock is off");
        assert_eq!(expires(&implicit), None, "and its stored expiry with it");
        assert_eq!(expiry(&asked), Some(3 * 86_400_000), "an explicit shorter ask stays");
        assert_eq!(expiry(&plain), Some(604800000), "non-persistent rows are nobody's business");
        assert_eq!(
            db.conn
                .query_row("SELECT value FROM meta WHERE key = 'legacy_snapshot_expiry_zeroed'", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "2026-11-29"
        );
        }
        drop(db);
        // The second open does nothing: the shorter explicit ask is still
        // there, and the key is found so the update does not run again.
        let db = Db::open(&path).unwrap();
        assert_eq!(
            db.one("name = ?1", rusqlite::params![asked])
                .unwrap()
                .unwrap()
                .snapshot_expiry_ms,
            Some(3 * 86_400_000)
        );
        drop(db);
        // A fresh database: the key is set, with no rows to write.
        let fresh = dir.join("fresh.db");
        Db::open(&fresh).unwrap();
        assert!(Db::open(&fresh).is_ok());
    }

