//! Config file (TOML). Every threshold the spec calls "config" lives here, with
//! the spec's numbers as defaults. A key the broker no longer knows (Vercel's
//! `vercel_api`, `token_file`, `project_id`, `region`, `egress_proxy`: all gone
//! since the broker moved onto the runner) is refused, so an old config fails loudly at `--check-config`.
//!
//! The renames of 2026-12-06 and 2026-12-12 are the exception (`OLD_NAMES`): an old key
//! name is still taken, and said once by `--check-config` and in the log at
//! every start ([`Config::old_name_lines`]). A key given under both its names
//! is refused.
//!
//! A named scope (2026-12-06) is a grant's `scope` written once, by name:
//! `[clients.<a>.scopes.<name>]` is a table of the shape an inline scope takes
//! (the broker reads no key of it, as ever), and a grant's `scope = "<name>"`
//! is replaced by that table when the config is loaded
//! ([`Config::resolve_scopes`]), so everything past the config sees exactly
//! what it would had the table been written on the grant.
//!
//! A grant's `limits` is read by the gateway's keys and types when the config
//! is loaded ([`GrantLimits`]; HS-120): the broker still keeps the table as
//! written and forwards it untouched, but a key the gateway does not know, or
//! a value that is not a whole number, is refused by `--check-config` and at
//! the start instead of by the gateway at the first create. The reading is
//! on the table as TOML wrote it ([`GrantLimitsTable`]), where `nan`, `inf` and a
//! datetime are still themselves: as JSON each would be `null`, which the
//! gateway reads as a limit left out. A `limits` that is not a table (an
//! array, whose items the gateway reads as the keys in order) is refused
//! too. (What the gateway makes of a registration is not this ticket's to
//! change: the config files refuse, the runner's word is read as it was.)

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// What a listener's path may be: the runner reads its own with the same rule.
#[path = "../../socket_path.rs"]
mod socket_path;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub db_path: PathBuf,
    /// `127.0.0.1:<port>`; loopback only. Omit to serve no metrics.
    pub metrics_listen: Option<SocketAddr>,
    /// The runners (docs/runner.md), by name: the broker's one way to a guest.
    pub runners: BTreeMap<String, RunnerCfg>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub sweep: SweepCfg,
    /// The private audit (ADR-0009): how long its rows are kept.
    #[serde(default)]
    pub audit: AuditCfg,
    /// What of a sandbox is kept after it ends (its console): for how long.
    #[serde(default)]
    pub logs: LogsCfg,
    /// Extra secret shapes (regexes, matched over bytes, ASCII mode).
    #[serde(default)]
    pub secret_patterns_extra: Vec<String>,
    /// The operator's control socket (`SPEC.md`, *Control socket*), if the
    /// config has one. Without `[control]` the broker is exactly what it was.
    #[serde(default)]
    pub control: Option<Control>,
    /// The budgets, by name: the caps every client whose `budget` names one
    /// shares. `[cap_groups.<name>]` is the table's old name.
    #[serde(default, alias = "cap_groups")]
    pub budgets: BTreeMap<String, Budget>,
    /// Network profiles, defined once for every client that may name them.
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileCfg>,
    /// The configured identities, by name.
    pub clients: BTreeMap<String, ClientCfg>,
    /// The old key names the file used, each once. Nothing of the config's
    /// own: what `--check-config` and the start say.
    #[serde(skip)]
    pub old_names: Vec<OldName>,
}

/// A runner: its API on a Unix socket (HTTP/1.1, docs/runner.md), which
/// admits the broker's uid alone.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerCfg {
    pub socket: PathBuf,
    /// Reclaim the runner's stopped, evictable persistent sandboxes (LRU,
    /// SPEC.md *Sweep*) when its state filesystem's free space
    /// (`state_free_bytes`) drops below this, stopping once it reaches
    /// `disk_reclaim_target_bytes` (or no candidates remain). 0: disabled.
    #[serde(default)]
    pub disk_reclaim_below_bytes: i64,
    /// Where reclaiming stops. 0 means `disk_reclaim_below_bytes` itself.
    #[serde(default)]
    pub disk_reclaim_target_bytes: i64,
    /// The same on the runner's total disk bytes (`disks_bytes`, every
    /// guest's disk summed): reclaim when above this, until at or below
    /// `disks_reclaim_target_bytes`. 0: disabled.
    #[serde(default)]
    pub disks_reclaim_above_bytes: i64,
    /// Where reclaiming stops. 0 means `disks_reclaim_above_bytes` itself.
    #[serde(default)]
    pub disks_reclaim_target_bytes: i64,
    /// Never evict a sandbox used more recently than this many seconds.
    #[serde(default = "default_disk_reclaim_min_age")]
    pub disk_reclaim_min_age_secs: i64,
    /// Hard cap on evictions per runner per sweep pass.
    #[serde(default = "default_disk_reclaim_max_per_sweep")]
    pub disk_reclaim_max_per_sweep: i64,
}

fn default_disk_reclaim_min_age() -> i64 {
    3600
}
fn default_disk_reclaim_max_per_sweep() -> i64 {
    4
}

impl RunnerCfg {
    /// `disk_reclaim_target_bytes`, which defaults (0) to
    /// `disk_reclaim_below_bytes`.
    pub fn disk_reclaim_target(&self) -> i64 {
        if self.disk_reclaim_target_bytes == 0 {
            self.disk_reclaim_below_bytes
        } else {
            self.disk_reclaim_target_bytes
        }
    }

    /// `disks_reclaim_target_bytes`, which defaults (0) to
    /// `disks_reclaim_above_bytes`.
    pub fn disks_reclaim_target(&self) -> i64 {
        if self.disks_reclaim_target_bytes == 0 {
            self.disks_reclaim_above_bytes
        } else {
            self.disks_reclaim_target_bytes
        }
    }
}

/// The broker's own limits, over every client.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Bytes streamed back per response (cmd, logs, a file read) before
    /// cutting it.
    pub stream_byte_cap: u64,
    pub upload_max_bytes: usize,
    pub upload_unpacked_max_bytes: u64,
    /// The most a create's `snapshot_expiry_ms` may be, in ms. 0 (the
    /// default) sets no expiry: a persistent create without an explicit
    /// `snapshot_expiry_ms` gets none, and one that asks is kept as asked.
    pub snapshot_expiration_max_ms: u64,
    /// How long a create's `git clone` may take before the sandbox is
    /// stopped and deleted (`broker_clone_failed`).
    pub clone_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            stream_byte_cap: 16 << 20,
            upload_max_bytes: 32 << 20,
            upload_unpacked_max_bytes: 512 << 20,
            snapshot_expiration_max_ms: 0,
            clone_secs: 120,
        }
    }
}

/// The most vCPUs a budget may allow a sandbox. Equal to the runner's
/// `limits.vcpus_max` bound (`hostside_runner::config::VCPUS_MAX_CEILING`);
/// hostside-check's test holds the two together. The runner's own setting
/// decides what a host allows, and a budget above it is a finding.
pub const MAX_VCPUS: i64 = 16;

pub const MEM_MIB_CEILING: i64 = 1_048_576;
pub const DISK_MIB_CEILING: i64 = 16_777_216;
/// A year, in ms: the runner has no ceiling on `max_lifetime_secs`, and a deadline must fit
/// the call that carries it.
pub const TIME_CEILING_MS: u64 = 31_536_000_000;

/// Past any date: a time from now on is counted up to here, and more would run over the end of
/// the number (a kept sandbox due "in the far future" was then due at once).
const FAR: i64 = i64::MAX - 10_000_000_000_000;

/// The vCPUs a budget allows when it sets none. The runner's `vcpus_max`
/// defaults to the same number.
pub const DEFAULT_MAX_VCPUS: i64 = 2;

/// A budget: caps shared by every client whose `budget` names it. `None`
/// means not capped.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub max_running: Option<i64>,
    /// The vCPUs a sandbox of a client sharing this budget may have. `None`:
    /// the budget states none, which is [`DEFAULT_MAX_VCPUS`] for a client
    /// without `trusted`, and the runner's `vcpus_max` for one with it
    /// (SPEC.md, *Trusted clients*).
    #[serde(default)]
    pub max_vcpus: Option<i64>,
    pub cpu_ms_month: Option<i64>,
    /// Per UTC day.
    pub cpu_ms_day: Option<i64>,
}

impl Budget {
    /// The vCPUs the budget allows a client without `trusted`: the stated
    /// number, else [`DEFAULT_MAX_VCPUS`].
    pub fn vcpus(&self) -> i64 {
        self.max_vcpus.unwrap_or(DEFAULT_MAX_VCPUS)
    }

    /// What a client with no `budget` has: a budget of its own that sets no
    /// cap, so it shares none with any other client (2026-12-06). The same as
    /// a `[budgets.<name>]` with nothing in it.
    pub const NONE: Budget = Budget {
        max_running: None,
        max_vcpus: None,
        cpu_ms_month: None,
        cpu_ms_day: None,
    };
}

/// Sweep thresholds, in seconds unless named otherwise. `interval_secs = 0`
/// disables the sweep loop.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SweepCfg {
    pub interval_secs: u64,
    pub idle_secs: i64,
    pub network_open_secs: i64,
    pub network_warn_secs: i64,
    /// Delete a persistent sandbox unused this long — unless its client
    /// overrides it (`ClientCfg::persistent_unused_secs`). 0 (the default):
    /// idle time alone never deletes one.
    pub persistent_unused_secs: i64,
    pub persistent_warn_secs: i64,
    pub reminder_secs: i64,
    pub starting_stale_secs: i64,
    pub notice_stale_secs: i64,
    /// Wait after a non-persistent sandbox stops before deleting it.
    pub delete_delay_ms: u64,
}

impl Default for SweepCfg {
    fn default() -> Self {
        SweepCfg {
            interval_secs: 120,
            idle_secs: 600,
            network_open_secs: 900,
            network_warn_secs: 300,
            persistent_unused_secs: 0,
            persistent_warn_secs: 86_400,
            // "at least daily": a day minus slack for the sweep interval.
            reminder_secs: 23 * 3600,
            starting_stale_secs: 300,
            notice_stale_secs: 86_400,
            delete_delay_ms: 2000,
        }
    }
}

/// The private audit (ADR-0009, SPEC.md *The audit*).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditCfg {
    /// Rows older than this many days are pruned by the sweep. At least 1:
    /// 0 would keep nothing, and is refused.
    pub retention_days: u32,
}

impl Default for AuditCfg {
    fn default() -> Self {
        AuditCfg { retention_days: 30 }
    }
}

/// What of a sandbox is kept after it ends, and for how long (SPEC.md, *The console*).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogsCfg {
    /// A sandbox's console is served this long after its end (its `logs_until`): after a
    /// non-persistent one's stop, or any one's delete. 0 keeps nothing after the delete.
    pub retention_secs: u64,
}

impl Default for LogsCfg {
    fn default() -> Self {
        LogsCfg { retention_secs: 86_400 }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCfg {
    /// The `[budgets.<name>]` whose caps this client shares. `None` (since
    /// 2026-12-06): it has none, so shares no cap with any other client
    /// ([`Budget::NONE`]). `cap_group` is the key's old name.
    #[serde(default, alias = "cap_group")]
    pub budget: Option<String>,
    pub listen: Listen,
    /// The runner this client's sandboxes run on (docs/runner.md). G-10: the
    /// client's setting, never the request's. Optional while one runner is
    /// configured.
    pub runner: Option<String>,
    /// Which network-profile and grant changes this client may make. The
    /// values are as they were; `switch` is the key's old name.
    #[serde(default, alias = "switch")]
    pub widen: Widen,
    /// The operator trusts this client with everything it holds (SPEC.md,
    /// *Trusted clients*). A limit of its own it leaves out is the host's, or
    /// none. Absent is `false`: the client behaves as it always did. Read the
    /// limits through the accessors below (`mem_mib_max()` and the rest), which
    /// tell a limit written from one left out; the plain fields hold the
    /// default a client without the key gets.
    #[serde(default)]
    pub trusted: bool,
    /// Which of the keys above the file wrote. Set by [`Config::parse_all`].
    #[serde(skip)]
    pub written: Written,
    /// Whether the client may keep sandboxes. For a trusted client that wrote
    /// no `persistent_allowed`, `true` (set at load).
    #[serde(default)]
    pub persistent_allowed: bool,
    #[serde(default)]
    pub max_persistent: i64,
    /// How many of this client's kept sandboxes may be protected at once (a protected one is a
    /// template: it is not changed, deleted, expired or reclaimed early). They count here
    /// instead of against `max_persistent`. 4 when absent; 0 means the client cannot protect.
    #[serde(default = "default_protected_max")]
    pub protected_max: i64,
    /// How many environments this client may hold (SPEC.md, *Environments*). Absent: 0, none.
    /// Above 0 only with `persistent_allowed` (making one needs a kept sandbox): `validate`.
    #[serde(default)]
    pub environments_max: Option<u32>,
    /// A session's whole lifetime, extends included. 30 min when absent
    /// (2026-12-06). `"none"` (None), on a trusted client alone: its sessions may have no end
    /// (`"timeout_ms": "none"`), and a session with an end has the limits of a trusted client
    /// that left the key out ([`ClientCfg::timeout_max_ms`]).
    #[serde(default = "default_timeout_max_ms", deserialize_with = "ms_or_none")]
    pub timeout_max_ms: Option<u64>,
    /// The create timeout when `timeout_ms` is omitted; `None` keeps
    /// `timeout_max_ms.min(300_000)`.
    #[serde(default)]
    pub timeout_default_ms: Option<u64>,
    /// Whether this client's sessions keep their connection records (HS-111; SPEC.md, *The
    /// audit*; ADR-0011): one audit row per egress attempt at the session's end, read from
    /// the runner by the broker alone. Off when absent. Sent to a runner only when its health
    /// says it keeps them (`connection_audit`); a runner from before runs the session
    /// without, and its guest object says so.
    #[serde(default)]
    pub audit_connections: bool,
    /// Whether this client's guests boot their root from one read-only copy of the base image
    /// that all of them map (virtio-pmem with DAX), in place of a disk each: less host memory
    /// per guest. The copy is this client's own: no other client's guest opens it. Its guests
    /// can tell which parts of the image another of them is using. Off when absent. A create
    /// or a resume on a runner whose health does not say it can (an older runner, a Mac's) is
    /// refused, never booted without it.
    #[serde(default)]
    pub share_base_image: bool,
    /// Keep the file cache of this client's guests near this many MiB, and hand memory the
    /// guest frees back to the host (the balloon device's free page reporting, in 4 KiB
    /// blocks). The guest's agent asks its kernel to drop the cached files used least lately
    /// when the cache is well over the amount. It is no limit: the guest can use all of its
    /// memory. At least 64. Off when absent. A create or a resume on a runner whose health does
    /// not say it can (an older runner, a Mac's) is refused, never booted without it.
    #[serde(default)]
    pub guest_cache_keep_mib: Option<u32>,
    /// This client's sandboxes are the first the host's OOM killer takes, before any other
    /// guest, when the guests' shared limit or the host runs out of memory: their Firecracker
    /// runs at `oom_score_adj` 1000 where every other guest is at 0. Read at each boot, so a
    /// change reaches a running sandbox at its next resume. Off when absent. A create may ask
    /// it for itself (`"killed_first": true`), and while it is on, a create's `false` is
    /// refused. A create or a resume on a runner whose health does not say it can (an older
    /// runner, a Mac's) is refused, never booted without it.
    #[serde(default)]
    pub killed_first: bool,
    /// One extend's most. 10 min when absent (2026-12-06).
    #[serde(default = "default_extend_max_ms")]
    pub extend_max_ms: u64,
    /// The most memory a sandbox of this client may have, in MiB, and what a
    /// create gets when it asks for none. A `mem_mb` over the cap is
    /// `broker_quota` (`cap: "mem"`). `_mb` is each key's old name.
    #[serde(default = "default_mem_max", alias = "mem_mb_max")]
    pub mem_mib_max: i64,
    #[serde(default = "default_mem_default", alias = "mem_mb_default")]
    pub mem_mib_default: i64,
    /// The most workspace a sandbox of this client may hold, in MiB, and what
    /// a create gets when it asks for none. A `disk_mb` over the cap is
    /// `broker_quota` (`cap: "disk"`).
    #[serde(default = "default_disk_max", alias = "disk_mb_max")]
    pub disk_mib_max: i64,
    #[serde(default = "default_disk_default", alias = "disk_mb_default")]
    pub disk_mib_default: i64,
    /// How many of this client's sandboxes may hold a disk at once, running
    /// or kept. `None`: `max_persistent` plus `protected_max` (for a client that
    /// may keep sandboxes) plus the budget's running cap (8, the runner's default
    /// slots, when the budget has none, as a client without one has).
    pub workspaces_max: Option<i64>,
    /// Names as written by this client. Resolved bodies stay in `profiles` so
    /// existing consumers keep their established representation.
    #[serde(default, rename = "profiles")]
    pub profile_names: Vec<String>,
    #[serde(skip)]
    pub profiles: BTreeMap<String, ProfileCfg>,
    /// Env names whose values a command's `env` may carry past the
    /// secret-shape check (SPEC.md *Secret-shape check*). Exact,
    /// case-sensitive. Empty (the default): every value is checked.
    #[serde(default)]
    pub secret_env_allow: Vec<String>,
    /// Whether an upload from this client marks the sandbox tainted (SPEC.md,
    /// *State*). Recorded only; nothing is refused on it.
    #[serde(default = "yes")]
    pub uploads_taint: bool,
    /// Whether an upload from this client is refused when it holds a secret
    /// shape (SPEC.md, *Secret-shape check*). Off (the default): taken, and
    /// the upload's audit row names the first shape found. On: refused.
    #[serde(default)]
    pub uploads_secret_check: bool,
    /// How many calls this client may hold open at once that last as long as
    /// a command runs or its reader reads: an attached command's stream, a
    /// `wait=true` or `wait=<s>` status while it waits, a logs stream, a
    /// file read. One more is refused (`broker_quota`), never queued. The
    /// broker's own calls (watchers, timeouts, the sweep) are never counted.
    #[serde(default = "default_long_calls")]
    pub long_calls_max: usize,
    /// This client's own idle stop threshold, overriding `[sweep]`'s
    /// `idle_secs`. `Some(0)` disables idle stop for this client.
    #[serde(default)]
    pub idle_secs: Option<i64>,
    /// This client's own idle expiry for persistent sandboxes, overriding
    /// `[sweep]`'s `persistent_unused_secs`. `Some(0)`: idle time alone
    /// never deletes this client's, even under a positive global default.
    #[serde(default)]
    pub persistent_unused_secs: Option<i64>,
    /// Whether this client's kept workspaces may be reclaimed under disk
    /// pressure (SPEC.md *Sweep*). `false`: the sweep's disk-pressure pass
    /// skips every sandbox of this client, whatever its age.
    #[serde(default = "yes")]
    pub evictable: bool,
    /// Optional daemon binary path launched at boot by `hostside-agent` as the sandbox
    /// user (uid 1000). It holds what every process in its guest holds (ADR-0004).
    #[serde(default)]
    pub daemon_entrypoint: Option<String>,
    /// Optional named read-only bundle image attached at `/opt/bundle`.
    #[serde(default)]
    pub bundle: Option<String>,
    /// Named scopes (2026-12-06): `[clients.<a>.scopes.<name>]`, each a table
    /// of the shape a grant's inline `scope` takes, which the broker does not
    /// interpret. A grant's `scope = "<name>"` is one of these, put in its
    /// place when the config is loaded ([`Config::resolve_scopes`]).
    #[serde(default)]
    pub scopes: BTreeMap<String, serde_json::Value>,
    /// Configured capability grants for this client (`R-10`, default empty `P-7`).
    #[serde(default)]
    pub grants: BTreeMap<String, GrantCfg>,
    /// Named subsets of configured capability grants (`R-10`).
    #[serde(default)]
    pub grant_sets: BTreeMap<String, Vec<String>>,
    /// Default grant set applied on create when neither `grants` nor `grant_set` is passed.
    #[serde(default)]
    pub default_grant_set: Option<String>,
}

/// Per-capability grant configuration (`R-10`, `Q-31`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCfg {
    /// Defaults to `true` (fail-closed taint accounting, `Q-31`).
    #[serde(default = "yes")]
    pub egress: bool,
    /// Opaque JSON scope forwarded untouched to the capability service (`G-11`).
    /// As written, a table, or the name of one of the client's `scopes` (a
    /// string); once the config is loaded, always the table, named or inline
    /// ([`Config::resolve_scopes`]).
    #[serde(default = "empty_obj")]
    pub scope: serde_json::Value,
    /// The `[clients.<a>.scopes.<name>]` the config gave `scope` as, when it
    /// gave a name; `None` for a table written on the grant. Set at load, and
    /// all that remains of the name: `--check-config`'s grants line says it.
    #[serde(skip)]
    pub scope_name: Option<String>,
    /// A grant's limits, as the config writes them and as the capability service
    /// takes them (`G-11`): [`GrantLimitsTable`]. Read by [`GrantLimits`] when the config
    /// is loaded, so the table has the gateway's keys and whole-number values;
    /// whether a value is under 1 or over the capability's ceiling is the
    /// gateway's to say, which reads the menu.
    #[serde(default = "empty_limits")]
    pub limits: GrantLimitsTable,
}

fn empty_obj() -> serde_json::Value {
    serde_json::json!({})
}

fn empty_limits() -> GrantLimitsTable {
    GrantLimitsTable(toml::Value::Table(Default::default()))
}

/// A grant's `limits`: the table as the config writes it, a TOML value, in which
/// a float that is not finite (`nan`, `inf`) and a datetime are still
/// themselves. JSON, the form the runner and the gateway take, has no number
/// for either: serde alone turns such a float into `null`, which the gateway
/// reads as a limit left out, and the capability's ceiling applies in its
/// place (HS-120, its review). So the table is kept as written until
/// [`GrantLimits::problems`] has read it, when the config is loaded, and its
/// JSON form ([`GrantLimitsTable::json`]) is made for a sandbox's grants only after that.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct GrantLimitsTable(toml::Value);

impl GrantLimitsTable {
    /// Whether the config gives a table: [`Config::validate`] refuses one that is
    /// not.
    fn is_table(&self) -> bool {
        self.0.is_table()
    }

    /// The table as written, for [`GrantLimits::problems`].
    fn written(&self) -> &toml::Value {
        &self.0
    }

    /// The JSON form, what the runner registers and the gateway judges: each
    /// value as JSON has it. A float that is not finite and a datetime would be
    /// `null` here, and neither is: `Config::validate` refuses both, on the table
    /// as written, before a grant is ever resolved.
    pub fn json(&self) -> serde_json::Value {
        json_of(&self.0)
    }
}

/// A TOML value as JSON.
fn json_of(v: &toml::Value) -> serde_json::Value {
    match v {
        toml::Value::String(s) => s.clone().into(),
        toml::Value::Integer(i) => (*i).into(),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        toml::Value::Boolean(b) => (*b).into(),
        toml::Value::Datetime(_) => serde_json::Value::Null,
        toml::Value::Array(a) => a.iter().map(json_of).collect(),
        toml::Value::Table(t) => t.iter().map(|(k, v)| (k.clone(), json_of(v))).collect(),
    }
}

/// A limit's value for a problem line: as it was written where JSON has no way
/// to show it (`nan`, `inf`, `-inf`, a datetime), and as JSON shows it otherwise
/// (`"5"`, `1.5`, `[1]`, `{"a":1}`, `true`).
fn shown(v: &toml::Value) -> String {
    match v {
        toml::Value::Float(f) if f.is_nan() => "nan".to_string(),
        toml::Value::Float(f) if f.is_infinite() => {
            if *f > 0.0 { "inf".to_string() } else { "-inf".to_string() }
        }
        toml::Value::Datetime(d) => d.to_string(),
        other => serde_json::to_string(other).expect("a TOML value serializes as JSON"),
    }
}

/// A grant's `limits` as the gateway takes them: the five keys docs/cap.md
/// lists (*Grants*), each a whole number, and no other key. This is the mirror
/// of the gateway's own type (`Limits`, crates/cap-gateway/src/config.rs),
/// which judges a grant when the runner registers it: the two are one type
/// in two crates, and a test of crates/check (tests/grant_limits.rs) fails
/// when they differ. The gateway's is the authority; change both together.
///
/// The broker reads each grant's `limits` by it when the config is loaded
/// ([`Config::validate`], on the table as written, [`GrantLimitsTable`]), so a key the
/// gateway does not know or a value that is not a whole number is refused by
/// `--check-config` and at the start, naming the client, the grant and the
/// key (HS-120). Before, such a table loaded, and the gateway refused the
/// grant at the first create (`bad_limits`). A TOML float that is not finite
/// (`nan`, `inf`) and a datetime are refused there too, and a `limits` that is
/// not a table: as JSON the first two are `null`, which the gateway's type
/// reads as a limit left out, and an array's items it reads as the keys in
/// order, so the ceiling's number would apply in place of what the operator
/// wrote. What
/// a whole number *is* the broker does not judge, as it does not read the
/// gateway's menu: a limit under 1, or over its capability's ceiling, is the
/// gateway's refusal at the registration (`bad_limits`, `over_ceiling`) and
/// hostside-check's before that, as it was.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantLimits {
    #[serde(default)]
    pub per_day: Option<u64>,
    #[serde(default)]
    pub per_minute: Option<u64>,
    #[serde(default)]
    pub concurrent: Option<u32>,
    #[serde(default)]
    pub body_max_bytes: Option<u64>,
    #[serde(default)]
    pub response_max_bytes: Option<u64>,
}

impl GrantLimits {
    /// The keys, in the order docs/cap.md lists them.
    pub const KEYS: [&'static str; 5] =
        ["per_day", "per_minute", "concurrent", "body_max_bytes", "response_max_bytes"];

    /// What is wrong with a grant's `limits`, one line per key at fault, each
    /// for `--check-config` and the start: `client <name>: grant "<cap>"
    /// limits: ...`. The table is read as written, key by key, each alone, so
    /// that every key at fault is named and no other is: an unknown key, with
    /// the keys the gateway takes; a value the gateway does not take
    /// ([`Self::refusal`]). `limits` is a table here ([`Config::validate`]
    /// refuses one that is not, before this is asked).
    fn problems(client: &str, cap: &str, limits: &toml::Value) -> Vec<String> {
        let at = format!("client {client}: grant {cap:?} limits: ");
        let mut p = Vec::new();
        for (key, value) in limits.as_table().expect("validated: limits is a table") {
            if !Self::KEYS.contains(&key.as_str()) {
                p.push(format!("{at}unknown key {key:?}: the gateway takes {} alone", Self::KEYS.join(", ")));
            } else if let Some(why) = Self::refusal(key, value) {
                p.push(format!("{at}{key} = {}: {why}", shown(value)));
            }
        }
        p
    }

    /// Why the gateway does not take `value` under `key`, when it does not: the
    /// value is no whole number (a float, `nan` and `inf` among them; a datetime;
    /// a string, a bool, an array or a table; a negative integer), or it is one
    /// past the key's range (`concurrent` over u32::MAX), which is this type's
    /// to say. A whole number in range is the gateway's to judge against the
    /// ceiling, not refused here.
    fn refusal(key: &str, value: &toml::Value) -> Option<&'static str> {
        match value.as_integer() {
            Some(i) if i >= 0 => match serde_json::from_value::<GrantLimits>(serde_json::json!({ key: i })) {
                Ok(_) => None,
                Err(_) => Some("is more than the gateway takes"),
            },
            _ => Some("a limit is a whole number"),
        }
    }
}

/// Capability name check: `1..=64` ASCII bytes, starting with `[a-z0-9]`, rest `[a-z0-9._-]`.
pub fn valid_cap_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn default_mem_max() -> i64 {
    1024
}
/// A create's memory when it asks for none: 512 MiB since 2026-12-06 (1024 before).
fn default_mem_default() -> i64 {
    512
}
fn default_disk_max() -> i64 {
    4096
}
fn default_disk_default() -> i64 {
    2048
}
/// A session's whole lifetime when absent: 30 min (2026-12-06; a client had to set it before).
pub const DEFAULT_TIMEOUT_MAX_MS: u64 = 1_800_000;
/// One extend's most when absent: 10 min (2026-12-06; a client had to set it before).
pub const DEFAULT_EXTEND_MAX_MS: u64 = 600_000;
/// A create's timeout when it asks for none and the client sets no `timeout_default_ms`:
/// the lesser of `timeout_max_ms` and this.
pub const DEFAULT_CREATE_TIMEOUT_MS: u64 = 300_000;

fn default_timeout_max_ms() -> Option<u64> {
    Some(DEFAULT_TIMEOUT_MAX_MS)
}

/// `timeout_max_ms`: a number of ms, or the word `"none"`.
fn ms_or_none<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Wire {
        Ms(u64),
        Word(String),
    }
    match Wire::deserialize(d) {
        Ok(Wire::Ms(n)) => Ok(Some(n)),
        Ok(Wire::Word(w)) if w == "none" => Ok(None),
        _ => Err(serde::de::Error::custom("a number of ms, or \"none\" (a trusted client's sessions may have no end)")),
    }
}
fn default_extend_max_ms() -> u64 {
    DEFAULT_EXTEND_MAX_MS
}
/// `protected_max` when absent.
const DEFAULT_PROTECTED_MAX: i64 = 4;
fn default_protected_max() -> i64 {
    DEFAULT_PROTECTED_MAX
}

/// The running cap a budget without one is given, for `workspaces_max`'s
/// default: the runner's default `slots`.
pub const UNCAPPED_RUNNING: i64 = 8;

fn yes() -> bool {
    true
}

/// The operator's control socket: a listener of its own, for `hostsided
/// control` and the warden. Its uid is the operator's, never a client's
/// unless `share_client_uid` says so, and its router is mounted on that one
/// socket alone; the path may not be a client's. (Proposal 0004, Part A:
/// list, revoke, stop.)
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub listen: Listen,
    /// Whether an operator's stop holds the sandbox: the client's resume and
    /// delete are refused (`broker_held`) until `release`, and the sweep leaves
    /// it alone. `false` keeps a stop as it was before holds: the client may
    /// resume at once.
    #[serde(default = "yes")]
    pub stop_holds: bool,
    /// Whether the control socket may have a client's uid (HS-38, the owner,
    /// 2026-12-07). Off, the start and `--check-config` refuse it: that
    /// anything on that uid could stop, revoke, release and unprotect every client's
    /// sandboxes. On, for a machine where every listener is one uid (a
    /// desktop, a test), the start says so in its log.
    #[serde(default)]
    pub share_client_uid: bool,
}

/// `long_calls_max` when config says nothing (2026-11-14). The assistant's tool runs
/// one command at a time and at most one detached command per start; the
/// bot's cap group allows two running sandboxes.
pub const DEFAULT_LONG_CALLS: usize = 24;
/// The most any one client may be given.
pub const MAX_LONG_CALLS: usize = 64;

fn default_long_calls() -> usize {
    DEFAULT_LONG_CALLS
}

/// Which keys of a client the file wrote, for the keys whose absence means
/// something to a trusted client (SPEC.md, *Trusted clients*). A key under its
/// old name counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Written {
    pub mem_mib_max: bool,
    pub disk_mib_max: bool,
    pub timeout_max_ms: bool,
    pub extend_max_ms: bool,
    pub max_persistent: bool,
    pub protected_max: bool,
    pub environments_max: bool,
    pub workspaces_max: bool,
    pub persistent_allowed: bool,
    pub profiles: bool,
    pub widen: bool,
    pub secret_env_allow: bool,
}

impl Written {
    fn of(client: &toml::Table) -> Written {
        let has = |names: &[&str]| names.iter().any(|n| client.contains_key(*n));
        Written {
            mem_mib_max: has(&["mem_mib_max", "mem_mb_max"]),
            disk_mib_max: has(&["disk_mib_max", "disk_mb_max"]),
            timeout_max_ms: has(&["timeout_max_ms"]),
            extend_max_ms: has(&["extend_max_ms"]),
            max_persistent: has(&["max_persistent"]),
            protected_max: has(&["protected_max"]),
            environments_max: has(&["environments_max"]),
            workspaces_max: has(&["workspaces_max"]),
            persistent_allowed: has(&["persistent_allowed"]),
            profiles: has(&["profiles"]),
            widen: has(&["widen", "switch"]),
            secret_env_allow: has(&["secret_env_allow"]),
        }
    }
}

impl ClientCfg {
    /// Whether a limit applies to this client: always, unless it is trusted
    /// and wrote no number for it.
    fn limited(&self, written: bool) -> bool {
        !self.trusted || written
    }

    /// The most memory a sandbox may have, in MiB; `None` for a trusted client
    /// with no `mem_mib_max` written (the runner's maximum is the only one).
    pub fn mem_mib_max(&self) -> Option<i64> {
        self.limited(self.written.mem_mib_max).then_some(self.mem_mib_max)
    }

    /// As [`Self::mem_mib_max`], for a workspace.
    pub fn disk_mib_max(&self) -> Option<i64> {
        self.limited(self.written.disk_mib_max).then_some(self.disk_mib_max)
    }

    /// A session's whole lifetime; `None`: the runner's `max_lifetime_secs`, for a trusted client
    /// that left the key out or wrote `"none"`. A number written for "no limit" is held to
    /// [`FAR`], so that now and it add up.
    pub fn timeout_max_ms(&self) -> Option<u64> {
        self.timeout_max_ms.filter(|_| self.limited(self.written.timeout_max_ms)).map(|m| m.min(FAR as u64))
    }

    /// Whether this client's sessions may have no end: `timeout_max_ms = "none"`, which a client
    /// that is not trusted may not write (`validate`).
    pub fn no_end(&self) -> bool {
        self.trusted && self.timeout_max_ms.is_none()
    }

    /// One extend's most; `None`: no limit on one extend.
    pub fn extend_max_ms(&self) -> Option<u64> {
        self.limited(self.written.extend_max_ms).then_some(self.extend_max_ms)
    }

    /// How many kept sandboxes; `None`: no count (a trusted client that wrote no
    /// `max_persistent`). `Some(0)` for a client that may not keep sandboxes.
    pub fn max_persistent(&self) -> Option<i64> {
        if !self.persistent_allowed {
            return Some(0);
        }
        self.limited(self.written.max_persistent).then_some(self.max_persistent)
    }

    /// How many protected sandboxes; `None`: no count. The caller still asks
    /// `persistent_allowed` first.
    pub fn protected_max(&self) -> Option<i64> {
        self.limited(self.written.protected_max).then_some(self.protected_max)
    }

    /// The change rule that judges this client: `None` for a trusted client
    /// that wrote no `widen` (its changes are not judged), else its `widen`.
    pub fn widen_rule(&self) -> Option<Widen> {
        (!self.trusted || self.written.widen).then_some(self.widen)
    }

    /// May this client name host names of its own (`allow`, SPEC.md, *A client's own hosts*)?
    /// A trusted client whose config does not write `profiles`. The one place the condition is
    /// written: a written `profiles` is the operator's bound.
    pub fn may_name_own(&self) -> bool {
        self.trusted && !self.written.profiles
    }

    /// May this client send capabilities of its own (`own`, SPEC.md, *A client's own
    /// capabilities*; proposal 0013's H-62)? A trusted client whose config writes neither
    /// `profiles` nor `widen`: as for `allow`, a written `profiles` is the operator's bound, and
    /// a written `widen` judges every change. The one place the condition is written.
    pub fn may_own(&self) -> bool {
        self.trusted && !self.written.profiles && !self.written.widen
    }

    /// `deny-all` always exists; everything else comes from config.
    pub fn profile(&self, name: &str) -> Option<Profile> {
        if name == "deny-all" {
            return Some(Profile::DenyAll);
        }
        self.profiles.get(name).map(|p| p.profile.clone())
    }

    /// The profiles this client may name, in the order `GET /v1/status` lists them: `deny-all`
    /// first, then the client's own, sorted.
    pub fn profile_names(&self) -> Vec<String> {
        let mut names = vec!["deny-all".to_string()];
        names.extend(self.profiles.keys().cloned());
        names
    }

    /// How long a sandbox on profile `name` may keep the network open, if the
    /// profile sets its own; `None` means the sweep's `network_open_secs`.
    pub fn open_secs(&self, name: &str) -> Option<i64> {
        self.profiles.get(name).and_then(|p| p.open_secs)
    }

    pub fn has_caps(&self) -> bool {
        !self.grants.is_empty()
    }

    /// True iff any name in `active` is present in `self.grants` with `g.egress == true`.
    pub fn has_egress_grant(&self, active: &[String]) -> bool {
        active
            .iter()
            .any(|name| self.grants.get(name).is_some_and(|g| g.egress))
    }

    /// Resolves `active` capability names into `{ "<name>": { "scope": ..., "limits": ... } }`.
    pub fn resolve_grants_json(&self, active: &[String]) -> serde_json::Value {
        self.resolve_grants_json_with(active, &serde_json::Map::new(), &serde_json::Map::new())
    }

    /// [`Self::resolve_grants_json`] with the scopes in `scopes` (a sandbox's narrowed
    /// ones, HS-64) in place of the configured ones, and the sandbox's own `per_minute` and
    /// `concurrent` (`limits`, HS-159) in place of the client's for those keys.
    pub fn resolve_grants_json_with(
        &self,
        active: &[String],
        scopes: &crate::narrow::Scopes,
        limits: &crate::sandbox_limits::Limits,
    ) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        for name in active {
            if let Some(g) = self.grants.get(name) {
                let mut lim = g.limits.json();
                if let (Some(m), Some(serde_json::Value::Object(own))) = (lim.as_object_mut(), limits.get(name)) {
                    for (k, v) in own {
                        m.insert(k.clone(), v.clone());
                    }
                }
                map.insert(
                    name.clone(),
                    serde_json::json!({
                        "scope": scopes.get(name).unwrap_or(&g.scope),
                        "limits": lim,
                    }),
                );
            }
        }
        serde_json::Value::Object(map)
    }

    /// The timeout a create gets when it asks for none: `timeout_default_ms`,
    /// or `timeout_max_ms.min(300_000)` ([`DEFAULT_CREATE_TIMEOUT_MS`]). What
    /// [`crate::rules::plan_create`] gives the create, and what `hostside-check`
    /// (crates/check) holds the runner's `max_lifetime_secs` against.
    pub fn timeout_default(&self) -> u64 {
        self.timeout_default_ms
            .unwrap_or_else(|| self.timeout_max_ms.map_or(DEFAULT_CREATE_TIMEOUT_MS, |m| m.min(DEFAULT_CREATE_TIMEOUT_MS)))
    }

    /// How many environments this client may hold: its `environments_max`, 0 when absent, and 0
    /// for a client that may not keep sandboxes (SPEC.md, *Caps and accounting*). `None`: no
    /// count (a trusted client that may keep sandboxes and wrote no `environments_max`).
    pub fn environments_max(&self) -> Option<i64> {
        if !self.persistent_allowed {
            Some(0)
        } else if self.trusted && !self.written.environments_max {
            None
        } else {
            Some(i64::from(self.environments_max.unwrap_or(0)))
        }
    }

    /// Sorted, deduplicated grant names from `default_grant_set` if configured, else empty.
    pub fn default_grants(&self) -> Vec<String> {
        let Some(set_name) = &self.default_grant_set else {
            return vec![];
        };
        let Some(list) = self.grant_sets.get(set_name) else {
            return vec![];
        };
        list.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// What `--check-config` says of this client's grants: which it has (a
    /// grant that takes a named scope says so, `git.fetch (scope repo)`), and
    /// that none reaches a sandbox unless a create names it or the client's
    /// `default_grant_set` gives it. `None` for a client with no grants.
    pub fn grants_line(&self, name: &str) -> Option<String> {
        if self.grants.is_empty() {
            return None;
        }
        let grants: Vec<String> = self
            .grants
            .iter()
            .map(|(cap, g)| match &g.scope_name {
                Some(scope) => format!("{cap} (scope {scope})"),
                None => cap.clone(),
            })
            .collect();
        let given = match &self.default_grant_set {
            None => "none is given unless a create names it (no default_grant_set)".to_string(),
            Some(set) => {
                let gives = self.default_grants();
                let gives = if gives.is_empty() {
                    "nothing".to_string()
                } else {
                    gives.join(", ")
                };
                format!(
                    "none is given unless a create names it or the default_grant_set {set:?} gives it ({gives})"
                )
            }
        };
        Some(format!("client {name}: grants {}; {given}", grants.join(", ")))
    }
}

impl Config {
    /// `--check-config`'s line for a trusted client: each limit of SPEC.md's *Trusted
    /// clients* table with its source, a written one with its number. The broker reads its
    /// own file alone, so the runner's numbers are named, not given. `None` for a client
    /// without the key.
    pub fn trusted_line(&self, name: &str) -> Option<String> {
        let a = self.clients.get(name)?;
        if !a.trusted {
            return None;
        }
        let host = |key: &str| format!("the runner's {key}");
        let ms = |n: u64| format!("{n} ms (written)");
        let n = |n: i64| format!("{n} (written)");
        let mut parts: Vec<String> = Vec::new();
        parts.push(format!(
            "vcpus {}",
            match self.vcpus_max(name) {
                Some(v) => format!("{v} (budget {})", self.budget_name(name)),
                None => host("vcpus_max"),
            }
        ));
        parts.push(format!("mem {}", a.mem_mib_max().map_or_else(|| host("mem_mib_max"), |v| format!("{v} MiB (written)"))));
        parts.push(format!("disk {}", a.disk_mib_max().map_or_else(|| host("disk_mib_max"), |v| format!("{v} MiB (written)"))));
        let no_end = if a.no_end() { ", or no end (written)" } else { "" };
        parts.push(format!("session {}{no_end}", a.timeout_max_ms().map_or_else(|| host("max_lifetime_secs"), ms)));
        parts.push(format!("extend {}", a.extend_max_ms().map_or_else(|| "no limit".to_string(), ms)));
        let count = |v: Option<i64>| v.map_or_else(|| "no count".to_string(), n);
        if a.persistent_allowed {
            parts.push(format!("kept sandboxes {}", count(a.max_persistent())));
            parts.push(format!("protected {}", count(a.protected_max())));
            parts.push(format!("environments {}", count(a.environments_max())));
        } else {
            parts.push("kept sandboxes none (persistent_allowed false, written)".to_string());
        }
        parts.push(format!("workspaces {}", count(self.workspaces_cap(name))));
        parts.push(if a.written.profiles {
            let names = a.profile_names.join(", ");
            format!("profiles {} (written)", if names.is_empty() { "none" } else { &names })
        } else {
            let names: Vec<&str> = a.profiles.keys().map(String::as_str).collect();
            format!("profiles every one but allow-all ({})", if names.is_empty() { "none".to_string() } else { names.join(", ") })
        });
        parts.push(if a.may_name_own() { "own hosts yes".to_string() } else { "own hosts no (profiles written)".to_string() });
        parts.push(match a.widen_rule() {
            None => "widen not judged".to_string(),
            Some(Widen::TightenOnly) => "widen tighten-only (written)".to_string(),
            Some(Widen::OwnProfiles) => "widen own-profiles (written)".to_string(),
        });
        parts.push("secret shapes recorded and not refused".to_string());
        Some(format!("client {name}: trusted: {}", parts.join(", ")))
    }
}

/// A key or table renamed (2026-12-06): `old` is still taken (a serde `alias` on the
/// field), and said; `old` and `new` together are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldName {
    pub old: &'static str,
    pub new: &'static str,
}

impl OldName {
    /// The top-level tables: `[cap_groups.<name>]` is now `[budgets.<name>]`.
    pub const TABLES: [OldName; 1] = [OldName { old: "cap_groups", new: "budgets" }];

    /// The keys of `[clients.<name>]` that were renamed.
    pub const CLIENT: [OldName; 6] = [
        OldName { old: "cap_group", new: "budget" },
        OldName { old: "switch", new: "widen" },
        OldName { old: "mem_mb_max", new: "mem_mib_max" },
        OldName { old: "mem_mb_default", new: "mem_mib_default" },
        OldName { old: "disk_mb_max", new: "disk_mib_max" },
        OldName { old: "disk_mb_default", new: "disk_mib_default" },
    ];

    /// `--check-config`'s line and the start's, for a file that used `old`.
    pub fn line(&self, path: &str) -> String {
        format!(
            "{path}: `{}` is now `{}`; the old name is accepted for now",
            self.old, self.new
        )
    }
}

/// The old key names a config (as TOML) uses, each once (the tables, then
/// the client keys, each in [`OldName`]'s order, then `[control]`'s), and a problem for each key
/// given under both names. Only a key in the place it is taken is looked
/// at: elsewhere the parse refuses it as unknown.
fn old_names_in(root: &toml::Table) -> (Vec<OldName>, Vec<String>) {
    let (mut found, mut problems) = (Vec::new(), Vec::new());
    let both = |at: &str, n: &OldName| {
        format!(
            "{at}`{}` is now `{}`, and the config gives both: keep `{}` alone",
            n.old, n.new, n.new
        )
    };
    for t in OldName::TABLES {
        if root.contains_key(t.old) {
            if root.contains_key(t.new) {
                problems.push(both("", &t));
            } else {
                found.push(t);
            }
        }
    }
    // The names that are no longer read, said by name: the parse would only call them unknown.
    let gone = |at: &str, old: &str, new: &str| format!("{at}`{old}` is now `{new}`, and the old name is not read: rename it");
    if root.contains_key("agents") {
        problems.push(gone("", "agents", "clients"));
    }
    if root.get("control").and_then(toml::Value::as_table).is_some_and(|c| c.contains_key("share_agent_uid")) {
        problems.push(gone("control: ", "share_agent_uid", "share_client_uid"));
    }
    if let Some(toml::Value::Table(clients)) = root.get("clients") {
        for (name, value) in clients {
            // A client that is not a table is the parse's to refuse.
            let toml::Value::Table(client) = value else { continue };
            if matches!(client.get("profiles"), Some(toml::Value::Table(_))) {
                problems.push(format!(
                    "client {name}: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file"
                ));
            }
            for n in OldName::CLIENT {
                match (client.contains_key(n.old), client.contains_key(n.new)) {
                    (true, true) => problems.push(both(&format!("client {name}: "), &n)),
                    (true, false) => found.push(n),
                    _ => {}
                }
            }
        }
    }
    // Once each, where it was first met.
    let mut once: Vec<OldName> = Vec::new();
    found.into_iter().for_each(|n| {
        if !once.contains(&n) {
            once.push(n);
        }
    });
    (once, problems)
}

/// One listener per client; the listener is the identity. It is a unix socket,
/// the only kind: only `uid` may connect (SO_PEERCRED), and no Authorization
/// header is needed or read. `kind` is optional since 2026-12-06 (it was
/// always `"unix"`): `listen = { path, uid }`, or `{ kind = "unix", path, uid }`
/// as it always was written.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(try_from = "toml::Table")]
pub struct Listen {
    /// The socket's path. A client's entry may leave it out: [`Config::parse_all`] then puts
    /// [`derived_client_path`] here before anything else reads it, so no reader of a loaded
    /// config sees an empty path. (A `[control]` listener's path is required.)
    pub path: PathBuf,
    pub uid: UidSpec,
    /// `path = ""` was written: refused by [`Config::parse_all`], not derived.
    #[serde(skip)]
    written_empty: bool,
}

/// The listener (its client, its path) whose path is `path` but for capital letters, by the upper case of
/// Unicode's lower case (one alone keeps two sigmas apart, or two sharp s). Near to what a
/// Mac's volume does as it comes, not the same: docs/runner.md, *macOS*, says where the two part.
fn but_for_case<'a>(listeners: &'a BTreeMap<String, &'a str>, path: &str) -> Option<(&'a str, &'a str)> {
    let fold = |p: &str| p.to_lowercase().to_uppercase();
    let folded = fold(path);
    listeners.iter().find(|(p, _)| p.as_str() != path && fold(p) == folded).map(|(p, name)| (*name, p.as_str()))
}

/// Where a client's socket is when its `listen` has no `path` (proposal 0014, `R-70`): the
/// directory `hostside-check --tmpfiles` prints a line for.
pub fn derived_client_path(client: &str) -> PathBuf {
    PathBuf::from(format!("/run/hostside/{client}/api.sock"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnixListen {
    /// Left out: empty here, filled (a client) or refused (control) by [`Config::parse_all`].
    path: Option<PathBuf>,
    uid: UidSpec,
}

impl TryFrom<toml::Table> for Listen {
    type Error = String;
    fn try_from(mut t: toml::Table) -> Result<Self, String> {
        // `kind` is taken out first, so `UnixListen` sees the keys it knows whatever `kind` was.
        match t.remove("kind") {
            None => {}
            Some(toml::Value::String(k)) => match k.as_str() {
                "unix" => {}
                // An earlier version listened on TCP with a bearer token per
                // client; every client is on a unix socket now, and the TCP
                // listener is gone.
                "tcp" => {
                    return Err("listen kind \"tcp\" is gone: unix is the only kind, \
                                listen = { path = \"/run/hostside/<client>/api.sock\", uid = \"<user>\" } \
                                (kind = \"unix\" need not be written; token_sha256 and allow_from went with it)"
                        .into())
                }
                other => {
                    return Err(format!(
                        "listen: unix is the only kind, not {other:?}: listen = {{ path, uid }}"
                    ))
                }
            },
            Some(_) => {
                return Err(
                    "listen: unix is the only kind: listen = { path, uid } (kind = \"unix\" need not be written)"
                        .into(),
                )
            }
        }
        let u: UnixListen = toml::Value::Table(t)
            .try_into()
            .map_err(|e: toml::de::Error| format!("listen: {}", e.message()))?;
        let written_empty = u.path.as_ref().is_some_and(|p| p.as_os_str().is_empty());
        Ok(Listen { path: u.path.unwrap_or_default(), uid: u.uid, written_empty })
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum UidSpec {
    Num(u32),
    Name(String),
}

impl Config {
    /// What `--check-config` asks of the host, beyond the file's own rules
    /// ([`Config::parse_all`]), each problem one line: every listener's uid
    /// resolves as it would at start (a name that does not would stop the
    /// start just the same), and the control socket is on no client's uid
    /// unless `share_client_uid` allows it ([`Config::control_uid_problem`]).
    /// Nothing is bound, no database opened, nothing dialled. `hostside-check`
    /// (crates/check), which reads this config beside the runner's and the
    /// gateway's, runs the same.
    pub fn host_problems(&self) -> Vec<String> {
        self.host_problems_with(&host_user)
    }

    /// [`Config::host_problems`] with the user lookup given: `hostside-check --off-host`
    /// gives one that needs no host (it numbers a name by the name), so that the
    /// control socket's uid is still compared with each client's by name.
    pub fn host_problems_with(&self, user: &dyn Fn(&str) -> Result<u32, String>) -> Vec<String> {
        let mut problems = Vec::new();
        for (name, a) in &self.clients {
            if let Err(e) = a.listen.uid.resolve_with(user) {
                problems.push(format!("client {name}: {e} (listen.uid)"));
            }
        }
        if let Some(c) = &self.control {
            if let Err(e) = c.listen.uid.resolve_with(user) {
                problems.push(format!("control: {e} (listen.uid)"));
            }
        }
        problems.extend(self.control_uid_problem_with(user));
        problems
    }

    /// The lines `--check-config` says as warnings (on stderr, each behind
    /// `hostsided: WARNING: `) and a start does not log: a named scope no
    /// grant uses ([`Config::unused_scope_lines`]), a value that may not do what it
    /// was written for ([`Config::odd_value_lines`]), and what the control
    /// socket's uid shares with a client's. Not the old key names: a start
    /// logs those too, so they are kept apart ([`Config::old_name_lines`]).
    /// Each line begins with `path`.
    pub fn check_config_warnings(&self, path: &str) -> Vec<String> {
        self.check_config_warnings_with(path, &host_user, true)
    }

    /// [`Config::check_config_warnings`] with the user lookup given (see [`Config::host_problems_with`]).
    /// With `absence_known` false, a user that no client has is not said (the lookup could not tell
    /// whether one does).
    pub fn check_config_warnings_with(&self, path: &str, user: &dyn Fn(&str) -> Result<u32, String>, absence_known: bool) -> Vec<String> {
        let mut lines = self.unused_scope_lines(path);
        lines.extend(self.odd_value_lines(path));
        if let (Some(uid), names) = self.clients_on_control_uid_with(user) {
            if !names.is_empty() {
                lines.push(format!(
                    "{path}: control: uid {uid} is also the uid of client {} (share_client_uid = true)",
                    names.join(", ")
                ));
            } else if absence_known && self.control.as_ref().is_some_and(|c| c.share_client_uid) {
                // A key left from a shared machine would let a later client on
                // the control's uid through without a refusal: say it is unused.
                lines.push(format!(
                    "{path}: control: share_client_uid = true, but no client has uid {uid}: the key is not needed"
                ));
            }
        }
        lines
    }

    /// The clients whose listener has the control socket's uid, each uid
    /// resolved as the start resolves it, and that uid. Empty without
    /// `[control]`; a uid that does not resolve is left out here, because
    /// the start and `--check-config` stop on it themselves.
    pub fn clients_on_control_uid(&self) -> (Option<u32>, Vec<String>) {
        self.clients_on_control_uid_with(&host_user)
    }

    /// [`Config::clients_on_control_uid`] with the user lookup given (see [`Config::host_problems_with`]).
    pub fn clients_on_control_uid_with(&self, user: &dyn Fn(&str) -> Result<u32, String>) -> (Option<u32>, Vec<String>) {
        let Some(c) = &self.control else {
            return (None, vec![]);
        };
        let Ok(uid) = c.listen.uid.resolve_with(user) else {
            return (None, vec![]);
        };
        let names = self
            .clients
            .iter()
            .filter(|(_, a)| a.listen.uid.resolve_with(user).is_ok_and(|u| u == uid))
            .map(|(n, _)| n.clone())
            .collect();
        (Some(uid), names)
    }

    /// The refusal of a control socket on a client's uid, unless
    /// `share_client_uid` allows it (HS-38).
    pub fn control_uid_problem(&self) -> Option<String> {
        self.control_uid_problem_with(&host_user)
    }

    /// [`Config::control_uid_problem`] with the user lookup given (see [`Config::host_problems_with`]).
    pub fn control_uid_problem_with(&self, user: &dyn Fn(&str) -> Result<u32, String>) -> Option<String> {
        let (uid, names) = self.clients_on_control_uid_with(user);
        let (Some(uid), false) = (uid, names.is_empty()) else {
            return None;
        };
        if self.control.as_ref().is_some_and(|c| c.share_client_uid) {
            return None;
        }
        Some(format!(
            "control: uid {uid} is also the uid of client {}: anything on that uid could reach the control socket \
             and stop, revoke, release or unprotect every client's sandboxes. Give [control] a uid of its own (root, or an \
             operator's account), or set share_client_uid = true in [control] to allow it",
            names.join(", ")
        ))
    }
}

impl UidSpec {
    pub fn resolve(&self) -> Result<u32, String> {
        self.resolve_with(&host_user)
    }

    /// The uid, a name looked up by `user`: this host's users ([`UidSpec::resolve`]), or
    /// whatever a caller that is not on the host gives (`hostside-check --off-host`).
    pub fn resolve_with(&self, user: &dyn Fn(&str) -> Result<u32, String>) -> Result<u32, String> {
        match self {
            UidSpec::Num(n) => Ok(*n),
            UidSpec::Name(name) => user(name),
        }
    }
}

/// The name as `getpwnam` takes it: what is refused here is refused from the text alone, with no
/// look at the host (`hostside-check --off-host` asks it of a name it does not look up).
pub fn user_cstring(name: &str) -> Result<std::ffi::CString, String> {
    std::ffi::CString::new(name).map_err(|_| format!("bad user name {name:?}"))
}

/// A user of this host by name (`getpwnam`).
fn host_user(name: &str) -> Result<u32, String> {
    let c = user_cstring(name)?;
    // Called at the start, before anything else could call getpw*, and then by a reload's
    // check alone, one at a time: nothing else in the broker calls getpw*.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return Err(format!("no such user {name:?}"));
    }
    Ok(unsafe { (*pw).pw_uid })
}

/// Which network-profile changes a client may make: its `widen` setting
/// (`switch` before 2026-12-06). The same setting governs grants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Widen {
    /// The new profile's allowed set must be a subset of the current one.
    #[default]
    TightenOnly,
    /// Any of the client's own profiles, either way, but never allow-all.
    OwnProfiles,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawProfile")]
pub enum Profile {
    DenyAll,
    AllowAll,
    Allow(BTreeSet<String>),
}

/// A profile as configured: what it allows, and optionally how long the
/// network may stay open on it before the sweep cuts it to `deny-all`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawProfileCfg")]
pub struct ProfileCfg {
    pub profile: Profile,
    pub open_secs: Option<i64>,
}

/// The bounds of a profile's `open_secs`, in seconds.
pub const OPEN_SECS_RANGE: std::ops::RangeInclusive<i64> = 60..=86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfileCfg {
    mode: Option<String>,
    allow: Option<Vec<String>>,
    open_secs: Option<i64>,
}

impl TryFrom<RawProfileCfg> for ProfileCfg {
    type Error = String;
    fn try_from(r: RawProfileCfg) -> Result<Self, String> {
        if let Some(n) = r.open_secs {
            if r.allow.is_none() {
                return Err("open_secs is for a profile with an allow list, not a mode".into());
            }
            if !OPEN_SECS_RANGE.contains(&n) {
                return Err(format!(
                    "open_secs must be {}..={}",
                    OPEN_SECS_RANGE.start(),
                    OPEN_SECS_RANGE.end()
                ));
            }
        }
        let profile = Profile::try_from(RawProfile { mode: r.mode, allow: r.allow })?;
        Ok(ProfileCfg { profile, open_secs: r.open_secs })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    mode: Option<String>,
    allow: Option<Vec<String>>,
}

impl TryFrom<RawProfile> for Profile {
    type Error = String;
    fn try_from(r: RawProfile) -> Result<Self, String> {
        match (r.mode.as_deref(), r.allow) {
            (Some("deny-all"), None) => Ok(Profile::DenyAll),
            (Some("allow-all"), None) => Ok(Profile::AllowAll),
            (None, Some(list)) if !list.is_empty() => {
                let mut set = BTreeSet::new();
                for d in list {
                    let d = d.to_ascii_lowercase();
                    // The one entry rule, the runner's (HS-157): an entry it would refuse
                    // is refused at load, not at every create.
                    if let Some(why) = entry_fault(&d) {
                        return Err(format!("bad domain {d:?} ({why})"));
                    }
                    set.insert(d);
                }
                Ok(Profile::Allow(set))
            }
            _ => Err(
                "a profile is {mode = \"deny-all\"|\"allow-all\"} or {allow = [domains]}".into(),
            ),
        }
    }
}

/// Why a host-name entry is off the rule the runner holds every policy entry to (`None`: it is
/// one): a profile's `allow` entry (lowercased first) and a client's own names (`allow`, HS-157)
/// are judged by this one function, so the two cannot drift. The word is closed.
pub fn entry_fault(lowercased: &str) -> Option<&'static str> {
    hostside_frame::names::name_fault(lowercased)
}

impl Profile {
    /// What the runner takes (docs/runner.md: `names`, `any_name`): an
    /// allowlist as it is, `*.suffix` entries included, and `allow-all` as
    /// `any_name`. `deny-all` is neither.
    pub fn runner_names(&self) -> (Vec<String>, bool) {
        match self {
            Profile::DenyAll => (vec![], false),
            Profile::AllowAll => (vec![], true),
            Profile::Allow(d) => (d.iter().cloned().collect(), false),
        }
    }

    /// Is everything `self` allows also allowed by `other`? Domains compare as
    /// literal strings, so a wildcard only covers itself.
    pub fn subset_of(&self, other: &Profile) -> bool {
        match (self, other) {
            (Profile::DenyAll, _) | (_, Profile::AllowAll) => true,
            (Profile::Allow(a), Profile::Allow(b)) => a.is_subset(b),
            _ => false,
        }
    }
}

/// What every program that reads a config prints for its problems: each as
/// `hostsided: {path}: {problem}`. The result is for a caller whose
/// failure is printed behind one leading `hostsided: ` (main's `fail`),
/// so that prefix is left off the first line only; a problem that is itself
/// several lines (a TOML error) carries it on its first line alone.
pub fn problem_lines(path: &str, problems: &[String]) -> String {
    problems
        .iter()
        .map(|p| format!("{path}: {p}"))
        .collect::<Vec<_>>()
        .join("\nhostsided: ")
}

/// Where the config is when no flag says.
pub const DEFAULT_PATH: &str = "/etc/hostside/config.toml";
/// Where it was before the rename to hostside: not read, only looked for.
const OLD_DEFAULT_PATH: &str = "/etc/sandbox-broker/config.toml";

/// What to add to the error for a config that is not there, when `path` is the default
/// and a file is still at the old one: without it an operator who has not moved the file
/// is told only that there is none.
pub fn old_default_note(path: &str) -> String {
    old_default_note_with(path, |p| std::path::Path::new(p).exists())
}

fn old_default_note_with(path: &str, exists: impl Fn(&str) -> bool) -> String {
    if path == DEFAULT_PATH && exists(OLD_DEFAULT_PATH) {
        format!(" ({OLD_DEFAULT_PATH} is there, and is not read: move it to {DEFAULT_PATH})")
    } else {
        String::new()
    }
}

/// The file's text, or the line that says why not.
pub fn read_text(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| {
        let note = if e.kind() == std::io::ErrorKind::NotFound { old_default_note(path) } else { String::new() };
        format!("{path}: {e}{note}")
    })
}

impl Config {
    /// The config, or every problem with it joined one per line. See
    /// [`Config::parse_all`] for the list itself.
    pub fn parse(text: &str) -> Result<Config, String> {
        Config::parse_all(text).map_err(|p| p.join("\n"))
    }

    /// The config, or every problem with it, one string each. A TOML syntax
    /// or type error is a single problem: nothing past it can be checked.
    pub fn parse_all(text: &str) -> Result<Config, Vec<String>> {
        // The old key names are read off the document first: a key given
        // under both names is refused here, in a line of its own, where the
        // parse below would only see one field twice. The file is then
        // parsed for the config itself, so an error still has its line.
        let root: toml::Table = toml::from_str(text).map_err(|e| vec![e.to_string()])?;
        let (old_names, problems) = old_names_in(&root);
        if !problems.is_empty() {
            return Err(problems);
        }
        let mut cfg: Config = toml::from_str(text).map_err(|e| vec![e.to_string()])?;
        cfg.old_names = old_names;
        cfg.resolve_written(&root);
        cfg.resolve_profiles();
        cfg.resolve_scopes();
        let mut problems = Vec::new();
        for (name, a) in cfg.clients.iter_mut() {
            if a.listen.written_empty {
                problems.push(format!("client {name}: listen.path is empty; leave it out for {}", derived_client_path(name).display()));
                a.listen.path = derived_client_path(name); // so validate sees distinct paths
            } else if a.listen.path.as_os_str().is_empty() {
                // The name's rule is validate's; a name it refuses never reaches a path.
                a.listen.path = derived_client_path(name);
            }
        }
        if cfg.control.as_ref().is_some_and(|c| c.listen.written_empty) {
            problems.push("control: listen.path is empty".to_string());
        } else if cfg.control.as_ref().is_some_and(|c| c.listen.path.as_os_str().is_empty()) {
            problems.push("control: listen: missing field `path` (a client's path may be left out; the control socket's is required)".to_string());
        }
        problems.extend(cfg.validate());
        if problems.is_empty() {
            Ok(cfg)
        } else {
            Err(problems)
        }
    }

    /// A line per old key name the file used: `<path>: `old` is now `new`;
    /// the old name is accepted for now`. `--check-config` prints them on
    /// stderr, each behind `hostsided: WARNING: ` (main; as hostside-gateway's
    /// `allow_private` warning), and the start logs them.
    pub fn old_name_lines(&self, path: &str) -> Vec<String> {
        self.old_names.iter().map(|n| n.line(path)).collect()
    }

    /// Puts each named scope in place of the name a grant's `scope` was
    /// written as: from here on the grant's `scope` is the client's table, as
    /// though written on the grant, and `scope_name` keeps the name. A name
    /// the client does not have is left as written, for [`Config::validate`]
    /// to refuse by name. Runs once, in [`Config::parse_all`].
    fn resolve_scopes(&mut self) {
        for a in self.clients.values_mut() {
            let ClientCfg { scopes, grants, .. } = a;
            for g in grants.values_mut() {
                if g.scope_name.is_some() {
                    continue;
                }
                if let serde_json::Value::String(name) = &g.scope {
                    let name = name.clone();
                    if let Some(table) = scopes.get(&name) {
                        g.scope = table.clone();
                    }
                    g.scope_name = Some(name);
                }
            }
        }
    }

    /// Reads which keys each client wrote off the document, and sets what a
    /// trusted client gets for a key it left out where that is a plain value
    /// (`persistent_allowed`). Runs once, in [`Config::parse_all`].
    fn resolve_written(&mut self, root: &toml::Table) {
        for table in ["clients", "agents"] {
            let Some(toml::Value::Table(clients)) = root.get(table) else { continue };
            for (name, value) in clients {
                let (toml::Value::Table(t), Some(client)) = (value, self.clients.get_mut(name)) else { continue };
                client.written = Written::of(t);
                if client.trusted && !client.written.persistent_allowed {
                    client.persistent_allowed = true;
                }
            }
        }
    }

    /// Puts each client's named profiles in its established resolved map. A
    /// trusted client that wrote no `profiles` gets every profile the config
    /// defines but one with `mode = "allow-all"`. Unknown names remain absent
    /// for `validate` to report by client and name.
    fn resolve_profiles(&mut self) {
        let definitions = self.profiles.clone();
        for client in self.clients.values_mut() {
            client.profiles = if client.trusted && !client.written.profiles {
                definitions
                    .iter()
                    .filter(|(_, p)| p.profile != Profile::AllowAll)
                    .map(|(n, p)| (n.clone(), p.clone()))
                    .collect()
            } else {
                client
                    .profile_names
                    .iter()
                    .filter_map(|name| definitions.get(name).cloned().map(|profile| (name.clone(), profile)))
                    .collect()
            };
        }
    }

    /// A line per named scope no grant of its client uses, `<path>: client <a>:
    /// scope <name> is not used by any grant`. A warning, never a problem:
    /// `--check-config` prints them on stderr, each behind
    /// `hostsided: WARNING: ` (main), and nothing is said at a start.
    pub fn unused_scope_lines(&self, path: &str) -> Vec<String> {
        let mut lines = Vec::new();
        for (name, a) in &self.clients {
            for scope in a.scopes.keys() {
                let used = a.grants.values().any(|g| g.scope_name.as_deref() == Some(scope.as_str()));
                if !used {
                    lines.push(format!("{path}: client {name}: scope {scope} is not used by any grant"));
                }
            }
        }
        lines
    }

    /// How long the network may stay open for a sandbox of `client` on
    /// `profile` before the sweep cuts it: the profile's `open_secs`, else
    /// `sweep.network_open_secs`. A client or profile not in config gets the
    /// sweep's.
    pub fn open_limit(&self, client: &str, profile: &str) -> i64 {
        self.clients
            .get(client)
            .and_then(|a| a.open_secs(profile))
            .unwrap_or(self.sweep.network_open_secs)
    }

    /// A client's settings, by a name the config has.
    pub fn client(&self, name: &str) -> &ClientCfg {
        &self.clients[name]
    }

    /// The budget `client`'s caps come from: the one it names, or (a client
    /// with none) one that sets no cap, so it shares none.
    pub fn budget(&self, client: &str) -> &Budget {
        self.clients[client]
            .budget
            .as_deref()
            .and_then(|b| self.budgets.get(b))
            .unwrap_or(&Budget::NONE)
    }

    /// The name of `client`'s budget as the broker says it: the one it names,
    /// or the client's own (it is a group of one).
    pub fn budget_name<'a>(&'a self, client: &'a str) -> &'a str {
        self.clients[client].budget.as_deref().unwrap_or(client)
    }

    /// Every client sharing `client`'s budget, itself included. A client with
    /// none is alone, whatever other clients also have none.
    pub fn budget_clients<'a>(&'a self, client: &'a str) -> Vec<&'a str> {
        match self.clients[client].budget.as_deref() {
            None => vec![client],
            Some(b) => self
                .clients
                .iter()
                .filter(|(_, a)| a.budget.as_deref() == Some(b))
                .map(|(n, _)| n.as_str())
                .collect(),
        }
    }

    /// The runner `client`'s sandboxes run on. Validated at load: a client
    /// names a runner, or exactly one is configured.
    pub fn runner(&self, client: &str) -> &str {
        self.clients[client]
            .runner
            .as_deref()
            .unwrap_or_else(|| self.runners.keys().next().expect("validated: a runner"))
    }

    /// The most sandboxes of `client` holding a disk at once.
    pub fn workspaces_max(&self, client: &str) -> i64 {
        self.clients[client].workspaces_max.unwrap_or_else(|| {
            let a = &self.clients[client];
            // Protected sandboxes count against `protected_max`, not `max_persistent`, but
            // hold a disk all the same: the derived bound has room for both.
            // An environment holds a disk too (SPEC.md, *Caps and accounting*).
            let protected = if a.persistent_allowed { a.protected_max } else { 0 };
            // A count written for "no limit" stays one.
            a.max_persistent
                .saturating_add(protected)
                .saturating_add(a.environments_max().unwrap_or(0))
                .saturating_add(self.budget(client).max_running.unwrap_or(UNCAPPED_RUNNING))
        })
    }

    /// The most sandboxes of `client` holding a disk at once; `None`: no count
    /// (a trusted client that wrote no `workspaces_max`: the runner's disk
    /// reservation bounds its disks). A client without `trusted` always has
    /// one, [`Self::workspaces_max`].
    pub fn workspaces_cap(&self, client: &str) -> Option<i64> {
        let a = &self.clients[client];
        if a.trusted && !a.written.workspaces_max {
            None
        } else {
            Some(self.workspaces_max(client))
        }
    }

    /// The number the client's upload places come from (`crate::upload_places`
    /// bounds it): its `workspaces_cap`, and for a trusted client with none
    /// its budget's running cap, or [`UNCAPPED_RUNNING`]: a body is held per
    /// sandbox with a running guest.
    pub fn upload_places_basis(&self, client: &str) -> i64 {
        self.workspaces_cap(client)
            .unwrap_or_else(|| self.budget(client).max_running.unwrap_or(UNCAPPED_RUNNING))
    }

    /// The most vCPUs a sandbox of `client` may have; `None` for a trusted
    /// client whose budget states no `max_vcpus` (the runner's `vcpus_max`).
    pub fn vcpus_max(&self, client: &str) -> Option<i64> {
        let b = self.budget(client);
        if self.clients[client].trusted && b.max_vcpus.is_none() {
            None
        } else {
            Some(b.vcpus())
        }
    }

    /// Every problem with the config, one string each, in the order the rules
    /// run. Empty means valid. A rule that rests on something an earlier rule
    /// found wrong is skipped rather than reported again (no runners: the
    /// clients' runner names are not looked up; a `_max` under 1: its
    /// `_default` is not measured against it).
    fn validate(&self) -> Vec<String> {
        let mut p: Vec<String> = Vec::new();
        if let Some(a) = self.metrics_listen {
            if !a.ip().is_loopback() {
                p.push("metrics_listen must be a loopback address".into());
            }
        }
        p.extend(crate::rules::Secrets::problems(&self.secret_patterns_extra));
        self.check_runners(&mut p);
        self.check_profiles(&mut p);
        if self.clients.is_empty() {
            p.push("no clients configured".into());
        }
        for (name, a) in &self.clients {
            self.check_client(name, a, &mut p);
            check_client_profiles(self, name, a, &mut p);
            check_secret_env_allow(name, a, &mut p);
            check_grants(name, a, &mut p);
        }
        self.check_sockets(&mut p);
        p.extend(self.bounds().iter().filter_map(Bound::problem));
        p
    }

    /// The least and the greatest of every number the config takes with a bound of its own. A
    /// value the broker works with is taken, however odd ([`Config::odd_value_lines`] warns);
    /// what is refused could not work, or did something other than it says.
    fn bounds(&self) -> Vec<Bound> {
        const NONE: i64 = i64::MAX;
        let mut rows = Vec::new();
        let mut row = |key: String, value: Option<i64>, least: i64, most: i64, note: &'static str| {
            rows.extend(value.map(|value| Bound { key, value, least, most, note }));
        };
        // No value read from TOML is over `i64::MAX`.
        let int = |n: u64| Some(i64::try_from(n).unwrap_or(i64::MAX));

        for (name, r) in &self.runners {
            let key = |k: &str| format!("runner {name}: {k}");
            row(key("disk_reclaim_below_bytes"), Some(r.disk_reclaim_below_bytes), 0, NONE, " (0: no disk-reclaim by it)");
            row(key("disk_reclaim_target_bytes"), Some(r.disk_reclaim_target_bytes), 0, NONE, " (0: disk_reclaim_below_bytes itself)");
            row(key("disks_reclaim_above_bytes"), Some(r.disks_reclaim_above_bytes), 0, NONE, " (0: no disk-reclaim by it)");
            row(key("disks_reclaim_target_bytes"), Some(r.disks_reclaim_target_bytes), 0, NONE, " (0: disks_reclaim_above_bytes itself)");
            row(key("disk_reclaim_min_age_secs"), Some(r.disk_reclaim_min_age_secs), 0, NONE, "");
            row(key("disk_reclaim_max_per_sweep"), Some(r.disk_reclaim_max_per_sweep), 1, NONE, "");
        }
        for (name, b) in &self.budgets {
            let key = |k: &str| format!("budget {name}: {k}");
            let uncapped = " (0: nothing may run; leave it out for no cap)";
            row(key("max_running"), b.max_running, 0, NONE, uncapped);
            row(key("max_vcpus"), b.max_vcpus, 1, MAX_VCPUS, "");
            row(key("cpu_ms_month"), b.cpu_ms_month, 0, NONE, uncapped);
            row(key("cpu_ms_day"), b.cpu_ms_day, 0, NONE, uncapped);
        }
        for (name, a) in &self.clients {
            let key = |k: &str| format!("client {name}: {k}");
            row(key("long_calls_max"), int(a.long_calls_max as u64), 1, MAX_LONG_CALLS as i64, "");
            row(key("max_persistent"), Some(a.max_persistent), 0, NONE, " (0: it keeps none)");
            row(key("protected_max"), Some(a.protected_max), 0, NONE, " (0: it protects none)");
            row(key("mem_mib_max"), a.mem_mib_max(), 1, NONE, "");
            row(key("disk_mib_max"), a.disk_mib_max(), 1, NONE, "");
            row(key("workspaces_max"), a.workspaces_max, 1, NONE, "");
            row(key("timeout_max_ms"), a.timeout_max_ms.and_then(int), 1, NONE, ": it is a session's whole lifetime, and 0 leaves no time to make a sandbox in");
            row(key("idle_secs"), a.idle_secs, 0, NONE, " (0 disables idle stop)");
            row(key("persistent_unused_secs"), a.persistent_unused_secs, 0, FAR, " (0: idle time alone never deletes)");
            row(key("guest_cache_keep_mib"), a.guest_cache_keep_mib.map(i64::from), 64, NONE, " (leave it out for off)");
        }
        row("limits.clone_secs".into(), int(self.limits.clone_secs), 1, FAR, ": it is how long a create's git clone may take");
        row("audit.retention_days".into(), Some(self.audit.retention_days.into()), 1, NONE, ": the audit's rows are pruned after it, and 0 would keep none");
        let s = &self.sweep;
        row("sweep.idle_secs".into(), Some(s.idle_secs), 1, NONE, " (set per-client idle_secs = 0 to disable idle stop)");
        row("sweep.network_open_secs".into(), Some(s.network_open_secs), 0, NONE, "");
        row("sweep.network_warn_secs".into(), Some(s.network_warn_secs), -FAR, FAR, " (0: no warning before a network is cut)");
        row("sweep.persistent_unused_secs".into(), Some(s.persistent_unused_secs), 0, FAR, " (0: idle time alone never deletes)");
        row("sweep.persistent_warn_secs".into(), Some(s.persistent_warn_secs), -FAR, FAR, " (0: no warning before a kept sandbox is deleted for its age)");
        row("sweep.reminder_secs".into(), Some(s.reminder_secs), 0, NONE, "");
        row("sweep.starting_stale_secs".into(), Some(s.starting_stale_secs), 0, NONE, "");
        row("sweep.notice_stale_secs".into(), Some(s.notice_stale_secs), 0, NONE, "");
        rows
    }

    fn check_runners(&self, p: &mut Vec<String>) {
        if self.runners.is_empty() {
            p.push("no runners configured: at least one [runners.<name>] with its socket".into());
        }
        for (name, r) in &self.runners {
            if !crate::rules::valid_id(name) {
                p.push(format!("runner name {name:?} must match ^[A-Za-z0-9_-]+$"));
            }
            if let Some(why) = socket_path::fault(&r.socket) {
                p.push(format!("runner {name}: socket {why}"));
            }
            if r.disk_reclaim_below_bytes > 0
                && r.disk_reclaim_target_bytes > 0
                && r.disk_reclaim_target_bytes < r.disk_reclaim_below_bytes
            {
                p.push(format!(
                    "runner {name}: disk_reclaim_target_bytes ({}) must be at least disk_reclaim_below_bytes ({})",
                    r.disk_reclaim_target_bytes, r.disk_reclaim_below_bytes
                ));
            }
            if r.disks_reclaim_above_bytes > 0
                && r.disks_reclaim_target_bytes > r.disks_reclaim_above_bytes
            {
                p.push(format!(
                    "runner {name}: disks_reclaim_target_bytes ({}) must be at most disks_reclaim_above_bytes ({})",
                    r.disks_reclaim_target_bytes, r.disks_reclaim_above_bytes
                ));
            }
        }
    }

    /// The profiles as they are defined, whoever lists them.
    fn check_profiles(&self, p: &mut Vec<String>) {
        let id = crate::rules::valid_id;
        for (name, profile) in &self.profiles {
            if name == "deny-all" {
                p.push("profile deny-all: deny-all is built in".into());
            }
            if !id(name) {
                p.push(format!("profile {name:?}: bad profile name"));
            }
            if profile.open_secs.is_some_and(|n| n <= self.sweep.network_warn_secs) {
                p.push(format!(
                    "profile {name}: open_secs must be more than sweep.network_warn_secs ({}), or the warning would come before the network opened",
                    self.sweep.network_warn_secs
                ));
            }
        }
    }

    /// One client's own keys, but for its profiles, its secret names and its grants.
    fn check_client(&self, name: &str, a: &ClientCfg, p: &mut Vec<String>) {
        let id = crate::rules::valid_id;
        if !id(name) {
            p.push(format!("client name {name:?} must match ^[A-Za-z0-9_-]+$"));
        }
        if let Some(b) = &a.budget {
            if !self.budgets.contains_key(b) {
                p.push(format!("client {name}: no budget {b:?}"));
            }
        }
        if let Some(r) = &a.runner {
            // With no runners at all, that is already said once.
            if !self.runners.is_empty() && !self.runners.contains_key(r) {
                p.push(format!("client {name}: no runner {r:?}"));
            }
        }
        if a.runner.is_none() && self.runners.len() > 1 {
            let names: Vec<&str> = self.runners.keys().map(String::as_str).collect();
            p.push(format!("client {name}: no runner is named: with more than one runner, every client names its runner ({})", names.join(", ")));
        }
        if !a.persistent_allowed && a.max_persistent > 0 {
            p.push(format!(
                "client {name}: max_persistent set but persistence not allowed"
            ));
        }
        if !a.persistent_allowed && a.environments_max.is_some_and(|n| n > 0) {
            p.push(format!(
                "client {name}: environments_max above 0 needs persistent_allowed"
            ));
        }
        if !a.trusted && a.timeout_max_ms.is_none() {
            p.push(format!(
                "client {name}: timeout_max_ms = \"none\" (sessions with no end) is for a trusted client alone: write trusted = true, or a number of ms"
            ));
        }
        if a.trusted && a.written.secret_env_allow {
            p.push(format!(
                "client {name}: secret_env_allow does nothing on a trusted client: its secret-shape check records and does not refuse; leave it out"
            ));
        }
        for (what, max, default) in [
            ("mem_mib", a.mem_mib_max(), a.mem_mib_default),
            ("disk_mib", a.disk_mib_max(), a.disk_mib_default),
        ] {
            let Some(max) = max else {
                // A trusted client's `_max` left out: nothing in this file
                // holds the default under a number (hostside-check does).
                let ceiling = if what == "mem_mib" { MEM_MIB_CEILING } else { DISK_MIB_CEILING };
                if !(1..=ceiling).contains(&default) {
                    p.push(format!("client {name}: {what}_default must be 1..={ceiling} (the broker's ceiling; {what}_max is left out)"));
                }
                continue;
            };
            // Under 1 is `bounds`' to say, and the default then has nothing to be measured against.
            if max >= 1 && (default < 1 || default > max) {
                p.push(format!(
                    "client {name}: {what}_default must be 1..={what}_max ({max})"
                ));
            }
        }
        if let Some(d) = a.timeout_default_ms {
            match a.timeout_max_ms() {
                Some(max) if max > 0 && (d == 0 || d > max) => p.push(format!(
                    "client {name}: timeout_default_ms must be 1..=timeout_max_ms ({max})"
                )),
                None if d == 0 || d > TIME_CEILING_MS => p.push(format!(
                    "client {name}: timeout_default_ms must be 1..={TIME_CEILING_MS} (the broker's ceiling; timeout_max_ms is left out)"
                )),
                _ => {}
            }
        }
        if let Some(ep) = &a.daemon_entrypoint {
            let ok = ep.starts_with('/')
                && ep.len() <= 256
                && ep.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'"')
                && !ep.split('/').any(|s| s == "..");
            if !ok {
                p.push(format!(
                    "client {name}: daemon_entrypoint must be an absolute path of at most 256 printable non-whitespace ASCII bytes without '..' or a double quote"
                ));
            }
        }
        if let Some(b) = &a.bundle {
            let bytes = b.as_bytes();
            let ok = (1..=40).contains(&bytes.len())
                && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
                && bytes[1..].iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
            if !ok {
                p.push(format!(
                    "client {name}: bundle {b:?} must match ^[a-z0-9][a-z0-9-]{{0,39}}$"
                ));
            }
        }
    }

    /// Every socket's path, the runners', the clients' and the control's, in one list: each a path
    /// a socket can be at, and no two listeners on one. (Two names for one runner's socket are
    /// taken: they are one runner.)
    fn check_sockets(&self, p: &mut Vec<String>) {
        let runners: BTreeMap<&Path, &str> = self.runners.iter().map(|(name, r)| (r.socket.as_path(), name.as_str())).collect();
        // Listener path -> the first client that has it.
        let mut listeners: BTreeMap<String, &str> = BTreeMap::new();
        let control = self.control.as_ref().map(|c| ("control", &c.listen.path, true));
        let clients = self.clients.iter().map(|(name, a)| (name.as_str(), &a.listen.path, false));
        for (name, path, is_control) in clients.chain(control) {
            let who = if is_control { "control".to_string() } else { format!("client {name}") };
            // An empty path (a control socket's) is said at the load, and so is a client's bad
            // name, which its derived path would only repeat.
            let said = path.as_os_str().is_empty() || (!is_control && !crate::rules::valid_id(name));
            if let Some(why) = socket_path::fault(path).filter(|_| !said) {
                p.push(format!("{who}: listen.path {why}"));
            }
            if let Some(runner) = runners.get(path.as_path()) {
                p.push(format!("{who}: listen.path {} is runner {runner}'s socket: the broker would take the runner's place there, and reach no runner", path.display()));
            }
            let key = path.display().to_string();
            match listeners.get(&key) {
                Some(_) if is_control => p.push(format!(
                    "control: listener reused ({key} is a client's listen.path); the control socket is a listener of its own, on a path no client has"
                )),
                Some(other) => p.push(format!("{who}: listener reused (client {other} has {key})")),
                None => {
                    // A Mac's volume takes two such paths for one file: the later listener would take the socket from
                    // the other, and both would be logged as listening.
                    if let Some((other, theirs)) = cfg!(target_os = "macos").then(|| but_for_case(&listeners, &key)).flatten() {
                        p.push(format!(
                            "{who}: listener {key} differs from client {other}'s, {theirs}, only in capital letters, and a Mac's disk takes the two for one file"
                        ));
                    }
                    listeners.insert(key, name);
                }
            }
        }
    }

    /// What `--check-config` warns of: values the broker takes and works with, and that may not do
    /// what whoever wrote them meant, a line each, beginning with `path`.
    fn odd_value_lines(&self, path: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let l = &self.limits;
        if l.upload_max_bytes == 0 || l.upload_unpacked_max_bytes == 0 {
            let key = if l.upload_max_bytes == 0 { "upload_max_bytes" } else { "upload_unpacked_max_bytes" };
            out.push(format!("limits.{key} is 0: every upload is refused (0 is not \"no limit\")"));
        }
        if l.stream_byte_cap == 0 {
            out.push("limits.stream_byte_cap is 0: no output of a command and no file is sent back (0 is not \"no limit\")".into());
        }
        for (name, b) in &self.budgets {
            for (key, value) in [("max_running", b.max_running), ("cpu_ms_month", b.cpu_ms_month), ("cpu_ms_day", b.cpu_ms_day)] {
                if value == Some(0) {
                    out.push(format!("budget {name}: {key} is 0: every create and resume under it is refused (leave it out for no cap)"));
                }
            }
        }
        for (name, a) in &self.clients {
            if a.extend_max_ms() == Some(0) {
                out.push(format!("client {name}: extend_max_ms is 0: an extend is answered and adds no time"));
            }
            if a.persistent_allowed && a.max_persistent() == Some(0) {
                let environments = if a.environments_max().is_some_and(|n| n > 0) { ", and so can make no environment" } else { "" };
                out.push(format!("client {name}: persistent_allowed is true and max_persistent is 0 (its default): it can keep no sandbox{environments}"));
            }
        }
        let s = &self.sweep;
        if s.interval_secs == 0 {
            // Off is a setting; what then never acts is said.
            for (name, profile) in &self.profiles {
                if profile.open_secs.is_some() {
                    out.push(format!("profile {name}: open_secs does nothing with sweep.interval_secs = 0: no sweep runs to cut a network"));
                }
            }
        } else {
            if s.network_open_secs == 0 {
                out.push("sweep.network_open_secs is 0: every network is cut at the next sweep (0 is not \"off\")".into());
            } else if s.network_open_secs <= s.network_warn_secs {
                out.push(format!(
                    "sweep.network_open_secs ({}) is not more than sweep.network_warn_secs ({}): the warning of a cut comes as soon as a network opens",
                    s.network_open_secs, s.network_warn_secs
                ));
            }
            if s.reminder_secs == 0 {
                out.push("sweep.reminder_secs is 0: every kept sandbox's reminder is sent at every sweep (0 is not \"off\")".into());
            }
        }
        // Written for "off", and that is what it does.
        for (key, secs) in [("network_warn_secs", s.network_warn_secs), ("persistent_warn_secs", s.persistent_warn_secs)] {
            if secs < 0 {
                out.push(format!("sweep.{key} is {secs}: it works as 0, no warning; write 0"));
            }
        }
        let mut sockets: BTreeMap<&Path, &str> = BTreeMap::new();
        for (name, r) in &self.runners {
            if let Some(other) = sockets.insert(&r.socket, name) {
                out.push(format!("runner {name}: socket is runner {other}'s too: the two names are one runner"));
            }
            for (trigger_key, trigger, target_key, target) in [
                ("disk_reclaim_below_bytes", r.disk_reclaim_below_bytes, "disk_reclaim_target_bytes", r.disk_reclaim_target_bytes),
                ("disks_reclaim_above_bytes", r.disks_reclaim_above_bytes, "disks_reclaim_target_bytes", r.disks_reclaim_target_bytes),
            ] {
                if trigger == 0 && target > 0 {
                    out.push(format!("runner {name}: {target_key} does nothing without {trigger_key}"));
                }
                if trigger > 0 && s.interval_secs == 0 {
                    out.push(format!("runner {name}: {trigger_key} does nothing with sweep.interval_secs = 0: no sweep runs to reclaim a disk"));
                }
            }
        }
        out.into_iter().map(|line| format!("{path}: {line}")).collect()
    }
}

/// A number of the config, and the least and the greatest it may be.
struct Bound {
    /// The key, with whose it is: `client a: idle_secs`.
    key: String,
    value: i64,
    least: i64,
    /// From [`FAR`] on it is no range an operator reads, and the refusal says "at least".
    most: i64,
    /// Said after the bound.
    note: &'static str,
}

impl Bound {
    fn problem(&self) -> Option<String> {
        let Bound { key, value, least, most, note } = self;
        let must = match (*most < FAR, value < least, value > most) {
            (_, false, false) => return None,
            (true, ..) => format!("{least}..={most}"),
            (false, true, _) => format!("at least {least}"),
            (false, false, true) => format!("at most {most}"),
        };
        Some(format!("{key} must be {must}{note}"))
    }
}

/// The names of profiles that `client` lists: each one defined, and once.
fn check_client_profiles(cfg: &Config, name: &str, a: &ClientCfg, p: &mut Vec<String>) {
    let mut seen_profiles = BTreeSet::new();
    let mut said_duplicate = BTreeSet::new();
    for profile in &a.profile_names {
        if profile == "deny-all" {
            p.push(format!("client {name}: deny-all is built in"));
            continue;
        }
        if !seen_profiles.insert(profile) {
            if said_duplicate.insert(profile) {
                p.push(format!("client {name}: profile {profile:?} listed twice"));
            }
            continue;
        }
        if !cfg.profiles.contains_key(profile) {
            p.push(format!("client {name}: no profile {profile:?}"));
        }
    }
}

/// The rule of a client's `secret_env_allow` names.
fn check_secret_env_allow(name: &str, a: &ClientCfg, p: &mut Vec<String>) {
    if a.secret_env_allow.len() > 16 {
        p.push(format!("client {name}: secret_env_allow lists at most 16 names"));
    }
    let mut seen = BTreeSet::new();
    let mut said_twice = BTreeSet::new();
    let mut bad_form = false;
    for n in &a.secret_env_allow {
        let b = n.as_bytes();
        let ok = (1..=64).contains(&b.len())
            && (b[0].is_ascii_alphabetic() || b[0] == b'_')
            && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_');
        if !ok {
            // The message is the same for every bad name: once.
            if !bad_form {
                p.push(format!(
                    "client {name}: secret_env_allow names must match ^[A-Za-z_][A-Za-z0-9_]{{0,63}}$"
                ));
            }
            bad_form = true;
            continue;
        }
        if !seen.insert(n) && said_twice.insert(n) {
            p.push(format!("client {name}: secret_env_allow lists {n:?} twice"));
        }
    }
}

/// A client's scopes, grants and grant sets.
fn check_grants(name: &str, a: &ClientCfg, p: &mut Vec<String>) {
    let id = crate::rules::valid_id;
    for (scope_name, table) in &a.scopes {
        // The grant-name rule, reused.
        if !valid_cap_name(scope_name) {
            p.push(format!(
                "client {name}: scope {scope_name:?} must match ^[a-z0-9][a-z0-9._-]{{0,63}}$"
            ));
        }
        if !table.is_object() {
            p.push(format!("client {name}: scope {scope_name:?} must be a table/object"));
        }
    }
    for (cap_name, g) in &a.grants {
        if !valid_cap_name(cap_name) {
            p.push(format!(
                "client {name}: grant {cap_name:?} must match ^[a-z0-9][a-z0-9._-]{{0,63}}$"
            ));
        }
        match &g.scope_name {
            // A named scope must be one of the client's. Its table's
            // shape was judged with the scope, once: not again here.
            Some(s) => {
                if !a.scopes.contains_key(s) {
                    let has: Vec<&str> = a.scopes.keys().map(String::as_str).collect();
                    let has = if has.is_empty() {
                        "it has none".to_string()
                    } else {
                        format!("it has: {}", has.join(", "))
                    };
                    p.push(format!(
                        "client {name}: grant {cap_name:?} names scope {s:?}, which is not one of this client's scopes ({has})"
                    ));
                }
            }
            None => {
                if !g.scope.is_object() {
                    p.push(format!(
                        "client {name}: grant {cap_name:?} scope must be a table/object"
                    ));
                }
            }
        }
        if !g.limits.is_table() {
            p.push(format!(
                "client {name}: grant {cap_name:?} limits must be a table/object"
            ));
        } else {
            // The gateway's keys and whole-number values, read on the table as written,
            // so that a typo, a float (nan and inf included) or a datetime is refused
            // here and not by the gateway at the first create (HS-120); a value is the
            // gateway's.
            p.extend(GrantLimits::problems(name, cap_name, g.limits.written()));
        }
    }
    for (set_name, caps) in &a.grant_sets {
        if !id(set_name) {
            p.push(format!("client {name}: bad grant_set name {set_name:?}"));
        }
        let mut said = BTreeSet::new();
        for cap_name in caps {
            if !a.grants.contains_key(cap_name) && said.insert(cap_name) {
                p.push(format!(
                    "client {name}: grant_set {set_name:?} references unknown grant {cap_name:?}"
                ));
            }
        }
    }
    if let Some(def_set) = &a.default_grant_set {
        if !a.grant_sets.contains_key(def_set) {
            p.push(format!(
                "client {name}: default_grant_set {def_set:?} is not in grant_sets"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One client, `assistant`, with no budget and nothing but the keys it
    /// needs: the rest is the code's defaults.
    const BASE: &str = r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/hostside-runner/api.sock"
        [clients.assistant]
        listen = { kind = "unix", path = "/tmp/x/assistant.sock", uid = 1 }
    "#;

    /// The renames of 2026-12-06, each as the line under its old name, the
    /// line under its new one, and the [`OldName`] that says it.
    const RENAMES: [(&str, &str, OldName); 7] = [
        (
            "[cap_groups.b]\nmax_running = 3",
            "[budgets.b]\nmax_running = 3",
            OldName::TABLES[0],
        ),
        (
            "cap_group = \"assistant\"",
            "budget = \"assistant\"",
            OldName { old: "cap_group", new: "budget" },
        ),
        (
            "switch = \"own-profiles\"",
            "widen = \"own-profiles\"",
            OldName { old: "switch", new: "widen" },
        ),
        (
            "mem_mb_max = 1536",
            "mem_mib_max = 1536",
            OldName { old: "mem_mb_max", new: "mem_mib_max" },
        ),
        (
            "mem_mb_default = 768",
            "mem_mib_default = 768",
            OldName { old: "mem_mb_default", new: "mem_mib_default" },
        ),
        (
            "disk_mb_max = 8192",
            "disk_mib_max = 8192",
            OldName { old: "disk_mb_max", new: "disk_mib_max" },
        ),
        (
            "disk_mb_default = 4096",
            "disk_mib_default = 4096",
            OldName { old: "disk_mb_default", new: "disk_mib_default" },
        ),
    ];

    /// A config with `lines` added: a top-level table (a budget's) goes
    /// before the first table of `BASE`; anything else is the client's own
    /// keys, with a budget `assistant` in the config for `budget` to name.
    fn with(lines: &str) -> String {
        if lines.starts_with('[') {
            BASE.replacen("[runners.host1]", &format!("{lines}\n[runners.host1]"), 1)
        } else {
            let base = BASE.replacen("[runners.host1]", "[budgets.assistant]\n[runners.host1]", 1);
            format!("{base}\n{lines}\n")
        }
    }

    /// Two configs that differ only in a key's name, as one value.
    fn alike(a: &Config, b: &Config) -> bool {
        let (mut a, mut b) = (a.clone(), b.clone());
        a.old_names.clear();
        b.old_names.clear();
        format!("{a:?}") == format!("{b:?}")
    }

    #[test]
    fn an_old_key_name_parses_as_the_new_one_and_is_said_once() {
        for (old, new, name) in RENAMES {
            let (o, n) = (Config::parse(&with(old)).unwrap(), Config::parse(&with(new)).unwrap());
            assert!(alike(&o, &n), "{old} and {new} differ");
            assert_eq!(o.old_names, [name], "{old}");
            assert!(n.old_names.is_empty(), "{new} is no old name");
        }
        // The same old key in two clients is one line, and the lines come in
        // a fixed order: the table, then the client keys as `OldName` lists them.
        let all = format!(
            "{}\n{}\n",
            with("[cap_groups.assistant]\nmax_running = 3"),
            RENAMES[1..].iter().map(|(old, _, _)| *old).collect::<Vec<_>>().join("\n")
        );
        let cfg = Config::parse(&all).unwrap();
        let said: Vec<OldName> = RENAMES.iter().map(|(_, _, n)| *n).collect();
        assert_eq!(cfg.old_names, said, "{all}");
        assert_eq!(
            cfg.old_name_lines("/etc/hostside/config.toml"),
            [
                "/etc/hostside/config.toml: `cap_groups` is now `budgets`; the old name is accepted for now",
                "/etc/hostside/config.toml: `cap_group` is now `budget`; the old name is accepted for now",
                "/etc/hostside/config.toml: `switch` is now `widen`; the old name is accepted for now",
                "/etc/hostside/config.toml: `mem_mb_max` is now `mem_mib_max`; the old name is accepted for now",
                "/etc/hostside/config.toml: `mem_mb_default` is now `mem_mib_default`; the old name is accepted for now",
                "/etc/hostside/config.toml: `disk_mb_max` is now `disk_mib_max`; the old name is accepted for now",
                "/etc/hostside/config.toml: `disk_mb_default` is now `disk_mib_default`; the old name is accepted for now",
            ]
        );
        let twice = two_clients("").replace("budget = \"g\"", "cap_group = \"g\"");
        let cfg = Config::parse(&twice).unwrap();
        assert_eq!(cfg.old_names, [OldName { old: "cap_group", new: "budget" }], "two clients, one line");
        assert!(Config::parse(BASE).unwrap().old_names.is_empty());
    }

    /// The clients' table and `[control]`'s key were `agents` and `share_agent_uid`.
    /// Each stops the load with a line that names both names, never read and never only
    /// "unknown field". Catches the alias coming back, and the line being lost.
    #[test]
    fn the_names_from_before_clients_are_refused_by_name() {
        const TABLE: &str = "`agents` is now `clients`, and the old name is not read: rename it";
        const KEY: &str = "control: `share_agent_uid` is now `share_client_uid`, and the old name is not read: rename it";
        let old = BASE.replacen("[clients.assistant]", "[agents.assistant]", 1);
        assert_eq!(Config::parse_all(&old).unwrap_err(), [TABLE]);
        let both = format!("{BASE}\n[agents.other]\nlisten = {{ path = \"/tmp/x/other.sock\", uid = 1 }}\n");
        assert_eq!(Config::parse_all(&both).unwrap_err(), [TABLE]);
        let ctl = |key: &str| format!("{BASE}\n[control]\nlisten = {{ path = \"/tmp/x/control.sock\", uid = 2 }}\n{key}\n");
        for key in ["share_agent_uid = true", "share_agent_uid = false\nshare_client_uid = true"] {
            assert_eq!(Config::parse_all(&ctl(key)).unwrap_err(), [KEY], "{key}");
        }
        assert!(Config::parse(&ctl("share_client_uid = true")).unwrap().control.unwrap().share_client_uid);
    }

    /// The note is for the default path with a file left at the old one, and no other case:
    /// catches an operator told only "not there", and the note on a path of their own.
    #[test]
    fn a_config_left_at_the_old_default_path_is_said() {
        let note = old_default_note_with(DEFAULT_PATH, |p| p == OLD_DEFAULT_PATH);
        assert!(note.contains(OLD_DEFAULT_PATH) && note.contains("is not read") && note.contains(DEFAULT_PATH), "{note}");
        assert_eq!(old_default_note_with(DEFAULT_PATH, |_| false), "");
        assert_eq!(old_default_note_with("/tmp/x/config.toml", |_| true), "");
    }

    #[test]
    fn a_key_given_under_both_names_is_refused_naming_both() {
        for (old, new, name) in RENAMES {
            let both = with(&format!("{old}\n{new}"));
            let problems = Config::parse_all(&both).unwrap_err();
            assert_eq!(problems.len(), 1, "{both}: {problems:?}");
            let said = format!("`{}` is now `{}`", name.old, name.new);
            assert!(problems[0].contains(&said), "{}: {}", said, problems[0]);
            assert!(problems[0].contains("gives both"), "{problems:?}");
        }
        // One line each, and a client's names its client.
        let (a, b, _) = RENAMES[1];
        let problems = Config::parse_all(&with(&format!("{a}\n{b}"))).unwrap_err();
        assert_eq!(
            problems,
            ["client assistant: `cap_group` is now `budget`, and the config gives both: keep `budget` alone".to_string()]
        );
        // Two clients with both: two lines, each its own.
        let twice = with(&format!("{a}\n{b}")).replace(
            "[runners.host1]",
            &format!("[runners.host1]\n[clients.other]\n{a}\n{b}"),
        );
        let problems = Config::parse_all(&twice).unwrap_err();
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[1].starts_with("client other: `cap_group` is now `budget`"), "{problems:?}");
        let tables = format!("{}\n{}", RENAMES[0].0, RENAMES[0].1);
        let problems = Config::parse_all(&with(&tables)).unwrap_err();
        assert_eq!(
            problems,
            ["`cap_groups` is now `budgets`, and the config gives both: keep `budgets` alone".to_string()]
        );
        // An old name where it is not taken is an unknown key, as before.
        let e = Config::parse(&with("[budgets.b]\ncap_group = \"b\"")).unwrap_err();
        assert!(e.contains("unknown field"), "{e}");
    }

    #[test]
    fn the_defaults_when_a_key_is_absent() {
        let cfg = Config::parse(BASE).unwrap();
        let a = &cfg.clients["assistant"];
        // 2026-12-06: 30 min and 10 min, and a create's memory 512 MiB.
        assert_eq!(a.timeout_max_ms, Some(1_800_000));
        assert_eq!(a.extend_max_ms, 600_000);
        assert_eq!(a.mem_mib_default, 512);
        // The rest as it was.
        assert_eq!((a.mem_mib_max, a.disk_mib_max, a.disk_mib_default), (1024, 4096, 2048));
        assert_eq!(a.widen, Widen::TightenOnly);
        assert_eq!(a.timeout_default_ms, None);
        // No budget: caps that are none, shared with nobody, and the
        // workspace ceiling of a budget without a running cap.
        assert_eq!(a.budget, None);
        let b = cfg.budget("assistant");
        assert_eq!((b.max_running, b.max_vcpus, b.cpu_ms_month, b.cpu_ms_day), (None, None, None, None));
        assert_eq!(cfg.budget_clients("assistant"), ["assistant"]);
        assert_eq!(cfg.budget_name("assistant"), "assistant");
        assert_eq!(cfg.workspaces_max("assistant"), 8);
        // Given, they are the client's own.
        let set = Config::parse(&with("timeout_max_ms = 900000\nextend_max_ms = 60000\nmem_mib_default = 1024")).unwrap();
        let s = &set.clients["assistant"];
        assert_eq!((s.timeout_max_ms, s.extend_max_ms, s.mem_mib_default), (Some(900_000), 60_000, 1024));
    }

    #[test]
    fn a_budgets_max_vcpus_is_one_to_the_ceiling_and_two_when_unset() {
        let with = |line: &str| BASE.replacen("[runners.host1]", &format!("[budgets.assistant]\n{line}\n[runners.host1]"), 1);
        assert_eq!(MAX_VCPUS, 16);
        assert_eq!(DEFAULT_MAX_VCPUS, 2);
        assert_eq!(Config::parse(&with("")).unwrap().budgets["assistant"].vcpus(), 2);
        for ok in ["max_vcpus = 1", "max_vcpus = 2", "max_vcpus = 16"] {
            assert!(Config::parse(&with(ok)).is_ok(), "{ok}");
        }
        assert_eq!(Config::parse(&with("max_vcpus = 16")).unwrap().budgets["assistant"].vcpus(), 16);
        for bad in ["max_vcpus = 17", "max_vcpus = 0"] {
            let e = Config::parse(&with(bad)).unwrap_err().to_string();
            assert!(e.contains("max_vcpus must be 1..=16"), "{bad}: {e}");
        }
    }

    #[test]
    fn protected_max_defaults_to_four_and_adds_to_the_derived_workspaces_max() {
        let with = |extra: &str| BASE.replacen("[clients.assistant]\n", &format!("[clients.assistant]\n{extra}\n"), 1);
        let base = Config::parse(&with("")).unwrap();
        assert_eq!(base.clients["assistant"].protected_max, 4);
        // A client that may not keep sandboxes has nothing to protect: the bound is as it was.
        assert_eq!(base.workspaces_max("assistant"), 8);
        let kept = Config::parse(&with("persistent_allowed = true\nmax_persistent = 2")).unwrap();
        assert_eq!(kept.workspaces_max("assistant"), 2 + 4 + 8, "kept + protected + running");
        let set = Config::parse(&with("persistent_allowed = true\nmax_persistent = 2\nprotected_max = 1")).unwrap();
        assert_eq!((set.clients["assistant"].protected_max, set.workspaces_max("assistant")), (1, 11));
        let none = Config::parse(&with("persistent_allowed = true\nprotected_max = 0")).unwrap();
        assert_eq!(none.clients["assistant"].protected_max, 0, "0 is allowed: the client cannot protect");
        // An explicit workspaces_max stays what it says.
        let fixed = Config::parse(&with("persistent_allowed = true\nworkspaces_max = 3")).unwrap();
        assert_eq!(fixed.workspaces_max("assistant"), 3);
        let bad = Config::parse(&with("protected_max = -1")).unwrap_err().to_string();
        assert!(bad.contains("protected_max"), "{bad}");
        assert!(Config::parse(&with("protected_max = \"4\"")).is_err());
    }

    /// HS-88: `environments_max` is 0 when absent, adds to the derived `workspaces_max` for a
    /// client that may keep sandboxes, and above 0 needs `persistent_allowed`.
    #[test]
    fn environments_max_needs_persistence() {
        let with = |extra: &str| BASE.replacen("[clients.assistant]\n", &format!("[clients.assistant]\n{extra}\n"), 1);
        let base = Config::parse(&with("persistent_allowed = true\nmax_persistent = 2")).unwrap();
        assert_eq!(base.clients["assistant"].environments_max, None);
        assert_eq!(base.clients["assistant"].environments_max(), Some(0), "absent: none");
        assert_eq!(base.workspaces_max("assistant"), 2 + 4 + 8, "nothing added for none");
        let two = Config::parse(&with("persistent_allowed = true\nmax_persistent = 2\nenvironments_max = 2")).unwrap();
        assert_eq!(two.clients["assistant"].environments_max(), Some(2));
        assert_eq!(two.workspaces_max("assistant"), 2 + 4 + 2 + 8, "kept + protected + environments + running");
        let fixed = Config::parse(&with("persistent_allowed = true\nenvironments_max = 2\nworkspaces_max = 3")).unwrap();
        assert_eq!(fixed.workspaces_max("assistant"), 3, "an explicit workspaces_max stays what it says");
        let zero = Config::parse(&with("environments_max = 0")).unwrap();
        assert_eq!(zero.clients["assistant"].environments_max(), Some(0), "0 without persistence is allowed");
        let bad = Config::parse(&with("environments_max = 1")).unwrap_err().to_string();
        assert!(bad.contains("client assistant: environments_max above 0 needs persistent_allowed"), "{bad}");
        assert!(Config::parse(&with("persistent_allowed = true\nenvironments_max = -1")).is_err(), "never below 0");
    }

    #[test]
    fn a_console_is_kept_a_day_after_its_sandbox_ends_unless_logs_says() {
        assert_eq!(Config::parse(BASE).unwrap().logs.retention_secs, 86_400);
        let set = Config::parse(&format!("{BASE}\n[logs]\nretention_secs = 3600\n")).unwrap();
        assert_eq!(set.logs.retention_secs, 3600);
        // 0 serves none after the delete: the operator's to choose.
        let none = Config::parse(&format!("{BASE}\n[logs]\nretention_secs = 0\n")).unwrap();
        assert_eq!(none.logs.retention_secs, 0);
        for bad in ["retention_days = 1", "retention_secs = -1", "retention_secs = \"1d\""] {
            assert!(Config::parse(&format!("{BASE}\n[logs]\n{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_client_with_no_budget_shares_no_cap_with_any_other_client() {
        // Two clients on one budget share its running cap, as before ...
        let shared = Config::parse(&two_clients("")).unwrap();
        assert_eq!(shared.budget_clients("a"), ["a", "b"]);
        assert_eq!(shared.budget("a").max_running, Some(2));
        assert_eq!(shared.workspaces_max("a"), 2, "max_persistent (0) + the budget's running cap");
        // ... and without one each is alone, with the caps of an empty budget.
        let alone = two_clients("").replace("budget = \"g\"\n", "");
        let alone = Config::parse(&alone).unwrap();
        for a in ["a", "b"] {
            assert_eq!(alone.budget_clients(a), [a]);
            assert_eq!(alone.workspaces_max(a), 8);
        }
        assert_eq!(alone.budget("a").max_running, None);
        assert_eq!(alone.budget("a").vcpus(), DEFAULT_MAX_VCPUS);
        // One of the two left on the budget: the other is not in it any more.
        let one = two_clients("").replacen("budget = \"g\"\n", "", 1);
        let one = Config::parse(&one).unwrap();
        assert_eq!(one.budget_clients("a"), ["a"]);
        assert_eq!(one.budget_clients("b"), ["b"]);
        // A budget named and not configured is still refused, by its new word.
        let e = Config::parse(&with("budget = \"nope\"")).unwrap_err();
        assert!(e.contains("client assistant: no budget \"nope\""), "{e}");
    }

    #[test]
    fn listen_kind_is_optional() {
        let short = BASE.replace("kind = \"unix\", ", "");
        assert_ne!(short, BASE);
        let (a, b) = (Config::parse(BASE).unwrap(), Config::parse(&short).unwrap());
        assert!(alike(&a, &b));
        // `kind` is no rename: nothing is said of either way of writing it.
        assert!(b.old_names.is_empty());
        for bad in [
            "kind = \"tcp\"",
            "kind = \"fd\"",
            "kind = 5",
        ] {
            let e = Config::parse(&BASE.replace("kind = \"unix\"", bad)).unwrap_err();
            assert!(e.contains("unix is the only kind"), "{bad}: {e}");
        }
    }

    #[test]
    fn the_grants_line() {
        let none = Config::parse(BASE).unwrap().clients["assistant"].grants_line("assistant");
        assert_eq!(none, None);
        let cfg = Config::parse(&with(
            "grants.\"github.pr\" = {}\ngrants.\"git.push\" = {}\ngrants.\"git.fetch\" = {}\ngrant_sets = { read = [\"git.fetch\"], empty = [] }",
        ))
        .unwrap();
        let a = &cfg.clients["assistant"];
        // Sorted, as the config's table is.
        assert_eq!(
            a.grants_line("assistant").as_deref(),
            Some("client assistant: grants git.fetch, git.push, github.pr; none is given unless a create names it (no default_grant_set)")
        );
        let with_set = Config::parse(&with(
            "grants.\"github.pr\" = {}\ngrants.\"git.fetch\" = {}\ngrant_sets = { read = [\"git.fetch\", \"git.fetch\"] }\ndefault_grant_set = \"read\"",
        ))
        .unwrap();
        assert_eq!(
            with_set.clients["assistant"].grants_line("bot").as_deref(),
            Some("client bot: grants git.fetch, github.pr; none is given unless a create names it or the default_grant_set \"read\" gives it (git.fetch)")
        );
        let empty_set = Config::parse(&with(
            "grants.\"git.fetch\" = {}\ngrant_sets = { empty = [] }\ndefault_grant_set = \"empty\"",
        ))
        .unwrap();
        assert_eq!(
            empty_set.clients["assistant"].grants_line("a").as_deref(),
            Some("client a: grants git.fetch; none is given unless a create names it or the default_grant_set \"empty\" gives it (nothing)")
        );
    }

    #[test]
    fn client_idle_and_timeout_default_defaults_and_valid_overrides() {
        let cfg = Config::parse(BASE).unwrap();
        assert_eq!(cfg.clients["assistant"].idle_secs, None);
        assert_eq!(cfg.clients["assistant"].timeout_default_ms, None);

        let zero_idle = Config::parse(&format!("{BASE}\nidle_secs = 0\n")).unwrap();
        assert_eq!(zero_idle.clients["assistant"].idle_secs, Some(0));

        let custom = Config::parse(&format!(
            "{BASE}\nidle_secs = 3600\ntimeout_default_ms = 450000\n"
        ))
        .unwrap();
        assert_eq!(custom.clients["assistant"].idle_secs, Some(3600));
        assert_eq!(custom.clients["assistant"].timeout_default_ms, Some(450_000));

        let at_max = Config::parse(&format!("{BASE}\ntimeout_default_ms = 1800000\n")).unwrap();
        assert_eq!(at_max.clients["assistant"].timeout_default_ms, Some(1_800_000), "the default timeout_max_ms");
    }

    #[test]
    fn client_idle_and_timeout_default_reject_invalid() {
        let neg_idle = Config::parse(&format!("{BASE}\nidle_secs = -1\n")).unwrap_err();
        assert!(neg_idle.contains("idle_secs"), "{neg_idle}");

        for bad_sweep in ["idle_secs = 0", "idle_secs = -5"] {
            let err = Config::parse(&format!("{BASE}\n[sweep]\n{bad_sweep}\n")).unwrap_err();
            assert!(err.contains("sweep.idle_secs"), "{bad_sweep}: {err}");
        }

        let zero_timeout =
            Config::parse(&format!("{BASE}\ntimeout_default_ms = 0\n")).unwrap_err();
        assert!(zero_timeout.contains("timeout_default_ms"), "{zero_timeout}");

        let over_max =
            Config::parse(&format!("{BASE}\ntimeout_default_ms = 1800001\n")).unwrap_err();
        assert!(over_max.contains("timeout_default_ms"), "{over_max}");
        assert!(over_max.contains("(1800000)"), "the default is the ceiling: {over_max}");
    }

    #[test]
    fn client_bundle_and_entrypoint() {
        let def = Config::parse(BASE).unwrap();
        assert_eq!(def.clients["assistant"].daemon_entrypoint, None);
        assert_eq!(def.clients["assistant"].bundle, None);

        let ok = Config::parse(&format!(
            "{BASE}\ndaemon_entrypoint = \"/opt/bundle/bot-daemon\"\nbundle = \"bot-runtime\"\n"
        ))
        .unwrap();
        assert_eq!(ok.clients["assistant"].daemon_entrypoint.as_deref(), Some("/opt/bundle/bot-daemon"));
        assert_eq!(ok.clients["assistant"].bundle.as_deref(), Some("bot-runtime"));

        // The in-guest user split was withdrawn (proposal 0004, H-14): its key is refused.
        let withdrawn = Config::parse(&format!("{BASE}\ndaemon_isolation = true\n")).unwrap_err();
        assert!(withdrawn.contains("daemon_isolation"), "{withdrawn}");

        for bad in [
            "daemon_entrypoint = \"relative/path\"",
            "daemon_entrypoint = \"/opt/bundle/bot daemon\"",
            "daemon_entrypoint = \"/opt/../bot\"",
            // The runner writes it into the guest's command line between double quotes.
            "daemon_entrypoint = '/opt/bundle/bot\"daemon'",
            &format!("daemon_entrypoint = \"/{}\"", "a".repeat(256)),
            "bundle = \"bad/name\"",
            "bundle = \"Bad_Name\"",
            "bundle = \"-bad\"",
            &format!("bundle = \"{}\"", "a".repeat(41)),
            "bundle = \"\"",
        ] {
            let err = Config::parse(&format!("{BASE}\n{bad}\n")).unwrap_err();
            assert!(err.contains("daemon_entrypoint") || err.contains("bundle"), "{bad}: {err}");
        }
    }

    #[test]
    fn client_grants_config_and_helpers() {
        let def = Config::parse(BASE).unwrap();
        let a = &def.clients["assistant"];
        assert!(!a.has_caps());
        let empty_set_only = Config::parse(&format!("{BASE}\ngrant_sets = {{ empty = [] }}\n")).unwrap();
        assert!(!empty_set_only.clients["assistant"].has_caps());
        assert!(a.default_grants().is_empty());
        assert!(!a.has_egress_grant(&["gh.read".into()]));
        assert_eq!(a.resolve_grants_json(&["gh.read".into()]), serde_json::json!({}));

        let with_grants = Config::parse(&format!(
            "{BASE}\n\
            grant_sets = {{ read = [\"gh.read\", \"local.kv\", \"gh.read\"] }}\n\
            default_grant_set = \"read\"\n\
            [clients.assistant.grants.\"gh.read\"]\n\
            scope = {{ repos = [\"org/repo\"] }}\n\
            limits = {{ per_day = 60 }}\n\
            [clients.assistant.grants.\"local.kv\"]\n\
            egress = false\n"
        ))
        .unwrap();
        let a = &with_grants.clients["assistant"];
        assert!(a.has_caps());
        assert!(a.grants["gh.read"].egress, "egress defaults to true");
        assert!(!a.grants["local.kv"].egress);
        assert_eq!(a.default_grants(), vec!["gh.read", "local.kv"]);
        assert!(a.has_egress_grant(&["gh.read".into()]));
        assert!(!a.has_egress_grant(&["local.kv".into()]));
        assert!(!a.has_egress_grant(&["removed.cap".into()]));
        assert_eq!(
            a.resolve_grants_json(&["gh.read".into(), "local.kv".into(), "missing".into()]),
            serde_json::json!({
                "gh.read": {"scope": {"repos": ["org/repo"]}, "limits": {"per_day": 60}},
                "local.kv": {"scope": {}, "limits": {}},
            })
        );

        for bad in [
            "grants = { \"BadCap\" = {} }",
            "grants = { \"-bad\" = {} }",
            &format!("grants = {{ \"{}\" = {{}} }}", "a".repeat(65)),
            "grants = { \"ok.cap\" = { scope = \"not-an-obj\" } }",
            "grants = { \"ok.cap\" = { limits = [1, 2] } }",
            "grant_sets = { \"bad/set\" = [] }",
            "grant_sets = { \"s\" = [\"missing\"] }",
            "default_grant_set = \"missing\"",
        ] {
            let err = Config::parse(&format!("{BASE}\n{bad}\n")).unwrap_err();
            assert!(
                err.contains("grant") || err.contains("grant_set") || err.contains("default_grant_set"),
                "{bad}: {err}"
            );
        }
    }

    /// A grant may be named `own.…` (proposal 0016, `R-102`): the prefix is a name like any
    /// other, for a client's grant and a grant set's entry, at load and by `--check-config`.
    #[test]
    fn a_grant_named_own_dot_is_a_grant_like_any_other() {
        Config::parse(&format!(
            "{BASE}\ngrants = {{ \"own.x\" = {{}}, \"ok.cap\" = {{}} }}\ngrant_sets = {{ s = [\"own.x\", \"ok.cap\"] }}\n"
        ))
        .unwrap();
        // A set's entry is judged as ever: one the client does not have is unknown, whatever its spelling.
        let err = Config::parse(&format!("{BASE}\ngrants = {{ \"ok.cap\" = {{}} }}\ngrant_sets = {{ s = [\"own.y\"] }}\n")).unwrap_err();
        assert_eq!(err, "client assistant: grant_set \"s\" references unknown grant \"own.y\"");
    }

    /// A pull-request setup under `assistant`, as an operator writes it:
    /// three grants over one repository, the default set all three. `named`:
    /// the scope is written once, under `[clients.assistant.scopes.<name>]`,
    /// and each grant names it; else on every grant. The two mean the same.
    fn pr_setup(named: bool) -> String {
        let keys = "default_grant_set = \"pr\"\ngrant_sets = { pr = [\"git.fetch\", \"git.push\", \"github.pr\"], read = [\"git.fetch\"] }\n";
        let base = BASE.replacen("uid = 1 }\n", &format!("uid = 1 }}\n{keys}"), 1);
        assert_ne!(base, BASE, "the keys went under the client");
        let repo = "repos = [\"example-org/example-repo\"]";
        // The same table, as the keys of a `[scopes.bot]` table and as an inline one.
        let (bot_keys, bot_inline) = (format!("{repo}\nbranch_prefix = \"bot/\""), format!("{repo}, branch_prefix = \"bot/\""));
        let (scopes, fetch, push, pr) = match named {
            true => (
                format!("[clients.assistant.scopes.repo]\n{repo}\n[clients.assistant.scopes.bot]\n{bot_keys}\n"),
                "scope = \"repo\"".to_string(),
                "scope = \"bot\"".to_string(),
                "scope = \"bot\"".to_string(),
            ),
            false => (
                String::new(),
                format!("scope = {{ {repo} }}"),
                format!("scope = {{ {bot_inline} }}"),
                format!("scope = {{ {bot_inline} }}"),
            ),
        };
        format!(
            "{base}\n{scopes}\
             [clients.assistant.grants.\"git.fetch\"]\n{fetch}\n\
             [clients.assistant.grants.\"git.push\"]\n{push}\nlimits = {{ per_day = 5 }}\n\
             [clients.assistant.grants.\"github.pr\"]\n{pr}\negress = false\n"
        )
    }

    fn names(picked: &[&str]) -> Vec<String> {
        picked.iter().map(|s| s.to_string()).collect()
    }

    /// What the three grants of `pr_setup` resolve to, named or inline.
    fn pr_json(picked: &[&str]) -> serde_json::Value {
        let all = serde_json::json!({
            "git.fetch": {"scope": {"repos": ["example-org/example-repo"]}, "limits": {}},
            "git.push": {"scope": {"repos": ["example-org/example-repo"], "branch_prefix": "bot/"}, "limits": {"per_day": 5}},
            "github.pr": {"scope": {"repos": ["example-org/example-repo"], "branch_prefix": "bot/"}, "limits": {}},
        });
        let mut map = serde_json::Map::new();
        for name in picked {
            // A name that is no grant is left out, as `resolve_grants_json` does.
            if let Some(g) = all.get(*name) {
                map.insert(name.to_string(), g.clone());
            }
        }
        serde_json::Value::Object(map)
    }

    #[test]
    fn a_named_scope_is_the_inline_table() {
        let (inline, named) = (Config::parse(&pr_setup(false)).unwrap(), Config::parse(&pr_setup(true)).unwrap());
        let (a, b) = (&inline.clients["assistant"], &named.clients["assistant"]);
        let all = ["git.fetch", "git.push", "github.pr"];
        // The resolved grants JSON, both ways: the same, and as written.
        assert_eq!(b.resolve_grants_json(&names(&all)), a.resolve_grants_json(&names(&all)));
        assert_eq!(b.resolve_grants_json(&names(&all)), pr_json(&all));
        let picks: &[&[&str]] = &[&["git.push"], &["github.pr", "git.fetch"], &["missing", "git.fetch"], &[]];
        for picked in picks {
            assert_eq!(b.resolve_grants_json(&names(picked)), a.resolve_grants_json(&names(picked)), "{picked:?}");
            assert_eq!(b.resolve_grants_json(&names(picked)), pr_json(picked), "{picked:?}");
        }
        // Grant by grant: the scope is the table, and nothing else differs.
        for cap in &all {
            let (x, y) = (&a.grants[*cap], &b.grants[*cap]);
            assert_eq!((&y.scope, &y.limits, y.egress), (&x.scope, &x.limits, x.egress), "{cap}");
            assert_eq!(x.scope_name, None, "{cap}: a table on the grant has no name");
        }
        assert_eq!(b.grants["git.fetch"].scope_name.as_deref(), Some("repo"));
        assert_eq!(b.grants["git.push"].scope_name.as_deref(), Some("bot"));
        assert_eq!(b.grants["github.pr"].scope_name.as_deref(), Some("bot"));
        assert!(a.scopes.is_empty(), "no named scopes in the inline config");
        assert_eq!(b.scopes.keys().collect::<Vec<_>>(), ["bot", "repo"]);
        assert_eq!(b.scopes["bot"], b.grants["git.push"].scope, "the table as the grant has it");
        // The two configs differ in nothing else.
        let (a, mut b) = (a.clone(), b.clone());
        b.scopes.clear();
        for g in b.grants.values_mut() {
            g.scope_name = None;
        }
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
    }

    #[test]
    fn a_scope_name_is_looked_up_in_its_own_client_and_said_when_unknown() {
        let named = pr_setup(true);
        let unknown = named.replacen("scope = \"repo\"", "scope = \"nope\"", 1);
        assert_ne!(unknown, named);
        assert_eq!(
            Config::parse_all(&unknown).unwrap_err(),
            ["client assistant: grant \"git.fetch\" names scope \"nope\", which is not one of this client's scopes (it has: bot, repo)".to_string()]
        );
        // A client with none says so.
        let none = format!("{BASE}\n[clients.assistant.grants.\"git.fetch\"]\nscope = \"repo\"\n");
        assert_eq!(
            Config::parse_all(&none).unwrap_err(),
            ["client assistant: grant \"git.fetch\" names scope \"repo\", which is not one of this client's scopes (it has none)".to_string()]
        );
        // Another client's scope is not this one's: one line each, each its own.
        let two = two_clients(
            "[clients.a.scopes.repo]\nrepos = [\"o/r\"]\n\
             [clients.a.grants.\"git.fetch\"]\nscope = \"repo\"\n\
             [clients.b.grants.\"git.fetch\"]\nscope = \"repo\"\n\
             [clients.b.grants.\"git.push\"]\nscope = \"main\"\n",
        );
        assert_eq!(
            Config::parse_all(&two).unwrap_err(),
            [
                "client b: grant \"git.fetch\" names scope \"repo\", which is not one of this client's scopes (it has none)".to_string(),
                "client b: grant \"git.push\" names scope \"main\", which is not one of this client's scopes (it has none)".to_string(),
            ]
        );
        // Given the scope, client b's grant takes its own client's table; the
        // other, written inline, is as before.
        let fixed = two
            .replacen(
                "[clients.b.grants.\"git.fetch\"]",
                "[clients.b.scopes.repo]\nrepos = [\"o/b\"]\n[clients.b.grants.\"git.fetch\"]",
                1,
            )
            .replace("scope = \"main\"", "scope = {}");
        let cfg = Config::parse(&fixed).unwrap();
        let (a, b) = (&cfg.clients["a"], &cfg.clients["b"]);
        assert_eq!(b.grants["git.fetch"].scope, serde_json::json!({"repos": ["o/b"]}));
        assert_eq!(a.grants["git.fetch"].scope, serde_json::json!({"repos": ["o/r"]}), "each its own table");
        assert_eq!(b.grants["git.push"].scope, serde_json::json!({}));
        assert_eq!(b.grants["git.push"].scope_name, None);
        // An inline scope that is a string is a name now: refused by name.
        let s = Config::parse(&format!("{BASE}\ngrants = {{ \"ok.cap\" = {{ scope = \"not-an-obj\" }} }}\n")).unwrap_err();
        assert!(s.contains("grant \"ok.cap\" names scope \"not-an-obj\", which is not one of this client's scopes (it has none)"), "{s}");
    }

    #[test]
    fn a_scope_name_follows_the_grant_name_rule() {
        // Each key quoted: unquoted, `a.b_c-d` is the scope `a` holding a table `b_c-d`.
        let with = |name: &str| format!("{BASE}\n[clients.assistant.scopes.\"{name}\"]\nrepos = [\"o/r\"]\n");
        for ok in ["a", "a.b_c-d", "7", "scope", &"a".repeat(64)] {
            let cfg = Config::parse(&with(ok)).unwrap();
            let scopes: Vec<&str> = cfg.clients["assistant"].scopes.keys().map(String::as_str).collect();
            assert_eq!(scopes, [ok], "the scope is named as written, whole");
        }
        for bad in ["", "Bad", "-x", ".a", "a b", "Bot", &"a".repeat(65)] {
            let problems = Config::parse_all(&with(bad)).unwrap_err();
            assert_eq!(problems.len(), 1, "{bad:?}: {problems:?}");
            assert!(problems[0].starts_with("client assistant: scope "), "{bad:?}: {}", problems[0]);
            assert!(problems[0].ends_with(" must match ^[a-z0-9][a-z0-9._-]{0,63}$"), "{bad:?}: {}", problems[0]);
        }
        assert_eq!(
            Config::parse_all(&with("Bad")).unwrap_err(),
            ["client assistant: scope \"Bad\" must match ^[a-z0-9][a-z0-9._-]{0,63}$".to_string()]
        );
        assert_eq!(
            Config::parse_all(&with("")).unwrap_err(),
            ["client assistant: scope \"\" must match ^[a-z0-9][a-z0-9._-]{0,63}$".to_string()]
        );
        // A bad name a grant names is refused once, at the scope.
        let used = format!("{}[clients.assistant.grants.\"git.fetch\"]\nscope = \"Bad\"\n", with("Bad"));
        assert_eq!(Config::parse_all(&used).unwrap_err().len(), 1, "{used}");
    }

    #[test]
    fn a_scope_that_is_no_table_is_said_once_with_the_scope() {
        let text = format!(
            "{BASE}\nscopes.repo = \"o/r\"\nscopes.docs = [\"a\"]\n\
             [clients.assistant.grants.\"git.fetch\"]\nscope = \"repo\"\n\
             [clients.assistant.grants.\"git.push\"]\nscope = {{ repos = [\"o/r\"] }}\n\
             [clients.assistant.grants.\"github.pr\"]\nscope = 5\n"
        );
        assert_eq!(
            Config::parse_all(&text).unwrap_err(),
            [
                "client assistant: scope \"docs\" must be a table/object".to_string(),
                "client assistant: scope \"repo\" must be a table/object".to_string(),
                "client assistant: grant \"github.pr\" scope must be a table/object".to_string(),
            ],
            "the scopes sorted, as the config's table is; the grant naming the bad scope is not said again; an inline one is, as before"
        );
        // An empty table is a table: a grant's default scope.
        let empty = Config::parse(&format!(
            "{BASE}\n[clients.assistant.scopes.empty]\n[clients.assistant.grants.\"git.fetch\"]\nscope = \"empty\"\n"
        ))
        .unwrap();
        assert_eq!(empty.clients["assistant"].grants["git.fetch"].scope, serde_json::json!({}));
    }

    #[test]
    fn the_grants_line_says_which_grants_take_a_named_scope() {
        let named = Config::parse(&pr_setup(true)).unwrap();
        assert_eq!(
            named.clients["assistant"].grants_line("assistant").as_deref(),
            Some("client assistant: grants git.fetch (scope repo), git.push (scope bot), github.pr (scope bot); none is given unless a create names it or the default_grant_set \"pr\" gives it (git.fetch, git.push, github.pr)")
        );
        // Inline alone: no scope is named, as before.
        let inline = Config::parse(&pr_setup(false)).unwrap();
        assert_eq!(
            inline.clients["assistant"].grants_line("assistant").as_deref(),
            Some("client assistant: grants git.fetch, git.push, github.pr; none is given unless a create names it or the default_grant_set \"pr\" gives it (git.fetch, git.push, github.pr)")
        );
        // Both ways in one client.
        let mixed = Config::parse(&format!(
            "{BASE}\n[clients.assistant.scopes.repo]\nrepos = [\"o/r\"]\n\
             [clients.assistant.grants.\"git.fetch\"]\nscope = \"repo\"\n\
             [clients.assistant.grants.\"git.push\"]\nscope = {{ repos = [\"o/r\"] }}\n\
             [clients.assistant.grants.\"github.pr\"]\nscope = \"repo\"\n"
        ))
        .unwrap();
        assert_eq!(
            mixed.clients["assistant"].grants_line("bot").as_deref(),
            Some("client bot: grants git.fetch (scope repo), git.push, github.pr (scope repo); none is given unless a create names it (no default_grant_set)")
        );
        // Scopes alone are no grants: no line, and no caps.
        let alone = Config::parse(&format!("{BASE}\n[clients.assistant.scopes.repo]\nrepos = [\"o/r\"]\n")).unwrap();
        assert_eq!(alone.clients["assistant"].grants_line("assistant"), None);
        assert!(!alone.clients["assistant"].has_caps());
        assert_eq!(alone.clients["assistant"].resolve_grants_json(&names(&["git.fetch"])), serde_json::json!({}));
    }

    #[test]
    fn an_unused_scope_is_a_warning_line_not_a_problem() {
        let used = pr_setup(true);
        assert_eq!(Config::parse(&used).unwrap().unused_scope_lines("/c.toml"), Vec::<String>::new());
        let text = format!(
            "{used}\
             [clients.assistant.scopes.web]\nrepos = [\"o/web\"]\n\
             [clients.assistant.scopes.docs]\nhosts = [\"docs.example.org\"]\n"
        );
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(
            cfg.unused_scope_lines("/c.toml"),
            [
                "/c.toml: client assistant: scope docs is not used by any grant".to_string(),
                "/c.toml: client assistant: scope web is not used by any grant".to_string(),
            ],
            "sorted, as the config's table is"
        );
        // Nothing of them is a problem: the grants are as without them.
        let a = &cfg.clients["assistant"];
        assert_eq!(a.resolve_grants_json(&names(&["git.fetch", "git.push", "github.pr"])), pr_json(&["git.fetch", "git.push", "github.pr"]));
        // Two clients: each line its own.
        let two = two_clients(
            "[clients.a.scopes.repo]\nrepos = [\"o/r\"]\n[clients.a.scopes.docs]\nhosts = [\"d\"]\n\
             [clients.b.scopes.main]\nrepos = [\"o/m\"]\n",
        );
        let cfg = Config::parse(&two).unwrap();
        assert_eq!(
            cfg.unused_scope_lines("/c.toml"),
            [
                "/c.toml: client a: scope docs is not used by any grant".to_string(),
                "/c.toml: client a: scope repo is not used by any grant".to_string(),
                "/c.toml: client b: scope main is not used by any grant".to_string(),
            ]
        );
        assert_eq!(Config::parse(BASE).unwrap().unused_scope_lines("/c.toml"), Vec::<String>::new());
    }

    #[test]
    fn grant_sets_and_the_default_set_work_over_named_scopes() {
        for named in [true, false] {
            let cfg = Config::parse(&pr_setup(named)).unwrap();
            let a = &cfg.clients["assistant"];
            assert!(a.has_caps(), "named: {named}");
            let default = a.default_grants();
            assert_eq!(default, ["git.fetch", "git.push", "github.pr"], "named: {named}");
            assert_eq!(
                a.resolve_grants_json(&default),
                pr_json(&["git.fetch", "git.push", "github.pr"]),
                "named: {named}"
            );
            // `egress` stays the grant's own, whichever scope it takes.
            assert!(a.has_egress_grant(&default), "named: {named}");
            assert!(!a.has_egress_grant(&names(&["github.pr"])), "named: {named}");
            assert!(a.has_egress_grant(&names(&["git.fetch"])), "named: {named}");
            assert_eq!(a.grant_sets["read"], ["git.fetch"]);
            assert_eq!(a.default_grant_set.as_deref(), Some("pr"));
        }
    }

    #[test]
    fn a_config_with_inline_scopes_alone_is_as_it_was() {
        let cfg = Config::parse(&pr_setup(false)).unwrap();
        let a = &cfg.clients["assistant"];
        assert!(a.scopes.is_empty());
        assert!(a.grants.values().all(|g| g.scope_name.is_none() && g.scope.is_object()));
        assert!(cfg.old_names.is_empty(), "no rename in it");
        assert_eq!(cfg.unused_scope_lines("/c.toml"), Vec::<String>::new());
        assert!(!a.grants_line("assistant").unwrap().contains("(scope "));
        // What each grant sends is the table on it, key for key.
        assert_eq!(
            a.resolve_grants_json(&names(&["git.push"])),
            serde_json::json!({"git.push": {"scope": {"repos": ["example-org/example-repo"], "branch_prefix": "bot/"}, "limits": {"per_day": 5}}})
        );
        let bare = Config::parse(BASE).unwrap();
        assert!(bare.clients["assistant"].scopes.is_empty());
    }

    #[test]
    fn secret_env_allow_is_validated_and_off_by_default() {
        assert!(Config::parse(BASE).unwrap().clients["assistant"].secret_env_allow.is_empty());
        let ok = Config::parse(&format!("{BASE}\nsecret_env_allow = [\"ANTHROPIC_API_KEY\", \"_a1\"]\n")).unwrap();
        assert_eq!(ok.clients["assistant"].secret_env_allow, ["ANTHROPIC_API_KEY", "_a1"]);
        let empty = Config::parse(&format!("{BASE}\nsecret_env_allow = []\n")).unwrap();
        assert!(empty.clients["assistant"].secret_env_allow.is_empty());
        let long = "A".repeat(65);
        let many: Vec<String> = (0..17).map(|i| format!("\"N{i}\"")).collect();
        for bad in [
            "[\"1ABC\"]".to_string(),
            "[\"A-B\"]".to_string(),
            "[\"\"]".to_string(),
            "[\"A B\"]".to_string(),
            format!("[\"{long}\"]"),
            "[\"DUP\", \"DUP\"]".to_string(),
            format!("[{}]", many.join(", ")),
        ] {
            let err = Config::parse(&format!("{BASE}\nsecret_env_allow = {bad}\n")).unwrap_err();
            assert!(err.contains("secret_env_allow"), "{bad}: {err}");
        }
        let sixteen: Vec<String> = (0..16).map(|i| format!("\"N{i}\"")).collect();
        assert!(Config::parse(&format!("{BASE}\nsecret_env_allow = [{}]\n", sixteen.join(", "))).is_ok());
    }

    #[test]
    fn share_base_image_is_a_bool_off_by_default() {
        assert!(!Config::parse(BASE).unwrap().clients["assistant"].share_base_image);
        let on = Config::parse(&format!("{BASE}\nshare_base_image = true\n")).unwrap();
        assert!(on.clients["assistant"].share_base_image);
        let off = Config::parse(&format!("{BASE}\nshare_base_image = false\n")).unwrap();
        assert!(!off.clients["assistant"].share_base_image);
        let err = Config::parse(&format!("{BASE}\nshare_base_image = \"yes\"\n")).unwrap_err();
        assert!(err.contains("share_base_image"), "{err}");
    }

    #[test]
    fn guest_cache_keep_mib_is_off_by_default_and_at_least_64() {
        assert_eq!(Config::parse(BASE).unwrap().clients["assistant"].guest_cache_keep_mib, None);
        let on = Config::parse(&format!("{BASE}\nguest_cache_keep_mib = 1536\n")).unwrap();
        assert_eq!(on.clients["assistant"].guest_cache_keep_mib, Some(1536));
        assert_eq!(Config::parse(&format!("{BASE}\nguest_cache_keep_mib = 64\n")).unwrap().clients["assistant"].guest_cache_keep_mib, Some(64));
        for bad in ["63", "0", "-1", "\"1024\"", "1.5", "true", "4294967296"] {
            let err = Config::parse(&format!("{BASE}\nguest_cache_keep_mib = {bad}\n")).unwrap_err();
            assert!(err.contains("guest_cache_keep_mib"), "{bad}: {err}");
        }
        let err = Config::parse(&format!("{BASE}\nguest_cache_keep_mib = 63\n")).unwrap_err();
        assert!(err.contains("at least 64"), "{err}");
    }

    #[test]
    fn killed_first_is_off_by_default_and_a_boolean() {
        assert!(!Config::parse(BASE).unwrap().clients["assistant"].killed_first);
        assert!(Config::parse(&format!("{BASE}\nkilled_first = true\n")).unwrap().clients["assistant"].killed_first);
        assert!(!Config::parse(&format!("{BASE}\nkilled_first = false\n")).unwrap().clients["assistant"].killed_first);
        for bad in ["1", "\"true\"", "\"yes\""] {
            let err = Config::parse(&format!("{BASE}\nkilled_first = {bad}\n")).unwrap_err();
            assert!(err.contains("killed_first"), "{bad}: {err}");
        }
    }

    #[test]
    fn uploads_secret_check_is_a_bool_off_by_default() {
        assert!(!Config::parse(BASE).unwrap().clients["assistant"].uploads_secret_check);
        let on = Config::parse(&format!("{BASE}\nuploads_secret_check = true\n")).unwrap();
        assert!(on.clients["assistant"].uploads_secret_check);
        let off = Config::parse(&format!("{BASE}\nuploads_secret_check = false\n")).unwrap();
        assert!(!off.clients["assistant"].uploads_secret_check);
        let err = Config::parse(&format!("{BASE}\nuploads_secret_check = \"no\"\n")).unwrap_err();
        assert!(err.contains("uploads_secret_check"), "{err}");
    }

    #[test]
    fn profile_open_secs_is_validated_and_defaults_to_the_sweeps() {
        let with = |p: &str| {
            let body = p
                .trim()
                .trim_start_matches('{')
                .trim_end_matches('}')
                .replace(", open_secs", "\nopen_secs");
            let text = BASE
                .replacen("[runners.host1]", &format!("[profiles.p]\n{body}\n[runners.host1]"), 1)
                .replace("[clients.assistant]", "[clients.assistant]\nprofiles = [\"p\"]");
            text
        };
        let cfg = Config::parse(&with("{ allow = [\"a.example\"], open_secs = 14400 }")).unwrap();
        assert_eq!(cfg.open_limit("assistant", "p"), 14_400);
        assert_eq!(cfg.clients["assistant"].profile("p").unwrap().runner_names().0, ["a.example"]);
        let plain = Config::parse(&with("{ allow = [\"a.example\"] }")).unwrap();
        assert_eq!(plain.open_limit("assistant", "p"), 900, "absent: the sweep's value");
        assert_eq!(plain.open_limit("assistant", "deny-all"), 900);
        assert_eq!(plain.open_limit("gone", "p"), 900);
        for ok in ["86400", "301"] {
            assert!(Config::parse(&with(&format!("{{ allow = [\"a.example\"], open_secs = {ok} }}"))).is_ok(), "{ok}");
        }
        for bad in ["59", "0", "-1", "86401", "300", "120"] {
            assert!(
                Config::parse(&with(&format!("{{ allow = [\"a.example\"], open_secs = {bad} }}"))).is_err(),
                "{bad}"
            );
        }
        // Not for a mode profile.
        assert!(Config::parse(&with("{ mode = \"allow-all\", open_secs = 3600 }")).is_err());
        assert!(Config::parse(&with("{ mode = \"deny-all\", open_secs = 3600 }")).is_err());
        // The warning relation is read from the sweep's own setting.
        let short = format!("{}\nprofiles = [\"p\"]", BASE.replacen("[runners.host1]", "[profiles.p]\nallow = [\"a.example\"]\nopen_secs = 100\n[sweep]\nnetwork_warn_secs = 60\n[runners.host1]", 1));
        assert!(Config::parse(&short).is_ok());
    }

    #[test]
    fn shared_profiles_are_loaded_once_and_client_lists_are_checked() {
        const OLD: &str = "client assistant: profiles is a list of names; define each profile once under [profiles.<name>] at the top of the file";
        for old in [
            "[clients.assistant.profiles.p]\nallow = [\"a.example\"]",
            "[clients.assistant]\nprofiles.p = { allow = [\"a.example\"] }",
            "[clients.assistant]\nprofiles = { p = { allow = [\"a.example\"] } }",
            "[clients.assistant.profiles]",
        ] {
            let text = if old.starts_with("[clients.assistant]") {
                BASE.replacen("[clients.assistant]", old, 1)
            } else {
                format!("{BASE}\n{old}")
            };
            assert_eq!(Config::parse_all(&text).unwrap_err(), [OLD], "{old}");
        }

        let shared = BASE.replacen("[runners.host1]", "[profiles.p]\nallow = [\"a.example\"]\n[runners.host1]", 1).replacen("[clients.assistant]", "[clients.assistant]\nprofiles = [\"p\"]", 1);
        let cfg = Config::parse(&shared).unwrap();
        assert!(cfg.clients["assistant"].profile("p").is_some());
        let no_profiles = Config::parse(BASE).unwrap();
        assert!(no_profiles.clients["assistant"].profiles.is_empty());
        let two = BASE.replacen("[runners.host1]", "[profiles.p]\nallow = [\"a.example\"]\n[profiles.q]\nallow = [\"b.example\"]\n[runners.host1]", 1).replace("[clients.assistant]", "[clients.assistant]\nprofiles = [\"p\"]");
        let one_of_two = Config::parse(&two).unwrap();
        assert!(one_of_two.clients["assistant"].profile("p").is_some());
        assert!(one_of_two.clients["assistant"].profile("q").is_none());
        assert_eq!(one_of_two.clients["assistant"].profile("deny-all"), Some(Profile::DenyAll));
        assert_eq!(no_profiles.clients["assistant"].profile("deny-all"), Some(Profile::DenyAll));
        let empty = Config::parse(&BASE.replace("[clients.assistant]", "[clients.assistant]\nprofiles = []")).unwrap();
        assert!(empty.clients["assistant"].profiles.is_empty());
        assert_eq!(empty.clients["assistant"].profile("deny-all"), Some(Profile::DenyAll));
        let unused = Config::parse(&BASE.replacen("[runners.host1]", "[profiles.unused]\nallow = [\"a.example\"]\n[runners.host1]", 1)).unwrap();
        assert!(unused.check_config_warnings("/config.toml").is_empty());
        assert!(unused.old_names.is_empty());
        let listed = |list: &str| BASE.replacen("[runners.host1]", "[profiles.p]\nallow = [\"a.example\"]\n[runners.host1]", 1).replace("[clients.assistant]", &format!("[clients.assistant]\nprofiles = {list}"));
        assert_eq!(Config::parse_all(&listed("[\"missing\"]")).unwrap_err(), ["client assistant: no profile \"missing\""]);
        assert_eq!(Config::parse_all(&listed("[\"p\", \"p\"]")).unwrap_err(), ["client assistant: profile \"p\" listed twice"]);
        assert_eq!(Config::parse_all(&listed("[\"deny-all\"]")).unwrap_err(), ["client assistant: deny-all is built in"]);
        assert_eq!(Config::parse_all(&listed("[\"p\", \"p\", \"p\"]")).unwrap_err(), ["client assistant: profile \"p\" listed twice"]);
        assert_eq!(Config::parse_all(&listed("[\"nope\", \"nope\"]")).unwrap_err(), ["client assistant: no profile \"nope\"", "client assistant: profile \"nope\" listed twice"]);
        assert_eq!(Config::parse_all(&listed("[\"deny-all\", \"deny-all\"]")).unwrap_err(), ["client assistant: deny-all is built in", "client assistant: deny-all is built in"]);
        for value in ["[\"p\", 5]", "\"p\""] {
            let problems = Config::parse_all(&listed(value)).unwrap_err();
            assert!(problems[0].contains("invalid type") && (problems[0].contains("expected a string") || problems[0].contains("expected a sequence")), "{value}: {problems:?}");
            assert!(!problems[0].contains("expected a map"), "{value}: {problems:?}");
        }
        let top_level_not_table = BASE.replacen("[runners.host1]", "profiles = [\"p\"]\n[runners.host1]", 1);
        assert!(Config::parse_all(&top_level_not_table).is_err());
        let shared_two = two_clients("[profiles.p]\nallow = [\"a.example\"]").replace("[clients.a]", "[clients.a]\nprofiles = [\"p\"]").replace("[clients.b]", "[clients.b]\nprofiles = [\"p\"]");
        let both = Config::parse(&shared_two).unwrap();
        assert!(both.clients["a"].profile("p").is_some());
        assert_eq!(both.clients["a"].profile("p"), both.clients["b"].profile("p"));
        for body in ["allow = [\"a.example\"]\nopen_secs = 59", "allow = [\"a.example\"]\nopen_secs = 300"] {
            let problems = Config::parse_all(&BASE.replacen("[runners.host1]", &format!("[profiles.p]\n{body}\n[runners.host1]"), 1)).unwrap_err();
            assert!(problems.iter().all(|p| (p.contains("profile p") || p.contains("[profiles.p]")) && !p.contains("client")), "{body}: {problems:?}");
        }
        assert!(Config::parse(&BASE.replacen("[runners.host1]", "[profiles.deny-all]\nmode = \"deny-all\"\n[runners.host1]", 1)).unwrap_err().contains("profile deny-all: deny-all is built in"));
        let invalid_name = BASE.replacen("[runners.host1]", "[profiles.\"bad name\"]\nallow = [\"a.example\"]\n[runners.host1]", 1).replacen("[clients.assistant]", "[clients.assistant]\nprofiles = [\"bad name\"]", 1);
        assert_eq!(Config::parse_all(&invalid_name).unwrap_err(), ["profile \"bad name\": bad profile name"]);
    }

    /// A config with clients named `a` and `b` on one budget, and `extra`
    /// after them.
    fn two_clients(extra: &str) -> String {
        format!(
            r#"
        db_path = ":memory:"
        [runners.host1]
        socket = "/run/hostside-runner/api.sock"
        [budgets.g]
        max_running = 2
        [clients.a]
        budget = "g"
        listen = {{ kind = "unix", path = "/tmp/x/a.sock", uid = 1 }}
        [clients.b]
        budget = "g"
        listen = {{ kind = "unix", path = "/tmp/x/b.sock", uid = 1 }}
        {extra}
    "#
        )
    }

    #[test]
    fn every_independent_problem_is_reported() {
        // Three mistakes in three places: a runner's socket, one client's
        // idle_secs, and the sweep's. Each is named, one per line.
        let text = two_clients("")
            .replace("/run/hostside-runner/api.sock", "relative.sock")
            .replace(
                "[clients.b]",
                "[clients.b]\nidle_secs = -5",
            )
            + "\n[sweep]\nidle_secs = 0\n";
        let all = Config::parse_all(&text).err().unwrap();
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].contains("runner host1: socket must be an absolute path"));
        assert!(all[1].contains("client b: idle_secs must be at least 0"));
        assert!(all[2].contains("sweep.idle_secs must be at least 1"));
        // `parse` carries the same, joined one per line.
        let joined = Config::parse(&text).unwrap_err();
        assert_eq!(joined.lines().count(), 3, "{joined}");
        assert_eq!(joined, all.join("\n"));
    }

    #[test]
    fn a_dependent_rule_does_not_cascade() {
        // A missing budget is one problem for the client, and the other
        // client's own mistake is still found.
        let text = two_clients("")
            .replacen("budget = \"g\"", "budget = \"nope\"", 1)
            .replacen("[clients.b]", "[clients.b]\nmem_mib_max = 0\nmem_mib_default = 512", 1);
        let all = Config::parse_all(&text).err().unwrap();
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all[0].contains("client a: no budget \"nope\""));
        // max under 1: the default is not also measured against it.
        assert!(all[1].contains("client b: mem_mib_max must be at least 1"));
        // The old key in a message's place is still judged: said by its new name.
        let old = Config::parse_all(&two_clients("").replacen("[clients.b]", "[clients.b]\nmem_mb_default = 4096", 1))
            .err()
            .unwrap();
        assert_eq!(old, ["client b: mem_mib_default must be 1..=mem_mib_max (1024)".to_string()]);
        // No runners: said once, not once per client that names one.
        let none = two_clients("").replace("[runners.host1]\n        socket = \"/run/hostside-runner/api.sock\"", "[runners]")
            .replace("budget = \"g\"", "budget = \"g\"\n        runner = \"r\"");
        let all = Config::parse_all(&none).err().unwrap();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].contains("no runners configured"));
    }

    #[test]
    fn a_reused_listener_names_who_has_it() {
        let text = two_clients("").replace("/tmp/x/b.sock", "/tmp/x/a.sock");
        let all = Config::parse_all(&text).err().unwrap();
        assert_eq!(
            all,
            vec!["client b: listener reused (client a has /tmp/x/a.sock)".to_string()]
        );
    }

    #[test]
    fn paths_that_differ_only_in_capitals_are_found() {
        let have = BTreeMap::from([("/s/Dev/api.sock".to_string(), "Dev"), ("/s/caf\u{c9}.sock".to_string(), "c")]);
        assert_eq!(but_for_case(&have, "/s/dev/api.sock"), Some(("Dev", "/s/Dev/api.sock")));
        assert_eq!(but_for_case(&have, "/S/DEV/API.SOCK"), Some(("Dev", "/s/Dev/api.sock")));
        assert_eq!(but_for_case(&have, "/s/caf\u{e9}.sock"), Some(("c", "/s/caf\u{c9}.sock")));
        let greek = BTreeMap::from([("/s/\u{39f}\u{3a3}/a".to_string(), "g")]);
        assert!(["/s/\u{3bf}\u{3c3}/a", "/s/\u{3bf}\u{3c2}/a"].iter().all(|p| but_for_case(&greek, p).is_some()), "both small sigmas");
        assert!(but_for_case(&BTreeMap::from([("/s/\u{1e9e}/a".to_string(), "s")]), "/s/\u{df}/a").is_some(), "both sharp s");
        // The same path is the other refusal's; a letter more is another file; an accent written as a letter of its own is not seen.
        for none in ["/s/Dev/api.sock", "/s/dev2/api.sock", "/s/de/api.sock", "/s/cafe\u{301}.sock"] {
            assert_eq!(but_for_case(&have, none), None, "{none}");
        }
    }

    /// Refused on a Mac, for a derived path and a written one; on Linux two files, as ever.
    #[test]
    fn clients_whose_sockets_differ_only_in_capitals_are_a_macs_refusal() {
        let two = |a: &str, b: &str| {
            Config::parse_all(&two_with_listens(a, b).replace("[clients.a]", "[clients.Dev]").replace("[clients.b]", "[clients.dev]")).err().unwrap_or_default()
        };
        let said = |dev: &str, big: &str| match cfg!(target_os = "macos") {
            true => vec![format!("client dev: listener {dev} differs from client Dev's, {big}, only in capital letters, and a Mac's disk takes the two for one file")],
            false => vec![],
        };
        assert_eq!(two("listen = { uid = 1 }", "listen = { uid = 2 }"), said("/run/hostside/dev/api.sock", "/run/hostside/Dev/api.sock"));
        assert_eq!(
            two("listen = { path = \"/tmp/x/A.sock\", uid = 1 }", "listen = { path = \"/tmp/x/a.sock\", uid = 2 }"),
            said("/tmp/x/a.sock", "/tmp/x/A.sock")
        );
        assert_eq!(two("listen = { uid = 1 }", "listen = { path = \"/tmp/x/a.sock\", uid = 2 }"), Vec::<String>::new());
    }

    /// `two_clients` with the given listen lines for a and b (each a whole `listen = ...` line).
    fn two_with_listens(a: &str, b: &str) -> String {
        format!(
            "db_path = \":memory:\"\n[runners.host1]\nsocket = \"/run/hostside-runner/api.sock\"\n[clients.a]\n{a}\n[clients.b]\n{b}\n"
        )
    }

    #[test]
    fn a_listen_without_a_path_is_on_the_derived_one() {
        let cfg = Config::parse_all(&two_with_listens(
            "listen = { uid = 1 }",
            "listen = { kind = \"unix\", uid = \"root\" }",
        ))
        .unwrap();
        assert_eq!(cfg.clients["a"].listen.path, PathBuf::from("/run/hostside/a/api.sock"));
        assert_eq!(cfg.clients["b"].listen.path, PathBuf::from("/run/hostside/b/api.sock"));
        // The uid is still read as written.
        assert!(matches!(cfg.clients["a"].listen.uid, UidSpec::Num(1)));
    }

    #[test]
    fn an_empty_written_path_is_refused_not_derived() {
        let all = Config::parse_all(&two_with_listens("listen = { path = \"\", uid = 1 }", "listen = { uid = 2 }")).unwrap_err();
        assert_eq!(all, vec!["client a: listen.path is empty; leave it out for /run/hostside/a/api.sock".to_string()]);
        let all = Config::parse_all(&two_with_listens("listen = { path = \"\", uid = 1 }", "listen = { path = \"\", uid = 2 }")).unwrap_err();
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all.iter().all(|l| l.contains("listen.path is empty")), "{all:?}");
    }

    #[test]
    fn a_written_path_is_as_it_was() {
        let cfg = Config::parse_all(&two_with_listens(
            "listen = { path = \"/tmp/x/own.sock\", uid = 1 }",
            "listen = { uid = 2 }",
        ))
        .unwrap();
        assert_eq!(cfg.clients["a"].listen.path, PathBuf::from("/tmp/x/own.sock"));
        assert_eq!(cfg.clients["b"].listen.path, PathBuf::from("/run/hostside/b/api.sock"));
    }

    #[test]
    fn a_derived_path_shared_with_a_written_one_is_refused() {
        // One derived, one written to the same path: the same refusal as two written.
        let all = Config::parse_all(&two_with_listens(
            "listen = { path = \"/run/hostside/b/api.sock\", uid = 1 }",
            "listen = { uid = 2 }",
        ))
        .unwrap_err();
        assert_eq!(all, vec!["client b: listener reused (client a has /run/hostside/b/api.sock)".to_string()]);
        // The other way round: a derived, b written to a's derived path.
        let all = Config::parse_all(&two_with_listens(
            "listen = { uid = 1 }",
            "listen = { path = \"/run/hostside/a/api.sock\", uid = 2 }",
        ))
        .unwrap_err();
        assert_eq!(all, vec!["client b: listener reused (client a has /run/hostside/a/api.sock)".to_string()]);
    }

    #[test]
    fn two_derived_paths_differ_by_name() {
        // Names are distinct keys, so two derived paths never meet; the name's rule keeps a name
        // from making a path with a separator or a dot.
        for bad in ["a/b", "..", "a.b", "a b", ""] {
            let text = format!(
                "db_path = \":memory:\"\n[runners.host1]\nsocket = \"/run/hostside-runner/api.sock\"\n[clients.\"{bad}\"]\nlisten = {{ uid = 1 }}\n"
            );
            let all = Config::parse_all(&text).unwrap_err();
            assert!(
                all.iter().any(|l| l.contains("must match ^[A-Za-z0-9_-]+$")),
                "{bad:?}: {all:?}"
            );
        }
    }

    #[test]
    fn the_control_listener_needs_its_path() {
        let base = two_with_listens("listen = { uid = 1 }", "listen = { uid = 2 }");
        let all = Config::parse_all(&format!("{base}[control]\nlisten = {{ uid = 3 }}\n")).unwrap_err();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].starts_with("control: listen: missing field `path`"), "{all:?}");
        // With its path written it loads, and the derived client paths are not its own.
        let cfg = Config::parse_all(&format!(
            "{base}[control]\nlisten = {{ path = \"/run/hostside/control/api.sock\", uid = 3 }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.control.unwrap().listen.path, PathBuf::from("/run/hostside/control/api.sock"));
        // A control path on a client's derived one is refused as a reused listener.
        let all = Config::parse_all(&format!(
            "{base}[control]\nlisten = {{ path = \"/run/hostside/a/api.sock\", uid = 3 }}\n"
        ))
        .unwrap_err();
        assert!(all.iter().any(|l| l.contains("control: listener reused")), "{all:?}");
    }

    #[test]
    fn a_duplicate_is_said_once() {
        let text = two_clients("")
            .replacen(
                "[clients.b]",
                "secret_env_allow = [\"X\", \"X\", \"X\", \"Y\", \"Y\"]\n        grants.g1 = { scope = {}, limits = {} }\n        grant_sets = { s = [\"nope\", \"nope\", \"g1\"] }\n        [clients.b]",
                1,
            );
        let all = Config::parse_all(&text).err().unwrap();
        let said = |needle: &str| all.iter().filter(|l| l.contains(needle)).count();
        assert_eq!(said("lists \"X\" twice"), 1, "{all:?}");
        assert_eq!(said("lists \"Y\" twice"), 1, "{all:?}");
        assert_eq!(said("unknown grant \"nope\""), 1, "{all:?}");
        assert_eq!(all.len(), 3, "{all:?}");
    }

    #[test]
    fn every_problem_line_carries_the_path() {
        let two = vec!["one".to_string(), "two\n  more of two".to_string()];
        assert_eq!(
            problem_lines("/c.toml", &two),
            "/c.toml: one\nhostsided: /c.toml: two\n  more of two"
        );
    }

    /// HS-120: a grant's `limits` is read by the gateway's keys and value
    /// types ([`GrantLimits`]) when the config is loaded, so a typo or a
    /// wrong type is refused here, naming the client, the grant and the key.
    /// A value (0, or over a ceiling the broker does not read) is the gateway's.
    mod grant_limits {
        use super::*;

        /// `assistant` with one grant, `chat.completions`, whose table is `grant`:
        /// the grant's lines, or a table of another name that starts with `[`.
        /// The grant's table comes after the client's own lines, as it is written.
        fn with(grant: &str) -> String {
            with_client("", grant)
        }

        /// [`with`], with `keys` of the client's own under `[clients.assistant]`.
        fn with_client(keys: &str, grant: &str) -> String {
            let grant = if grant.starts_with('[') {
                format!("{grant}\n")
            } else {
                format!("[clients.assistant.grants.\"chat.completions\"]\n{grant}\n")
            };
            format!("{}\n{keys}\n{grant}", BASE.trim_end_matches('\n'))
        }

        /// `Config::parse_all`'s lines for `grant`, each without its fixed start.
        fn lines(grant: &str) -> Vec<String> {
            let start = "client assistant: grant \"chat.completions\" limits: ";
            let all = Config::parse_all(&with(grant)).unwrap_err();
            assert!(all.iter().all(|l| l.starts_with(start)), "{all:#?}");
            all.into_iter().map(|l| l[start.len()..].to_string()).collect()
        }

        const KEYS: &str = "the gateway takes per_day, per_minute, concurrent, body_max_bytes, response_max_bytes alone";

        #[test]
        fn the_five_keys_are_taken_kept_and_forwarded_as_written() {
            assert_eq!(GrantLimits::KEYS, ["per_day", "per_minute", "concurrent", "body_max_bytes", "response_max_bytes"]);
            let all = "{ per_day = 1, per_minute = 2, concurrent = 3, body_max_bytes = 4, response_max_bytes = 5 }";
            let cfg = Config::parse(&with(&format!("limits = {all}"))).unwrap();
            let g = &cfg.clients["assistant"].grants["chat.completions"];
            assert_eq!(g.limits.json(), serde_json::json!({"per_day": 1, "per_minute": 2, "concurrent": 3, "body_max_bytes": 4, "response_max_bytes": 5}));
            assert_eq!(
                cfg.clients["assistant"].resolve_grants_json(&["chat.completions".into()]),
                serde_json::json!({"chat.completions": {"scope": {}, "limits": {"per_day": 1, "per_minute": 2, "concurrent": 3, "body_max_bytes": 4, "response_max_bytes": 5}}})
            );
            // Each alone, and none; the type's whole range, 0 included: a value is the gateway's to judge.
            for ok in [
                "limits = {}",
                "limits = { per_day = 0 }",
                "limits = { per_minute = 1 }",
                "limits = { concurrent = 4294967295 }",
                "limits = { body_max_bytes = 9223372036854775807 }",
                "limits = { response_max_bytes = 1 }",
            ] {
                assert!(Config::parse(&with(ok)).is_ok(), "{ok}");
            }
            // Left out: the empty table, as before.
            assert_eq!(Config::parse(&with("egress = false")).unwrap().clients["assistant"].grants["chat.completions"].limits.json(), serde_json::json!({}));
        }

        #[test]
        fn an_unknown_key_is_refused_with_the_keys_the_gateway_takes() {
            assert_eq!(lines("limits = { bogus = 1 }"), [format!("unknown key \"bogus\": {KEYS}")]);
            // The seen case, beside a good key that is not said.
            assert_eq!(lines("limits = { per_day = 100, bogus = 1 }"), [format!("unknown key \"bogus\": {KEYS}")]);
            // A ceiling's key is not a grant's: `max_secs` is never a grant's to set, and a push's
            // ceiling says `pack_max_bytes` where its grant says `body_max_bytes`.
            for (key, value) in [("max_secs", "60"), ("pack_max_bytes", "1024"), ("Per_Day", "1"), ("per_week", "100"), ("rpm", "60")] {
                assert_eq!(lines(&format!("limits = {{ {key} = {value} }}")), [format!("unknown key \"{key}\": {KEYS}")], "{key}");
            }
            // Several at fault: one line each, in the order the table is kept; the good ones are not said.
            assert_eq!(
                lines("limits = { per_day = 5, zzz = 1, max_secs = 60, per_minute = 2, aaa = 3 }"),
                [
                    format!("unknown key \"aaa\": {KEYS}"),
                    format!("unknown key \"max_secs\": {KEYS}"),
                    format!("unknown key \"zzz\": {KEYS}"),
                ],
                "sorted, as the table is"
            );
        }

        #[test]
        fn a_value_that_is_not_a_whole_number_is_refused_naming_the_key() {
            // (the key, the value as written, the value as the line shows it)
            for (key, value, shown) in [
                ("per_day", "\"5\"", "\"5\""),
                ("per_day", "-1", "-1"),
                ("per_day", "1.5", "1.5"),
                ("per_day", "1.0", "1.0"),
                ("per_day", "true", "true"),
                ("per_day", "[1]", "[1]"),
                ("per_day", "{ a = 1 }", "{\"a\":1}"),
                ("per_day", "\"\"", "\"\""),
                // A float that is not finite, in TOML's spellings, and a datetime in its forms:
                // shown as written, as JSON has no way to show them.
                ("per_day", "nan", "nan"),
                ("per_day", "+nan", "nan"),
                ("per_day", "inf", "inf"),
                ("per_day", "+inf", "inf"),
                ("per_day", "-inf", "-inf"),
                ("per_day", "1979-05-27", "1979-05-27"),
                ("per_day", "1979-05-27 07:32:00", "1979-05-27T07:32:00"),
                ("per_day", "1979-05-27T00:32:00.999999-07:00", "1979-05-27T00:32:00.999999-07:00"),
                ("per_day", "07:32:00", "07:32:00"),
                ("per_minute", "\"10\"", "\"10\""),
                ("per_minute", "inf", "inf"),
                ("concurrent", "-2", "-2"),
                ("body_max_bytes", "1.5", "1.5"),
                ("response_max_bytes", "false", "false"),
            ] {
                assert_eq!(
                    lines(&format!("limits = {{ {key} = {value} }}")),
                    [format!("{key} = {shown}: a limit is a whole number")],
                    "{key} = {value}"
                );
            }
            // A whole number past what the type has room for: `concurrent` is the one key with 32 bits.
            assert_eq!(lines("limits = { concurrent = 4294967296 }"), ["concurrent = 4294967296: is more than the gateway takes".to_string()]);
            assert!(Config::parse(&with("limits = { per_day = 4294967296 }")).is_ok(), "the other keys take 64 bits");
            // Beside an unknown key and a good one: each key at fault one line, nothing of the others.
            assert_eq!(
                lines("limits = { per_day = 5, bogus = 1, concurrent = \"3\" }"),
                [
                    format!("unknown key \"bogus\": {KEYS}"),
                    "concurrent = \"3\": a limit is a whole number".to_string(),
                ],
                "sorted, as the table is"
            );
        }

        /// The review of HS-120: `per_day = nan` passed `--check-config`, as the
        /// TOML float became JSON `null`, which the gateway's type reads as a
        /// limit left out, and the capability's ceiling applied in its place.
        /// The reading is now on the table as TOML wrote it ([`GrantLimitsTable`]),
        /// where `nan` and `inf` are still themselves; the JSON form is made after.
        #[test]
        fn a_float_that_is_not_finite_is_refused_before_it_becomes_a_limit_left_out() {
            // What JSON alone makes of it: the limits left out, which the gateway's type takes,
            // as it takes a registration that says so (not this ticket's to change).
            let trap = GrantLimitsTable(toml::from_str("per_day = nan\nper_minute = inf\nconcurrent = 5\n").unwrap());
            assert_eq!(trap.json(), serde_json::json!({"per_day": null, "per_minute": null, "concurrent": 5}));
            assert!(serde_json::from_value::<GrantLimits>(trap.json()).is_ok(), "the gateway's type reads `null` as absent: the ceiling's number would apply");
            // The broker refuses it, naming each key, as written.
            assert_eq!(
                lines("limits = { per_day = nan, per_minute = inf, concurrent = 5 }"),
                ["per_day = nan: a limit is a whole number".to_string(), "per_minute = inf: a limit is a whole number".to_string()]
            );
            // Wherever the limits are written: a sub-table of the grant too.
            let sub = with("[clients.assistant.grants.\"chat.completions\".limits]\nper_day = -inf\n");
            assert_eq!(
                Config::parse_all(&sub).unwrap_err(),
                ["client assistant: grant \"chat.completions\" limits: per_day = -inf: a limit is a whole number".to_string()],
                "{sub}"
            );
            // A table that passes has a JSON form with every value it wrote, so no `null`
            // reaches the runner; and the table as written is kept as written.
            let g = &Config::parse(&with("limits = { per_day = 5, concurrent = 1 }")).unwrap().clients["assistant"].grants["chat.completions"];
            assert_eq!(g.limits.json(), serde_json::json!({"per_day": 5, "concurrent": 1}));
            assert_eq!(g.limits.written(), &toml::from_str::<toml::Value>("per_day = 5\nconcurrent = 1\n").unwrap());
        }

        #[test]
        fn each_client_and_grant_is_named() {
            let two = two_clients(
                "[clients.a.grants.\"x.y\"]\nlimits = { per_day = \"1\" }\n\
                 [clients.a.grants.\"x.z\"]\nlimits = { good = 1 }\n\
                 [clients.b.grants.\"x.y\"]\nlimits = { concurrent = 1.5 }\n\
                 [clients.b.grants.\"x.ok\"]\nlimits = { per_day = 1 }\n",
            );
            let all = Config::parse_all(&two).unwrap_err();
            assert_eq!(
                all,
                [
                    "client a: grant \"x.y\" limits: per_day = \"1\": a limit is a whole number".to_string(),
                    "client a: grant \"x.z\" limits: unknown key \"good\": the gateway takes per_day, per_minute, concurrent, body_max_bytes, response_max_bytes alone".to_string(),
                    "client b: grant \"x.y\" limits: concurrent = 1.5: a limit is a whole number".to_string(),
                ]
            );
            // A grant that takes a named scope: the scope resolves, and the limits are still read.
            let named = with_client("scopes.repo = { repos = [\"o/r\"] }", "scope = \"repo\"\nlimits = { bogus = 1 }");
            assert!(Config::parse_all(&named).unwrap_err()[0].contains("unknown key \"bogus\""), "{named}");
            let cfg = Config::parse(&named.replacen("bogus = 1", "per_day = 1", 1)).unwrap();
            let g = &cfg.clients["assistant"].grants["chat.completions"];
            assert_eq!((g.scope_name.as_deref(), &g.scope, g.limits.json()), (Some("repo"), &serde_json::json!({"repos": ["o/r"]}), serde_json::json!({"per_day": 1})));
            // Beside a scope at fault: both are said, the scope's rule and the limits'.
            let both = with("scope = \"nope\"\nlimits = { bogus = 1 }");
            assert_eq!(Config::parse_all(&both).unwrap_err().len(), 2, "the scope's line and the limits'");
            // A limits that is no table: as before, one line, and no key is looked for. The
            // recheck's array among them, whose items the gateway's type reads as the keys in
            // order (HS-120): the broker never asks the type, the line says "table".
            for not_a_table in ["limits = [nan, 1, 1, 1, 1]", "limits = [1, 2, 3, 4, 5]", "limits = [1, 2]", "limits = \"x\"", "limits = 5", "limits = true", "limits = 1979-05-27"] {
                assert_eq!(
                    Config::parse_all(&with(not_a_table)).unwrap_err(),
                    ["client assistant: grant \"chat.completions\" limits must be a table/object".to_string()],
                    "{not_a_table}"
                );
            }
        }
    }
    // ---- Trusted clients (HS-152, SPEC.md *Trusted clients*) ----

    fn trusted(extra: &str) -> Config {
        Config::parse(&with(&format!("trusted = true\n{extra}"))).unwrap()
    }

    #[test]
    fn a_client_without_the_key_or_with_it_false_keeps_every_default() {
        for text in [BASE.to_string(), with("trusted = false")] {
            let cfg = Config::parse(&text).unwrap();
            let a = &cfg.clients["assistant"];
            assert!(!a.trusted);
            assert_eq!(a.mem_mib_max(), Some(1024));
            assert_eq!(a.disk_mib_max(), Some(4096));
            assert_eq!(a.timeout_max_ms(), Some(1_800_000));
            assert_eq!(a.extend_max_ms(), Some(600_000));
            assert_eq!((a.max_persistent(), a.protected_max()), (Some(0), Some(4)));
            assert_eq!(a.environments_max(), Some(0));
            assert!(!a.persistent_allowed);
            assert_eq!(a.widen_rule(), Some(Widen::TightenOnly));
            assert_eq!(cfg.workspaces_cap("assistant"), Some(8));
            assert_eq!(cfg.vcpus_max("assistant"), Some(2));
            assert_eq!(cfg.upload_places_basis("assistant"), 8);
            assert!(a.profiles.is_empty());
        }
    }

    #[test]
    fn a_trusted_client_with_nothing_written_has_no_limit_of_its_own() {
        let cfg = trusted("");
        let a = &cfg.clients["assistant"];
        assert!(a.trusted);
        assert_eq!(a.mem_mib_max(), None);
        assert_eq!(a.disk_mib_max(), None);
        assert_eq!(a.timeout_max_ms(), None);
        assert_eq!(a.extend_max_ms(), None);
        assert_eq!((a.max_persistent(), a.protected_max()), (None, None));
        assert_eq!(a.environments_max(), None);
        assert!(a.persistent_allowed, "left out: true");
        assert_eq!(a.widen_rule(), None);
        assert_eq!(cfg.workspaces_cap("assistant"), None);
        assert_eq!(cfg.vcpus_max("assistant"), None, "no budget, none stated");
        // The broker's own memory: places come from the budget's running cap, or 8.
        assert_eq!(cfg.upload_places_basis("assistant"), 8);
        // What a create that asks for nothing gets is unchanged.
        assert_eq!((a.mem_mib_default, a.disk_mib_default, a.timeout_default()), (512, 2048, 300_000));
    }

    #[test]
    fn a_trusted_clients_written_limit_holds_and_a_budgets_vcpus_count_as_written() {
        let cfg = Config::parse(&with(
            "trusted = true\nmem_mb_max = 2048\ndisk_mib_max = 8192\ntimeout_max_ms = 3600000\nextend_max_ms = 60000\n\
             persistent_allowed = true\nmax_persistent = 3\nprotected_max = 1\nenvironments_max = 2\nworkspaces_max = 5\nswitch = \"own-profiles\"\nbudget = \"b\"\n[budgets.b]\nmax_running = 3\nmax_vcpus = 4",
        ));
        // `[budgets.b]` is placed after the client's keys: the client table ends at it.
        let cfg = cfg.unwrap();
        let a = &cfg.clients["assistant"];
        assert_eq!((a.mem_mib_max(), a.disk_mib_max()), (Some(2048), Some(8192)), "the old name counts as written");
        assert_eq!((a.timeout_max_ms(), a.extend_max_ms()), (Some(3_600_000), Some(60_000)));
        assert_eq!((a.max_persistent(), a.protected_max(), a.environments_max()), (Some(3), Some(1), Some(2)));
        assert_eq!(cfg.workspaces_cap("assistant"), Some(5));
        assert_eq!(a.widen_rule(), Some(Widen::OwnProfiles), "the old name counts as written");
        assert_eq!(cfg.vcpus_max("assistant"), Some(4));
        assert_eq!(cfg.upload_places_basis("assistant"), 5);
    }

    #[test]
    fn a_trusted_clients_upload_places_come_from_its_budgets_running_cap() {
        let cfg = Config::parse(&with("trusted = true\nbudget = \"b\"\n[budgets.b]\nmax_running = 3")).unwrap();
        assert_eq!(cfg.workspaces_cap("assistant"), None);
        assert_eq!(cfg.upload_places_basis("assistant"), 3);
        assert_eq!(cfg.vcpus_max("assistant"), None, "a budget with no max_vcpus states none");
    }

    #[test]
    fn widen_written_holds_for_a_trusted_client_in_either_form() {
        for (key, want) in [("widen = \"tighten-only\"", Widen::TightenOnly), ("widen = \"own-profiles\"", Widen::OwnProfiles)] {
            assert_eq!(trusted(key).clients["assistant"].widen_rule(), Some(want), "{key}");
        }
        assert_eq!(trusted("switch = \"tighten-only\"").clients["assistant"].widen_rule(), Some(Widen::TightenOnly));
    }

    #[test]
    fn persistent_allowed_false_written_on_a_trusted_client_keeps_nothing() {
        let cfg = trusted("persistent_allowed = false");
        let a = &cfg.clients["assistant"];
        assert!(!a.persistent_allowed);
        assert_eq!(a.environments_max(), Some(0));
        assert_eq!(cfg.workspaces_cap("assistant"), None, "not written: no count");
        // A written count of kept sandboxes still needs persistence.
        let e = Config::parse(&with("trusted = true\npersistent_allowed = false\nmax_persistent = 1")).unwrap_err();
        assert!(e.contains("max_persistent set but persistence not allowed"), "{e}");
    }

    #[test]
    fn a_trusted_client_without_profiles_gets_every_profile_but_allow_all() {
        let defs = "[profiles.dev]\nallow = [\"example.com\"]\n[profiles.open]\nmode = \"allow-all\"\n[profiles.shut]\nmode = \"deny-all\"";
        let with_profiles = |client: &str| Config::parse(&format!("{}\n[clients.zz]\nlisten = {{ path = \"/tmp/x/zz.sock\", uid = 3 }}\n{client}\n", with(defs))).unwrap();
        let cfg = with_profiles("trusted = true");
        let names: Vec<_> = cfg.clients["zz"].profiles.keys().map(String::as_str).collect();
        assert_eq!(names, ["dev", "shut"]);
        assert!(cfg.clients["assistant"].profiles.is_empty(), "a client without the key: none but deny-all");
        // Listed by name, allow-all is still the client's.
        let named = with_profiles("trusted = true\nprofiles = [\"open\"]");
        assert_eq!(named.clients["zz"].profiles.keys().map(String::as_str).collect::<Vec<_>>(), ["open"]);
        // An empty list written is written: none.
        let none = with_profiles("trusted = true\nprofiles = []");
        assert!(none.clients["zz"].profiles.is_empty());
    }

    #[test]
    fn secret_env_allow_on_a_trusted_client_is_refused_and_trusted_false_may_have_it() {
        let e = Config::parse(&with("trusted = true\nsecret_env_allow = [\"TOKEN\"]")).unwrap_err();
        assert_eq!(
            e,
            "client assistant: secret_env_allow does nothing on a trusted client: its secret-shape check records and does not refuse; leave it out"
        );
        assert!(Config::parse(&with("trusted = false\nsecret_env_allow = [\"TOKEN\"]")).is_ok());
        assert!(Config::parse(&with("secret_env_allow = [\"TOKEN\"]")).is_ok());
    }

    #[test]
    fn a_trusted_clients_defaults_are_at_least_one_with_no_max_and_held_under_a_written_max() {
        for bad in ["mem_mib_default = 0", "disk_mib_default = 0", "timeout_default_ms = 0"] {
            let e = Config::parse(&with(&format!("trusted = true\n{bad}"))).unwrap_err();
            assert!(e.contains("_default must be 1..=") || e.contains("timeout_default_ms must be 1..="), "{bad}: {e}");
        }
        for over in ["mem_mib_default = 1048577", "disk_mib_default = 16777217", "timeout_default_ms = 31536000001"] {
            let e = Config::parse(&with(&format!("trusted = true\n{over}"))).unwrap_err();
            assert!(e.contains("the broker's ceiling"), "{over}: {e}");
        }
        // Any size up to the ceiling is fine where no max is written (hostside-check holds it to the runner's).
        let big = trusted("mem_mib_default = 1048576\ndisk_mib_default = 16777216\ntimeout_default_ms = 31536000000");
        assert_eq!(big.clients["assistant"].mem_mib_default, 1048576);
        // Written, the max holds the default as it does for any client.
        let e = Config::parse(&with("trusted = true\nmem_mib_max = 1024\nmem_mib_default = 2048")).unwrap_err();
        assert!(e.contains("mem_mib_default must be 1..=mem_mib_max (1024)"), "{e}");
        let e = Config::parse(&with("trusted = true\ntimeout_max_ms = 1000\ntimeout_default_ms = 2000")).unwrap_err();
        assert!(e.contains("timeout_default_ms must be 1..=timeout_max_ms (1000)"), "{e}");
    }

    #[test]
    fn a_stated_max_vcpus_is_one_to_sixteen_and_a_trusted_client_may_leave_it_out() {
        for bad in ["max_vcpus = 17", "max_vcpus = 0"] {
            let e = Config::parse(&with(&format!("trusted = true\nbudget = \"b\"\n[budgets.b]\n{bad}"))).unwrap_err();
            assert!(e.contains("max_vcpus must be 1..=16"), "{bad}: {e}");
        }
    }

    #[test]
    fn the_trusted_key_wants_a_boolean() {
        assert!(Config::parse(&with("trusted = \"yes\"")).is_err());
    }
}
