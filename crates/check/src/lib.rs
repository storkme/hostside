//! hostside-check: the broker's, the runner's and the gateway's configs read
//! together (HS-8).
//!
//! Each program's `--check-config` reads its own file alone. A mistake that
//! lives between two files passes all three and fails at the first create: a
//! grant that is not on the gateway's menu, a runner socket the broker does
//! not name, a memory the runner refuses. [`check`] is the list of those
//! agreements (docs/config-map.md, *The map*): it takes the three configs as
//! their own programs load them, and gives a [`Finding`] per mistake. It does
//! no I/O, so another program (`hostsided --check-config --gateway`, one day)
//! could call it as this one's binary does. The binary runs each config's own
//! check first, so what it says is the three `--check-config`'s and these.
//!
//! Every judgement here is the program's own: a grant is judged by the
//! gateway's `Capability::judge`, the function a registration goes through,
//! and the broker's numbers are read by its own methods. Nothing of theirs
//! is copied.

/// The version and the build's commit (`--version`): one file, `crates/build_stamp.rs`, for every program.
#[path = "../../build_stamp.rs"]
pub mod build_stamp;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hostside_gateway::config::{
    Capability, Ceiling, Config as GatewayConfig, GrantError, SCOPE_MAX,
};
use hostside_runner::config::{
    Config as RunnerConfig, DEFAULT_CAP_FRONT_SOCK, DEFAULT_CAP_REGISTER_SOCK,
};
use hostsided::config::{ClientCfg, Config as BrokerConfig};
use serde_json::{json, Value};

mod subids;
mod tmpfiles;
pub use subids::subordinate_ranges;
pub use tmpfiles::{tmpfiles, Tmpfiles};

/// The users of the three files on a machine that is not the host (`--off-host`): a name is not
/// looked up, it is numbered, and the number is the name's. Two names are two numbers and a name
/// is one number however often it is written, so the rules that compare users (a control
/// socket's uid against a client's, two host callers on one uid) say what they say on the
/// host. `root` is 0 everywhere, so a rule that refuses root still does. A number written in a
/// file is itself. The numbers given to names are counted up from [`Users::FIRST`], and never one
/// that any of the files writes as a number ([`Users::avoid_in`], called on each file's text
/// before a name is numbered), so a written number is never taken for a name.
#[derive(Debug, Default)]
pub struct Users {
    names: std::cell::RefCell<Vec<(String, u32)>>,
    written: std::cell::RefCell<BTreeSet<u32>>,
}

impl Users {
    /// The number of the first name given one: well above any uid a host assigns.
    pub const FIRST: u32 = 0xF000_0000;

    pub fn new() -> Users {
        Users::default()
    }

    /// Notes every whole number in `text` (a config file) that fits a uid, so that none is given to
    /// a name. A text that is not TOML adds nothing: the check says so itself.
    pub fn avoid_in(&self, text: &str) {
        fn walk(v: &toml::Value, into: &mut BTreeSet<u32>) {
            match v {
                toml::Value::Integer(n) => {
                    if let Ok(n) = u32::try_from(*n) {
                        into.insert(n);
                    }
                }
                toml::Value::String(s) => {
                    // A uid may be written as a string of digits.
                    if let Ok(n) = s.parse::<u32>() {
                        into.insert(n);
                    }
                }
                toml::Value::Array(a) => a.iter().for_each(|v| walk(v, into)),
                toml::Value::Table(t) => t.values().for_each(|v| walk(v, into)),
                _ => {}
            }
        }
        if let Ok(table) = text.parse::<toml::Table>() {
            let mut written = self.written.borrow_mut();
            table.values().for_each(|v| walk(v, &mut written));
        }
    }

    /// The number of `name`: 0 for `root`, else the one it was given at its first mention.
    pub fn uid(&self, name: &str) -> u32 {
        if name == "root" {
            return 0;
        }
        let mut names = self.names.borrow_mut();
        if let Some((_, uid)) = names.iter().find(|(n, _)| n == name) {
            return *uid;
        }
        let written = self.written.borrow();
        let mut uid = names.last().map_or(Self::FIRST, |(_, last)| last + 1);
        while written.contains(&uid) {
            uid += 1;
        }
        names.push((name.to_string(), uid));
        uid
    }

    /// The names that were numbered, in the order they were met: the users not looked up.
    pub fn names(&self) -> Vec<String> {
        self.names.borrow().iter().map(|(n, _)| n.clone()).collect()
    }

    /// `line` with each `uid N` that is a name's number said as `user "name"`: a finding about
    /// two users that share a uid names the users, not the numbers this program made.
    pub fn named(&self, line: &str) -> String {
        let mut out = line.to_string();
        for (name, uid) in self.names.borrow().iter() {
            out = out.replace(&format!("uid {uid}"), &format!("user {name:?}"));
        }
        out
    }
}

/// The users two files' rules compare, and that a name-against-number comparison cannot be judged
/// for off the host: what is written as a number and what as a name, among the control socket's
/// uid and the clients' (the broker's own rule) and the host callers' (the gateway's). `None`
/// unless some set of users compared holds both kinds. `root` is the number 0.
pub fn mixed_users(broker: &BrokerConfig, gateway: Option<&GatewayConfig>) -> Option<(Vec<String>, Vec<String>)> {
    use hostsided::config::UidSpec as B;
    use hostside_gateway::config::UidSpec as G;
    let mut sets: Vec<Vec<(bool, String)>> = Vec::new();
    // (is a number, as written)
    let b = |u: &B| match u {
        B::Num(n) => (true, n.to_string()),
        B::Name(n) if n == "root" => (true, "0".to_string()),
        B::Name(n) => (false, n.clone()),
    };
    let g = |u: &G| match u {
        G::Num(n) => (true, n.to_string()),
        G::Name(n) => match n.parse::<u32>() {
            Ok(v) => (true, v.to_string()),
            Err(_) if n == "root" => (true, "0".to_string()),
            Err(_) => (false, n.clone()),
        },
    };
    if let Some(c) = &broker.control {
        let mut set = vec![b(&c.listen.uid)];
        set.extend(broker.clients.values().map(|a| b(&a.listen.uid)));
        sets.push(set);
    }
    if let Some(gateway) = gateway {
        sets.push(gateway.host_callers.values().map(|a| g(&a.listen.uid)).collect());
    }
    let (mut numbers, mut names) = (BTreeSet::new(), BTreeSet::new());
    let mut order: Vec<(bool, String)> = Vec::new();
    for set in sets {
        if set.iter().any(|(n, _)| *n) && set.iter().any(|(n, _)| !*n) {
            for item in set {
                if (if item.0 { &mut numbers } else { &mut names }).insert(item.1.clone()) {
                    order.push(item);
                }
            }
        }
    }
    if order.is_empty() {
        return None;
    }
    let pick = |want: bool| order.iter().filter(|(n, _)| *n == want).map(|(_, s)| s.clone()).collect::<Vec<_>>();
    Some((pick(true), pick(false)))
}

/// Which file a finding is about: the one whose key it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    Broker,
    Runner,
    Gateway,
    /// `/etc/subuid`: the subordinate uid ranges ([`subordinate_ranges`]).
    Subuid,
    /// `/etc/subgid`: the subordinate gid ranges ([`subordinate_ranges`]).
    Subgid,
}

/// The three files, as the binary was given them, and the two subordinate
/// files: a finding's line names its own.
#[derive(Debug, Clone, Copy)]
pub struct Files<'a> {
    pub broker: &'a Path,
    pub runner: &'a Path,
    pub gateway: &'a Path,
    pub subuid: &'a Path,
    pub subgid: &'a Path,
}

impl Files<'_> {
    fn of(&self, file: File) -> &Path {
        match file {
            File::Broker => self.broker,
            File::Runner => self.runner,
            File::Gateway => self.gateway,
            File::Subuid => self.subuid,
            File::Subgid => self.subgid,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
}

impl Level {
    pub fn word(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warning => "warning",
        }
    }
}

/// One mistake that lives between the files: a key of one of them, and a
/// sentence saying what it costs and where the other side is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub file: File,
    /// The key at fault, as its config names it: `clients.coder.grants."git-push"`.
    pub path: String,
    pub text: String,
}

impl Finding {
    pub fn error(file: File, path: impl Into<String>, text: impl Into<String>) -> Finding {
        Finding {
            level: Level::Error,
            file,
            path: path.into(),
            text: text.into(),
        }
    }

    pub fn warning(file: File, path: impl Into<String>, text: impl Into<String>) -> Finding {
        Finding {
            level: Level::Warning,
            file,
            path: path.into(),
            text: text.into(),
        }
    }

    pub fn is_error(&self) -> bool {
        self.level == Level::Error
    }

    /// The path of the file it is in, as [`Finding::line`] writes it.
    pub fn file_path(&self, files: &Files<'_>) -> String {
        files.of(self.file).display().to_string()
    }

    /// `error: <file>: <key>: <sentence>`: the daemons' own line (`hostsided:
    /// <file>: <problem>`), with the key between.
    pub fn line(&self, files: &Files<'_>) -> String {
        format!(
            "{}: {}: {}: {}",
            self.level.word(),
            files.of(self.file).display(),
            self.path,
            self.text
        )
    }
}

/// Every agreement of the three configs that a create depends on, a [`Finding`]
/// per mistake, in the order the clients and their grants are written: empty
/// when they agree. `runner` and `gateway` are `None` when their files were
/// not given, and the checks that need them are not made.
///
/// 1. Every grant a client has is on the gateway's menu.
/// 2. Each grant's scope and limits pass the gateway's own judgement of them.
/// 3. A client with grants runs on a runner with capabilities on.
/// 4. The runner's two capability sockets are the gateway's two listeners.
/// 5. The broker names the runner file's socket: the runner is matched to one
///    of the broker's runners by it, and the clients on that one are checked.
/// 6. A client's bundle is one of the runner's.
/// 7. The clients' memory, disk and vCPU maxima fit the runner's limits.
/// 8. The runner's `max_lifetime_secs` is at least each client's `timeout_max_ms`,
///    a session's whole lifetime, extends included (HS-14: the limit bounds one
///    session, counted from each start). Equal is enough: the broker takes a
///    session's start before it calls the runner, so its deadline is within the
///    runner's bound, short of a backward step of the wall clock between the two
///    or a row from before the broker kept its start (HS-51). The broker's keep
///    times are not set against it. A client whose `timeout_max_ms = "none"` needs
///    the runner's `max_lifetime_secs = "none"` too, and a runner with `"none"` has
///    no maximum to set a client against.
/// 9. A broker that serves a deleted sandbox's console for a while (`[logs]
///    retention_secs` over 0) has a runner that keeps some (`limits.consoles_kept_max_bytes`
///    over 0).
///
/// A rule that rests on something found wrong is not made: with no runner of
/// the broker on the runner file's socket, the clients are not checked against
/// that file. `broker` is as its program loaded it, its own rules held:
/// [`BrokerConfig::runner`], which picks each client's, panics on a config
/// they refused.
pub fn check(
    broker: &BrokerConfig,
    runner: Option<&RunnerConfig>,
    gateway: Option<&GatewayConfig>,
) -> Vec<Finding> {
    check_with_user(broker, runner, gateway, &|name| hostside_runner::os::resolve_uid(name).map_err(|e| e.to_string()))
}

/// Compare configurations using the supplied user lookup, including for off-host checks.
pub fn check_with_user(
    broker: &BrokerConfig,
    runner: Option<&RunnerConfig>,
    gateway: Option<&GatewayConfig>,
    user: &dyn Fn(&str) -> Result<u32, String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (client, a) in &broker.clients {
        grants(a, client, gateway, &mut findings);
    }
    let Some(runner) = runner else {
        return findings;
    };
    slot_uid_collisions(broker, runner, gateway, user, &mut findings);
    let Some(name) = matched_runner(broker, runner) else {
        findings.push(Finding::error(
            File::Broker,
            "runners",
            no_runner_matches(broker, runner),
        ));
        return findings;
    };
    sockets(runner, gateway, &mut findings);
    // 9. The consoles a delete keeps.
    if broker.logs.retention_secs > 0 && runner.limits.consoles_kept_max_bytes == 0 {
        findings.push(Finding::error(
            File::Runner,
            "limits.consoles_kept_max_bytes",
            format!(
                "0 keeps no deleted guest's console, and the broker serves one for {} s after its sandbox ends ([logs] retention_secs): \
                 every console read after a delete is broker_logs_gone, though the notice's logs_until says it is kept; \
                 give the pool room, or set retention_secs = 0",
                broker.logs.retention_secs
            ),
        ));
    }
    let mut budgets_said = BTreeSet::new();
    for (client, a) in &broker.clients {
        if broker.runner(client) == name {
            on_runner(broker, client, a, runner, &mut budgets_said, &mut findings);
        }
    }
    findings
}

/// Compare every service identity of the broker's and the gateway's files, including clients assigned
/// to other runners, to this runner's pools. The runner's own two are its own check's.
fn slot_uid_collisions(
    broker: &BrokerConfig,
    runner: &RunnerConfig,
    gateway: Option<&GatewayConfig>,
    user: &dyn Fn(&str) -> Result<u32, String>,
    findings: &mut Vec<Finding>,
) {
    let runner_name = matched_runner(broker, runner).map(str::to_owned)
        .unwrap_or_else(|| runner.listen.path.display().to_string());
    let mut identities: Vec<(File, String, Result<u32, String>)> = Vec::new();
    for (name, client) in &broker.clients {
        identities.push((File::Broker, format!("clients.{name}.listen.uid"), client.listen.uid.resolve_with(user)));
    }
    if let Some(control) = &broker.control {
        identities.push((File::Broker, "control.listen.uid".into(), control.listen.uid.resolve_with(user)));
    }
    if let Some(gateway) = gateway {
        identities.push((File::Gateway, "listen.runner_uid".into(), gateway.listen.runner_uid.resolve_with(user)));
        for (name, caller) in &gateway.host_callers {
            identities.push((File::Gateway, format!("host_callers.{name}.listen.uid"), caller.listen.uid.resolve_with(user)));
        }
    }
    for (file, role, uid) in identities {
        let Ok(uid) = uid else { continue };
        for pool in runner.pools().iter().filter(|pool| pool.holds(uid)) {
            findings.push(Finding::error(file, &role, format!("uid {uid} collides with runner {runner_name:?} {} slot pool [{}, {}); assign a UID outside this range", pool.key, pool.base, pool.end())));
        }
    }
}

/// The broker's runner whose `socket` is the runner file's `listen.path`.
fn matched_runner<'a>(broker: &'a BrokerConfig, runner: &RunnerConfig) -> Option<&'a str> {
    broker
        .runners
        .iter()
        .find(|(_, r)| r.socket == runner.listen.path)
        .map(|(name, _)| name.as_str())
}

/// `host1 at /run/a/api.sock, host2 at /run/b/api.sock`.
fn runners_listed(broker: &BrokerConfig) -> String {
    broker
        .runners
        .iter()
        .map(|(name, r)| format!("{name} at {}", r.socket.display()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn no_runner_matches(broker: &BrokerConfig, runner: &RunnerConfig) -> String {
    let has = if broker.runners.is_empty() {
        "it has none".to_string()
    } else {
        format!("the broker's: {}", runners_listed(broker))
    };
    format!(
        "no runner of the broker listens on {}, the runner file's listen.path ({has}): the broker cannot reach this runner, \
         and the clients were not checked against it (their grants, bundles, sizes and timeouts)",
        runner.listen.path.display()
    )
}

/// Checks 1 and 2: a client's grants against the gateway's menu, each by the
/// gateway's own judge. Nothing without a gateway.
fn grants(a: &ClientCfg, client: &str, gateway: Option<&GatewayConfig>, findings: &mut Vec<Finding>) {
    let Some(gateway) = gateway else { return };
    for (cap, g) in &a.grants {
        let at = format!("clients.{client}.grants.{cap:?}");
        let Some(entry) = gateway.capabilities.get(cap) else {
            findings.push(Finding::error(
                File::Broker,
                at,
                format!("not on the gateway's menu ({})", menu_listed(gateway)),
            ));
            continue;
        };
        // As the broker hands it to the runner: `{scope, limits}` and nothing else (`egress` stays in the broker).
        let grant = a.resolve_grants_json(std::slice::from_ref(cap));
        let grant = grant
            .get(cap)
            .expect("resolve_grants_json gives each name it is asked for");
        let trusted = a.trusted;
        let Some(whole) = entry.judge_for(grant, trusted).err() else {
            continue;
        };
        // Which field, by the same judge. The scope alone (no limit ever fails empty). The limits
        // beside an empty scope: the judge reads a grant's shape, size and limits before the
        // kind's rules of its scope, so a limit's word there is the limit's, and the empty scope's
        // own refusal (a git grant with no repositories) says the limits passed.
        let scope = entry.judge_for(&json!({ "scope": g.scope }), trusted).err();
        // The limits as the runner gets them: the table's JSON form, which is what the gateway judges.
        let limits_json = g.limits.json();
        let limits = match entry.judge_for(&json!({ "scope": {}, "limits": limits_json }), trusted) {
            Err(e @ (GrantError::BadLimits | GrantError::OverCeiling)) => Some(e),
            _ => None,
        };
        if let Some(e) = scope {
            findings.push(scope_finding(client, cap, entry, &g.scope, e));
        }
        if let Some(e) = limits {
            findings.extend(limit_findings(client, cap, entry, &limits_json, e, trusted));
        }
        if scope.is_none() && limits.is_none() {
            // Neither field alone: the grant as a whole, a shape the broker's file cannot write.
            findings.push(Finding::error(
                File::Broker,
                at,
                format!("{whole}: the gateway refuses the grant when the runner registers it"),
            ));
        }
    }
}

/// `has: git.fetch, git.push, github.pr`, or that the menu is empty.
fn menu_listed(gateway: &GatewayConfig) -> String {
    if gateway.capabilities.is_empty() {
        "it has none".to_string()
    } else {
        format!(
            "has: {}",
            gateway
                .capabilities
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// A refused scope: the gateway's word, what it means for the capability's kind, and the key
/// at fault when one key alone is.
fn scope_finding(
    client: &str,
    cap: &str,
    entry: &Capability,
    scope: &Value,
    e: GrantError,
) -> Finding {
    let kind = entry.kind().name();
    let why = match e {
        GrantError::BadScope => {
            format!("the gateway does not take this scope for a {kind} capability: a key it does not know, a repository badly written, or no repos where it needs them")
        }
        GrantError::ScopeTooLarge => format!("the scope is more than {SCOPE_MAX} bytes as it travels to the gateway"),
        GrantError::OverCeiling => "the scope reaches past what the capability allows: a repository outside its repos, or a branch prefix or a switch it does not allow".to_string(),
        _ => "the gateway refuses the grant's scope".to_string(),
    };
    // A scope too large is so as a whole; any key removed might be the one that fits it.
    let key = (e != GrantError::ScopeTooLarge)
        .then(|| key_at_fault(entry, scope))
        .flatten();
    let path = match &key {
        Some(k) => format!("clients.{client}.grants.{cap:?}.scope.{k}"),
        None => format!("clients.{client}.grants.{cap:?}.scope"),
    };
    Finding::error(File::Broker, path, format!("{e}: {why}"))
}

/// The one key of a scope whose removal lets the rest pass, as the gateway's
/// own judge tells: `None` when several are at fault, or a key that should be
/// there is not. A scope's keys are judged together, so a key is asked of the
/// scope without it, never alone.
fn key_at_fault(entry: &Capability, scope: &Value) -> Option<String> {
    let map = scope.as_object()?;
    let mut found: Vec<&str> = Vec::new();
    for (key, _) in map {
        let rest: BTreeMap<String, Value> = map
            .iter()
            .filter(|(k, _)| *k != key)
            .map(|(k, v)| ((*k).clone(), v.clone()))
            .collect();
        if entry.judge(&json!({ "scope": rest })).is_ok() {
            found.push(key);
        }
    }
    (found.len() == 1).then(|| found[0].to_string())
}

/// Refused limits: a finding per key at fault, each judged alone (one limit never depends on another).
fn limit_findings(
    client: &str,
    cap: &str,
    entry: &Capability,
    limits: &Value,
    whole: GrantError,
    trusted: bool,
) -> Vec<Finding> {
    // The ceiling in force, as the menu gives it (a grant judged empty would tell too, but a
    // git grant with no repositories is refused before its limits are looked at).
    let ceiling = entry.ceiling();
    let mut out = Vec::new();
    if let Some(map) = limits.as_object() {
        for (key, value) in map {
            // The scope beside it is empty, so a refusal that is the scope's own is no key's.
            let Err(e @ (GrantError::BadLimits | GrantError::OverCeiling)) =
                entry.judge_for(&json!({ "limits": { key: value } }), trusted)
            else {
                continue;
            };
            let text = match (e, ceiling_of(&ceiling, key, trusted.then(|| entry.ceiling_spec().per_day)), value.as_u64()) {
                (GrantError::OverCeiling, Some(c), Some(v)) => format!("over_ceiling: {key} = {v}, and the capability's ceiling is {c}"),
                (GrantError::BadLimits, _, _) => format!("bad_limits: {key} = {value} is not a limit the gateway takes (an unknown key, or a number under 1)"),
                _ => format!("{e}: {key} = {value}"),
            };
            out.push(Finding::error(
                File::Broker,
                format!("clients.{client}.grants.{cap:?}.limits.{key}"),
                text,
            ));
        }
    }
    if out.is_empty() {
        out.push(Finding::error(
            File::Broker,
            format!("clients.{client}.grants.{cap:?}.limits"),
            format!("{whole}: the gateway refuses the grant's limits"),
        ));
    }
    out
}

/// The ceiling's value for the limit a grant names, by the grant's own spelling of it.
fn ceiling_of(ceiling: &Ceiling, key: &str, written_day: Option<Option<u64>>) -> Option<u64> {
    match key {
        "per_day" => written_day.unwrap_or(Some(ceiling.per_day)),
        "per_minute" => ceiling.per_minute,
        "concurrent" => Some(ceiling.concurrent as u64),
        "body_max_bytes" => Some(ceiling.body_max_bytes),
        "response_max_bytes" => Some(ceiling.response_max_bytes),
        _ => None,
    }
}

/// Checks 3, 6, 7 and 8, for one client of the runner the file belongs to.
fn on_runner(
    broker: &BrokerConfig,
    client: &str,
    a: &ClientCfg,
    runner: &RunnerConfig,
    budgets_said: &mut BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    let lim = &runner.limits;
    // 3. The broker turns capabilities on for every sandbox of a client that has one grant.
    if a.has_caps() && runner.cap_service_uid.is_none() {
        findings.push(Finding::error(
            File::Broker,
            format!("clients.{client}.grants"),
            format!(
                "every create of {client} with grants fails: the runner's config has no cap_service_uid, so capabilities are off there \
                 and it refuses a create with grants (\"capabilities are not configured on this runner\")"
            ),
        ));
    }
    // 6. The bundle.
    if let Some(bundle) = a
        .bundle
        .as_deref()
        .filter(|b| !runner.bundles.contains_key(*b))
    {
        let has = if runner.bundles.is_empty() {
            "it has none".to_string()
        } else {
            format!(
                "has: {}",
                runner
                    .bundles
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        findings.push(Finding::error(
            File::Broker,
            format!("clients.{client}.bundle"),
            format!("{bundle:?} is not one of the runner's bundles ({has}): every create of {client} fails (\"unknown bundle\")"),
        ));
    }
    // 7. Memory and disk: the broker's MiB are the runner's MiB (its `_mb` names are the old ones of the `_mib` keys).
    // The runner's `too_big` is answered `broker_bad_request` (400), naming its maximum.
    let as_full_host = "the broker answers broker_bad_request, naming the runner's maximum";
    for (what, max, default, runner_max) in [
        ("mem_mib", a.mem_mib_max(), a.mem_mib_default, lim.mem_mib_max),
        (
            "disk_mib",
            a.disk_mib_max(),
            a.disk_mib_default,
            lim.disk_mib_max,
        ),
    ] {
        let Some(max) = max else {
            // A trusted client's `_max` left out is the runner's: nothing to compare. A create
            // that asks for no size still gets the default, which the runner may refuse.
            if default > runner_max as i64 {
                findings.push(Finding::error(
                    File::Broker,
                    format!("clients.{client}.{what}_default"),
                    format!("the default {default} MiB is more than the runner's limits.{what}_max ({runner_max}): every create of {client} that asks for no size is refused by the runner, and {as_full_host}"),
                ));
            }
            continue;
        };
        if max <= runner_max as i64 {
            continue;
        }
        let text = if default > runner_max as i64 {
            format!("{max} MiB is more than the runner's limits.{what}_max ({runner_max}), and so is the default {default} MiB: every create of {client} is refused by the runner, and {as_full_host}")
        } else {
            format!(
                "{max} MiB is more than the runner's limits.{what}_max ({runner_max}): a create asking for more than {runner_max} MiB is refused by the runner, and {as_full_host}; the default {default} MiB fits"
            )
        };
        findings.push(Finding::error(
            File::Broker,
            format!("clients.{client}.{what}_max"),
            text,
        ));
    }
    // 7. vCPUs: the client's budget's cap, which is the built-in one when it names no budget. A budget is said once.
    // A trusted client whose budget states none has the runner's, so nothing to compare.
    let vcpus = broker.vcpus_max(client).unwrap_or(0);
    if vcpus > lim.vcpus_max as i64 {
        let cost = format!("such a create is refused by the runner, and {as_full_host}");
        match a.budget.as_deref().filter(|b| broker.budgets.contains_key(*b)) {
            Some(b) if budgets_said.insert(b.to_string()) => findings.push(Finding::error(
                File::Broker,
                format!("budgets.{b}.max_vcpus"),
                format!("a create under this budget may ask for {vcpus} vCPUs, and the runner's limits.vcpus_max is {}: {cost}", lim.vcpus_max),
            )),
            Some(_) => {}
            None => findings.push(Finding::error(
                File::Broker,
                format!("clients.{client}.budget"),
                format!(
                    "a create of {client} may ask for {vcpus} vCPUs (the built-in max_vcpus, as the client has no budget), and the runner's limits.vcpus_max is {}: {cost}",
                    lim.vcpus_max
                ),
            )),
        }
    }
    // 8. A session's whole lifetime, extends included, from each start (HS-14). With no maximum
    // at the runner, every length fits, and so does no end.
    let Some(max_secs) = lim.max_lifetime_secs else { return };
    if a.no_end() {
        findings.push(Finding::error(
            File::Broker,
            format!("clients.{client}.timeout_max_ms"),
            format!(
                "\"none\" lets {client} ask for a session with no end, and the runner's limits.max_lifetime_secs is {max_secs} s, not \"none\": \
                 every such create or resume fails, as the runner refuses it (too_long) and the broker answers broker_bad_request"
            ),
        ));
    }
    let max_ms = max_secs.saturating_mul(1000);
    let refused = format!("the runner refuses it (\"no deadline further than {max_secs} s after the session's start\"), and the broker answers broker_bad_request");
    match a.timeout_max_ms() {
        Some(timeout_max) if timeout_max > max_ms => {
            let text = if a.timeout_default() > max_ms {
                format!(
                    "{timeout_max} ms is more than the runner's limits.max_lifetime_secs ({} s), and so is the default {} ms a create gets: \
                     every create of {client} that asks for no timeout fails, as {refused}",
                    max_secs,
                    a.timeout_default()
                )
            } else {
                format!(
                    "{timeout_max} ms (a session's whole lifetime, extends included) is more than the runner's limits.max_lifetime_secs ({} s): \
                     a create or a resume that asks for the client's longest timeout fails, as {refused}; the default {} ms fits",
                    max_secs,
                    a.timeout_default()
                )
            };
            findings.push(Finding::error(
                File::Broker,
                format!("clients.{client}.timeout_max_ms"),
                text,
            ));
        }
        // A trusted client's `timeout_max_ms` left out is the runner's: nothing to compare, but a
        // create that asks for no timeout still gets the default.
        None if a.timeout_default() > max_ms => findings.push(Finding::error(
            File::Broker,
            format!("clients.{client}.timeout_default_ms"),
            format!(
                "the default {} ms a create gets is more than the runner's limits.max_lifetime_secs ({} s): every create of {client} that asks for no timeout fails, as {refused}",
                a.timeout_default(),
                max_secs
            ),
        )),
        _ => {}
    }
}

/// Check 4: the runner's two capability sockets, defaults included, are the
/// gateway's two listeners. Nothing when capabilities are off at the runner,
/// or without a gateway.
fn sockets(runner: &RunnerConfig, gateway: Option<&GatewayConfig>, findings: &mut Vec<Finding>) {
    let Some(gateway) = gateway.filter(|_| runner.cap_service_uid.is_some()) else {
        return;
    };
    for (key, mine, default, theirs, theirs_key, cost) in [
        (
            "cap_front_sock",
            runner.cap_front_sock.as_deref(),
            Path::new(DEFAULT_CAP_FRONT_SOCK),
            &gateway.listen.front_sock,
            "listen.front_sock",
            "every call a guest makes is answered 502 (the front's word gateway_unavailable)",
        ),
        (
            "cap_register_sock",
            runner.cap_register_sock.as_deref(),
            Path::new(DEFAULT_CAP_REGISTER_SOCK),
            &gateway.listen.register_sock,
            "listen.register_sock",
            "every create or resume of a client with grants fails (\"capability registration failed\")",
        ),
    ] {
        let (mine, by_default) = match mine {
            Some(p) => (p, ""),
            None => (default, " (the default: the key is not set)"),
        };
        if mine == theirs {
            continue;
        }
        findings.push(Finding::error(
            File::Runner,
            key,
            format!("{}{by_default} is not the gateway's {theirs_key} ({}): {cost}", mine.display(), theirs.display()),
        ));
    }
}
