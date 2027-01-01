//! What a reload would change (proposal 0020): the config in force against a new one, key by
//! key. Each key is live or needs a restart. Each struct is taken apart whole, with no `..`, so
//! a key added to the config later does not compile here until it is put on one side or the
//! other: nothing new is treated as live unseen.
//!
//! What is said of a change: a plain limit's values (a number, a bool, `none`), and of anything
//! else its key alone, or for a profile the hosts it gains and loses. The lines go to the
//! operator's terminal through the in-force file, which is the broker's user's alone; the log
//! gets the key names (`Change::key`) and nothing else.

use crate::config::{Budget, ClientCfg, Config, Control, GrantCfg, Limits, Profile, ProfileCfg, RunnerCfg, SweepCfg, Written};
use std::collections::BTreeMap;
use std::fmt::Display;

/// What would change: the live keys, and the problems that refuse the whole file.
#[derive(Debug, Default, PartialEq)]
pub struct Diff {
    pub live: Vec<Change>,
    /// Each key that needs a restart and differs, with the line that says why.
    pub restart: Vec<Change>,
}

/// One live key changed: its name, and what the operator is told of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    pub key: String,
    pub line: String,
}

/// The end of each restart line.
const RESTART: &str = "a restart cuts every open call";

impl Diff {
    /// A plain limit: its values are said.
    fn value<T: PartialEq + Display>(&mut self, key: String, old: T, new: T) {
        if old != new {
            self.live.push(Change { line: format!("{key}: {old} -> {new}"), key });
        }
    }

    /// Anything else: its name alone.
    fn changed<T: PartialEq>(&mut self, key: String, old: &T, new: &T) {
        if old != new {
            self.live.push(Change { line: format!("{key}: changed"), key });
        }
    }

    fn restart<T: PartialEq>(&mut self, key: &str, old: &T, new: &T, why: &str) {
        if old != new {
            self.refuse(key, "changed", why);
        }
    }

    /// A key that needs a restart, `how` it differs (changed, added, removed), and why.
    fn refuse(&mut self, key: &str, how: &str, why: &str) {
        self.restart.push(Change { key: key.to_string(), line: format!("{key}: {how}, needs a restart ({why}); {RESTART}") });
    }

    /// A table of named entries: added, removed, or each compared by `each`.
    fn named<T>(&mut self, key: &str, old: &BTreeMap<String, T>, new: &BTreeMap<String, T>, mut each: impl FnMut(&mut Diff, String, &T, &T)) {
        for (name, o) in old {
            match new.get(name) {
                Some(n) => each(self, format!("{key}.{name}"), o, n),
                None => self.live.push(Change { key: format!("{key}.{name}"), line: format!("{key}.{name}: removed") }),
            }
        }
        for name in new.keys().filter(|n| !old.contains_key(*n)) {
            self.live.push(Change { key: format!("{key}.{name}"), line: format!("{key}.{name}: added") });
        }
    }
}

/// A value that may be `None`, as the file writes it.
struct Opt<T>(Option<T>);

impl<T: Display> Display for Opt<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(v) => v.fmt(f),
            None => f.write_str("none"),
        }
    }
}

impl<T: PartialEq> PartialEq for Opt<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

/// A client's number with whether the file wrote it: a trusted client that leaves one out has
/// none (SPEC.md, *Trusted clients*), so writing it is a change even at the default.
struct Written_<T>(T, bool);

impl<T: Display> Display for Written_<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.1 {
            true => self.0.fmt(f),
            false => write!(f, "{} (left out)", self.0),
        }
    }
}

impl<T: PartialEq> PartialEq for Written_<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0 && self.1 == other.1
    }
}

/// `old` against `new`, both checked whole. Adding or removing a client needs a restart: each
/// client's socket is bound at the start.
pub fn compare(old: &Config, new: &Config) -> Diff {
    let mut d = Diff::default();
    let Config { db_path, metrics_listen, runners, limits, sweep, audit, logs, secret_patterns_extra, control, budgets, profiles, clients, old_names: _ } = new;
    d.restart("db_path", &old.db_path, db_path, "the database is opened at the start, and the in-force file is beside it");
    d.restart("metrics_listen", &old.metrics_listen, metrics_listen, "its socket is bound at the start");
    runners_(&mut d, &old.runners, runners);
    limits_(&mut d, &old.limits, limits);
    sweep_(&mut d, &old.sweep, sweep);
    {
        let crate::config::AuditCfg { retention_days } = audit;
        d.value("audit.retention_days".into(), old.audit.retention_days, *retention_days);
        let crate::config::LogsCfg { retention_secs } = logs;
        d.value("logs.retention_secs".into(), old.logs.retention_secs, *retention_secs);
    }
    d.restart("secret_patterns_extra", &old.secret_patterns_extra, secret_patterns_extra, "the secret shapes are compiled at the start");
    control_(&mut d, &old.control, control);
    d.named("budgets", &old.budgets, budgets, |d, key, o, n| {
        let Budget { max_running, max_vcpus, cpu_ms_month, cpu_ms_day } = n;
        d.value(format!("{key}.max_running"), Opt(o.max_running), Opt(*max_running));
        d.value(format!("{key}.max_vcpus"), Opt(o.max_vcpus), Opt(*max_vcpus));
        d.value(format!("{key}.cpu_ms_month"), Opt(o.cpu_ms_month), Opt(*cpu_ms_month));
        d.value(format!("{key}.cpu_ms_day"), Opt(o.cpu_ms_day), Opt(*cpu_ms_day));
    });
    d.named("profiles", &old.profiles, profiles, profile_);
    for name in old.clients.keys().filter(|n| !clients.contains_key(*n)) {
        d.refuse(&format!("clients.{name}"), "removed", "each client's socket is bound at the start");
    }
    for name in clients.keys().filter(|n| !old.clients.contains_key(*n)) {
        d.refuse(&format!("clients.{name}"), "added", "each client's socket is bound at the start");
    }
    for (name, n) in clients {
        if let Some(o) = old.clients.get(name) {
            client_(&mut d, &format!("clients.{name}"), o, n, (old.runner(name), new.runner(name)));
        }
    }
    d
}

fn runners_(d: &mut Diff, old: &BTreeMap<String, RunnerCfg>, new: &BTreeMap<String, RunnerCfg>) {
    const WHY: &str = "the broker's way to each runner is made at the start";
    const TABLE: &str = "a reload changes nothing under [runners]";
    for name in old.keys().filter(|n| !new.contains_key(*n)) {
        d.refuse(&format!("runners.{name}"), "removed", WHY);
    }
    for name in new.keys().filter(|n| !old.contains_key(*n)) {
        d.refuse(&format!("runners.{name}"), "added", WHY);
    }
    for (name, n) in new {
        let Some(o) = old.get(name) else { continue };
        let RunnerCfg { socket, disk_reclaim_below_bytes, disk_reclaim_target_bytes, disks_reclaim_above_bytes, disks_reclaim_target_bytes, disk_reclaim_min_age_secs, disk_reclaim_max_per_sweep } = n;
        let k = |key: &str| format!("runners.{name}.{key}");
        d.restart(&k("socket"), &o.socket, socket, WHY);
        d.restart(&k("disk_reclaim_below_bytes"), &o.disk_reclaim_below_bytes, disk_reclaim_below_bytes, TABLE);
        d.restart(&k("disk_reclaim_target_bytes"), &o.disk_reclaim_target_bytes, disk_reclaim_target_bytes, TABLE);
        d.restart(&k("disks_reclaim_above_bytes"), &o.disks_reclaim_above_bytes, disks_reclaim_above_bytes, TABLE);
        d.restart(&k("disks_reclaim_target_bytes"), &o.disks_reclaim_target_bytes, disks_reclaim_target_bytes, TABLE);
        d.restart(&k("disk_reclaim_min_age_secs"), &o.disk_reclaim_min_age_secs, disk_reclaim_min_age_secs, TABLE);
        d.restart(&k("disk_reclaim_max_per_sweep"), &o.disk_reclaim_max_per_sweep, disk_reclaim_max_per_sweep, TABLE);
    }
}

fn limits_(d: &mut Diff, o: &Limits, n: &Limits) {
    let Limits { stream_byte_cap, upload_max_bytes, upload_unpacked_max_bytes, snapshot_expiration_max_ms, clone_secs } = n;
    d.value("limits.stream_byte_cap".into(), o.stream_byte_cap, *stream_byte_cap);
    d.value("limits.upload_max_bytes".into(), o.upload_max_bytes, *upload_max_bytes);
    d.value("limits.upload_unpacked_max_bytes".into(), o.upload_unpacked_max_bytes, *upload_unpacked_max_bytes);
    d.value("limits.snapshot_expiration_max_ms".into(), o.snapshot_expiration_max_ms, *snapshot_expiration_max_ms);
    d.value("limits.clone_secs".into(), o.clone_secs, *clone_secs);
}

fn sweep_(d: &mut Diff, o: &SweepCfg, n: &SweepCfg) {
    let SweepCfg { interval_secs, idle_secs, network_open_secs, network_warn_secs, persistent_unused_secs, persistent_warn_secs, reminder_secs, starting_stale_secs, notice_stale_secs, delete_delay_ms } = n;
    d.restart("sweep.interval_secs", &o.interval_secs, interval_secs, "the sweep's timer is set at the start");
    d.value("sweep.idle_secs".into(), o.idle_secs, *idle_secs);
    d.value("sweep.network_open_secs".into(), o.network_open_secs, *network_open_secs);
    d.value("sweep.network_warn_secs".into(), o.network_warn_secs, *network_warn_secs);
    d.value("sweep.persistent_unused_secs".into(), o.persistent_unused_secs, *persistent_unused_secs);
    d.value("sweep.persistent_warn_secs".into(), o.persistent_warn_secs, *persistent_warn_secs);
    d.value("sweep.reminder_secs".into(), o.reminder_secs, *reminder_secs);
    d.value("sweep.starting_stale_secs".into(), o.starting_stale_secs, *starting_stale_secs);
    d.value("sweep.notice_stale_secs".into(), o.notice_stale_secs, *notice_stale_secs);
    d.value("sweep.delete_delay_ms".into(), o.delete_delay_ms, *delete_delay_ms);
}

fn control_(d: &mut Diff, old: &Option<Control>, new: &Option<Control>) {
    const WHY: &str = "the control socket is bound at the start";
    match (old, new) {
        (None, None) => {}
        (Some(_), None) => d.refuse("control", "removed", WHY),
        (None, Some(_)) => d.refuse("control", "added", WHY),
        (Some(o), Some(n)) => {
            let Control { listen, stop_holds, share_client_uid } = n;
            d.restart("control.listen", &o.listen, listen, WHY);
            d.restart("control.stop_holds", &o.stop_holds, stop_holds, WHY);
            d.restart("control.share_client_uid", &o.share_client_uid, share_client_uid, WHY);
        }
    }
}

/// A profile: its `open_secs`, and the hosts it gains and loses, named.
fn profile_(d: &mut Diff, key: String, o: &ProfileCfg, n: &ProfileCfg) {
    let ProfileCfg { profile, open_secs } = n;
    d.value(format!("{key}.open_secs"), Opt(o.open_secs), Opt(*open_secs));
    if o.profile != *profile {
        let shown = |p: &Profile| match p {
            Profile::DenyAll => "deny-all".to_string(),
            Profile::AllowAll => "allow-all".to_string(),
            Profile::Allow(_) => "a list".to_string(),
        };
        let line = match (&o.profile, profile) {
            (Profile::Allow(a), Profile::Allow(b)) => {
                let mut parts = Vec::new();
                let added: Vec<&str> = b.difference(a).map(String::as_str).collect();
                let removed: Vec<&str> = a.difference(b).map(String::as_str).collect();
                if !added.is_empty() {
                    parts.push(format!("added {}", added.join(", ")));
                }
                if !removed.is_empty() {
                    parts.push(format!("removed {}", removed.join(", ")));
                }
                format!("{key}: hosts {}", parts.join("; "))
            }
            (a, b) => format!("{key}: {} -> {}", shown(a), shown(b)),
        };
        d.live.push(Change { key, line });
    }
}

/// `runners`: the runner each version gives the client, the one left out with one runner too.
fn client_(d: &mut Diff, key: &str, o: &ClientCfg, n: &ClientCfg, runners: (&str, &str)) {
    let ClientCfg {
        budget,
        listen,
        runner,
        widen,
        trusted,
        written,
        persistent_allowed,
        max_persistent,
        protected_max,
        environments_max,
        timeout_max_ms,
        timeout_default_ms,
        audit_connections,
        share_base_image,
        guest_cache_keep_mib,
        killed_first,
        extend_max_ms,
        mem_mib_max,
        mem_mib_default,
        disk_mib_max,
        disk_mib_default,
        workspaces_max,
        profile_names,
        // Made at load from `profile_names` and `[profiles]`, each compared on its own.
        profiles: _,
        secret_env_allow,
        uploads_taint,
        uploads_secret_check,
        long_calls_max,
        idle_secs,
        persistent_unused_secs,
        evictable,
        daemon_entrypoint,
        bundle,
        scopes,
        grants,
        grant_sets,
        default_grant_set,
    } = n;
    let k = |name: &str| format!("{key}.{name}");
    d.restart(&k("listen"), &o.listen, listen, "its socket is bound at the start");
    // The runner it is on, not whether the file names it: one runner is every client's.
    let _ = runner;
    d.restart(&k("runner"), &runners.0, &runners.1, "its sandboxes are on the runner the broker started with");
    let Written {
        mem_mib_max: w_mem,
        disk_mib_max: w_disk,
        timeout_max_ms: w_timeout,
        extend_max_ms: w_extend,
        max_persistent: w_persistent,
        protected_max: w_protected,
        environments_max: w_envs,
        workspaces_max: _,
        persistent_allowed: w_allowed,
        profiles: w_profiles,
        widen: w_widen,
        secret_env_allow: w_env_allow,
    } = written;
    let ow = &o.written;
    d.changed(k("budget"), &o.budget, budget);
    d.changed(k("widen"), &(o.widen, ow.widen), &(*widen, *w_widen));
    d.value(k("trusted"), o.trusted, *trusted);
    d.value(k("persistent_allowed"), Written_(o.persistent_allowed, ow.persistent_allowed), Written_(*persistent_allowed, *w_allowed));
    d.value(k("max_persistent"), Written_(o.max_persistent, ow.max_persistent), Written_(*max_persistent, *w_persistent));
    d.value(k("protected_max"), Written_(o.protected_max, ow.protected_max), Written_(*protected_max, *w_protected));
    d.value(k("environments_max"), Written_(Opt(o.environments_max), ow.environments_max), Written_(Opt(*environments_max), *w_envs));
    d.value(k("timeout_max_ms"), Written_(Opt(o.timeout_max_ms), ow.timeout_max_ms), Written_(Opt(*timeout_max_ms), *w_timeout));
    d.value(k("timeout_default_ms"), Opt(o.timeout_default_ms), Opt(*timeout_default_ms));
    d.value(k("audit_connections"), o.audit_connections, *audit_connections);
    d.value(k("share_base_image"), o.share_base_image, *share_base_image);
    d.value(k("guest_cache_keep_mib"), Opt(o.guest_cache_keep_mib), Opt(*guest_cache_keep_mib));
    // Read at each boot: a running sandbox has it from its next.
    d.value(k("killed_first"), o.killed_first, *killed_first);
    d.value(k("extend_max_ms"), Written_(o.extend_max_ms, ow.extend_max_ms), Written_(*extend_max_ms, *w_extend));
    d.value(k("mem_mib_max"), Written_(o.mem_mib_max, ow.mem_mib_max), Written_(*mem_mib_max, *w_mem));
    d.value(k("mem_mib_default"), o.mem_mib_default, *mem_mib_default);
    d.value(k("disk_mib_max"), Written_(o.disk_mib_max, ow.disk_mib_max), Written_(*disk_mib_max, *w_disk));
    d.value(k("disk_mib_default"), o.disk_mib_default, *disk_mib_default);
    // `written.workspaces_max` is whether this is `Some`.
    d.value(k("workspaces_max"), Opt(o.workspaces_max), Opt(*workspaces_max));
    d.changed(k("profiles"), &(&o.profile_names, ow.profiles), &(profile_names, *w_profiles));
    d.changed(k("secret_env_allow"), &(&o.secret_env_allow, ow.secret_env_allow), &(secret_env_allow, *w_env_allow));
    d.value(k("uploads_taint"), o.uploads_taint, *uploads_taint);
    d.value(k("uploads_secret_check"), o.uploads_secret_check, *uploads_secret_check);
    d.value(k("long_calls_max"), o.long_calls_max, *long_calls_max);
    d.value(k("idle_secs"), Opt(o.idle_secs), Opt(*idle_secs));
    d.value(k("persistent_unused_secs"), Opt(o.persistent_unused_secs), Opt(*persistent_unused_secs));
    d.value(k("evictable"), o.evictable, *evictable);
    d.changed(k("daemon_entrypoint"), &o.daemon_entrypoint, daemon_entrypoint);
    d.changed(k("bundle"), &o.bundle, bundle);
    d.named(&k("scopes"), &o.scopes, scopes, |d, key, o, n| d.changed(key, o, n));
    d.named(&k("grants"), &o.grants, grants, |d, key, o: &GrantCfg, n| {
        let GrantCfg { egress, scope, scope_name, limits } = n;
        d.value(format!("{key}.egress"), o.egress, *egress);
        d.changed(format!("{key}.scope"), &(&o.scope, &o.scope_name), &(scope, scope_name));
        d.changed(format!("{key}.limits"), &o.limits, limits);
    });
    d.named(&k("grant_sets"), &o.grant_sets, grant_sets, |d, key, o, n| d.changed(key, o, n));
    d.changed(k("default_grant_set"), &o.default_grant_set, default_grant_set);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(extra_client: &str, rest: &str) -> Config {
        Config::parse(&format!(
            "db_path = \"/tmp/x.db\"\n{rest}\n[runners.main]\nsocket = \"/run/r.sock\"\n[profiles.web]\nallow = [\"a.example\", \"b.example\"]\n[clients.bot]\nlisten = {{ path = \"/run/hostside/bot/api.sock\", uid = 1000 }}\nprofiles = [\"web\"]\n{extra_client}\n"
        ))
        .unwrap()
    }

    #[test]
    fn the_same_file_changes_nothing() {
        assert_eq!(compare(&cfg("", ""), &cfg("", "")), Diff::default());
    }

    #[test]
    fn a_plain_limit_says_its_values_and_a_secret_its_name_alone() {
        let old = cfg("", "");
        let new = cfg(
            "idle_secs = 60\n[clients.bot.grants.git]\nscope = { token = \"not-to-be-seen\" }\n",
            "[sweep]\nidle_secs = 300\n",
        );
        let d = compare(&old, &new);
        assert!(d.restart.is_empty(), "{d:?}");
        let lines: Vec<&str> = d.live.iter().map(|c| c.line.as_str()).collect();
        assert_eq!(lines, ["sweep.idle_secs: 600 -> 300", "clients.bot.idle_secs: none -> 60", "clients.bot.grants.git: added"]);
        assert!(!format!("{d:?}").contains("not-to-be-seen"));
    }

    /// `killed_first` is live: read at each boot, it reaches a running sandbox at its next.
    #[test]
    fn killed_first_is_live_and_says_its_values() {
        let d = compare(&cfg("", ""), &cfg("killed_first = true\n", ""));
        assert!(d.restart.is_empty(), "{d:?}");
        assert_eq!(d.live, vec![Change { key: "clients.bot.killed_first".into(), line: "clients.bot.killed_first: false -> true".into() }]);
        let d = compare(&cfg("killed_first = true\n", ""), &cfg("killed_first = false\n", ""));
        assert_eq!(d.live.iter().map(|c| c.line.as_str()).collect::<Vec<_>>(), ["clients.bot.killed_first: true -> false"]);
        assert_eq!(compare(&cfg("killed_first = false\n", ""), &cfg("", "")), Diff::default(), "false is what none says");
    }

    #[test]
    fn a_profiles_hosts_are_named() {
        let old = cfg("", "");
        let text = |allow: &str| format!("db_path = \"/tmp/x.db\"\n[runners.main]\nsocket = \"/run/r.sock\"\n[profiles.web]\nallow = [{allow}]\n[clients.bot]\nlisten = {{ path = \"/run/hostside/bot/api.sock\", uid = 1000 }}\nprofiles = [\"web\"]\n");
        let new = Config::parse(&text("\"a.example\", \"c.example\"")).unwrap();
        let d = compare(&old, &new);
        assert_eq!(d.live, vec![Change { key: "profiles.web".into(), line: "profiles.web: hosts added c.example; removed b.example".into() }]);
    }

    #[test]
    fn each_restart_key_is_named_with_why() {
        let old = cfg("", "");
        let new = Config::parse(
            "db_path = \"/tmp/y.db\"\nmetrics_listen = \"127.0.0.1:9\"\nsecret_patterns_extra = [\"x+\"]\n[sweep]\ninterval_secs = 60\n[runners.main]\nsocket = \"/run/other.sock\"\n[profiles.web]\nallow = [\"a.example\", \"b.example\"]\n[clients.bot]\nlisten = { path = \"/run/hostside/bot/other.sock\", uid = 1000 }\nrunner = \"main\"\nprofiles = [\"web\"]\n[clients.new]\nlisten = { uid = 1001 }\n[control]\nlisten = { path = \"/run/c.sock\", uid = 0 }\n",
        )
        .unwrap();
        let d = compare(&old, &new);
        let keys: Vec<&str> = d.restart.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(keys, ["db_path", "metrics_listen", "runners.main.socket", "sweep.interval_secs", "secret_patterns_extra", "control", "clients.new", "clients.bot.listen"]);
        assert!(d.restart.iter().all(|c| c.line.starts_with(&format!("{}: ", c.key)) && c.line.contains(", needs a restart (") && c.line.ends_with("; a restart cuts every open call")), "{d:?}");
    }
}
