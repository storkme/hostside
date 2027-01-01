//! The checks before a guest boots (docs/cli.md, *environment build*, step 3): the recipe
//! against what `/v1/status` says of your client, and against the environments the build reads.
//! Pure: the build fetches the facts and this judges them, so every line is one a test can hold.
//! Lines are without their `hostside: `.

use crate::api::fields;
use crate::recipe::{Defaults, Profiles, Recipe, ALLOW_KEY};
use crate::units::{fmt_bytes, fmt_ms, MIB};
use serde_json::Value;
use std::collections::BTreeSet;

/// What the checks read.
pub struct Facts<'a> {
    /// `GET /v1/status`.
    pub status: &'a Value,
    /// `GET /v1/environments/NAME`, when there is one (step 2 found it).
    pub existing: Option<&'a Value>,
    /// `GET /v1/environments/FROM`, when there is one; `None` for a `from` that is not yours.
    pub from: Option<&'a Value>,
    /// The upload's tar.gz, in bytes.
    pub packed_bytes: u64,
}

#[derive(Debug, Default, PartialEq)]
pub struct Verdict {
    /// Each a refusal, in docs/cli.md's order; nothing is made while there is one.
    pub problems: Vec<String>,
    /// Said, and no failure.
    pub notes: Vec<String>,
}

fn names(v: &Value, key: &str) -> Vec<String> {
    v.get(key).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default()
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        "none".into()
    } else {
        items.join(", ")
    }
}

/// Whether the client may send capabilities of its own, as its status says: a trusted client
/// that may name its own hosts (no `profiles` written) and has no `widen` rule.
pub fn may_own(st: &Value) -> bool {
    st.get("trusted").and_then(Value::as_bool) == Some(true) && st.get("own_hosts").and_then(Value::as_bool) == Some(true) && st.get("profile_rule").is_none()
}

/// The line for a status from a broker before HS-89, which has no `allow_all_profiles`.
pub fn too_old(status: &Value) -> Option<String> {
    (!status.get("allow_all_profiles").is_some_and(Value::is_array)).then(|| "the broker is too old to build from a recipe (its status has no allow_all_profiles)".to_string())
}

/// Every check, each a line of its own; one whose input an earlier check refused is not made.
pub fn check(r: &Recipe, name: &str, f: &Facts) -> Verdict {
    let mut v = Verdict::default();
    let st = f.status;
    if let Some(line) = too_old(st) {
        v.problems.push(line);
        return v;
    }
    let bad = |v: &mut Verdict, key: &str, text: String| v.problems.push(format!("recipe.toml: {key}: {text}"));
    let profiles = names(st, "profiles");
    let grants = names(st, "grants");
    let sets = st.get("grant_sets").and_then(Value::as_object).cloned().unwrap_or_default();
    let set_names: Vec<String> = sets.keys().cloned().collect();
    let set_grants = |s: &str| -> Vec<String> { sets.get(s).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default() };

    // 1. The profiles the recipe names are yours. (`[sandbox]`'s against the build's, under the
    // widen rule, is the PUT's to judge after the script.)
    let unknown = |v: &mut Verdict, key: &str, named: &Profiles| -> bool {
        let first = named.names().iter().find(|n| !profiles.contains(*n));
        if let Some(n) = first {
            bad(v, key, format!("{n} is not one of your profiles ({})", list(&profiles)));
        }
        first.is_none()
    };
    let profile_known = unknown(&mut v, r.profile.key(), &r.profile);
    if let Some(p) = &r.sandbox.profile {
        unknown(&mut v, &format!("sandbox.{}", p.key()), p);
    }
    // 2. Grant sets, and the grants of [sandbox].
    let build_set_known = r.grant_set.as_ref().is_none_or(|s| set_names.contains(s));
    if let Some(s) = r.grant_set.as_ref().filter(|s| !set_names.contains(*s)) {
        bad(&mut v, "grant_set", format!("{s} is not one of your grant sets ({})", list(&set_names)));
    }
    let default_set_known = r.sandbox.grant_set.as_ref().is_none_or(|s| set_names.contains(s));
    if let Some(s) = r.sandbox.grant_set.as_ref().filter(|s| !set_names.contains(*s)) {
        bad(&mut v, "sandbox.grant_set", format!("{s} is not one of your grant sets ({})", list(&set_names)));
    }
    let known_defaults: Vec<&String> = r.sandbox.grants.iter().flatten().filter(|g| grants.contains(g)).collect();
    // A client that may send its own capabilities may name one the menu lacks: the build's create
    // and each create from the environment say who supplies it (proposal 0016, `R-106`). `wants`
    // are judged by nobody here: a name nobody supplies is left out.
    if !may_own(st) {
        for g in r.grants.iter().flatten().filter(|g| !grants.contains(g)) {
            bad(&mut v, "grants", format!("{g} is not one of your grants ({})", list(&grants)));
        }
        for g in r.sandbox.grants.iter().flatten().filter(|g| !grants.contains(g)) {
            bad(&mut v, "sandbox.grants", format!("{g} is not one of your grants ({})", list(&grants)));
        }
    }
    // 3. An upload is refused under a profile that allows every host.
    // Only a build list of one: the union of two or more is the broker's to judge at the create.
    if let [only] = r.profile.names() {
        if profile_known && names(st, "allow_all_profiles").contains(only) {
            bad(&mut v, r.profile.key(), format!("{only} allows every host, and the recipe's upload is refused under it"));
        }
    }
    // 4. The sizes, and the timeout, within the caps.
    let caps = st.get("caps").cloned().unwrap_or(Value::Null);
    let mem_max = fields::read(&caps, fields::MEM_MAX_READ);
    let disk_max = fields::read(&caps, fields::DISK_MAX_READ);
    let size = |mib: u64| fmt_bytes(mib * MIB);
    let over = |v: &mut Verdict, key: &str, shown: &Option<(String, u64)>, cap: Option<u64>, cap_name: &str| {
        if let (Some((_, mib)), Some(cap)) = (shown, cap) {
            if *mib > cap {
                bad(v, key, format!("{} is over your {cap_name} ({})", size(*mib), size(cap)));
            }
        }
    };
    over(&mut v, "mem", &r.mem, mem_max, "mem_mib_max");
    over(&mut v, "disk", &r.disk, disk_max, "disk_mib_max");
    over(&mut v, "sandbox.mem", &r.sandbox.mem, mem_max, "mem_mib_max");
    if let (Some((_, ms)), Some(cap)) = (&r.timeout, caps.get("timeout_max_ms").and_then(Value::as_u64)) {
        if *ms > cap {
            bad(&mut v, "timeout", format!("{} is over your timeout_max_ms ({})", fmt_ms(*ms), fmt_ms(cap)));
        }
    }
    // 5. `from`: one of yours, and the disk not below its own.
    if let Some(from) = &r.from {
        match f.from {
            None => bad(&mut v, "from", format!("{from} is not one of your environments")),
            Some(e) => {
                if let (Some((_, disk)), Some(beneath)) = (&r.disk, fields::read(e, fields::DISK_READ)) {
                    if *disk < beneath {
                        bad(&mut v, "disk", format!("{} is below {from}'s disk ({})", size(*disk), size(beneath)));
                    }
                }
                if e.get("stale").and_then(Value::as_bool) == Some(true) {
                    v.notes.push(format!("{from} is stale, so {name} will be too; build {from} again, then {name}, to clear it"));
                }
            }
        }
    }
    // 6, 7. Your client may keep sandboxes, and a new name has room.
    let environments_max = caps.get("environments_max").and_then(Value::as_u64);
    // A trusted client's broker leaves `environments_max` out when the client has no count; a
    // `null` is a client that may keep nothing, and so is a missing one from any other client.
    let trusted = st.get("trusted").and_then(Value::as_bool) == Some(true);
    if caps.get("environments_max").is_some_and(Value::is_null) || (caps.get("environments_max").is_none() && !trusted) {
        v.problems.push("your client may not keep sandboxes, so it can build no environment".into());
    } else if let (None, Some(max)) = (f.existing, environments_max) {
        let held = st.pointer("/usage/environments").and_then(Value::as_u64).unwrap_or(0);
        if max == 0 {
            v.problems.push(format!("{name} would be a new environment, and your client may hold none (environments_max is 0)"));
        } else if held >= max {
            v.problems.push(format!("{name} would be a new environment, and you hold {held} of {max} (environments_max)"));
        }
    }
    // 8. The grants of [sandbox] against the build's, under the client's widen rule. A trusted
    // client's status names no rule unless its config writes one: the broker does not judge its
    // defaults against the build's, and nor does this.
    if !trusted || st.get("profile_rule").is_some() {
        widen(&mut v, r, st, &WidenFacts { set_grants: &set_grants, build_set_known, default_set_known, known_defaults: &known_defaults });
    }
    // 9. The upload's size.
    if let Some(cap) = caps.get("upload_max_bytes").and_then(Value::as_u64) {
        if f.packed_bytes > cap {
            v.problems.push(format!("the recipe directory packs to {}, over your upload cap ({})", fmt_bytes(f.packed_bytes), fmt_bytes(cap)));
        }
    }
    // 10. A recipe that lists `allow`, at either level, is from a client that may name its own
    // hosts (`own_hosts` in its status, HS-157). Anything but `true` (a broker without the
    // key included) refuses, one line for each key, naming the hosts.
    if st.get("own_hosts").and_then(Value::as_bool) != Some(true) {
        let mut refuse = |key: &str, hosts: &[String]| {
            if !hosts.is_empty() {
                bad(&mut v, key, format!("your client may not name its own hosts ({}); a profile from the operator that allows them would do", hosts.join(", ")));
            }
        };
        refuse(ALLOW_KEY, &r.allow);
        refuse(&format!("sandbox.{ALLOW_KEY}"), r.sandbox.allow.as_deref().unwrap_or_default());
    }
    v
}

struct WidenFacts<'a> {
    set_grants: &'a dyn Fn(&str) -> Vec<String>,
    build_set_known: bool,
    default_set_known: bool,
    known_defaults: &'a [&'a String],
}

/// The rule the broker makes at the `PUT`: the build's grants are its top-level `grants` and its
/// `grant_set`'s, or none; the defaults' are `sandbox.grants` or `sandbox.grant_set`'s. With
/// neither nothing is judged (proposal 0016, `R-106`): what a create from it that names none gets
/// (the supplied `wants`, or with no `wants` the default set) is judged at that create. Under `tighten-only` each default must be one of the build's;
/// under `own-profiles` an explicit list must be empty or within the build's, and a named set is
/// always allowed.
fn widen(v: &mut Verdict, r: &Recipe, st: &Value, w: &WidenFacts) {
    if !w.build_set_known {
        return;
    }
    let build: BTreeSet<String> = r.grant_set.as_deref().map(w.set_grants).unwrap_or_default().into_iter().chain(r.grants.iter().flatten().cloned()).collect();
    let has = |build: &BTreeSet<String>| format!("the build has {}", if build.is_empty() { "none".to_string() } else { build.iter().cloned().collect::<Vec<_>>().join(", ") });
    let tighten = st.get("profile_rule").and_then(Value::as_str) != Some("own-profiles");
    let d: &Defaults = &r.sandbox;
    let line = |v: &mut Verdict, key: &str, g: &str, build: &BTreeSet<String>| {
        v.problems.push(format!(
            "recipe.toml: {key}: under tighten-only a sandbox made from it may hold only the build's grants, and {g} is not one ({})",
            has(build)
        ));
    };
    match (&d.grants, &d.grant_set) {
        (Some(_), _) => {
            if tighten {
                for g in w.known_defaults.iter().filter(|g| !build.contains(**g)) {
                    line(v, "sandbox.grants", g, &build);
                }
            } else if w.known_defaults.iter().any(|g| !build.contains(*g)) {
                v.problems.push("recipe.toml: sandbox.grants: under own-profiles a list of grants must be empty or within the build's; name a grant_set instead".into());
            }
        }
        (None, Some(s)) => {
            if tighten && w.default_set_known {
                for g in (w.set_grants)(s).iter().filter(|g| !build.contains(*g)) {
                    line(v, "sandbox.grant_set", g, &build);
                }
            }
        }
        (None, None) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipe::{Keep, Recipe};
    use serde_json::json;

    fn status() -> Value {
        json!({"profile_rule": "tighten-only", "profiles": ["deny-all", "deps-rust", "github", "open"], "allow_all_profiles": ["open"],
               "grants": ["gh.read", "gh.write"], "grant_sets": {"read": ["gh.read"], "write": ["gh.read", "gh.write"]},
               "default_grant_set": null, "usage": {"environments": 0},
               "caps": {"mem_mib_max": 2048, "disk_mib_max": 8192, "timeout_max_ms": 2_700_000, "upload_max_bytes": 33_554_432, "environments_max": 2}})
    }

    fn recipe() -> Recipe {
        Recipe {
            name: None,
            include: Vec::new(),
            setup: "setup.sh".into(),
            profile: "deps-rust".into(),
            allow: Vec::new(),
            grant_set: None,
            grants: None,
            describe: Default::default(),
            from: None,
            vcpus: None,
            mem: None,
            disk: None,
            timeout: None,
            killed_first: false,
            keep_failed_ms: 86_400_000,
            sandbox: Defaults::default(),
        }
    }

    fn run(r: &Recipe, st: &Value, existing: Option<&Value>, from: Option<&Value>, packed: u64) -> Verdict {
        check(r, "rust-web", &Facts { status: st, existing, from, packed_bytes: packed })
    }

    fn lines(r: &Recipe, st: &Value) -> Vec<String> {
        run(r, st, None, None, 0).problems
    }

    /// HS-158: a recipe's `allow` needs a client that may name its own hosts, one line a key.
    #[test]
    fn a_recipe_that_lists_hosts_needs_own_hosts() {
        let mut st = status();
        let mut r = recipe();
        // None listed: nothing is asked of the status, whatever it says.
        assert!(lines(&r, &st).is_empty());
        r.allow = vec!["index.crates.io".into(), "static.crates.io".into()];
        r.sandbox.allow = Some(vec!["api.example.com".into()]);
        let refused = vec![
            "recipe.toml: allow: your client may not name its own hosts (index.crates.io, static.crates.io); a profile from the operator that allows them would do".to_string(),
            "recipe.toml: sandbox.allow: your client may not name its own hosts (api.example.com); a profile from the operator that allows them would do".to_string(),
        ];
        // The key missing (an older broker), false (profiles written), and not a boolean.
        assert_eq!(lines(&r, &st), refused, "no key");
        for no in [json!(false), json!(null), json!("yes")] {
            st["own_hosts"] = no;
            assert_eq!(lines(&r, &st), refused);
        }
        st["own_hosts"] = json!(true);
        assert!(lines(&r, &st).is_empty());
        // One level alone is one line.
        st["own_hosts"] = json!(false);
        r.sandbox.allow = None;
        assert_eq!(lines(&r, &st), refused[..1]);
        r.allow.clear();
        r.sandbox.allow = Some(vec!["api.example.com".into()]);
        assert_eq!(lines(&r, &st), refused[1..]);
        // `allow` alone: no profile named, none looked up.
        r.profile = Profiles::default();
        r.allow = vec!["index.crates.io".into()];
        r.sandbox.allow = None;
        st["own_hosts"] = json!(true);
        assert!(lines(&r, &st).is_empty());
    }

    #[test]
    fn preflight_checks() {
        let st = status();
        assert_eq!(run(&recipe(), &st, None, None, 1000), Verdict::default(), "a recipe that passes says nothing");
        // Each check alone, with its exact line.
        let mut r = recipe();
        r.profile = "deps-go".into();
        assert_eq!(lines(&r, &st), ["recipe.toml: profile: deps-go is not one of your profiles (deny-all, deps-rust, github, open)"]);
        let mut r = recipe();
        r.grant_set = Some("push".into());
        assert_eq!(lines(&r, &st), ["recipe.toml: grant_set: push is not one of your grant sets (read, write)"]);
        let mut r = recipe();
        r.sandbox.grants = Some(vec!["gh.admin".into()]);
        assert_eq!(lines(&r, &st), ["recipe.toml: sandbox.grants: gh.admin is not one of your grants (gh.read, gh.write)"]);
        let mut r = recipe();
        r.sandbox.grant_set = Some("push".into());
        assert_eq!(lines(&r, &st), ["recipe.toml: sandbox.grant_set: push is not one of your grant sets (read, write)"], "an unknown set is not judged again under widen");
        // The build's own list is judged as the sandbox's (proposal 0016, `R-93`); `wants` never.
        let mut r = recipe();
        r.grants = Some(vec!["gh.admin".into()]);
        r.sandbox.wants = Some(vec!["tracker.write".into()]);
        assert_eq!(lines(&r, &st), ["recipe.toml: grants: gh.admin is not one of your grants (gh.read, gh.write)"]);
        // A client that may send its own capabilities names any: its own file may supply them.
        let mut mine = st.clone();
        mine["trusted"] = json!(true);
        mine["own_hosts"] = json!(true);
        mine.as_object_mut().unwrap().remove("profile_rule");
        assert!(may_own(&mine) && !may_own(&st));
        r.sandbox.grants = Some(vec!["repo.push".into()]);
        assert_eq!(lines(&r, &mine), Vec::<String>::new());
        let none = json!({"profiles": [], "allow_all_profiles": [], "grants": [], "grant_sets": {}, "caps": {"environments_max": 1}, "usage": {}});
        let mut r = recipe();
        r.grant_set = Some("read".into());
        assert_eq!(
            lines(&r, &none),
            ["recipe.toml: profile: deps-rust is not one of your profiles (none)", "recipe.toml: grant_set: read is not one of your grant sets (none)"]
        );
        let mut r = recipe();
        r.profile = "open".into();
        assert_eq!(lines(&r, &st), ["recipe.toml: profile: open allows every host, and the recipe's upload is refused under it"]);
        let mut r = recipe();
        r.mem = Some(("4G".into(), 4096));
        r.disk = Some(("16G".into(), 16384));
        r.sandbox.mem = Some(("3G".into(), 3072));
        r.timeout = Some(("2h".into(), 7_200_000));
        assert_eq!(
            lines(&r, &st),
            [
                "recipe.toml: mem: 4 GiB is over your mem_mib_max (2 GiB)",
                "recipe.toml: disk: 16 GiB is over your disk_mib_max (8 GiB)",
                "recipe.toml: sandbox.mem: 3 GiB is over your mem_mib_max (2 GiB)",
                "recipe.toml: timeout: 2h is over your timeout_max_ms (45m)",
            ]
        );
        // `from`: not yours; and a disk below its own, and the stale note.
        let mut r = recipe();
        r.from = Some("rust-base".into());
        r.disk = Some(("4G".into(), 4096));
        assert_eq!(lines(&r, &st), ["recipe.toml: from: rust-base is not one of your environments"], "no disk check against an unknown from");
        let base = json!({"name": "rust-base", "disk_mib": 8192, "stale": false});
        let v = run(&r, &st, None, Some(&base), 0);
        assert_eq!(v.problems, ["recipe.toml: disk: 4 GiB is below rust-base's disk (8 GiB)"]);
        assert!(v.notes.is_empty());
        r.disk = None;
        let stale = json!({"name": "rust-base", "disk_mib": 8192, "stale": true});
        let v = run(&r, &st, None, Some(&stale), 0);
        assert_eq!((v.problems, v.notes), (vec![], vec!["rust-base is stale, so rust-web will be too; build rust-base again, then rust-web, to clear it".to_string()]));
        let unknown = json!({"name": "rust-base", "disk_mib": 8192, "stale": null});
        assert!(run(&r, &st, None, Some(&unknown), 0).notes.is_empty(), "a stale the broker cannot tell is no note");
        // The room: null refuses any build, a replacement included; 0 and a full count refuse a new name only.
        let mut null = status();
        null["caps"]["environments_max"] = Value::Null;
        let refused = "your client may not keep sandboxes, so it can build no environment";
        assert_eq!(lines(&recipe(), &null), [refused]);
        assert_eq!(run(&recipe(), &null, Some(&json!({})), None, 0).problems, [refused]);
        let mut zero = status();
        zero["caps"]["environments_max"] = json!(0);
        assert_eq!(lines(&recipe(), &zero), ["rust-web would be a new environment, and your client may hold none (environments_max is 0)"]);
        assert!(run(&recipe(), &zero, Some(&json!({})), None, 0).problems.is_empty());
        let mut full = status();
        full["usage"]["environments"] = json!(2);
        assert_eq!(lines(&recipe(), &full), ["rust-web would be a new environment, and you hold 2 of 2 (environments_max)"]);
        assert!(run(&recipe(), &full, Some(&json!({})), None, 0).problems.is_empty(), "a replacement needs no room");
        // The upload.
        assert_eq!(run(&recipe(), &st, None, None, 40 << 20).problems, ["the recipe directory packs to 40 MiB, over your upload cap (32 MiB)"]);
        // The mem/disk caps are read by either of the renamed names.
        let mut old = status();
        old["caps"] = json!({"mem_mb_max": 1024, "environments_max": 2});
        let mut r = recipe();
        r.mem = Some(("2G".into(), 2048));
        assert_eq!(lines(&r, &old), ["recipe.toml: mem: 2 GiB is over your mem_mib_max (1 GiB)"]);
        // A status without allow_all_profiles: one line, and no other check.
        let mut ancient = status();
        ancient.as_object_mut().unwrap().remove("allow_all_profiles");
        let mut r = recipe();
        r.profile = "nope".into();
        r.mem = Some(("99G".into(), 99 * 1024));
        assert_eq!(lines(&r, &ancient), ["the broker is too old to build from a recipe (its status has no allow_all_profiles)"]);
        // `sandbox.profile` is one of yours, as `profile` is; its width against the build's is the PUT's.
        let mut r = recipe();
        r.sandbox.profile = Some("deps-go".into());
        assert_eq!(lines(&r, &st), [format!("recipe.toml: sandbox.profile: deps-go is not one of your profiles ({})", list(&names(&st, "profiles")))]);
        r.sandbox.profile = Some("open".into());
        assert!(lines(&r, &st).is_empty(), "a known, wider one is left to the PUT");
        // An allow-all `profile` that is not yours is not said to allow every host as well.
        let mut r = recipe();
        r.profile = "nope".into();
        let mut st3 = status();
        st3["allow_all_profiles"] = json!(["nope"]);
        assert_eq!(lines(&r, &st3).len(), 1);
        // Everything at once, in docs/cli.md's order.
        let mut r = recipe();
        r.profile = "open".into();
        r.mem = Some(("4G".into(), 4096));
        r.from = Some("rust-base".into());
        let mut st2 = full.clone();
        st2["caps"]["upload_max_bytes"] = json!(100);
        let all = run(&r, &st2, None, None, 1000).problems;
        assert_eq!(
            all,
            [
                "recipe.toml: profile: open allows every host, and the recipe's upload is refused under it",
                "recipe.toml: mem: 4 GiB is over your mem_mib_max (2 GiB)",
                "recipe.toml: from: rust-base is not one of your environments",
                "rust-web would be a new environment, and you hold 2 of 2 (environments_max)",
                "the recipe directory packs to 1000 B, over your upload cap (100 B)",
            ]
        );
    }

    #[test]
    fn preflight_grants_under_the_widen_rule() {
        let g = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let mut st = status();
        // tighten-only: each default one of the build's.
        let mut r = recipe();
        r.sandbox.grants = g(&["gh.read"]);
        assert_eq!(lines(&r, &st), ["recipe.toml: sandbox.grants: under tighten-only a sandbox made from it may hold only the build's grants, and gh.read is not one (the build has none)"]);
        r.grant_set = Some("write".into());
        assert!(lines(&r, &st).is_empty());
        r.grant_set = Some("read".into());
        r.sandbox.grants = g(&["gh.read", "gh.write"]);
        assert_eq!(lines(&r, &st), ["recipe.toml: sandbox.grants: under tighten-only a sandbox made from it may hold only the build's grants, and gh.write is not one (the build has gh.read)"]);
        r.sandbox.grants = g(&[]);
        assert!(lines(&r, &st).is_empty(), "grants = [] is within anything");
        // A set of defaults.
        let mut r = recipe();
        r.sandbox.grant_set = Some("read".into());
        assert_eq!(lines(&r, &st), ["recipe.toml: sandbox.grant_set: under tighten-only a sandbox made from it may hold only the build's grants, and gh.read is not one (the build has none)"]);
        // Neither key: nothing is judged; the default set is a create's (proposal 0016, `R-106`).
        st["default_grant_set"] = json!("read");
        let r = recipe();
        assert!(lines(&r, &st).is_empty());
        let mut ok = recipe();
        ok.grant_set = Some("read".into());
        assert!(lines(&ok, &st).is_empty());
        let mut ok = recipe();
        ok.sandbox.grants = g(&[]);
        assert!(lines(&ok, &st).is_empty());
        // own-profiles: an explicit list must be empty or within the build's; a set is allowed, and so is the default one.
        st["profile_rule"] = json!("own-profiles");
        assert!(lines(&recipe(), &st).is_empty());
        let mut r = recipe();
        r.sandbox.grant_set = Some("write".into());
        assert!(lines(&r, &st).is_empty());
        let mut r = recipe();
        r.sandbox.grants = g(&["gh.read"]);
        assert_eq!(lines(&r, &st), ["recipe.toml: sandbox.grants: under own-profiles a list of grants must be empty or within the build's; name a grant_set instead"]);
        r.grant_set = Some("write".into());
        assert!(lines(&r, &st).is_empty());
        r.sandbox.keep = Keep::Yes;
        assert!(lines(&r, &st).is_empty());
    }

    /// K8: a limit met exactly is within it; one over is not.
    #[test]
    fn preflight_boundaries_are_inclusive() {
        let st = status();
        let mut r = recipe();
        r.mem = Some(("2G".into(), 2048));
        r.disk = Some(("8G".into(), 8192));
        r.sandbox.mem = Some(("2G".into(), 2048));
        r.timeout = Some(("45m".into(), 2_700_000));
        assert!(run(&r, &st, None, None, 33_554_432).problems.is_empty(), "every limit exactly met");
        r.mem = Some(("2049M".into(), 2049));
        assert_eq!(lines(&r, &st).len(), 1);
        r.mem = None;
        r.disk = Some(("8193M".into(), 8193));
        assert_eq!(lines(&r, &st).len(), 1);
        r.disk = None;
        r.timeout = Some(("2700001ms".into(), 2_700_001));
        assert_eq!(lines(&r, &st).len(), 1);
        r.timeout = None;
        assert_eq!(run(&r, &st, None, None, 33_554_433).problems.len(), 1);
        // `from`'s disk: equal is not below.
        let mut r = recipe();
        r.from = Some("rust-base".into());
        r.disk = Some(("8G".into(), 8192));
        let base = json!({"name": "rust-base", "disk_mib": 8192, "stale": false});
        assert!(run(&r, &st, None, Some(&base), 0).problems.is_empty());
        r.disk = Some(("8191M".into(), 8191));
        assert_eq!(run(&r, &st, None, Some(&base), 0).problems.len(), 1);
        // The room: one short of the max is room, the max is none.
        let mut one = status();
        one["usage"]["environments"] = json!(1);
        assert!(lines(&recipe(), &one).is_empty());
        one["usage"]["environments"] = json!(2);
        assert_eq!(lines(&recipe(), &one).len(), 1);
    }

    /// K8: an `allow_all_profiles` that is null or not a list is a broker too old.
    #[test]
    fn a_status_whose_allow_all_profiles_is_not_a_list_is_too_old() {
        let line = "the broker is too old to build from a recipe (its status has no allow_all_profiles)";
        for bad in [Value::Null, json!("open"), json!({"open": true}), json!(1)] {
            let mut st = status();
            st["allow_all_profiles"] = bad;
            assert_eq!(lines(&recipe(), &st), [line]);
        }
        let mut st = status();
        st["allow_all_profiles"] = json!([]);
        assert!(lines(&recipe(), &st).is_empty());
    }

    /// K8: the grant cases the widen rule has more than one answer for.
    #[test]
    fn preflight_grant_cases() {
        let g = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let mut st = status();
        // An unknown build grant_set is its own line and suppresses the widen judgment.
        let mut r = recipe();
        r.grant_set = Some("nope".into());
        r.sandbox.grants = g(&["gh.read"]);
        assert_eq!(lines(&r, &st), ["recipe.toml: grant_set: nope is not one of your grant sets (read, write)"]);
        // One unknown and one known widening grant: the unknown is a line, the known one is judged.
        let mut r = recipe();
        r.sandbox.grants = g(&["gh.admin", "gh.read"]);
        let got = lines(&r, &st);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].contains("gh.admin is not one of your grants") && got[1].contains("gh.read is not one"), "{got:?}");
        // own-profiles with `grants = []`: always allowed, with a default set that the build lacks.
        st["profile_rule"] = json!("own-profiles");
        st["default_grant_set"] = json!("write");
        let mut r = recipe();
        r.sandbox.grants = g(&[]);
        assert!(lines(&r, &st).is_empty());
        // tighten-only with the default set wider than a non-empty build set: not judged here.
        st["profile_rule"] = json!("tighten-only");
        st["default_grant_set"] = json!("write");
        let mut r = recipe();
        r.grant_set = Some("read".into());
        assert!(lines(&r, &st).is_empty());
    }

    /// K8: the renamed caps are read by either name.
    #[test]
    fn the_older_names_of_the_caps_and_the_disk_are_read() {
        let mut st = status();
        st["caps"] = json!({"disk_mb_max": 1024, "environments_max": 2});
        let mut r = recipe();
        r.disk = Some(("2G".into(), 2048));
        assert_eq!(lines(&r, &st), ["recipe.toml: disk: 2 GiB is over your disk_mib_max (1 GiB)"]);
        let st = status();
        let mut r = recipe();
        r.from = Some("rust-base".into());
        r.disk = Some(("1G".into(), 1024));
        let base = json!({"name": "rust-base", "disk_mb": 4096, "stale": false});
        assert_eq!(run(&r, &st, None, Some(&base), 0).problems, ["recipe.toml: disk: 1 GiB is below rust-base's disk (4 GiB)"]);
    }

    /// HS-87: a list of profiles, in the preflight.
    #[test]
    fn profile_lists() {
        let st = status();
        let list = |v: &[&str]| Profiles::list(v.iter().map(|s| s.to_string()).collect());
        let all = list(&["deny-all", "deps-rust", "github", "open"]).names().join(", ");
        // The first name that is not one of the client's, in the order given, one line a key.
        let mut r = recipe();
        r.profile = list(&["deps-rust", "nope", "also-nope"]);
        r.sandbox.profile = Some(list(&["zzz", "github", "yyy"]));
        assert_eq!(
            lines(&r, &st),
            [
                format!("recipe.toml: profiles: nope is not one of your profiles ({all})"),
                format!("recipe.toml: sandbox.profiles: zzz is not one of your profiles ({all})"),
            ]
        );
        // A list of names that are all the client's passes, [sandbox]'s too.
        r.profile = list(&["github", "deps-rust"]);
        r.sandbox.profile = Some(list(&["deps-rust"]));
        assert_eq!(lines(&r, &st), Vec::<String>::new());
        // An allow-all profile alone in a list is refused as `profile` is, under `profiles`.
        r.profile = list(&["open"]);
        assert_eq!(lines(&r, &st), ["recipe.toml: profiles: open allows every host, and the recipe's upload is refused under it"]);
        // With another name it is the broker's to judge at the create: not refused here. (Nor `deny-all`.)
        r.profile = list(&["open", "github"]);
        assert_eq!(lines(&r, &st), Vec::<String>::new());
        r.profile = list(&["deny-all", "github"]);
        assert_eq!(lines(&r, &st), Vec::<String>::new());
        // An allow-all `[sandbox]` list is the PUT's, as `sandbox.profile` is.
        r.profile = list(&["github"]);
        r.sandbox.profile = Some(list(&["open"]));
        assert_eq!(lines(&r, &st), Vec::<String>::new());
    }
    /// A trusted client's status (SPEC.md, *Trusted clients*): `trusted`, no `profile_rule`
    /// unless its config writes `widen`, and every cap it has no limit of its own for left out.
    fn trusted_status() -> Value {
        json!({"trusted": true, "profiles": ["deny-all", "deps-rust", "github"], "allow_all_profiles": [],
               "grants": ["gh.read", "gh.write"], "grant_sets": {"read": ["gh.read"], "write": ["gh.read", "gh.write"]},
               "default_grant_set": null, "usage": {"environments": 5},
               "caps": {"upload_max_bytes": 33_554_432, "persistent_allowed": true}})
    }

    #[test]
    fn a_trusted_clients_left_out_caps_are_no_check_and_no_count() {
        let st = trusted_status();
        // No `environments_max` in a trusted client's answer is no count, not "may keep nothing";
        // a size or a timeout over what a client it is not would be held to is no check here.
        let mut r = recipe();
        r.mem = Some(("64G".into(), 65536));
        r.disk = Some(("512G".into(), 524_288));
        r.sandbox.mem = Some(("32G".into(), 32768));
        r.timeout = Some(("48h".into(), 172_800_000));
        assert_eq!(run(&r, &st, None, None, 1000), Verdict::default());
        // The grants against the build's are not judged: no `profile_rule`, no rule.
        let mut r = recipe();
        r.sandbox.grants = Some(vec!["gh.write".into()]);
        assert_eq!(run(&r, &st, None, None, 1000), Verdict::default());
        // The same status as a client without the key's: missing `environments_max` is "may keep nothing".
        let mut plain = trusted_status();
        plain.as_object_mut().unwrap().remove("trusted");
        assert_eq!(lines(&recipe(), &plain), ["your client may not keep sandboxes, so it can build no environment"]);
        // A `null` is a client that keeps nothing, trusted or not.
        let mut none = trusted_status();
        none["caps"]["environments_max"] = Value::Null;
        assert_eq!(lines(&recipe(), &none), ["your client may not keep sandboxes, so it can build no environment"]);
        // A cap it writes holds: a count full, a rule written, a size.
        let mut written = trusted_status();
        written["caps"]["environments_max"] = json!(5);
        written["caps"]["mem_mib_max"] = json!(1024);
        written["profile_rule"] = json!("tighten-only");
        let mut r = recipe();
        r.mem = Some(("4G".into(), 4096));
        r.sandbox.grants = Some(vec!["gh.write".into()]);
        assert_eq!(
            lines(&r, &written),
            [
                "recipe.toml: mem: 4 GiB is over your mem_mib_max (1 GiB)",
                "rust-web would be a new environment, and you hold 5 of 5 (environments_max)",
                "recipe.toml: sandbox.grants: under tighten-only a sandbox made from it may hold only the build's grants, and gh.write is not one (the build has none)",
            ]
        );
    }
}
