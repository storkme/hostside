//! The broker's reading of a grant's `limits` (`hostsided::config::GrantLimits`) is the
//! gateway's (`hostside_gateway::config::Limits`) in a second crate (HS-120): the broker
//! refuses at load what the gateway would refuse at the registration, and takes what it takes.
//! The two types are one, and this holds them together. The gateway's is the authority; change
//! both together, or: a key renamed, added or removed fails the build of this file, naming it; a
//! value type changed, or a key added to the gateway's alone, fails the run, naming the key.
//!
//! What neither type sees is the value's size against the menu's ceiling, and the rule that a
//! limit is at least 1: those are the gateway's `judge` at the registration, and hostside-check's
//! before it (`check`, tests/checks.rs). The broker does not read the menu, so it does not judge
//! a value; that division is pinned here too. And the one value the gateway's type would not
//! refuse, a TOML float that is not finite (`nan`, `inf`), which JSON makes `null` of, and so a
//! limit left out: the broker refuses it on the table as written, where it is still itself. So
//! with an array in the place of the table, whose items the type reads as the keys in order
//! (HS-120's recheck). The types are as they were: what the gateway makes of a registration is
//! not the ticket's to change; the config files are what refuse.

use hostside_gateway::config::{Config as GatewayConfig, GrantError, Limits as GatewayLimits};
use hostsided::config::{Config as BrokerConfig, GrantLimits};
use serde_json::{json, Value};

/// The keys a reading names when it refuses an unknown one: serde's message for an
/// unknown field, "unknown field `x`, expected one of `a`, `b`", lists them all, in the
/// type's order.
fn keys_named_by(e: serde_json::Error) -> Vec<String> {
    let text = e.to_string();
    assert!(text.starts_with("unknown field `zzz`, expected one of "), "{text}");
    text.split('`')
        .skip(1)
        .step_by(2)
        .skip(1)
        .map(str::to_string)
        .collect()
}

/// Both readings of a `limits` table: whether the broker takes it, and whether the gateway does.
fn taken(limits: &Value) -> (Result<GrantLimits, serde_json::Error>, Result<GatewayLimits, serde_json::Error>) {
    (
        serde_json::from_value::<GrantLimits>(limits.clone()),
        serde_json::from_value::<GatewayLimits>(limits.clone()),
    )
}

/// The values each key is tried with: whole numbers at the edges of what a JSON number and
/// each type's bits can hold, and a value of every other kind. (The value, as a test shows it.)
fn values() -> Vec<(&'static str, Value)> {
    vec![
        ("1", json!(1)),
        ("0", json!(0)),
        ("2^32 - 1", json!(4294967295u64)),
        ("2^32", json!(4294967296u64)),
        ("2^63 - 1", json!(9223372036854775807u64)),
        ("2^64 - 1", json!(u64::MAX)),
        ("-1", json!(-1)),
        ("-2^63", json!(i64::MIN)),
        ("1.5", json!(1.5)),
        ("1.0", json!(1.0)),
        ("\"1\"", json!("1")),
        ("\"\"", json!("")),
        ("true", json!(true)),
        ("false", json!(false)),
        ("null", json!(null)),
        ("[]", json!([])),
        ("[1]", json!([1])),
        ("{}", json!({})),
        ("{\"a\": 1}", json!({"a": 1})),
    ]
}

#[test]
fn the_two_readings_name_the_same_keys() {
    // The broker's list, the broker's own refusal, the gateway's refusal: one order, one set.
    let expected: Vec<String> = GrantLimits::KEYS.iter().map(|k| k.to_string()).collect();
    let broker = keys_named_by(serde_json::from_value::<GrantLimits>(json!({"zzz": 1})).unwrap_err());
    let gateway = keys_named_by(serde_json::from_value::<GatewayLimits>(json!({"zzz": 1})).unwrap_err());
    assert_eq!(broker, expected, "the broker's type names the keys it lists");
    assert_eq!(gateway, expected, "the gateway's type names the keys the broker lists: change GrantLimits with it");
    // The gateway's list in the order the gateway's type has them, which serde's message keeps.
    assert_eq!(broker, gateway);
    // The broker's own message to operators names the same keys, in that order.
    assert_eq!(
        GrantLimits::KEYS.join(", "),
        "per_day, per_minute, concurrent, body_max_bytes, response_max_bytes",
        "docs/cap.md, *Grants*"
    );
    // A table with every key, and one with none: both take them.
    for whole in [json!({}), json!({"per_day": 1, "per_minute": 2, "concurrent": 3, "body_max_bytes": 4, "response_max_bytes": 5})] {
        let (b, g) = taken(&whole);
        assert_eq!(b.is_ok(), g.is_ok(), "{whole}: both take it, or neither does");
        assert!(b.is_ok(), "{whole}: the broker takes it");
    }
}

#[test]
fn the_two_readings_take_the_same_values_for_each_key() {
    for key in GrantLimits::KEYS {
        let mut both_take = 0;
        let mut both_refuse = 0;
        for (shown, value) in values() {
            let (b, g) = taken(&json!({ key: value }));
            assert_eq!(
                b.is_ok(),
                g.is_ok(),
                "{key} = {shown}: the broker {} and the gateway {}: one type, in two crates",
                if b.is_ok() { "takes it" } else { "refuses it" },
                if g.is_ok() { "takes it" } else { "refuses it" }
            );
            if b.is_ok() {
                both_take += 1;
                // Taken alike, and as the same numbers: field for field, in the type's order.
                let (b, g) = (b.unwrap(), g.unwrap());
                assert_eq!(
                    json!([b.per_day, b.per_minute, b.concurrent, b.body_max_bytes, b.response_max_bytes]),
                    json!([g.per_day, g.per_minute, g.concurrent, g.body_max_bytes, g.response_max_bytes]),
                    "{key} = {shown}"
                );
            } else {
                both_refuse += 1;
            }
        }
        assert!(both_take > 0 && both_refuse > 0, "{key}: a value each way, or this test says nothing");
    }
    // The one key with 32 bits, and the four with 64: a whole number past the bits is refused for its size.
    assert!(taken(&json!({"concurrent": 4294967296u64})).0.is_err());
    assert!(taken(&json!({"per_day": u64::MAX})).0.is_ok());
    // A value that is no table: both refuse it alike. (Except serde's form of a struct as a
    // sequence, `[1, 2]`, which both take alike too, the items as the keys in order: the broker
    // never asks, as `Config::validate` refuses a `limits` that is no table first, and the
    // gateway's config too for a host caller's (HS-120's recheck); what the runner registers
    // is read as it was, not this ticket's to change. Tests of crates/broker and crates/cap-gateway.)
    for (shown, not_a_table) in [
        ("\"x\"", json!("x")),
        ("5", json!(5)),
        ("null", json!(null)),
        ("true", json!(true)),
    ] {
        let (b, g) = taken(&not_a_table);
        assert_eq!(
            b.is_ok(),
            g.is_ok(),
            "{shown}: the broker {} and the gateway {}: one type, in two crates",
            if b.is_ok() { "takes it" } else { "refuses it" },
            if g.is_ok() { "takes it" } else { "refuses it" }
        );
        assert!(b.is_err(), "{shown}: the broker's type refuses it");
    }
    assert!(taken(&json!([1, 2, 3, 4, 5])).0.is_ok(), "a struct from a sequence: serde's form, refused by `Config::validate` first");
}

#[test]
fn a_limit_given_as_null_is_read_as_left_out_by_both_as_it_always_was() {
    // The rule of HS-120: what the gateway does with a JSON registration from the runner is as on
    // main. A limit given as `null` was read as omitted there (a round of the ticket refused it
    // as `bad_limits`: reverted), and the broker's mirror reads it the same. That reading is
    // why the config files refuse a `nan` before it becomes one (tests above and of the broker).
    for (shown, limits) in [("{\"per_day\": null}", json!({"per_day": null})), ("{\"per_day\": null, \"per_minute\": 1}", json!({"per_day": null, "per_minute": 1}))] {
        let (b, g) = taken(&limits);
        let (b, g) = (b.unwrap(), g.unwrap());
        assert_eq!(b.per_day, None, "{shown}: the broker's type reads `null` as left out");
        assert_eq!(g.per_day, None, "{shown}: so does the gateway's");
        assert_eq!(json!([b.per_day, b.per_minute]), json!([g.per_day, g.per_minute]), "{shown}");
    }
    let gateway = GatewayConfig::parse(GATEWAY).unwrap();
    let push = &gateway.capabilities["git.push"];
    let g = push.judge(&json!({"scope": {"repos": ["example-org/example-repo"], "branch_prefix": "bot/"}, "limits": {"per_day": null, "concurrent": 1}})).unwrap();
    assert_eq!((g.limits.per_day, g.limits.concurrent), (Some(10), 1), "the ceiling's per_day, the grant's concurrent: not `bad_limits`");
}

#[test]
fn a_key_neither_takes_is_refused_by_both_in_the_same_words() {
    for key in ["per_week", "rpm", "max_secs", "pack_max_bytes", "Per_Day", "per_day ", ""] {
        let (b, g) = taken(&json!({ key: 1 }));
        let (b, g) = (b.unwrap_err().to_string(), g.unwrap_err().to_string());
        assert_eq!(b, g, "{key:?}: the gateway's reason is the broker's");
        assert!(b.starts_with(&format!("unknown field `{key}`, expected one of `per_day`")), "{b}");
    }
}

#[test]
fn what_the_broker_takes_the_gateway_judges_and_the_rest_is_theirs() {
    // What the broker refuses at load (its own line, naming the client, the grant and the key)
    // the gateway refuses at the registration, with its word; what the broker takes the gateway
    // may still refuse for the value alone, which the broker does not read.
    let gateway = GatewayConfig::parse(GATEWAY).unwrap_or_else(|p| panic!("the gateway's config: {p:#?}"));
    let push = &gateway.capabilities["git.push"];
    let scope = json!({"repos": ["example-org/example-repo"], "branch_prefix": "bot/"});
    let broker_text = |limits: &str| -> Result<BrokerConfig, Vec<String>> {
        BrokerConfig::parse_all(&format!(
            "{BROKER}[clients.coder.grants.\"git.push\"]\nscope = {{ repos = [\"example-org/example-repo\"], branch_prefix = \"bot/\" }}\nlimits = {limits}\n"
        ))
    };
    let keys = "the gateway takes per_day, per_minute, concurrent, body_max_bytes, response_max_bytes alone";
    for (limits, line, word) in [
        ("{ per_week = 1, per_day = 5 }", format!("client coder: grant \"git.push\" limits: unknown key \"per_week\": {keys}"), "bad_limits"),
        ("{ max_secs = 60 }", format!("client coder: grant \"git.push\" limits: unknown key \"max_secs\": {keys}"), "bad_limits"),
        ("{ per_day = \"5\" }", "client coder: grant \"git.push\" limits: per_day = \"5\": a limit is a whole number".to_string(), "bad_limits"),
        ("{ concurrent = 1.5 }", "client coder: grant \"git.push\" limits: concurrent = 1.5: a limit is a whole number".to_string(), "bad_limits"),
    ] {
        assert_eq!(broker_text(limits).unwrap_err(), [line.clone()], "{limits}: the broker refuses it at load");
        assert_eq!(
            push.judge(&json!({"scope": scope, "limits": limits_of(limits)})).unwrap_err(),
            GrantError::BadLimits,
            "{limits}: and the gateway at the registration, with {word}"
        );
    }
    // A TOML float that is not finite is the one value the gateway's type would not refuse:
    // JSON has no number for it, so it arrives as `null`, which reads as a limit left out, and
    // the capability's ceiling applies in its place. The broker refuses it on the table as
    // written, the one place it is still itself (HS-120's review).
    for (limits, line) in [
        ("{ per_day = nan }", "client coder: grant \"git.push\" limits: per_day = nan: a limit is a whole number"),
        ("{ per_minute = inf }", "client coder: grant \"git.push\" limits: per_minute = inf: a limit is a whole number"),
        ("{ concurrent = -inf }", "client coder: grant \"git.push\" limits: concurrent = -inf: a limit is a whole number"),
    ] {
        assert_eq!(broker_text(limits).unwrap_err(), [line.to_string()], "{limits}: the broker refuses it at load");
        let as_json = limits_of(limits);
        assert!(as_json.as_object().unwrap().values().all(|v| v.is_null()), "{limits}: as JSON, {as_json}");
        assert!(push.judge(&json!({"scope": scope, "limits": as_json})).is_ok(), "{limits}: the gateway alone would take it, with the ceiling's number");
    }
    // A `limits` that is not a table (the recheck): the broker refuses it at load, as a table it
    // must be; the gateway's config too for a host caller's (tests of crates/cap-gateway). The
    // type alone would read an array's items as the keys in order, the `nan` as a `per_day` left
    // out, and take the grant with the ceiling's number: the config files are what refuse.
    for limits in ["[nan, 1, 1, 1, 1]", "[1, 2, 3, 4, 5]", "5"] {
        assert_eq!(broker_text(limits).unwrap_err(), ["client coder: grant \"git.push\" limits must be a table/object".to_string()], "{limits}: the broker refuses it at load");
    }
    assert!(push.judge(&json!({"scope": scope, "limits": limits_of("[nan, 1, 1, 1, 1]")})).is_ok(), "the type alone: the array's items as the keys in order, the nan as a per_day left out");
    assert_eq!(push.judge(&json!({"scope": scope, "limits": limits_of("5")})).unwrap_err(), GrantError::BadLimits);
    let host_caller = |grant: &str| GatewayConfig::parse(&format!("{GATEWAY}\n[host_callers.a]\nlisten = {{ path = \"/run/hostside-gateway/a.sock\", uid = 1000 }}\n[host_callers.a.grants.\"git.push\"]\n{grant}\n")).err().map(|p| p.join("; ")).unwrap_or_default();
    for limits in ["[nan, 1, 1, 1, 1]", "[1, 2, 3, 4, 5]", "5"] {
        assert_eq!(host_caller(&format!("scope = {{ repos = [\"example-org/example-repo\"], branch_prefix = \"bot/\" }}\nlimits = {limits}")), "host_callers.a.grants.\"git.push\".limits: a table, as TOML writes one: an array is not taken, its items would be read as the keys in order", "{limits}: the gateway's config refuses it");
    }
    // A datetime, as JSON, is a table with a private key: the gateway's type refuses it; the
    // broker refuses it as written, naming it.
    assert_eq!(
        broker_text("{ per_day = 1979-05-27 }").unwrap_err(),
        ["client coder: grant \"git.push\" limits: per_day = 1979-05-27: a limit is a whole number".to_string()]
    );
    assert_eq!(push.judge(&json!({"scope": scope, "limits": limits_of("{ per_day = 1979-05-27 }")})).unwrap_err(), GrantError::BadLimits);
    // A whole number under 1, or over the ceiling: the broker takes it, as it does not read the
    // menu; the gateway's judge refuses it, with a word for each; hostside-check reports it
    // (tests/checks.rs).
    let cfg = broker_text("{ per_day = 0, concurrent = 2 }").expect("the broker takes it: the values are the gateway's");
    assert_eq!(cfg.clients["coder"].grants["git.push"].limits.json(), json!({"per_day": 0, "concurrent": 2}));
    assert_eq!(push.judge(&json!({"scope": scope, "limits": {"per_day": 0}})).unwrap_err(), GrantError::BadLimits);
    assert_eq!(push.judge(&json!({"scope": scope, "limits": {"concurrent": 2}})).unwrap_err(), GrantError::OverCeiling);
    // Within the ceiling, taken by all three.
    let cfg = broker_text("{ per_day = 5, concurrent = 1 }").expect("the broker takes it");
    assert!(push.judge(&json!({"scope": scope, "limits": cfg.clients["coder"].grants["git.push"].limits.json()})).is_ok());
}

/// A `limits` table as TOML is written above, read back as JSON, as the broker keeps it: the
/// test need not say each table twice.
fn limits_of(limits: &str) -> Value {
    let text = format!("limits = {limits}\n");
    let t: toml::Value = toml::from_str(&text).unwrap_or_else(|e| panic!("{limits}: {e}"));
    serde_json::to_value(t["limits"].clone()).unwrap()
}

/// The broker's file: `coder`, whose grant `git.push` a test writes after it.
const BROKER: &str = r#"
db_path = ":memory:"
[runners.main]
socket = "/run/hostside-runner/api.sock"
[clients.coder]
listen = { path = "/run/hostside/coder/api.sock", uid = 1000 }
"#;

/// The gateway's file, as tests/checks.rs's with `git.push` alone: at most 10 a day, one at a time.
const GATEWAY: &str = r#"
db_path = "/var/lib/hostside-gateway/audit.db"
[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
[upstreams.gh]
kind = "github_app"
app_id = 1
installations = { "example-org" = 7 }
private_key_file = "/etc/hostside-gateway/keys/app.pem"
[capabilities."git.push"]
kind = "git_push"
upstream = "gh"
permissions = { contents = "write" }
branch_prefix = "bot/"
ceiling = { per_day = 10, concurrent = 1, pack_max_bytes = 1048576, response_max_bytes = 65536 }
"#;
