//! `hostside_check::check` on the three configs, each loaded by its own program's parser: every
//! check with the config that passes it and the one that fails, the line each gives, and the
//! files of examples/ and deploy/, which agree.

use std::path::Path;

use hostside_check::{check, subordinate_ranges, File, Files, Level};
use hostside_gateway::config::Config as GatewayConfig;
use hostside_runner::config::Config as RunnerConfig;
use hostsided::config::Config as BrokerConfig;

/// One client with one grant on one runner, and nothing else.
const BROKER: &str = r#"
db_path = ":memory:"
[runners.host1]
socket = "/run/hostside-runner/api.sock"
[clients.coder]
listen = { path = "/run/hostside/coder/api.sock", uid = "coder" }
runner = "host1"
[clients.coder.grants."git.push"]
scope = { repos = ["example-org/one"] }
"#;

/// The client's table in `BROKER`, with its three keys.
const CLIENT: &str = "[clients.coder]\nlisten = { path = \"/run/hostside/coder/api.sock\", uid = \"coder\" }\nrunner = \"host1\"";
/// The grant's table in `BROKER`.
const GRANT: &str = "[clients.coder.grants.\"git.push\"]\nscope = { repos = [\"example-org/one\"] }";
/// The grant's scope line in `BROKER`.
const SCOPE: &str = "scope = { repos = [\"example-org/one\"] }";

/// Capabilities on: every other `cap_*` key takes its default.
const RUNNER: &str = r#"
listen = { path = "/run/hostside-runner/api.sock", uid = "hostside" }
state_dir = "/var/lib/hostside-runner"
jailer = "/opt/hostside-runner/jailer"
firecracker = "/opt/hostside-runner/firecracker"
proxy = "/opt/hostside-runner/hostside-proxy"
kernel = "/var/lib/hostside-runner/images/vmlinux-6.1"
image = "/var/lib/hostside-runner/images/sandbox-base.ext4"
vm_uid_base = 900000
proxy_uid_base = 910000
slots = 8
cap_service_uid = "hostside-gateway"
"#;

/// The runner's line that turns capabilities on: what a test takes out, or writes after.
const CAPS_ON: &str = "cap_service_uid = \"hostside-gateway\"\n";

/// Two runners at the broker, each with a client that names a bundle the runner's file has not.
const TWO_RUNNERS: &str = r#"
db_path = ":memory:"
[runners.host1]
socket = "/run/hostside-runner/api.sock"
[runners.host2]
socket = "/run/other-runner/api.sock"
[clients.coder]
listen = { path = "/run/hostside/coder/api.sock", uid = "coder" }
runner = "host2"
bundle = "no-such-bundle"
[clients.other]
listen = { path = "/run/hostside/other/api.sock", uid = "other" }
runner = "host1"
bundle = "no-such-bundle"
"#;

const GATEWAY_HEAD: &str = r#"
db_path = "/var/lib/hostside-gateway/audit.db"
[listen]
front_sock = "/run/hostside-gateway/front.sock"
register_sock = "/run/hostside-gateway/register.sock"
[upstreams.gh]
kind = "github_app"
app_id = 1
installations = { "example-org" = 7 }
private_key_file = "/etc/hostside-gateway/keys/app.pem"
"#;

/// A GitHub App upstream and one capability of each kind that uses it. `git.push` takes
/// branches under `bot/` and at most 10 pushes a day: the broker's grant is within it.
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
[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "gh"
permissions = { contents = "read" }
[capabilities."github.pr"]
kind = "http_route"
upstream = "gh"
permissions = { pull_requests = "write" }
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
"#;

fn broker(text: &str) -> BrokerConfig {
    BrokerConfig::parse_all(text).unwrap_or_else(|p| panic!("the broker's config: {p:#?}"))
}

fn runner(text: &str) -> RunnerConfig {
    toml::from_str(text).unwrap_or_else(|e| panic!("the runner's config: {e}"))
}

fn gateway(text: &str) -> GatewayConfig {
    GatewayConfig::parse(text).unwrap_or_else(|p| panic!("the gateway's config: {p:#?}"))
}

/// `text` with `from` replaced by `to`, once: a test's one change.
fn changed(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?} is not in the text");
    text.replacen(from, to, 1)
}

fn files() -> Files<'static> {
    Files {
        broker: Path::new("config.toml"),
        runner: Path::new("runner.toml"),
        gateway: Path::new("hostside-gateway.toml"),
        subuid: Path::new("subuid"),
        subgid: Path::new("subgid"),
    }
}

/// The findings of a trio, as `error: <file>: <key>: <sentence>`.
fn lines(
    broker: &BrokerConfig,
    runner: Option<&RunnerConfig>,
    gateway: Option<&GatewayConfig>,
) -> Vec<String> {
    check(broker, runner, gateway)
        .iter()
        .map(|f| {
            assert_eq!(
                f.level,
                Level::Error,
                "no check has a warning to give: {f:?}"
            );
            f.line(&files())
        })
        .collect()
}

fn findings(broker_text: &str, runner_text: &str, gateway_text: &str) -> Vec<String> {
    lines(
        &broker(broker_text),
        Some(&runner(runner_text)),
        Some(&gateway(gateway_text)),
    )
}

/// The start of a line about `key` of the broker's file.
fn at(key: &str) -> String {
    format!("error: config.toml: {key}: ")
}

#[test]
fn configs_that_agree_give_nothing() {
    let got = findings(BROKER, RUNNER, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
    // The grant's limits written, under the ceiling.
    let with_limits = changed(
        BROKER,
        GRANT,
        &format!("{GRANT}\nlimits = {{ per_day = 10, concurrent = 1 }}"),
    );
    let got = findings(&with_limits, RUNNER, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn a_grant_of_an_http_api_is_judged_like_any_other() {
    let gateway_text = format!(
        "{GATEWAY_HEAD}[upstreams.web]\nkind = \"http\"\nbase = \"https://api.example.com/v1\"\n\
         [capabilities.jira]\nkind = \"http_api\"\nupstream = \"web\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/\"]\nceiling = {{ per_day = 10 }}\n"
    );
    let grant = |body: &str| changed(BROKER, GRANT, &format!("[clients.coder.grants.jira]\n{body}"));
    // On the menu, and inside its ceiling.
    for body in ["", "limits = { per_day = 10 }", "scope = {}\nlimits = { per_day = 3 }"] {
        let got = findings(&grant(body), RUNNER, &gateway_text);
        assert!(got.is_empty(), "{body:?}: {got:#?}");
    }
    // Over the ceiling: the gateway's word, for the key.
    let got = findings(&grant("limits = { per_day = 11 }"), RUNNER, &gateway_text);
    assert_eq!(got.len(), 1, "{got:#?}");
    assert!(got[0].starts_with(&at("clients.coder.grants.\"jira\".limits.per_day")) && got[0].contains("over_ceiling"), "{got:#?}");
    // A scope: this kind has none to take.
    let got = findings(&grant("scope = { repos = [\"example-org/one\"] }"), RUNNER, &gateway_text);
    assert_eq!(got.len(), 1, "{got:#?}");
    assert!(got[0].starts_with(&at("clients.coder.grants.\"jira\".scope.repos")) && got[0].contains("bad_scope: the gateway does not take this scope for a http_api capability"), "{got:#?}");
    // A name not on the menu.
    let got = findings(&changed(&grant(""), "grants.jira", "grants.jirra"), RUNNER, &gateway_text);
    assert_eq!(got.len(), 1, "{got:#?}");
    assert!(got[0].contains("not on the gateway's menu (has: jira)"), "{got:#?}");
}

#[test]
fn every_grant_is_on_the_menu() {
    // 1. A name the menu does not have, in the broker's own spelling of it.
    let typo = changed(
        BROKER,
        "[clients.coder.grants.\"git.push\"]",
        "[clients.coder.grants.\"git.puush\"]",
    );
    let got = findings(&typo, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}not on the gateway's menu (has: git.fetch, git.push, github.pr)",
            at("clients.coder.grants.\"git.puush\"")
        )]
    );
    // A grant a set gives is a grant too: nothing more to look for once every grant is on the menu.
    let set = changed(
        BROKER,
        GRANT,
        &format!("grant_sets = {{ work = [\"git.push\"] }}\ndefault_grant_set = \"work\"\n{GRANT}"),
    );
    let got = findings(&set, RUNNER, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
    // A menu with nothing on it.
    let got = findings(BROKER, RUNNER, GATEWAY_HEAD);
    assert_eq!(
        got,
        [format!(
            "{}not on the gateway's menu (it has none)",
            at("clients.coder.grants.\"git.push\"")
        )]
    );
}

#[test]
fn a_grants_limits_pass_the_gateways_judgement() {
    // 2. Over the ceiling, and under 1: the gateway's word, each key judged alone. A key that is no
    // limit is the broker's own refusal now, when the config is loaded (below).
    let g = "clients.coder.grants.\"git.push\".limits.";
    let over = changed(
        BROKER,
        GRANT,
        &format!(
            "{GRANT}\nlimits = {{ per_day = 11, concurrent = 2, response_max_bytes = 65537 }}"
        ),
    );
    let got = findings(&over, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [
            format!(
                "{}over_ceiling: concurrent = 2, and the capability's ceiling is 1",
                at(&format!("{g}concurrent"))
            ),
            format!(
                "{}over_ceiling: per_day = 11, and the capability's ceiling is 10",
                at(&format!("{g}per_day"))
            ),
            format!(
                "{}over_ceiling: response_max_bytes = 65537, and the capability's ceiling is 65536",
                at(&format!("{g}response_max_bytes"))
            ),
        ]
    );
    let zero = changed(
        BROKER,
        GRANT,
        &format!("{GRANT}\nlimits = {{ per_day = 0 }}"),
    );
    let got = findings(&zero, RUNNER, GATEWAY);
    assert_eq!(got, [format!("{}bad_limits: per_day = 0 is not a limit the gateway takes (an unknown key, or a number under 1)", at(&format!("{g}per_day")))]);
    // An unknown key is the broker's own to refuse, since HS-120: it reads a grant's `limits` by
    // the gateway's type when the config is loaded, so such a config does not load and never
    // reaches `check`. The gateway's word for it at the registration is held to the broker's
    // refusal by tests/grant_limits.rs, which reads both types together.
    for (key, value) in [("per_week", "1"), ("max_secs", "60")] {
        let unknown = changed(
            BROKER,
            GRANT,
            &format!("{GRANT}\nlimits = {{ {key} = {value}, per_day = 5 }}"),
        );
        assert_eq!(
            BrokerConfig::parse_all(&unknown).unwrap_err(),
            [format!(
                "client coder: grant \"git.push\" limits: unknown key \"{key}\": the gateway takes per_day, per_minute, concurrent, body_max_bytes, response_max_bytes alone"
            )]
        );
    }
    // A ceiling the menu leaves out is the kind's, and the judge holds the grant to it.
    let bare = changed(GATEWAY, "ceiling = { per_day = 10, concurrent = 1, pack_max_bytes = 1048576, response_max_bytes = 65536 }\n", "");
    let at_kind = changed(
        BROKER,
        GRANT,
        &format!("{GRANT}\nlimits = {{ per_day = 101 }}"),
    );
    let got = findings(&at_kind, RUNNER, &bare);
    assert_eq!(
        got,
        [format!(
            "{}over_ceiling: per_day = 101, and the capability's ceiling is 100",
            at(&format!("{g}per_day"))
        )]
    );
    // The scope and the limits at fault together: both are said, the judge's order notwithstanding.
    let both = changed(
        BROKER,
        SCOPE,
        "scope = { repos = [\"example-org/one\"], force = true }",
    );
    let both = changed(
        &both,
        "[clients.coder.grants.\"git.push\"]",
        "[clients.coder.grants.\"git.push\"]\nlimits = { per_day = 11 }",
    );
    let got = findings(&both, RUNNER, GATEWAY);
    assert_eq!(got.len(), 2, "{got:#?}");
    assert!(
        got.iter()
            .any(|l| l.starts_with(&at("clients.coder.grants.\"git.push\".scope.force"))),
        "{got:#?}"
    );
    assert!(
        got.iter()
            .any(|l| l.starts_with(&at(&format!("{g}per_day")))),
        "{got:#?}"
    );
}

#[test]
fn a_grants_scope_passes_the_gateways_judgement() {
    let s = "clients.coder.grants.";
    let reaches = "over_ceiling: the scope reaches past what the capability allows: a repository outside its repos, or a branch prefix or a switch it does not allow";
    let not_taken = |kind: &str| {
        format!("bad_scope: the gateway does not take this scope for a {kind} capability: a key it does not know, a repository badly written, or no repos where it needs them")
    };
    // The one key at fault is named.
    let outside = changed(
        BROKER,
        SCOPE,
        "scope = { repos = [\"example-org/one\"], branch_prefix = \"feature/\" }",
    );
    let got = findings(&outside, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}{reaches}",
            at(&format!("{s}\"git.push\".scope.branch_prefix"))
        )]
    );
    let misspelt = changed(
        BROKER,
        SCOPE,
        "scope = { repos = [\"example-org/one\"], force = true }",
    );
    let got = findings(&misspelt, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}{}",
            at(&format!("{s}\"git.push\".scope.force")),
            not_taken("git_push")
        )]
    );
    // A switch the menu does not allow.
    let tags = changed(
        BROKER,
        SCOPE,
        "scope = { repos = [\"example-org/one\"], allow_tags = true }",
    );
    let got = findings(&tags, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}{reaches}",
            at(&format!("{s}\"git.push\".scope.allow_tags"))
        )]
    );
    // Two keys at fault: the scope, in the word of the whole.
    let both = changed(BROKER, SCOPE, "scope = { repos = [\"example-org/one\"], branch_prefix = \"feature/\", allow_tags = true }");
    let got = findings(&both, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}{reaches}",
            at(&format!("{s}\"git.push\".scope"))
        )]
    );
    // A fetch says which repositories; none is refused, with no key to name.
    let fetch = changed(BROKER, GRANT, "[clients.coder.grants.\"git.fetch\"]");
    let got = findings(&fetch, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}{}",
            at(&format!("{s}\"git.fetch\".scope")),
            not_taken("git_fetch")
        )]
    );
    // A route that holds no head prefix refuses the key a push narrows its branches by.
    let route = changed(BROKER, GRANT, &format!("{GRANT}\n[clients.coder.grants.\"github.pr\"]\nscope = {{ repos = [\"example-org/one\"], branch_prefix = \"bot/\" }}"));
    let got = findings(&route, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}{}",
            at(&format!("{s}\"github.pr\".scope.branch_prefix")),
            not_taken("http_route")
        )]
    );
    // Too large to travel: a whole, never one key.
    let large = changed(
        BROKER,
        SCOPE,
        &format!(
            "scope = {{ repos = [\"example-org/one\"], note = \"{}\" }}",
            "n".repeat(5000)
        ),
    );
    let got = findings(&large, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}scope_too_large: the scope is more than 4096 bytes as it travels to the gateway",
            at(&format!("{s}\"git.push\".scope"))
        )]
    );
    // A scope the broker names is judged as the table it stands for, which the broker put in place at its load.
    let named = changed(BROKER, SCOPE, "scope = \"work\"\n[clients.coder.scopes.work]\nrepos = [\"example-org/one\"]\nbranch_prefix = \"feature/\"");
    let got = findings(&named, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}{reaches}",
            at(&format!("{s}\"git.push\".scope.branch_prefix"))
        )]
    );
}

#[test]
fn a_client_with_grants_needs_a_runner_with_capabilities_on() {
    // 3. The runner's file without cap_service_uid: capabilities are off, and every create of the client fails.
    let off = changed(RUNNER, CAPS_ON, "");
    let got = findings(BROKER, &off, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}every create of coder with grants fails: the runner's config has no cap_service_uid, so capabilities are off there and it refuses a create with grants (\"capabilities are not configured on this runner\")",
            at("clients.coder.grants")
        )]
    );
    // A client with no grant creates with capabilities off: nothing is said.
    let plain = changed(BROKER, GRANT, "");
    let got = findings(&plain, &off, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn the_runners_capability_sockets_are_the_gateways() {
    // 4. A socket given, and one by default while the gateway listens elsewhere.
    let given = changed(
        RUNNER,
        CAPS_ON,
        &format!("{CAPS_ON}cap_register_sock = \"/run/elsewhere/register.sock\"\n"),
    );
    let got = findings(BROKER, &given, GATEWAY);
    assert_eq!(
        got,
        ["error: runner.toml: cap_register_sock: /run/elsewhere/register.sock is not the gateway's listen.register_sock (/run/hostside-gateway/register.sock): every create or resume of a client with grants fails (\"capability registration failed\")"]
    );
    let elsewhere = changed(
        GATEWAY,
        "front_sock = \"/run/hostside-gateway/front.sock\"",
        "front_sock = \"/run/other-gateway/front.sock\"",
    );
    let got = findings(BROKER, RUNNER, &elsewhere);
    assert_eq!(
        got,
        ["error: runner.toml: cap_front_sock: /run/hostside-gateway/front.sock (the default: the key is not set) is not the gateway's listen.front_sock (/run/other-gateway/front.sock): every call a guest makes is answered 502 (the front's word gateway_unavailable)"]
    );
    // With capabilities off there is no socket in force to compare.
    let off = changed(RUNNER, CAPS_ON, "");
    let plain = changed(BROKER, GRANT, "");
    let got = findings(&plain, &off, &elsewhere);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn the_broker_names_the_runners_socket() {
    // 5. Two runners at the broker: the file is matched by its socket, and the clients on that one are the ones checked.
    let two = TWO_RUNNERS;
    let got = findings(two, RUNNER, GATEWAY);
    assert_eq!(got, [format!("{}\"no-such-bundle\" is not one of the runner's bundles (it has none): every create of other fails (\"unknown bundle\")", at("clients.other.bundle"))]);
    // No runner of the broker at the file's socket: both sides are named, and the clients are not checked against the file.
    let typo = changed(
        RUNNER,
        "listen = { path = \"/run/hostside-runner/api.sock\"",
        "listen = { path = \"/run/typo/api.sock\"",
    );
    let got = findings(two, &typo, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}no runner of the broker listens on /run/typo/api.sock, the runner file's listen.path (the broker's: host1 at /run/hostside-runner/api.sock, host2 at /run/other-runner/api.sock): \
             the broker cannot reach this runner, and the clients were not checked against it (their grants, bundles, sizes and timeouts)",
            at("runners")
        )]
    );
    // A client on another runner is not checked against this file; its grants are the menu's, whichever runner it is on.
    let off_menu = changed(
        two,
        "[clients.coder]\n",
        "[clients.coder.grants.\"git.puush\"]\n[clients.coder]\n",
    );
    let got = findings(&off_menu, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [
            format!("{}not on the gateway's menu (has: git.fetch, git.push, github.pr)", at("clients.coder.grants.\"git.puush\"")),
            format!("{}\"no-such-bundle\" is not one of the runner's bundles (it has none): every create of other fails (\"unknown bundle\")", at("clients.other.bundle")),
        ]
    );
}

#[test]
fn a_clients_bundle_is_the_runners() {
    // 6.
    let bundled = changed(
        BROKER,
        CLIENT,
        &format!("{CLIENT}\nbundle = \"claude-bundle\""),
    );
    let got = findings(&bundled, RUNNER, GATEWAY);
    assert_eq!(got, [format!("{}\"claude-bundle\" is not one of the runner's bundles (it has none): every create of coder fails (\"unknown bundle\")", at("clients.coder.bundle"))]);
    let has = changed(RUNNER, CAPS_ON, &format!("{CAPS_ON}bundles = {{ test-bundle = \"/var/lib/hostside-runner/images/test-bundle.ext4\" }}\n"));
    let got = findings(&bundled, &has, GATEWAY);
    assert_eq!(got, [format!("{}\"claude-bundle\" is not one of the runner's bundles (has: test-bundle): every create of coder fails (\"unknown bundle\")", at("clients.coder.bundle"))]);
    let mine = changed(&has, "test-bundle", "claude-bundle");
    let got = findings(&bundled, &mine, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn a_clients_sizes_fit_the_runner() {
    let full = "the broker answers broker_bad_request, naming the runner's maximum";
    // 7. Memory: the maximum over the runner's, the default within it.
    let mem = changed(BROKER, CLIENT, &format!("{CLIENT}\nmem_mib_max = 4096"));
    let got = findings(&mem, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}4096 MiB is more than the runner's limits.mem_mib_max (2048): a create asking for more than 2048 MiB is refused by the runner, and {full}; the default 512 MiB fits",
            at("clients.coder.mem_mib_max")
        )]
    );
    // The default over too: every create.
    let every = changed(
        BROKER,
        CLIENT,
        &format!("{CLIENT}\nmem_mib_max = 4096\nmem_mib_default = 4096"),
    );
    let got = findings(&every, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}4096 MiB is more than the runner's limits.mem_mib_max (2048), and so is the default 4096 MiB: every create of coder is refused by the runner, and {full}",
            at("clients.coder.mem_mib_max")
        )]
    );
    // Disk, under its old name (`_mb` is `_mib`): the same MiB as the runner's.
    let disk = changed(BROKER, CLIENT, &format!("{CLIENT}\ndisk_mb_max = 16385"));
    let got = findings(&disk, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}16385 MiB is more than the runner's limits.disk_mib_max (16384): a create asking for more than 16384 MiB is refused by the runner, and {full}; the default 2048 MiB fits",
            at("clients.coder.disk_mib_max")
        )]
    );
    // vCPUs: a runner of one and the built-in two a client without a budget may ask for.
    let one_vcpu = changed(
        RUNNER,
        CAPS_ON,
        &format!("{CAPS_ON}[limits]\nvcpus_max = 1\n"),
    );
    let got = findings(BROKER, &one_vcpu, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}a create of coder may ask for 2 vCPUs (the built-in max_vcpus, as the client has no budget), and the runner's limits.vcpus_max is 1: such a create is refused by the runner, and {full}",
            at("clients.coder.budget")
        )]
    );
    // A budget two clients share is said once.
    let shared = changed(
        BROKER,
        "[runners.host1]",
        "[budgets.team]\nmax_vcpus = 2\n[runners.host1]",
    );
    let shared = changed(&shared, CLIENT, &format!("{CLIENT}\nbudget = \"team\""));
    let shared = changed(&shared, GRANT, &format!("[clients.second]\nlisten = {{ path = \"/run/hostside/second/api.sock\", uid = \"second\" }}\nbudget = \"team\"\n{GRANT}"));
    let got = findings(&shared, &one_vcpu, GATEWAY);
    assert_eq!(got, [format!("{}a create under this budget may ask for 2 vCPUs, and the runner's limits.vcpus_max is 1: such a create is refused by the runner, and {full}", at("budgets.team.max_vcpus"))]);
    let small = changed(
        BROKER,
        "[runners.host1]",
        "[budgets.small]\nmax_vcpus = 1\n[runners.host1]",
    );
    let small = changed(&small, CLIENT, &format!("{CLIENT}\nbudget = \"small\""));
    let got = findings(&small, &one_vcpu, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn the_broker_and_the_runner_agree_on_the_vcpus_ceiling() {
    // A budget may ask for as many vCPUs as the runner's limits.vcpus_max may be (HS-93).
    assert_eq!(
        hostsided::config::MAX_VCPUS,
        hostside_runner::config::VCPUS_MAX_CEILING as i64,
        "hostsided::config::MAX_VCPUS and hostside_runner::config::VCPUS_MAX_CEILING must be the same number"
    );
}

#[test]
fn the_runners_lifetime_covers_the_longest_timeout() {
    // 8. One session, extends included: the client's timeout_max_ms against the runner's max_lifetime_secs.
    let hour = changed(
        RUNNER,
        CAPS_ON,
        &format!("{CAPS_ON}[limits]\nmax_lifetime_secs = 3600\n"),
    );
    let got = findings(BROKER, &hour, GATEWAY);
    assert!(
        got.is_empty(),
        "the default 30 min is within an hour: {got:#?}"
    );
    let refused = "the runner refuses it (\"no deadline further than 3600 s after the session's start\"), and the broker answers broker_bad_request";
    let long = changed(BROKER, CLIENT, &format!("{CLIENT}\ntimeout_max_ms = 3600001"));
    let got = findings(&long, &hour, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}3600001 ms (a session's whole lifetime, extends included) is more than the runner's limits.max_lifetime_secs (3600 s): a create or a resume that asks for the client's longest timeout fails, as {refused}; the default 300000 ms fits",
            at("clients.coder.timeout_max_ms")
        )]
    );
    // The default a create gets over too: every create that asks for no timeout.
    let every = changed(
        BROKER,
        CLIENT,
        &format!("{CLIENT}\ntimeout_max_ms = 7200000\ntimeout_default_ms = 7200000"),
    );
    let got = findings(&every, &hour, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}7200000 ms is more than the runner's limits.max_lifetime_secs (3600 s), and so is the default 7200000 ms a create gets: every create of coder that asks for no timeout fails, as {refused}",
            at("clients.coder.timeout_max_ms")
        )]
    );
    // Equal is enough: the broker takes a session's start before it calls the runner, so a
    // deadline at the client's longest timeout is within the runner's bound.
    let equal = changed(BROKER, CLIENT, &format!("{CLIENT}\ntimeout_max_ms = 3600000"));
    let got = findings(&equal, &hour, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
    // The broker's keep times are not the runner's to bound: a persistent sandbox kept a week is nothing to the lifetime.
    let kept = changed(
        BROKER,
        "db_path = \":memory:\"",
        "db_path = \":memory:\"\n[sweep]\npersistent_unused_secs = 604800",
    );
    let kept = changed(
        &kept,
        CLIENT,
        &format!("{CLIENT}\npersistent_allowed = true\nmax_persistent = 2"),
    );
    let got = findings(&kept, &hour, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn a_client_with_no_end_has_a_runner_with_none() {
    // 8. timeout_max_ms = "none" (a trusted client's) needs the runner's max_lifetime_secs = "none".
    let no_end = changed(BROKER, CLIENT, &format!("{CLIENT}\ntrusted = true\ntimeout_max_ms = \"none\""));
    let got = findings(&no_end, RUNNER, GATEWAY);
    assert_eq!(
        got,
        [format!(
            "{}\"none\" lets coder ask for a session with no end, and the runner's limits.max_lifetime_secs is 86400 s, not \"none\": \
             every such create or resume fails, as the runner refuses it (too_long) and the broker answers broker_bad_request",
            at("clients.coder.timeout_max_ms")
        )]
    );
    let open = changed(RUNNER, CAPS_ON, &format!("{CAPS_ON}[limits]\nmax_lifetime_secs = \"none\"\n"));
    assert!(findings(&no_end, &open, GATEWAY).is_empty(), "the runner allows it");
    // With "none" at the runner, no client's length is over it.
    let long = changed(BROKER, CLIENT, &format!("{CLIENT}\ntimeout_max_ms = 99999999999"));
    assert!(findings(&long, &open, GATEWAY).is_empty());
}

#[test]
fn a_broker_that_serves_a_deleted_console_has_a_runner_that_keeps_one() {
    // 9. The defaults agree (a day, 256 MiB); a runner that keeps none does not.
    let none = changed(RUNNER, CAPS_ON, &format!("{CAPS_ON}[limits]\nconsoles_kept_max_bytes = 0\n"));
    let got = findings(BROKER, &none, GATEWAY);
    assert_eq!(
        got,
        ["error: runner.toml: limits.consoles_kept_max_bytes: 0 keeps no deleted guest's console, and the broker serves one for 86400 s after its sandbox ends ([logs] retention_secs): \
          every console read after a delete is broker_logs_gone, though the notice's logs_until says it is kept; give the pool room, or set retention_secs = 0"]
    );
    // A broker that serves none after a delete asks nothing of the pool.
    let zero = changed(BROKER, "db_path = \":memory:\"", "db_path = \":memory:\"\n[logs]\nretention_secs = 0");
    let got = findings(&zero, &none, GATEWAY);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn without_a_file_the_checks_that_need_it_are_not_made() {
    let (b, g) = (broker(BROKER), gateway(GATEWAY));
    // No gateway: the menu and the sockets are not looked at; the runner alone still is.
    let off = runner(&changed(RUNNER, CAPS_ON, ""));
    let got = lines(&b, Some(&off), None);
    assert_eq!(got.len(), 1, "{got:#?}");
    assert!(
        got[0].starts_with("error: config.toml: clients.coder.grants: every create of coder"),
        "{got:#?}"
    );
    // No runner: the grants are judged against the menu, and nothing of the runner's is.
    let typo = broker(&changed(
        BROKER,
        "[clients.coder.grants.\"git.push\"]",
        "[clients.coder.grants.\"git.puush\"]",
    ));
    let got = lines(&typo, None, Some(&g));
    assert_eq!(
        got,
        [format!(
            "{}not on the gateway's menu (has: git.fetch, git.push, github.pr)",
            at("clients.coder.grants.\"git.puush\"")
        )]
    );
    assert!(lines(&b, None, None).is_empty());
}

#[test]
fn the_examples_and_deploy_agree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // The first two setups have no gateway: two files each.
    for dir in [
        "examples/01-run-commands",
        "examples/02-install-dependencies",
        "examples/03-open-a-pull-request",
        "examples/04-model-cli",
        "deploy",
    ] {
        let read = |name: &str| {
            std::fs::read_to_string(root.join(dir).join(name))
                .unwrap_or_else(|e| panic!("{dir}/{name}: {e}"))
        };
        let menu = root.join(dir).join("hostside-gateway.toml");
        let g = if menu.exists() {
            Some(gateway(&std::fs::read_to_string(&menu).unwrap()))
        } else {
            None
        };
        let got = lines(
            &broker(&read("config.toml")),
            Some(&runner(&read("runner.toml"))),
            g.as_ref(),
        );
        assert!(got.is_empty(), "{dir}: {got:#?}");
    }
}

#[test]
fn a_line_names_the_file_and_the_key() {
    let files = Files {
        broker: Path::new("/etc/hostside/config.toml"),
        runner: Path::new("/etc/hostside/runner.toml"),
        gateway: Path::new("/etc/hostside-gateway/config.toml"),
        subuid: Path::new("/etc/subuid"),
        subgid: Path::new("/etc/subgid"),
    };
    let f = hostside_check::Finding::error(
        File::Broker,
        "clients.coder.grants.\"git-push\"",
        "not on the gateway's menu (has: git.push)",
    );
    assert!(f.is_error());
    assert_eq!(f.line(&files), "error: /etc/hostside/config.toml: clients.coder.grants.\"git-push\": not on the gateway's menu (has: git.push)");
    let w = hostside_check::Finding::warning(File::Runner, "cap_front_sock", "said");
    assert!(!w.is_error());
    assert_eq!(
        w.line(&files),
        "warning: /etc/hostside/runner.toml: cap_front_sock: said"
    );
    let g = hostside_check::Finding::error(File::Gateway, "listen.front_sock", "said");
    assert_eq!(
        g.line(&files),
        "error: /etc/hostside-gateway/config.toml: listen.front_sock: said"
    );
}

/// The subordinate files' findings against a runner's text, as `warning: <file>: <path>: <sentence>`.
fn subids(subuid: Option<&str>, subgid: Option<&str>, runner_text: &str) -> Vec<String> {
    subordinate_ranges(subuid, subgid, &runner(runner_text))
        .iter()
        .map(|f| {
            assert_eq!(f.level, Level::Warning, "a subordinate range is a warning: {f:?}");
            f.line(&files())
        })
        .collect()
}

#[test]
fn a_subordinate_range_over_a_front_warns_by_name_range_file_and_runner_range() {
    // HS-80. Capabilities on: the fronts are 920000..920007 (the default base, 8 slots).
    let got = subids(Some("alice:919990:100\n"), None, RUNNER);
    assert_eq!(
        got,
        ["warning: subuid: line 1: alice's range 919990:100 overlaps the fronts' uids 920000..920007 (cap_uid_base 920000, 8 slots): a user namespace mapped from this line can hold those uids"]
    );
}

#[test]
fn a_subgid_range_over_guests_warns_about_gids() {
    // The guests run as gid vm_uid_base + n too: /etc/subgid is checked against them.
    let got = subids(None, Some("bob:899999:2\n"), RUNNER);
    assert_eq!(
        got,
        ["warning: subgid: line 1: bob's range 899999:2 overlaps the guests' gids 900000..900000 (vm_uid_base 900000, 8 slots): a user namespace mapped from this line can hold those gids"]
    );
    // And the same range in subuid is a uid finding, in the same words.
    let got = subids(Some("bob:899999:2\n"), None, RUNNER);
    assert_eq!(got.len(), 1);
    assert!(got[0].starts_with("warning: subuid: line 1: bob's range 899999:2 overlaps the guests' uids 900000..900000"), "{got:#?}");
}

#[test]
fn a_range_that_ends_just_below_a_base_does_not_warn() {
    // Ends at 899999 (the guests start at 900000), and one that starts past the last front.
    let got = subids(Some("carol:899992:8\ndan:920008:5\n"), Some("carol:899992:8\n"), RUNNER);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn a_range_over_several_runner_ranges_warns_for_each() {
    // 900000..919999 holds the guests' (900000..900007) and the proxies' (910000..910007), not the fronts'.
    let got = subids(Some("frank:900000:20000\n"), None, RUNNER);
    assert_eq!(got.len(), 2, "{got:#?}");
    assert!(got[0].contains("the guests' uids 900000..900007"), "{got:#?}");
    assert!(got[1].contains("the proxies' uids 910000..910007 (proxy_uid_base 910000, 8 slots)"), "{got:#?}");
}

#[test]
fn absent_files_give_nothing() {
    assert!(subids(None, None, RUNNER).is_empty());
    assert!(subids(Some(""), None, RUNNER).is_empty());
}

#[test]
fn a_malformed_line_is_a_warning_and_the_others_are_read() {
    // Blank lines and comments are skipped; the malformed ones say so; the good one still warns.
    let text = "\n# a comment\n   # indented comment\ndave:notanumber:5\na:b\nerin:900000:1:extra\n:900000:1\nfrank:919999:2\nhal:920000:0\n";
    let got = subids(Some(text), None, RUNNER);
    assert_eq!(got.len(), 6, "{got:#?}");
    // A count of 0 (line 9) is no range: malformed, not silently nothing.
    for (i, line) in ["line 4", "line 5", "line 6", "line 7"].iter().enumerate() {
        assert!(got[i].starts_with(&format!("warning: subuid: {line}: malformed: expected name:start:count")), "{got:#?}");
    }
    // A line without a name is malformed too; the last one reaches the first front's uid (920000).
    assert_eq!(got[4], "warning: subuid: line 8: frank's range 919999:2 overlaps the fronts' uids 920000..920000 (cap_uid_base 920000, 8 slots): a user namespace mapped from this line can hold those uids");
    assert!(got[5].starts_with("warning: subuid: line 9: malformed: expected name:start:count"), "{got:#?}");
}

#[test]
fn a_range_near_u32_max_does_not_overflow() {
    // start + count past u32 is no overlap, and no panic: the arithmetic is u64.
    let got = subids(Some("gus:4294967295:4294967295\n"), None, RUNNER);
    assert!(got.is_empty(), "{got:#?}");
}

#[test]
fn fronts_are_not_checked_without_capabilities() {
    // No cap_service_uid: capabilities are off, so 920000 is no runner's id.
    let plain = RUNNER.replace(CAPS_ON, "");
    assert!(subids(Some("eve:920000:8\n"), None, &plain).is_empty());
    // The same line with capabilities on warns.
    assert_eq!(subids(Some("eve:920000:8\n"), None, RUNNER).len(), 1);
}

#[test]
fn a_trusted_clients_left_out_limits_have_nothing_to_compare_but_its_written_defaults_are_held_to_the_runner() {
    let full = "the broker answers broker_bad_request, naming the runner's maximum";
    let trusted = |extra: &str| changed(BROKER, CLIENT, &format!("{CLIENT}\ntrusted = true\n{extra}"));
    let limits = |lines: &str| changed(RUNNER, CAPS_ON, &format!("{CAPS_ON}[limits]\n{lines}\n"));
    // Nothing written: no vCPU, size or session rule has a number of the client's to compare.
    let tiny = limits("vcpus_max = 1\nmem_mib_max = 256\ndisk_mib_max = 1024\nmax_lifetime_secs = 60");
    let got = findings(&trusted(""), &tiny, GATEWAY);
    let at_default = |k: &str| at(&format!("clients.coder.{k}"));
    // Only the defaults a create that asks for nothing gets are over: 512 MiB, 2048 MiB, 300000 ms.
    assert_eq!(
        got,
        [
            format!("{}the default 512 MiB is more than the runner's limits.mem_mib_max (256): every create of coder that asks for no size is refused by the runner, and {full}", at_default("mem_mib_default")),
            format!("{}the default 2048 MiB is more than the runner's limits.disk_mib_max (1024): every create of coder that asks for no size is refused by the runner, and {full}", at_default("disk_mib_default")),
            format!("{}the default 300000 ms a create gets is more than the runner's limits.max_lifetime_secs (60 s): every create of coder that asks for no timeout fails, as the runner refuses it (\"no deadline further than 60 s after the session's start\"), and the broker answers broker_bad_request", at_default("timeout_default_ms")),
        ]
    );
    // Within the runner's limits: nothing, whatever the runner's numbers.
    let small_ok = limits("vcpus_max = 1\nmem_mib_max = 2048\ndisk_mib_max = 4096\nmax_lifetime_secs = 3600");
    assert!(findings(&trusted(""), &small_ok, GATEWAY).is_empty());
    // A written default over the runner's, with the maximum left out.
    let got = findings(&trusted("mem_mib_default = 4096"), &small_ok, GATEWAY);
    assert_eq!(
        got,
        [format!("{}the default 4096 MiB is more than the runner's limits.mem_mib_max (2048): every create of coder that asks for no size is refused by the runner, and {full}", at_default("mem_mib_default"))]
    );
    let got = findings(&trusted("timeout_default_ms = 7200000"), &small_ok, GATEWAY);
    assert_eq!(got.len(), 1, "{got:#?}");
    assert!(got[0].starts_with(&at_default("timeout_default_ms")) && got[0].contains("7200000 ms"), "{got:#?}");
    // A limit it writes is compared as any client's is.
    let got = findings(&trusted("mem_mib_max = 4096"), &small_ok, GATEWAY);
    assert_eq!(
        got,
        [format!("{}4096 MiB is more than the runner's limits.mem_mib_max (2048): a create asking for more than 2048 MiB is refused by the runner, and {full}; the default 512 MiB fits", at_default("mem_mib_max"))]
    );
    let got = findings(&trusted("timeout_max_ms = 3600001"), &small_ok, GATEWAY);
    assert_eq!(got.len(), 1, "{got:#?}");
    assert!(got[0].starts_with(&at_default("timeout_max_ms")), "{got:#?}");
    // A budget that states max_vcpus is compared; one that does not, and no budget, is the runner's.
    let budget = changed(BROKER, "[runners.host1]", "[budgets.team]\nmax_vcpus = 2\n[runners.host1]");
    let stated = changed(&budget, CLIENT, &format!("{CLIENT}\ntrusted = true\nbudget = \"team\""));
    let got = findings(&stated, &small_ok, GATEWAY);
    assert_eq!(got, [format!("{}a create under this budget may ask for 2 vCPUs, and the runner's limits.vcpus_max is 1: such a create is refused by the runner, and {full}", at("budgets.team.max_vcpus"))]);
    let unstated = changed(
        &changed(BROKER, "[runners.host1]", "[budgets.team]\nmax_running = 2\n[runners.host1]"),
        CLIENT,
        &format!("{CLIENT}\ntrusted = true\nbudget = \"team\""),
    );
    assert!(findings(&unstated, &small_ok, GATEWAY).is_empty());
}

/// HS-159 (`R-77`): a trusted client has no default daily count, so a grant's `per_day` above the
/// kind's default is clean on a ceiling that writes none; for any other client it is `over_ceiling`.
#[test]
fn a_trusted_clients_day_has_no_default_ceiling() {
    let fetch = "[clients.coder.grants.\"git.fetch\"]\nscope = { repos = [\"example-org/one\"] }\nlimits = { per_day = 1000000 }";
    let plain = changed(BROKER, GRANT, fetch);
    let g = "clients.coder.grants.\"git.fetch\".limits.per_day";
    assert_eq!(
        findings(&plain, RUNNER, GATEWAY),
        [format!("{}over_ceiling: per_day = 1000000, and the capability's ceiling is 200", at(g))],
        "a client without the key is held to the kind's default"
    );
    let trusted = changed(&plain, "runner = \"host1\"", "runner = \"host1\"\ntrusted = true");
    assert_eq!(findings(&trusted, RUNNER, GATEWAY), Vec::<String>::new(), "a trusted client's day has no default");
    // A ceiling that writes a daily number still holds a trusted client.
    let written = changed(GATEWAY, "permissions = { contents = \"read\" }", "permissions = { contents = \"read\" }\nceiling = { per_day = 500 }");
    assert_eq!(
        findings(&trusted, RUNNER, &written),
        [format!("{}over_ceiling: per_day = 1000000, and the capability's ceiling is 500", at(g))],
    );
}

/// HS-159, Phase 13 of the KVM proof: the shape its configs have (a trusted `trustcap` with `daycount`, which
/// writes no limit, on a ceiling that writes no per_day, and `echo` with a per_minute of 100 under the
/// gateway's 600; `captest` holding `daycount` too) is clean.
#[test]
fn the_kvm_proofs_trusted_day_configs_are_clean() {
    let gateway = format!(
        "{GATEWAY}\n[upstreams.tool]\nkind = \"unix\"\nsocket = \"/run/hostside-tool/cap.sock\"\ntimeout_secs = 10\n\
         [capabilities.echo]\nkind = \"backend\"\nupstream = \"tool\"\nmethods = [\"GET\", \"POST\"]\nallow_prefixes = [\"/hello\", \"/after\"]\n\
         ceiling = {{ per_day = 1000, per_minute = 600, concurrent = 4, body_max_bytes = 65536, response_max_bytes = 1048576 }}\n\
         [capabilities.daycount]\nkind = \"backend\"\nupstream = \"tool\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/hello\"]\n\
         ceiling = {{ per_minute = 600, concurrent = 4 }}\n"
    );
    let broker = format!(
        "{BROKER}\n[clients.trustcap]\nlisten = {{ path = \"/run/hostside/trustcap/api.sock\", uid = \"coder\" }}\nrunner = \"host1\"\ntrusted = true\n\
         [clients.trustcap.grants.daycount]\n[clients.trustcap.grants.echo]\nscope = {{ note = \"from the broker's config\" }}\nlimits = {{ per_minute = 100 }}\n\
         [clients.captest]\nlisten = {{ path = \"/run/hostside/captest/api.sock\", uid = \"coder\" }}\nrunner = \"host1\"\n\
         [clients.captest.grants.daycount]\n"
    );
    assert_eq!(findings(&broker, RUNNER, &gateway), Vec::<String>::new());
}

#[test]
fn a_denied_path_is_said_in_one_shape_by_the_runner_and_the_gateway() {
    // HS-171: the runner's and the gateway's "Permission denied" name who tried and who reads in
    // service in the same words, the reader apart.
    let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let runner = hostside_runner::config::path_error(&denied);
    let gateway = hostside_gateway::config::access_error(&denied);
    assert_eq!(
        runner.replace("the runner (root)", "READER"),
        gateway.replace("the gateway (its own user)", "READER"),
        "{runner} / {gateway}"
    );
    assert!(runner.starts_with("permission denied: this check ran as uid ") || runner.starts_with("Permission denied"), "{runner}");
    assert!(runner.ends_with("reads it, so run the check as that user"), "{runner}");
    // Anything but a refusal is the error as it was.
    let gone = std::io::Error::from(std::io::ErrorKind::NotFound);
    assert_eq!(hostside_runner::config::path_error(&gone), gone.to_string());
    assert_eq!(hostside_gateway::config::access_error(&gone), gone.to_string());
}

#[test]
fn a_name_off_the_host_is_numbered_by_the_name() {
    use hostside_check::Users;
    let users = Users::new();
    let (a, b) = (users.uid("tickets"), users.uid("billing"));
    assert_ne!(a, b, "two names are two users");
    assert_eq!(users.uid("tickets"), a, "a name is one user");
    assert_eq!(users.uid("root"), 0);
    assert_eq!(users.names(), ["tickets", "billing"], "root is no user to look up");
    assert_eq!(
        users.named(&format!("control: uid {a} is also the uid of client x, but no client has uid {b}")),
        "control: user \"tickets\" is also the uid of client x, but no client has user \"billing\""
    );
}

#[test]
fn service_uids_must_not_overlap_any_runner_slot_pool() {
    use hostside_gateway::config::{CallerCfg, CallerListen, UidSpec as GatewayUid};
    use hostsided::config::UidSpec as BrokerUid;
    let mut b = broker(&format!("{BROKER}\n[control]\nlisten = {{ path = \"/run/control.sock\", uid = 1000 }}\n"));
    let mut r = runner(RUNNER);
    r.cap_uid_base = Some(920000);
    let mut g = gateway(GATEWAY);
    g.host_callers.insert("operator".into(), CallerCfg { listen: CallerListen { path: "/run/caller.sock".into(), uid: GatewayUid::Num(1001) }, grants: Default::default() });
    b.clients.get_mut("coder").unwrap().listen.uid = BrokerUid::Num(1002);
    r.listen.uid = "1003".into();
    r.cap_service_uid = Some(hostside_runner::config::Uid::Number(1004));
    g.listen.runner_uid = GatewayUid::Num(1005);
    assert!(check(&b, Some(&r), Some(&g)).iter().all(|f| !f.text.contains("slot pool")));
    for (base, pool) in [(900000, "vm_uid_base"), (910000, "proxy_uid_base"), (920000, "cap_uid_base")] {
        for (role, uid) in [("clients.coder.listen.uid", base), ("control.listen.uid", base + 1), ("host_callers.operator.listen.uid", base + 7), ("listen.runner_uid", base + 4)] {
            let mut b = b.clone();
            let mut g = g.clone();
            match role {
                "clients.coder.listen.uid" => b.clients.get_mut("coder").unwrap().listen.uid = BrokerUid::Num(uid),
                "control.listen.uid" => b.control.as_mut().unwrap().listen.uid = BrokerUid::Num(uid),
                "host_callers.operator.listen.uid" => g.host_callers.get_mut("operator").unwrap().listen.uid = GatewayUid::Num(uid),
                _ => g.listen.runner_uid = GatewayUid::Num(uid),
            }
            let findings = check(&b, Some(&r), Some(&g));
            assert!(findings.iter().any(|f| f.path == role && f.text.contains(&format!("uid {uid}")) && f.text.contains("host1") && f.text.contains(pool) && f.text.contains(&format!("[{base}, {})", base + 8))), "{findings:?}");
        }
    }
}

#[test]
fn service_usernames_are_resolved_before_comparing_to_pools() {
    let mut b = broker(BROKER);
    let r = runner(RUNNER);
    b.clients.get_mut("coder").unwrap().listen.uid = hostsided::config::UidSpec::Name("slot-owner".into());
    let findings = hostside_check::check_with_user(&b, Some(&r), None, &|name| {
        if name == "slot-owner" { Ok(900007) } else { Err("unknown".into()) }
    });
    assert!(findings.iter().any(|f| f.path == "clients.coder.listen.uid" && f.text.contains("uid 900007") && f.text.contains("[900000, 900008)")), "{findings:?}");
    let findings = hostside_check::check_with_user(&b, Some(&r), None, &|_| Ok(900008));
    assert!(findings.iter().all(|f| !f.text.contains("slot pool")), "{findings:?}");
}
