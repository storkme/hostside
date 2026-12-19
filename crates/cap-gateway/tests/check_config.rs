//! `hostside-gateway --check-config` and the start, on what the owner decided on
//! 2026-12-06: a capability's ceiling takes its kind's default for every key
//! it leaves out, and the check prints, per capability, the ceiling in force
//! and which keys came from the default; and `[host_callers.<name>]` is the
//! name of what was `[agents.<name>]`, which is still read, with one warning
//! at the check and the same line once in the log at the start.

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hostside_gateway::config::Config;

mod common;

const BIN: &str = env!("CARGO_BIN_EXE_hostside-gateway");
const OLD: &str = "`agents` is now `host_callers`; the old name is accepted for now";
const BOTH: &str = "the config gives `agents` and `host_callers`: `agents` is now `host_callers`, so give `host_callers` alone";

/// A config with three `backend`s on one tool: no ceiling, a partial one, a whole
/// one; and a host caller under `table` (`host_callers`, or `agents`, the old name).
fn config(dir: &Path, table: &str, caller: &str) -> String {
    let d = dir.to_str().unwrap();
    let uid = unsafe { libc::geteuid() };
    format!(
        r#"
db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
[upstreams.notes]
kind = "unix"
socket = "{d}/notes.sock"
[capabilities."notes.read"]
kind = "backend"
upstream = "notes"
methods = ["GET"]
allow_prefixes = ["/notes"]
[capabilities."notes.write"]
kind = "backend"
upstream = "notes"
methods = ["PUT"]
allow_prefixes = ["/notes"]
ceiling = {{ per_day = 50 }}
[capabilities."notes.whole"]
kind = "backend"
upstream = "notes"
methods = ["GET"]
allow_prefixes = ["/notes"]
ceiling = {{ per_day = 7, per_minute = 3, concurrent = 1, body_max_bytes = 5, response_max_bytes = 6 }}
[{table}.a]
listen = {{ path = "{d}/agents/a.sock", uid = {uid} }}
{caller}
"#
    )
}

/// The config in a directory of the test's own, readable by the gateway's check
/// (its owner's alone to write).
fn written(dir: &Path, text: &str) -> PathBuf {
    let file = dir.join("config.toml");
    std::fs::write(&file, text).unwrap();
    file
}

fn check(file: &Path) -> Output {
    Command::new(BIN).arg("--check-config").arg(file).output().unwrap()
}

fn lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes).lines().map(String::from).collect()
}

/// Three ceilings, as the check prints them: the kind's whole, one key given
/// and the rest of the kind's, and one written whole.
const CEILINGS: [&str; 3] = [
    "capabilities.\"notes.read\": ceiling in force: per_day = 200, per_minute = 10, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576, max_secs = 600; from the backend default: per_day, per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs",
    "capabilities.\"notes.whole\": ceiling in force: per_day = 7, per_minute = 3, concurrent = 1, body_max_bytes = 5, response_max_bytes = 6, max_secs = 600; from the backend default: max_secs",
    "capabilities.\"notes.write\": ceiling in force: per_day = 50, per_minute = 10, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576, max_secs = 600; from the backend default: per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs",
];
const PULL_WARNING: &str = "hostside-gateway: WARNING: capabilities.hub.pr creates pull requests (POST .../pulls) without github_pull_head_key: a caller may open one from any branch of the repository";
const OWN_CEILING: &str = "own.ceiling: per_minute = none, concurrent = 64, body_max_bytes = 16777216, response_max_bytes = 1073741824, max_secs = 3600";
const OK: &str = "ok: 3 capabilities, 1 upstreams, 1 host callers";

#[test]
fn check_config_reports_own_socket_root() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("own");
    std::fs::create_dir(&root).unwrap();
    let text = format!("{}\n[own]\nsockets = \"{}\"\n", config(dir.path(), "host_callers", ""), root.display());
    let out = check(&written(dir.path(), &text));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(lines(&out.stdout).iter().any(|line| line == &format!("own.sockets: {}", root.display())));
    assert!(lines(&out.stdout).contains(&OWN_CEILING.to_string()));
    let text = format!("{}\n[own]\nceiling = {{ per_minute = 3, concurrent = 4, body_max_bytes = 5, response_max_bytes = 6, max_secs = 7 }}\n", config(dir.path(), "host_callers", ""));
    let out = check(&written(dir.path(), &text));
    assert!(out.status.success());
    assert!(lines(&out.stdout).contains(&"own.ceiling: per_minute = 3, concurrent = 4, body_max_bytes = 5, response_max_bytes = 6, max_secs = 7".to_string()));
}

#[test]
fn check_config_reports_an_own_ceiling_of_one_key_and_refuses_zero_and_over_maximum() {
    // HS-204: a `[own] ceiling` with one key only loads, and the check prints all five keys in
    // force, the built-in values where the operator wrote none. Zero, and a value over the
    // key's maximum, are refused, naming the key.
    let dir = tempfile::tempdir().unwrap();
    let one_key = format!("{}\n[own]\nceiling = {{ per_minute = 600 }}\n", config(dir.path(), "host_callers", ""));
    let out = check(&written(dir.path(), &one_key));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(lines(&out.stdout).contains(&"own.ceiling: per_minute = 600, concurrent = 64, body_max_bytes = 16777216, response_max_bytes = 1073741824, max_secs = 3600".to_string()));
    for (table, key, max) in [
        ("ceiling = { per_minute = 0 }", "per_minute", "9223372036854775807"),
        ("ceiling = { concurrent = 0 }", "concurrent", "64"),
        ("ceiling = { concurrent = 65 }", "concurrent", "64"),
        ("ceiling = { body_max_bytes = 0 }", "body_max_bytes", "16777216"),
        ("ceiling = { body_max_bytes = 16777217 }", "body_max_bytes", "16777216"),
        ("ceiling = { response_max_bytes = 0 }", "response_max_bytes", "1073741824"),
        ("ceiling = { response_max_bytes = 1073741825 }", "response_max_bytes", "1073741824"),
        ("ceiling = { max_secs = 0 }", "max_secs", "3600"),
        ("ceiling = { max_secs = 3601 }", "max_secs", "3600"),
    ] {
        let text = format!("{}\n[own]\n{table}\n", config(dir.path(), "host_callers", ""));
        let file = written(dir.path(), &text);
        let out = check(&file);
        assert_eq!(out.status.code(), Some(1), "{table}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.stdout, b"", "{table}");
        assert_eq!(lines(&out.stderr), [format!("hostside-gateway: {}: own.ceiling.{key}: expected a whole number from 1 to {max}", file.display())], "{table}");
    }
}

#[test]
fn check_config_prints_each_ceiling_in_force_and_its_defaulted_keys() {
    let dir = tempfile::tempdir().unwrap();
    let file = written(dir.path(), &config(dir.path(), "host_callers", ""));
    let out = check(&file);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(lines(&out.stdout), [OWN_CEILING, CEILINGS[0], CEILINGS[1], CEILINGS[2], OK]);
    assert_eq!(out.stderr, b"", "the new name warns of nothing");

    // The same config under the old name: the same lines, and one warning naming the file.
    let file = written(dir.path(), &config(dir.path(), "agents", ""));
    let out = check(&file);
    assert!(out.status.success());
    assert_eq!(lines(&out.stdout), [OWN_CEILING, CEILINGS[0], CEILINGS[1], CEILINGS[2], OK]);
    assert_eq!(lines(&out.stderr), [format!("hostside-gateway: WARNING: {}: {OLD}", file.display())]);
    // Once: the check does not say it a second time for the host caller's own rules.
    assert_eq!(String::from_utf8_lossy(&out.stderr).matches(OLD).count(), 1);
}

#[test]
fn check_config_prints_each_kinds_ceiling_in_force_and_its_defaulted_keys() {
    // One capability of each kind: the two the check of the backends above does not reach, and
    // an http_route and a git_push with one key given each (a push's by a push's name).
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let key = dir.path().join("app.pem");
    std::fs::write(&key, common::app_pem()).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let file = written(
        dir.path(),
        &format!(
            r#"
db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
[upstreams.tool]
kind = "unix"
socket = "{d}/notes.sock"
[upstreams.hub]
kind = "github_app"
app_id = 4242
installations = {{ "example-org" = 7 }}
private_key_file = "{d}/app.pem"
[upstreams.api]
kind = "http"
base = "https://api.example.org/v1"
[capabilities."tool.call"]
kind = "backend"
upstream = "tool"
methods = ["POST"]
allow_prefixes = ["/"]
[capabilities."api.read"]
kind = "http_route"
upstream = "api"
methods = ["GET"]
path_template = "/items"
ceiling = {{ per_minute = 1 }}
[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "hub"
permissions = {{ contents = "read" }}
[capabilities."git.push"]
kind = "git_push"
upstream = "hub"
permissions = {{ contents = "write" }}
branch_prefix = "bot/"
ceiling = {{ pack_max_bytes = 1024 }}
[capabilities."hub.pr"]
kind = "http_route"
upstream = "hub"
methods = ["POST"]
path_template = "/repos/{{owner}}/{{repo}}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = {{ pull_requests = "write", contents = "read" }}
ceiling = {{ per_day = 7, per_minute = 3, concurrent = 1, body_max_bytes = 5, response_max_bytes = 6 }}
[host_callers.a]
listen = {{ path = "{d}/agents/a.sock", uid = {} }}
"#,
            unsafe { libc::geteuid() }
        ),
    );
    let out = check(&file);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(lines(&out.stderr), [PULL_WARNING], "the one pull request route holds no head key");
    assert_eq!(
        lines(&out.stdout),
        [
            OWN_CEILING,
            "capabilities.\"api.read\": ceiling in force: per_day = 50, per_minute = 1, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576, max_secs = 600; from the http_route default: per_day, concurrent, body_max_bytes, response_max_bytes, max_secs",
            "capabilities.\"git.fetch\": ceiling in force: per_day = 200, per_minute = 20, concurrent = 4, body_max_bytes = 2097152, response_max_bytes = 268435456, max_secs = 600; from the git_fetch default: per_day, per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs",
            "capabilities.\"git.push\": ceiling in force: per_day = 100, per_minute = 10, concurrent = 2, pack_max_bytes = 1024, response_max_bytes = 1048576, max_secs = 600; from the git_push default: per_day, per_minute, concurrent, response_max_bytes, max_secs",
            "capabilities.\"hub.pr\": ceiling in force: per_day = 7, per_minute = 3, concurrent = 1, body_max_bytes = 5, response_max_bytes = 6, max_secs = 600; from the http_route default: max_secs",
            "capabilities.\"tool.call\": ceiling in force: per_day = 200, per_minute = 10, concurrent = 2, body_max_bytes = 65536, response_max_bytes = 1048576, max_secs = 600; from the backend default: per_day, per_minute, concurrent, body_max_bytes, response_max_bytes, max_secs",
            "ok: 5 capabilities, 3 upstreams, 1 host callers",
        ]
    );
}

#[test]
fn a_config_with_both_names_is_refused_in_one_line_naming_both() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = config(dir.path(), "host_callers", "");
    text.push_str("[agents.b]\nlisten = { path = \"/run/hostside-gateway/b.sock\", uid = 1000 }\n");
    let file = written(dir.path(), &text);
    let out = check(&file);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"", "nothing is said of ceilings the config does not hold");
    assert_eq!(lines(&out.stderr), [format!("hostside-gateway: {}: {BOTH}", file.display())]);
}

#[test]
fn check_config_reports_max_secs_defaulted_for_a_legacy_ceiling() {
    // A config written before 2026-12-06: the four keys that were required then, and no
    // per_minute. It means what it meant: no minute's limit; max_secs takes today's default,
    // and a grant may set a per_minute above the kind's 10.
    let dir = tempfile::tempdir().unwrap();
    let caller = "[host_callers.a.grants.\"notes.old\"]\nlimits = { per_minute = 30 }\n";
    let mut text = config(dir.path(), "host_callers", caller);
    text.push_str("[capabilities.\"notes.old\"]\nkind = \"backend\"\nupstream = \"notes\"\nmethods = [\"GET\"]\nallow_prefixes = [\"/notes\"]\nceiling = { per_day = 500, concurrent = 4, body_max_bytes = 1, response_max_bytes = 65536 }\n");
    let file = written(dir.path(), &text);
    let out = check(&file);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stderr, b"");
    assert_eq!(
        lines(&out.stdout),
        [
            OWN_CEILING,
            "capabilities.\"notes.old\": ceiling in force: per_day = 500, per_minute = none, concurrent = 4, body_max_bytes = 1, response_max_bytes = 65536, max_secs = 600; from the backend default: max_secs",
            CEILINGS[0],
            CEILINGS[1],
            CEILINGS[2],
            "ok: 4 capabilities, 1 upstreams, 1 host callers",
        ]
    );
    // The same ceiling with one of the four left out: per_minute is the kind's, and the
    // grant is over it.
    let text = text.replace(", response_max_bytes = 65536 }", " }");
    let file = written(dir.path(), &text);
    let out = check(&file);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(lines(&out.stderr), ["hostside-gateway: host_callers.a.grants.\"notes.old\": over_ceiling"]);
}

#[test]
fn check_config_reports_none_when_all_six_ceiling_keys_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let mut text = config(dir.path(), "host_callers", "");
    text = text.replace(
        "ceiling = { per_day = 7, per_minute = 3, concurrent = 1, body_max_bytes = 5, response_max_bytes = 6 }",
        "ceiling = { per_day = 7, per_minute = 3, concurrent = 1, body_max_bytes = 5, response_max_bytes = 6, max_secs = 9 }",
    );
    let file = written(dir.path(), &text);
    let out = check(&file);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(lines(&out.stdout).contains(&"capabilities.\"notes.whole\": ceiling in force: per_day = 7, per_minute = 3, concurrent = 1, body_max_bytes = 5, response_max_bytes = 6, max_secs = 9; from the backend default: none".to_string()));
}

#[test]
fn audit_says_the_old_names_warning_as_the_check_does() {
    // `hostside-gateway audit` loads the config as `--check-config` does, and warns of an old key the
    // same way, before its rows; its answer is the same as with the new name.
    let dir = tempfile::tempdir().unwrap();
    // An audit's database, made as the gateway makes it, so that the rows read is an empty one.
    let store = hostside_gateway::store::Store::open(&dir.path().join("audit.db"), 30).unwrap();
    store.flush_blocking();
    drop(store);
    let file = written(dir.path(), &config(dir.path(), "agents", ""));
    let out = Command::new(BIN).arg("audit").arg("--config").arg(&file).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout, b"", "no rows");
    assert_eq!(lines(&out.stderr), [format!("hostside-gateway: WARNING: {}: {OLD}", file.display())]);
    let file = written(dir.path(), &config(dir.path(), "host_callers", ""));
    let out = Command::new(BIN).arg("audit").arg("--config").arg(&file).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!((out.stdout.as_slice(), out.stderr.as_slice()), (b"".as_slice(), b"".as_slice()));
}

/// Proposal 0016, `R-104`: each row says who supplied its capability, in a last column so that
/// every column before it stays where it was; `-` for a row with none.
#[test]
fn audit_prints_each_row_s_supplier_last() {
    use hostside_gateway::own::Supplier;
    use hostside_gateway::store::{AuditRow, Store};
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("audit.db"), 30).unwrap();
    let row = |ts_ms: i64, capability: &str, supplier: Option<Supplier>| AuditRow {
        ts_ms,
        caller: "vm",
        client: "dev".into(),
        sandbox: "sb".into(),
        session: "s1".into(),
        capability: capability.into(),
        supplier,
        method: "GET".into(),
        target: "/x".into(),
        outcome: "granted".into(),
        end: "ok",
        status: 200,
        duration_ms: 1,
        req_bytes: 2,
        resp_bytes: 3,
    };
    let now = hostside_gateway::store::now_ms();
    store.audit(row(now, "git.fetch", Some(Supplier::Client)));
    store.audit(row(now + 1, "git.fetch", Some(Supplier::Host)));
    store.audit(row(now + 2, "(others)", None));
    store.flush_blocking();
    drop(store);
    let file = written(dir.path(), &config(dir.path(), "host_callers", ""));
    let out = Command::new(BIN).arg("audit").arg("--config").arg(&file).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let rows: Vec<Vec<String>> = lines(&out.stdout).iter().map(|l| l.split('\t').map(String::from).collect()).collect();
    let mut seen: Vec<(String, String)> = rows.iter().map(|r| (r[5].clone(), r.last().unwrap().clone())).collect();
    seen.sort();
    assert_eq!(
        seen,
        [("(others)", "-"), ("git.fetch", "client"), ("git.fetch", "host")].map(|(a, b)| (a.to_string(), b.to_string())),
        "{rows:?}"
    );
    assert!(rows.iter().all(|r| r.len() == 14), "{rows:?}");
}

/// An audit database the gateway has not opened since the supplier column came is read as it is:
/// every row's supplier `-`, and the database left without the column.
#[test]
fn audit_reads_a_database_from_before_the_supplier_column() {
    let dir = tempfile::tempdir().unwrap();
    let store = hostside_gateway::store::Store::open(&dir.path().join("audit.db"), 30).unwrap();
    store.flush_blocking();
    drop(store);
    let conn = rusqlite::Connection::open(dir.path().join("audit.db")).unwrap();
    conn.execute_batch("ALTER TABLE cap_audit DROP COLUMN supplier").unwrap();
    conn.execute(
        "INSERT INTO cap_audit (ts_ms, caller, agent, sandbox, session, capability, method, target, outcome, end, status, duration_ms, req_bytes, resp_bytes) VALUES (?1, 'vm', 'dev', 'sb', 's1', 'git.fetch', 'GET', '/x', 'granted', 'ok', 200, 1, 2, 3)",
        [hostside_gateway::store::now_ms()],
    )
    .unwrap();
    drop(conn);
    let file = written(dir.path(), &config(dir.path(), "host_callers", ""));
    let out = Command::new(BIN).arg("audit").arg("--config").arg(&file).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let rows = lines(&out.stdout);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].starts_with(|c: char| c.is_ascii_digit()) && rows[0].ends_with("\t-") && rows[0].contains("\tgit.fetch\t"), "{rows:?}");
    let conn = rusqlite::Connection::open(dir.path().join("audit.db")).unwrap();
    let has: i64 = conn.query_row("SELECT count(*) FROM pragma_table_info('cap_audit') WHERE name = 'supplier'", [], |r| r.get(0)).unwrap();
    assert_eq!(has, 0, "the reader added nothing");
}

#[test]
fn a_grant_is_judged_against_the_default_ceiling() {
    let dir = tempfile::tempdir().unwrap();
    // The read's ceiling is the backend default: 200 a day, 10 a minute.
    for (limits, ok) in [("limits = { per_day = 200, per_minute = 10 }", true), ("limits = { per_day = 201 }", false), ("limits = { per_minute = 11 }", false)] {
        let file = written(dir.path(), &config(dir.path(), "host_callers", &format!("[host_callers.a.grants.\"notes.read\"]\n{limits}\n")));
        let out = check(&file);
        assert_eq!(out.status.success(), ok, "{limits}: {}", String::from_utf8_lossy(&out.stderr));
        if !ok {
            assert_eq!(lines(&out.stderr), ["hostside-gateway: host_callers.a.grants.\"notes.read\": over_ceiling".to_string()]);
        }
    }
    // The write's is 50 a day, as given.
    let file = written(dir.path(), &config(dir.path(), "host_callers", "[host_callers.a.grants.\"notes.write\"]\nlimits = { per_day = 50 }\n"));
    assert!(check(&file).status.success());
    let file = written(dir.path(), &config(dir.path(), "host_callers", "[host_callers.a.grants.\"notes.write\"]\nlimits = { per_day = 51 }\n"));
    assert!(String::from_utf8_lossy(&check(&file).stderr).contains("host_callers.a.grants.\"notes.write\": over_ceiling"));
}

/// Runs the gateway on `file` until it logs "serving" (the start has done everything
/// there is to warn about by then), and returns what it logged.
fn logged_at_start(file: &Path) -> Vec<String> {
    let mut child = Command::new(BIN).arg("--config").arg(file).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let logged = Arc::new(Mutex::new(Vec::new()));
    let reader = BufReader::new(child.stderr.take().unwrap());
    let sink = Arc::clone(&logged);
    let thread = std::thread::spawn(move || {
        for line in reader.lines() {
            sink.lock().unwrap().push(line.unwrap());
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while !logged.lock().unwrap().iter().any(|l| l.contains("serving")) {
        assert!(Instant::now() < deadline, "the gateway did not start: {:?}", logged.lock().unwrap());
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    thread.join().unwrap();
    Arc::try_unwrap(logged).ok().unwrap().into_inner().unwrap()
}

#[test]
fn the_start_logs_the_old_name_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("agents")).unwrap();
    let file = written(dir.path(), &config(dir.path(), "agents", ""));
    let cfg = Config::load(&file).unwrap();
    assert_eq!(cfg.warnings, [format!("{}: {OLD}", file.display())]);
    let logged = logged_at_start(&file);
    let said: Vec<&String> = logged.iter().filter(|l| l.contains(OLD)).collect();
    assert_eq!(said.len(), 1, "once: {logged:?}");
    assert!(said[0].contains("WARN") && said[0].ends_with(&format!("{}: {OLD}", file.display())), "as the check says it: {said:?}");
    // And the new name says nothing.
    let file = written(dir.path(), &config(dir.path(), "host_callers", ""));
    let logged = logged_at_start(&file);
    assert!(!logged.iter().any(|l| l.contains("accepted for now")), "{logged:?}");
}

#[test]
fn check_config_warns_of_a_pull_request_route_without_a_head_key_and_not_with_one() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let key = dir.path().join("app.pem");
    std::fs::write(&key, common::app_pem()).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let text = |extra: &str| {
        format!(
            r#"
db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
[upstreams.hub]
kind = "github_app"
app_id = 4242
installations = {{ "example-org" = 7 }}
private_key_file = "{d}/app.pem"
[capabilities."hub.pr"]
kind = "http_route"
upstream = "hub"
methods = ["POST"]
path_template = "/repos/{{owner}}/{{repo}}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = {{ pull_requests = "write", contents = "read" }}
{extra}
"#
        )
    };
    let unkeyed = written(dir.path(), &text(""));
    let out = check(&unkeyed);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(lines(&out.stderr), [PULL_WARNING.to_string()]);
    // The start says it too, once, in the log.
    let said = logged_at_start(&unkeyed).iter().filter(|l| l.contains("opens pull requests without github_pull_head_key") && l.contains("hub.pr")).count();
    assert_eq!(said, 1);

    let keyed = text("github_pull_head_prefix = \"bot/\"\ngithub_pull_head_key = \"head\"\nbody_keys = [\"title\", \"head\", \"base\"]");
    let out = check(&written(dir.path(), &keyed));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stderr, b"", "with the ownership rule on its head, nothing to say");
    let keyed_file = written(dir.path(), &keyed);
    assert!(!logged_at_start(&keyed_file).iter().any(|l| l.contains("github_pull_head_key")), "the start is silent too");
}

#[test]
fn check_config_refuses_unsafe_own_roots() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("own");
    std::fs::create_dir(&root).unwrap();
    let text = format!("{}\n[own]\nsockets = \"{}\"\n", config(dir.path(), "host_callers", ""), root.display());
    let file = written(dir.path(), &text);
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o775)).unwrap();
    let out = check(&file);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("writable"));
    std::fs::remove_dir(&root).unwrap();
    symlink(dir.path(), &root).unwrap();
    let out = check(&file);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("own.sockets"));
}
