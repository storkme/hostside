//! A sandbox's own GitHub App and Git capabilities.
mod common;

use hostside_gateway::own::{self, Setting};
use serde_json::{json, Value};

fn app() -> Value {
    json!({"upstreams": {"gh": {"kind":"github_app", "app_id":1, "installations":{"example-org":7}}}, "capabilities": {}, "keys":{"gh":common::app_pem()}})
}

fn refusal(part: &Value, setting: &Setting) -> String {
    own::judge(part, setting).unwrap_err().to_string()
}

#[test]
fn app_definition_and_key_are_checked() {
    let setting = Setting::default();
    assert!(own::judge(&app(), &setting).is_ok());
    for key in ["private_key_file", "ca_file", "allow_private", "extra"] {
        let mut part = app();
        part["upstreams"]["gh"][key] = json!("secret");
        assert_eq!(refusal(&part, &setting), "own: upstream gh: not_allowed", "{key}");
    }
    let mut part = app();
    part["keys"] = json!({});
    assert_eq!(refusal(&part, &setting), "own: upstream gh: no_key");
    for key in ["not PEM".to_string(), "x".repeat(8193), String::new()] {
        let mut part = app();
        part["keys"]["gh"] = json!(key);
        assert_eq!(refusal(&part, &setting), "own: key gh: key");
    }
    for field in ["api_base", "git_base"] {
        for base in ["http://public.example.com", "https://127.0.0.1:1234"] {
            let mut part = app();
            part["upstreams"]["gh"][field] = json!(base);
            assert_eq!(refusal(&part, &setting), "own: upstream gh: address");
            assert!(own::judge(&part, &Setting { allow_private:true, ..setting.clone() }).is_ok());
        }
    }
    // The file-backed loader accepts PKCS#8 too; the byte parser is shared.
    let mut convert = Command::new("openssl").args(["pkcs8", "-topk8", "-nocrypt"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    convert.stdin.take().unwrap().write_all(common::app_pem().as_bytes()).unwrap();
    let output = convert.wait_with_output().unwrap();
    assert!(output.status.success());
    let mut pkcs8 = app();
    pkcs8["keys"]["gh"] = json!(String::from_utf8(output.stdout).unwrap());
    assert!(own::judge(&pkcs8, &setting).is_ok());
    for (field, value) in [("app_id", json!(0)), ("installations", json!({})), ("timeout_secs", json!(0))] {
        let mut part = app();
        part["upstreams"]["gh"][field] = value;
        assert_eq!(refusal(&part, &setting), "own: upstream gh: bad_definition");
    }
}

fn fetch() -> Value {
    json!({"kind":"git_fetch", "upstream":"gh", "permissions":{"contents":"read"}, "repos":["example-org/one"]})
}
fn push() -> Value {
    json!({"kind":"git_push", "upstream":"gh", "permissions":{"contents":"write"}, "repos":["example-org/one"], "branch_prefix":"bot/", "protected_refs":["refs/heads/bot/protected"]})
}

#[test]
fn git_definitions_use_the_menu_rules() {
    let setting = Setting::default();
    for cap in [fetch(), push()] {
        let mut part = app();
        part["capabilities"]["repo.git"] = cap;
        assert!(own::judge(&part, &setting).is_ok());
        part["capabilities"]["repo.git"]["repos"] = json!(["other/one"]);
        assert_eq!(refusal(&part, &setting), "own: capability repo.git: bad_definition");
        part["capabilities"]["repo.git"]["repos"] = json!(["example-org/one"]);
        part["capabilities"]["repo.git"]["ceiling"] = json!({"per_day":1});
        assert_eq!(refusal(&part, &setting), "own: capability repo.git: per_day");
        part["capabilities"]["repo.git"]["ceiling"] = json!({"extra":1});
        assert_eq!(refusal(&part, &setting), "own: capability repo.git: not_allowed");
        part["capabilities"]["repo.git"]["ceiling"] = json!({});
        part["capabilities"]["repo.git"]["permissions"] = json!({});
        assert_eq!(refusal(&part, &setting), "own: capability repo.git: bad_definition");
    }
    // No repo ceiling means all installed owners, even beyond a grant's list limit.
    let mut many = app();
    let installations: serde_json::Map<String, Value> = (1..=257).map(|n| (format!("owner{n}"), json!(n))).collect();
    many["upstreams"]["gh"]["installations"] = json!(installations);
    many["capabilities"]["repo.git"] = json!({"kind":"git_fetch", "upstream":"gh", "permissions":{"contents":"read"}});
    assert!(own::judge(&many, &setting).is_ok());
    let mut part = app();
    part["upstreams"]["web"] = json!({"kind":"http", "base":"https://example.com"});
    part["capabilities"]["repo.git"] = fetch();
    part["capabilities"]["repo.git"]["upstream"] = json!("web");
    assert_eq!(refusal(&part, &setting), "own: capability repo.git: kind");
    part["capabilities"]["repo.git"] = json!({"kind":"http_route", "upstream":"gh", "methods":["GET"], "path_template":"/x"});
    assert_eq!(refusal(&part, &setting), "own: capability repo.git: kind");
    part["capabilities"]["repo.git"] = json!({"kind":"http_api", "upstream":"gh", "methods":["GET"], "allow_prefixes":["/"]});
    assert_eq!(refusal(&part, &setting), "own: capability repo.git: kind");
    part["capabilities"]["repo.git"] = push();
    part["capabilities"]["repo.git"].as_object_mut().unwrap().remove("branch_prefix");
    assert_eq!(refusal(&part, &setting), "own: capability repo.git: bad_definition");
    for (field, value) in [("tag_prefix", json!("release/")), ("allow_delete", json!(true)), ("protected_refs", json!(["not-a-ref"]))] {
        part["capabilities"]["repo.git"] = push();
        part["capabilities"]["repo.git"][field] = value;
        assert_eq!(refusal(&part, &setting), "own: capability repo.git: bad_definition", "{field}");
    }
}

#[test]
fn git_own_ceilings_follow_host_and_written_keys() {
    let host = hostside_gateway::config::OwnCeiling {
        per_minute: Some(50), concurrent: Some(20), body_max_bytes: Some(8 << 20),
        response_max_bytes: Some(512 << 20), max_secs: Some(1200),
    };
    for cap in [fetch(), push()] {
        let mut part = app();
        let push = cap["kind"] == "git_push";
        part["capabilities"]["repo.git"] = cap;
        let check = |part: &Value, setting: &Setting, expected: Value| {
            let set = own::judge(part, setting).unwrap();
            let (_, held) = set.lookup("repo.git").unwrap();
            assert_eq!(serde_json::to_value(held.grant.limits).unwrap(), expected);
        };
        check(&part, &Setting::default(), json!({"concurrent":64, "body_max_bytes":16 << 20, "response_max_bytes":1_u64 << 30, "max_secs":3600}));
        let setting = Setting { ceiling: host, ..Setting::default() };
        check(&part, &setting, json!({"per_minute":50, "concurrent":20, "body_max_bytes":8 << 20, "response_max_bytes":512 << 20, "max_secs":1200}));
        let body_key = if push { "pack_max_bytes" } else { "body_max_bytes" };
        for (key, limit, word) in [("per_minute", 50, "per_minute"), ("concurrent", 20, "concurrent"), (body_key, 8 << 20, "body_max_bytes"), ("response_max_bytes", 512 << 20, "response_max_bytes"), ("max_secs", 1200, "max_secs")] {
            part["capabilities"]["repo.git"]["ceiling"] = json!({key: limit - 1});
            let set = own::judge(&part, &setting).unwrap();
            let (_, held) = set.lookup("repo.git").unwrap();
            let limits = serde_json::to_value(held.grant.limits).unwrap();
            assert_eq!(limits[word], limit - 1, "{key}");
            part["capabilities"]["repo.git"]["ceiling"] = json!({key: limit + 1});
            assert_eq!(refusal(&part, &setting), format!("own: capability repo.git: over_{word}"));
        }
    }
}

use std::path::{Path, PathBuf};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::io::Write;
use std::sync::Arc;
use base64::Engine;
use ring::signature::KeyPair;
use hostside_gateway::{config::Config, net::Net, serve::{serve_conn, Caller, Gateway}, store::Store, table::RawSlot};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;

const UID_A: u32 = 920101;
const UID_B: u32 = 920102;
const ZERO: &str = "0000000000000000000000000000000000000000";
const PUSH_TYPE: &str = "application/x-git-receive-pack-request";

struct Rig {
    dir: tempfile::TempDir,
    hub: common::hub::Hub,
    gw: Arc<Gateway>,
    fronts: Vec<PathBuf>,
    tasks: Vec<JoinHandle<()>>,
    work: PathBuf,
    bare: PathBuf,
    head: String,
}
impl Drop for Rig {
    fn drop(&mut self) {
        for task in &self.tasks { task.abort(); }
        self.gw.stop();
    }
}
fn git(dir: &Path, args: &[&str], input: Option<&[u8]>) -> Vec<u8> {
    let mut c = Command::new("git");
    c.current_dir(dir).args(args).env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Bot").env("GIT_AUTHOR_EMAIL", "bot@example.org")
        .env("GIT_COMMITTER_NAME", "Bot").env("GIT_COMMITTER_EMAIL", "bot@example.org")
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut p = c.spawn().unwrap();
    if let Some(data) = input { p.stdin.take().unwrap().write_all(data).unwrap(); }
    let out = p.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}
fn text_git(dir: &Path, args: &[&str]) -> String { String::from_utf8(git(dir, args, None)).unwrap().trim().to_owned() }
impl Rig {
    async fn new() -> Self { Self::with_installation(7).await }
    async fn with_installation(installation: u64) -> Self {
        // In every test, before anything can log: a line first logged with no subscriber may
        // never be captured (HS-98).
        capture_logs();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("hub");
        let bare = root.join("example-org/one.git");
        let work = dir.path().join("work");
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "-q", "-b", "main"], None);
        git(&work, &["commit", "-q", "--allow-empty", "-m", "initial"], None);
        let head = text_git(&work, &["rev-parse", "HEAD"]);
        git(&bare, &["init", "-q", "--bare", "-b", "main"], None);
        git(&bare, &["config", "http.receivepack", "true"], None);
        git(&work, &["push", "-q", bare.to_str().unwrap(), "main"], None);
        let hub = common::hub::Hub::start(None, Some(root), &[("example-org", installation)]).await;
        let keyfile = dir.path().join("host.pem");
        std::fs::write(&keyfile, common::app_pem()).unwrap();
        std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o600)).unwrap();
        let d = dir.path().display();
        let config = format!(r#"db_path = "{d}/audit.db"
[listen]
front_sock = "{d}/front.sock"
register_sock = "{d}/register.sock"
runner_uid = {}
[upstreams.gh]
kind = "github_app"
app_id = 100
installations = {{ "example-org" = {installation} }}
private_key_file = "{d}/host.pem"
api_base = "http://{}"
git_base = "http://{}"
allow_private = true
[capabilities."host.fetch"]
kind = "git_fetch"
upstream = "gh"
permissions = {{ contents = "read" }}
"#, common::uid(), hub.authority(), hub.authority());
        let cfg = Config::parse(&config).unwrap();
        let net = Net::build(&cfg.upstreams).unwrap();
        let own = Setting { addrs: Arc::clone(&net.own), allow_private: true, sockets: None, resolver: None, ..Setting::default() };
        let store = Store::open(&cfg.db_path, 30).unwrap();
        let gw = Gateway::with_own(cfg.capabilities.clone(), cfg.upstreams.clone(), net, store, own);
        gw.table.claim(1, 1, &[]).unwrap();
        let mut fronts = Vec::new();
        let mut tasks = Vec::new();
        for (uid, n) in [(UID_A, "front-a"), (UID_B, "front-b")] {
            let path = dir.path().join(n);
            let listener = UnixListener::bind(&path).unwrap();
            let g = Arc::clone(&gw);
            tasks.push(tokio::spawn(async move { while let Ok((stream, _)) = listener.accept().await {
                let g = Arc::clone(&g); tokio::spawn(async move { serve_conn(g, stream, Caller::Front(uid)).await; });
            }}));
            fronts.push(path);
        }
        Self { dir, hub, gw, fronts, tasks, work, bare, head }
    }
    fn set(&self, slot: usize, app_id: u64, key: &str) {
        self.set_custom(slot, app_id, key, "gh", 7, false);
    }
    fn set_custom(&self, slot: usize, app_id: u64, key: &str, upstream: &str, installation: u64, update: bool) {
        let mut part = app();
        part["upstreams"]["gh"]["app_id"] = json!(app_id);
        part["upstreams"]["gh"]["api_base"] = json!(format!("http://{}", self.hub.authority()));
        part["upstreams"]["gh"]["git_base"] = json!(format!("http://{}", self.hub.authority()));
        part["keys"]["gh"] = json!(key);
        part["capabilities"]["repo.fetch"] = fetch();
        part["capabilities"]["repo.push"] = push();
        part["capabilities"]["repo.push"]["allow_update_existing"] = json!(update);
        part["upstreams"]["gh"]["installations"]["example-org"] = json!(installation);
        if upstream != "gh" {
            let def = part["upstreams"].as_object_mut().unwrap().remove("gh").unwrap();
            part["upstreams"][upstream] = def;
            part["keys"].as_object_mut().unwrap().remove("gh");
            part["keys"][upstream] = json!(key);
            part["capabilities"]["repo.fetch"]["upstream"] = json!(upstream);
            part["capabilities"]["repo.push"]["upstream"] = json!(upstream);
        }
        let uid = [UID_A, UID_B][slot];
        let raw: RawSlot = serde_json::from_value(json!({"slot":slot+1,"uid":uid,"generation":1,
            "principal":{"client":"agent-a","sandbox":format!("sw-a-{}", slot+1),"session":"s-1","trusted":true},
            "grants":{"host.fetch":{"scope":{"repos":["example-org/one"]}}},"own_grants":["repo.fetch","repo.push"],"own":part})).unwrap();
        self.gw.table.set(1, raw, &self.gw.menu).unwrap();
    }
    async fn send(&self, slot: usize, method: &str, path: &str, body: &[u8]) -> common::Reply {
        let headers = if method == "POST" { vec![("Content-Type", if path.ends_with("git-upload-pack") { "application/x-git-upload-pack-request" } else { PUSH_TYPE })] } else { vec![] };
        common::call(&self.fronts[slot], &common::request(method, path, &headers, body)).await
    }
    fn new_commit(&self) -> String {
        git(&self.work, &["commit", "-q", "--allow-empty", "-m", "next"], None);
        text_git(&self.work, &["rev-parse", "HEAD"])
    }
    fn pack(&self, commit: &str) -> Vec<u8> { git(&self.work, &["pack-objects", "--stdout", "--revs", "-q"], Some(format!("{commit}\n^{}\n", self.head).as_bytes())) }
}
fn pkt(data: &[u8]) -> Vec<u8> { let mut out = format!("{:04x}", data.len()+4).into_bytes(); out.extend(data); out }
fn push_body(old: &str, new: &str, name: &str, pack: &[u8]) -> Vec<u8> {
    let caps = if new == ZERO { "report-status delete-refs" } else { "report-status" };
    let mut out = pkt(format!("{old} {new} {name}\0{caps}\n").as_bytes());
    out.extend_from_slice(b"0000"); if new != ZERO { out.extend_from_slice(pack); } out
}
fn second_key() -> String {
    let out = Command::new("openssl").args(["genrsa", "-traditional", "2048"]).output().unwrap();
    assert!(out.status.success()); String::from_utf8(out.stdout).unwrap()
}
fn verify_jwt(jwt: &str, pem: &str, issuer: u64) {
    let parts: Vec<_> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let der = base64::engine::general_purpose::STANDARD.decode(pem.lines().filter(|s| !s.starts_with("-----")).collect::<String>()).unwrap();
    let pair = ring::signature::RsaKeyPair::from_der(&der).unwrap();
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    ring::signature::UnparsedPublicKey::new(&ring::signature::RSA_PKCS1_2048_8192_SHA256, pair.public_key().as_ref())
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).unwrap();
    let claims: Value = serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["iss"], issuer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_git_calls_push_policy_and_token_isolation() {
    let rig = Rig::new().await;
    let key_a = common::app_pem();
    let key_b = second_key();
    rig.set(0, 201, &key_a);
    rig.set(1, 202, &key_b);
    let own_fetch = "/call/repo.fetch/example-org/one/info/refs?service=git-upload-pack";
    let host_fetch = "/call/host.fetch/example-org/one/info/refs?service=git-upload-pack";
    for (slot, path) in [(0, own_fetch), (1, own_fetch), (0, host_fetch)] {
        let response = rig.send(slot, "GET", path, b"").await;
        assert_eq!(response.status, 200, "{}", response.text());
    }
    let jwts = rig.hub.jwts();
    assert_eq!(jwts.len(), 3);
    verify_jwt(&jwts[0], &key_a, 201);
    verify_jwt(&jwts[1], &key_b, 202);
    verify_jwt(&jwts[2], &key_a, 100);
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 3);
    for (i, token) in issued.iter().enumerate() {
        assert_eq!((token.installation, token.repo.as_str(), &token.permissions), (7, "one", &json!({"contents":"read"})));
        assert_eq!(rig.hub.calls()[i].header("authorization"), Some(token.basic().as_str()));
    }
    // Cached tokens stay with their sets even when the upstream names coincide.
    for (slot, path) in [(1, own_fetch), (0, own_fetch), (0, host_fetch)] {
        assert_eq!(rig.send(slot, "GET", path, b"").await.status, 200);
    }
    let calls = rig.hub.calls();
    for (index, token) in [(3, 1), (4, 0), (5, 2)] {
        assert_eq!(calls[index].header("authorization"), Some(issued[token].basic().as_str()));
    }
    // Replacing a part, even with the same name, discards its cached token.
    rig.set(0, 203, &key_b);
    assert_eq!(rig.send(0, "GET", own_fetch, b"").await.status, 200);
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 4);
    verify_jwt(&rig.hub.jwts()[3], &key_b, 203);
    assert_eq!(rig.hub.calls()[6].header("authorization"), Some(issued[3].basic().as_str()));
    assert_ne!(issued[0].token, issued[3].token);

    let new = rig.new_commit();
    let pack = rig.pack(&new);
    let path = "/call/repo.push/example-org/one/git-receive-pack";
    let good = push_body(ZERO, &new, "refs/heads/bot/test", &pack);
    let response = rig.send(0, "POST", path, &good).await;
    assert_eq!(response.status, 200, "{}", response.text());
    assert_eq!(text_git(&rig.bare, &["rev-parse", "refs/heads/bot/test"]), new);
    let issued = rig.hub.issued();
    assert_eq!(issued[4].permissions, json!({"contents":"write"}));
    verify_jwt(&rig.hub.jwts()[4], &key_b, 203);
    assert_eq!(rig.hub.calls().last().unwrap().header("authorization"), Some(issued[4].basic().as_str()));
    for (old, new_id, name) in [(ZERO, new.as_str(), "refs/heads/outside"), (ZERO, new.as_str(), "refs/tags/v1"), (new.as_str(), ZERO, "refs/heads/bot/test"), (ZERO, new.as_str(), "refs/heads/main"), (ZERO, new.as_str(), "refs/heads/bot/protected")] {
        let response = rig.send(0, "POST", path, &push_body(old, new_id, name, &pack)).await;
        assert_eq!(response.refusal(), (403, "scope"), "{name}");
    }
    let mut want = pkt(format!("want {} ofs-delta\n", rig.head).as_bytes());
    want.extend_from_slice(b"0000");
    want.extend(pkt(b"done\n"));
    let response = rig.send(0, "POST", "/call/repo.fetch/example-org/one/git-upload-pack", &want).await;
    assert_eq!(response.status, 200, "{}", response.text());
    assert!(response.body.windows(4).any(|window| window == b"PACK"));
    assert_eq!(rig.hub.calls().last().unwrap().header("authorization"), Some(issued[3].basic().as_str()));
    rig.gw.store.flush().await;
    let rows = hostside_gateway::store::read(&rig.dir.path().join("audit.db"), &hostside_gateway::store::Query { limit: 100, ..Default::default() }).unwrap();
    assert!(rows.iter().any(|r| r.capability == "repo.fetch" && r.target == "example-org/one" && r.outcome == "granted"));
    assert!(rows.iter().any(|r| r.capability == "repo.push" && r.target == "example-org/one" && r.outcome == "granted"));
    let metrics = rig.gw.metrics.render(rig.gw.table.len(), rig.gw.quotas.inflight(), rig.gw.net.minter.counts(), rig.gw.net.minter.repeats());
    assert!(metrics.contains("capability=\"own.*\""));
    assert!(!metrics.contains("capability=\"repo.fetch\""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_only_swap_serves_no_token_minted_under_the_old_key() {
    let rig = Rig::new().await;
    let key_a = common::app_pem();
    let key_b = second_key();
    rig.set(0, 100, &key_a);
    let own_fetch = "/call/repo.fetch/example-org/one/info/refs?service=git-upload-pack";
    assert_eq!(rig.send(0, "GET", own_fetch, b"").await.status, 200);
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 1);
    verify_jwt(&rig.hub.jwts()[0], &key_a, 100);
    assert_eq!(rig.hub.calls()[0].header("authorization"), Some(issued[0].basic().as_str()));

    // The definitions the same and the key alone changed: a keys-only swap. The new set has
    // its own minter, so the next call is minted again under the new key, and no token
    // minted under the old one is served.
    rig.set(0, 100, &key_b);
    assert_eq!(rig.send(0, "GET", own_fetch, b"").await.status, 200);
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 2, "the swapped set minted again: {issued:?}");
    verify_jwt(&rig.hub.jwts()[1], &key_b, 100);
    assert_ne!(issued[0].token, issued[1].token);
    assert_eq!(rig.hub.calls()[1].header("authorization"), Some(issued[1].basic().as_str()));
}

#[test]
fn own_routes_cannot_reach_the_shared_pull_memo() {
    let setting = Setting::default();
    for forbidden in ["github_owner_placeholder", "github_repo_placeholder", "github_pull_head_prefix", "github_pull_placeholder", "github_pull_head_key", "permissions", "repos"] {
        let mut part = app();
        part["capabilities"]["repo.route"] = json!({"kind":"http_route", "upstream":"gh", "methods":["GET"], "path_template":"/repos/{owner}/{repo}/pulls/{number}"});
        part["capabilities"]["repo.route"][forbidden] = json!("secret");
        assert_eq!(refusal(&part, &setting), "own: capability repo.route: not_allowed", "{forbidden}");
    }
}

static LOG: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
struct LogWriter;
impl std::io::Write for LogWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> { LOG.lock().unwrap().extend_from_slice(data); Ok(data.len()) }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
fn capture_logs() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt().with_writer(|| LogWriter).with_ansi(false).with_max_level(tracing::Level::DEBUG).finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grants_debug_logs_and_clear_keep_app_secrets_private() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let rig = Rig::with_installation(987654321).await;
    let key = second_key();
    rig.set_custom(0, 74129873, &key, "unique-app-upstream", 987654321, false);
    let result = rig.send(0, "GET", "/call/repo.fetch/example-org/one/info/refs?service=git-upload-pack", b"").await;
    assert_eq!(result.status, 200);
    let token = rig.hub.issued()[0].token.clone();
    let page = rig.send(0, "GET", "/_grants", b"").await;
    assert_eq!(page.status, 200);
    assert_eq!(page.json()["capabilities"]["repo.fetch"]["kind"], "git_fetch");
    assert_eq!(page.json()["capabilities"]["repo.push"]["kind"], "git_push");
    assert_eq!(page.json()["capabilities"]["repo.fetch"]["remote"], "cap::github/<owner>/<repo>");
    // The menu Git entry shows the same remote and no installation id either.
    assert_eq!(page.json()["capabilities"]["host.fetch"]["remote"], "cap::github/<owner>/<repo>");
    let set = rig.gw.table.held_by(UID_A).unwrap().own.unwrap();
    let debug = format!("{set:?} {:?}", set.lookup("repo.fetch"));
    let mut bad = app();
    let up = bad["upstreams"].as_object_mut().unwrap().remove("gh").unwrap();
    bad["upstreams"]["unique-app-upstream"] = up;
    bad["upstreams"]["unique-app-upstream"]["installations"]["example-org"] = json!(987654321);
    bad["keys"] = json!({"unique-app-upstream": key});
    bad["capabilities"]["repo.fetch"] = fetch();
    bad["capabilities"]["repo.fetch"]["upstream"] = json!("unique-app-upstream");
    bad["capabilities"]["repo.fetch"]["extra"] = json!("private-definition-unique");
    let err = own::judge(&bad, &Setting::default()).unwrap_err();
    assert_eq!(err.to_string(), "own: capability repo.fetch: not_allowed");
    // Send a refused set through the real registration handler, which logs the refusal.
    let sock = rig.dir.path().join("registration");
    let listener = UnixListener::bind(&sock).unwrap();
    let task = tokio::spawn(hostside_gateway::register::serve(Arc::clone(&rig.gw), listener, common::uid()));
    let stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (read, mut write) = stream.into_split();
    let mut read = tokio::io::BufReader::new(read);
    for message in [json!({"op":"claim", "instance":1, "slots":[{"slot":1,"generation":1}]}),
        json!({"op":"set", "slot":1,"uid":UID_A,"generation":1,"principal":{"client":"agent-a","sandbox":"sw-a-1","session":"s-1","trusted":true},"grants":{},"own_grants":[],"own":bad})] {
        let mut line = serde_json::to_vec(&message).unwrap(); line.push(b'\n');
        write.write_all(&line).await.unwrap();
        let mut answer = String::new(); read.read_line(&mut answer).await.unwrap();
        if message["op"] == "set" { assert_eq!(serde_json::from_str::<Value>(&answer).unwrap()["error"], "own: capability repo.fetch: not_allowed"); }
    }
    let log = String::from_utf8_lossy(&LOG.lock().unwrap()).to_string();
    for secret in [&key, &token, "74129873", "987654321", "unique-app-upstream", "private-definition-unique", &rig.hub.authority()] {
        for text in [&debug, &format!("{err:?} {err}"), &page.text(), &log] {
            assert!(!text.contains(secret), "secret appeared in output");
        }
    }
    assert!(log.contains("set refused"));
    // Keep the registration connection alive until after the clear and re-registration,
    // so its eventual disconnect cannot race the newly registered slot.
    rig.gw.table.clear(1, 1).unwrap();
    rig.set_custom(0, 74129873, &key, "unique-app-upstream", 987654321, false);
    assert_eq!(rig.send(0, "GET", "/call/repo.fetch/example-org/one/info/refs?service=git-upload-pack", b"").await.status, 200);
    assert_eq!(rig.hub.issued().len(), 2);
    assert_ne!(rig.hub.issued()[1].token, token);
    drop(write);
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updating_an_existing_branch_requires_the_policy_to_allow_it() {
    let rig = Rig::new().await;
    let key = common::app_pem();
    rig.set(0, 201, &key);
    let first = rig.new_commit();
    let path = "/call/repo.push/example-org/one/git-receive-pack";
    assert_eq!(rig.send(0, "POST", path, &push_body(ZERO, &first, "refs/heads/bot/update", &rig.pack(&first))).await.status, 200);
    let second = rig.new_commit();
    let body = push_body(&first, &second, "refs/heads/bot/update", &rig.pack(&second));
    let before = rig.hub.calls().len();
    assert_eq!(rig.send(0, "POST", path, &body).await.refusal(), (403, "scope"));
    assert_eq!(rig.hub.calls().len(), before);
    assert_eq!(text_git(&rig.bare, &["rev-parse", "refs/heads/bot/update"]), first);
    rig.set_custom(0, 201, &key, "gh", 7, true);
    let response = rig.send(0, "POST", path, &body).await;
    assert_eq!(response.status, 200, "{}", response.text());
    assert_eq!(text_git(&rig.bare, &["rev-parse", "refs/heads/bot/update"]), second);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_or_clear_cancels_a_call_waiting_for_a_token() {
    for clear in [false, true] {
        let rig = Rig::new().await;
        let old_key = common::app_pem();
        let new_key = second_key();
        rig.set(0, 301, &old_key);
        let gate = Arc::new(tokio::sync::Notify::new());
        rig.hub.knob(|k| k.mint_gate = Some(Arc::clone(&gate)));
        let front = rig.fronts[0].clone();
        let path = "/call/repo.fetch/example-org/one/info/refs?service=git-upload-pack";
        let waiting = tokio::spawn(async move { common::call(&front, &common::request("GET", path, &[], b"")).await });
        common::until("the old token request reaches the stand-in", || !rig.hub.mints().is_empty()).await;
        if clear {
            rig.gw.table.clear(1, 1).unwrap();
        } else {
            rig.set(0, 302, &new_key);
        }
        // Cancellation ends the gateway's wait for minting. GitHub may still finish
        // processing the request, but its token must never reach a Git request.
        let response = tokio::time::timeout(std::time::Duration::from_secs(5), waiting).await.unwrap().unwrap();
        assert_eq!(response.refusal(), (403, "revoked"));
        assert!(rig.hub.calls().is_empty());
        rig.hub.knob(|k| k.mint_gate = None);
        gate.notify_one();
        let first_request = rig.hub.mints()[0].header("authorization").unwrap().strip_prefix("Bearer ").unwrap().to_string();
        verify_jwt(&first_request, &old_key, 301);
        if clear { rig.set(0, 302, &new_key); }
        assert_eq!(rig.send(0, "GET", path, b"").await.status, 200);
        let requests = rig.hub.mints();
        assert_eq!(requests.len(), 2);
        let new_jwt = requests[1].header("authorization").unwrap().strip_prefix("Bearer ").unwrap();
        verify_jwt(new_jwt, &new_key, 302);
        let issued = rig.hub.issued();
        let new_token = issued.iter().find(|token| token.jwt == new_jwt).unwrap();
        let calls = rig.hub.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].header("authorization"), Some(new_token.basic().as_str()));
        // Depending on connection teardown the stand-in may abandon the old
        // response or mint it; either way no old token is sent to Git.
        for old in issued.iter().filter(|token| token.jwt == first_request) {
            assert_ne!(calls[0].header("authorization"), Some(old.basic().as_str()));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_or_clear_cancels_a_call_holding_a_cached_token() {
    use std::time::Duration;
    let limit = Duration::from_secs(5);
    for clear in [false, true] {
        let rig = Rig::new().await;
        let old_key = common::app_pem();
        let new_key = second_key();
        rig.set(0, 301, &old_key);
        let advertisement = "/call/repo.fetch/example-org/one/info/refs?service=git-upload-pack";
        assert_eq!(tokio::time::timeout(limit, rig.send(0, "GET", advertisement, b"")).await.unwrap().status, 200);
        let old = rig.hub.issued()[0].clone();
        let gate = Arc::new(tokio::sync::Notify::new());
        rig.hub.knob(|k| k.upload_gate = Some(Arc::clone(&gate)));
        let front = rig.fronts[0].clone();
        let mut want = pkt(format!("want {} ofs-delta\n", rig.head).as_bytes());
        want.extend_from_slice(b"0000");
        want.extend(pkt(b"done\n"));
        let waiting = tokio::spawn(async move {
            common::call(&front, &common::request("POST", "/call/repo.fetch/example-org/one/git-upload-pack", &[("Content-Type", "application/x-git-upload-pack-request")], &want)).await
        });
        tokio::time::timeout(limit, common::until("cached token reaches upload-pack", || rig.hub.calls().len() == 2)).await.unwrap();
        assert_eq!(rig.hub.calls()[1].header("authorization"), Some(old.basic().as_str()));
        if clear { rig.gw.table.clear(1, 1).unwrap(); } else { rig.set(0, 302, &new_key); }
        // plan::send passes cancellation into backend::exchange, which returns revoked while waiting for the response head.
        assert_eq!(tokio::time::timeout(limit, waiting).await.unwrap().unwrap().refusal(), (403, "revoked"));
        rig.hub.knob(|k| k.upload_gate = None);
        gate.notify_one();
        if clear {
            assert_eq!(tokio::time::timeout(limit, rig.send(0, "GET", advertisement, b"")).await.unwrap().refusal(), (403, "not_granted"));
        } else {
            assert_eq!(tokio::time::timeout(limit, rig.send(0, "GET", advertisement, b"")).await.unwrap().status, 200);
            let issued = rig.hub.issued();
            assert_eq!(issued.len(), 2);
            verify_jwt(&issued[1].jwt, &new_key, 302);
            assert_eq!(rig.hub.calls()[2].header("authorization"), Some(issued[1].basic().as_str()));
        }
        assert!(rig.hub.calls()[2..].iter().all(|call| call.header("authorization") != Some(old.basic().as_str())));
    }
}
