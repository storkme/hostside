//! The kinds that carry a credential, end to end (proposal 0005, `H-15`,
//! `H-17`, `H-18`, `H-19`, `R-17` to `R-19`): a real `hostside-gateway` on sockets in
//! a temporary directory, the runner's own registration client, a caller on
//! `front.sock` speaking the bytes a capability front would, and behind the
//! gateway a code host of the test's own (`common::hub`): a token mint, an
//! API, and Git's smart HTTP served by the real `git http-backend`.
//!
//! What is asserted is, wherever it can be, what the code host was sent:
//! every connection and every request it ever receives is kept, so "refused
//! before any network" is a count of zero and not an inference.
//!
//! A hostile request is always built here byte by byte. A push that should
//! land is built here too, from a pack that the real `git pack-objects`
//! made; one test drives the real `git push` through `git-remote-cap`, if
//! that helper has been built.
#![allow(clippy::disallowed_types)] // the tests are not behind the walls

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use hostside_gateway::config::Config;
use hostside_gateway::{start, Running};
use hostside_runner::cap::{CapRegistry, Principal, SetError};

mod common;
use common::hub::{Hub, Mint, NOT_KNOWN_YET};
use common::{app_pem, call, parse, request, uid, until, Reply, KEY};

// ------------------------------------------------------------------ the log

/// Everything any gateway in this test binary logged.
static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt().with_writer(|| Capture).with_ansi(false).with_max_level(tracing::Level::TRACE).finish();
        tracing::subscriber::set_global_default(subscriber).expect("this test binary has one subscriber");
    });
}

fn logged() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).to_string()
}

// ------------------------------------------------------------------ the secrets

const BEARER: &str = "static-bearer-0f3a9c71d2";
const API_KEY: &str = "static-key-77b1e0c4a9";
const PASSWORD: &str = "static-pass-5d2e8f10b6";
/// What the code host says when a mint fails: nothing of it is a caller's to read.
const HUB_SAYS: &str = "hub-says-installation-suspended-91c2";

fn user_pass() -> String {
    format!("svc-user:{PASSWORD}")
}

fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn write_secret(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

// ------------------------------------------------------------------ the gateway

const MENU: &str = r#"
# Every ceiling says per_minute: the tests call in bursts. One left out is the kind's default (5 a
# minute for an http_route, 10 for a git_push) in a ceiling that leaves another key out, and none
# in one written whole as before 2026-12-06 (docs/cap.md, Each kind's default ceiling).
[upstreams.hub]
kind = "github_app"
app_id = 4242
installations = { "example-org" = 11, "other-org" = 22 }
private_key_file = "@DIR@/app.pem"
api_base = "@BASE@"
git_base = "@BASE@"
allow_private = true
timeout_secs = 10
@CA@

[upstreams.plain-bearer]
kind = "http"
base = "@BASE@/static"
auth = { kind = "bearer_file", file = "@DIR@/bearer" }
allow_private = true
timeout_secs = 10
@CA@

[upstreams.plain-header]
kind = "http"
base = "@BASE@/static"
auth = { kind = "header_file", header = "X-Api-Key", file = "@DIR@/api-key" }
allow_private = true
timeout_secs = 10
@CA@

[upstreams.plain-basic]
kind = "http"
base = "@BASE@/static"
auth = { kind = "basic_file", file = "@DIR@/user-pass" }
allow_private = true
timeout_secs = 10
@CA@

[upstreams.plain-agent]
kind = "http"
base = "@BASE@/static"
auth = { kind = "bearer_file", file = "@DIR@/bearer" }
user_agent = "example-bot/1.0 (+https://bot.example.com)"
allow_private = true
timeout_secs = 10
@CA@

[upstreams.plain-slow]
kind = "http"
base = "@BASE@/static"
auth = { kind = "bearer_file", file = "@DIR@/bearer" }
allow_private = true
timeout_secs = 1
@CA@

[upstreams.plain-shut]
kind = "http"
base = "@SHUT@/static"
auth = { kind = "bearer_file", file = "@DIR@/bearer" }
allow_private = true
timeout_secs = 10

[capabilities."hub.pr"]
kind = "http_route"
upstream = "hub"
description = "Opens a pull request."
methods = ["GET", "POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = { pull_requests = "write" }
allow_headers = ["content-type", "accept"]
allow_query_keys = ["state", "per_page"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."hub.issues"]
kind = "http_route"
upstream = "hub"
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/issues"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = { issues = "write" }
allow_headers = ["content-type"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."hub.walled"]
kind = "http_route"
upstream = "hub"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = { pull_requests = "read" }
repos = ["example-org/one", "other-org/*"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."git.fetch"]
kind = "git_fetch"
upstream = "hub"
description = "Fetches a repository."
permissions = { contents = "read" }
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 67108864 }

[capabilities."git.fetch.walled"]
kind = "git_fetch"
upstream = "hub"
permissions = { contents = "read" }
repos = ["example-org/one"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 67108864 }

[capabilities."git.push"]
kind = "git_push"
upstream = "hub"
description = "Pushes a bot's branch."
permissions = { contents = "write" }
branch_prefix = "bot/"
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, pack_max_bytes = 1048576, response_max_bytes = 1048576 }

[capabilities."git.push.loose"]
kind = "git_push"
upstream = "hub"
permissions = { contents = "write" }
branch_prefix = "bot/"
allow_tags = true
allow_delete = true
allow_update_existing = true
protected_refs = ["refs/heads/bot/kept"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, pack_max_bytes = 1048576, response_max_bytes = 1048576 }

[capabilities."plain.items"]
kind = "http_route"
upstream = "plain-bearer"
methods = ["GET", "POST"]
path_template = "/items/{kind}/{id}"
allow_headers = ["content-type"]
allow_query_keys = ["q"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."plain.api"]
kind = "http_api"
upstream = "plain-bearer"
description = "Everything under /items and /read of a static API."
methods = ["GET", "POST"]
allow_prefixes = ["/items", "/read"]
allow_query_keys = ["q"]
allow_headers = ["content-type"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."plain.api.any"]
kind = "http_api"
upstream = "plain-header"
methods = ["GET"]
allow_prefixes = ["/"]
allow_query = true
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."plain.header"]
kind = "http_route"
upstream = "plain-header"
methods = ["GET"]
path_template = "/items/{kind}/{id}"
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."plain.basic"]
kind = "http_route"
upstream = "plain-basic"
methods = ["GET"]
path_template = "/items/{kind}/{id}"
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."agent.route"]
kind = "http_route"
upstream = "plain-agent"
methods = ["GET"]
path_template = "/items/{kind}/{id}"
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."agent.api"]
kind = "http_api"
upstream = "plain-agent"
methods = ["GET"]
allow_prefixes = ["/items"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."plain.slow"]
kind = "http_route"
upstream = "plain-slow"
methods = ["GET"]
path_template = "/items/{kind}/{id}"
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."plain.shut"]
kind = "http_route"
upstream = "plain-shut"
methods = ["GET"]
path_template = "/items/{kind}/{id}"
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[host_callers.agent-h]
listen = { path = "@DIR@/agent-h.sock", uid = @UID@ }
[host_callers.agent-h.grants."hub.pr"]
scope = { repos = ["example-org/one"] }
limits = { per_day = 5 }
[host_callers.agent-h.grants."git.push"]
scope = { repos = ["example-org/one"], branch_prefix = "bot/host/" }
"#;

/// Over TLS only: the same code host under roots that did not sign it.
const STRANGER: &str = r#"
[upstreams.stranger]
kind = "github_app"
app_id = 4242
installations = { "example-org" = 11 }
private_key_file = "@DIR@/app.pem"
api_base = "@BASE@"
git_base = "@BASE@"
allow_private = true
timeout_secs = 10
ca_file = "@DIR@/other-ca.pem"

[capabilities."stranger.pr"]
kind = "http_route"
upstream = "stranger"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = { pull_requests = "read" }
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }
"#;

/// A CA of the test's own: its certificate in a file, and a server's
/// config under it for the loopback address.
fn tls_under(ca_file: &Path) -> Arc<rustls::ServerConfig> {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = params.self_signed(&ca_key).unwrap();
    std::fs::write(ca_file, ca.pem()).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![std::net::Ipv4Addr::LOCALHOST.to_string()]).unwrap().signed_by(&key, &ca, &ca_key).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

struct Rig {
    dir: tempfile::TempDir,
    cfg: Config,
    running: Option<Running>,
    reg: Arc<CapRegistry>,
    hub: Hub,
}

/// The config's text for a code host at `authority`.
fn config_text(dir: &Path, authority: &str, tls: bool) -> String {
    let d = dir.to_str().unwrap();
    let (scheme, other, ca) = if tls { ("https", "http", format!("ca_file = \"{d}/ca.pem\"")) } else { ("http", "https", String::new()) };
    let menu = if tls { format!("{MENU}{STRANGER}") } else { MENU.to_string() };
    format!(
        "db_path = \"{d}/audit.db\"\n[listen]\nfront_sock = \"{d}/front.sock\"\nregister_sock = \"{d}/register.sock\"\nrunner_uid = {}\n{}",
        uid(),
        menu.replace("@SHUT@", &format!("{other}://{authority}")).replace("@BASE@", &format!("{scheme}://{authority}")).replace("@CA@", &ca).replace("@DIR@", d).replace("@UID@", &uid().to_string()),
    )
}

fn write_secrets(dir: &Path) {
    write_secret(&dir.join("app.pem"), &app_pem(), 0o600);
    // A line's end is not part of a secret.
    write_secret(&dir.join("bearer"), &format!("{BEARER}\n"), 0o600);
    write_secret(&dir.join("api-key"), &format!("{API_KEY}\r\n"), 0o400);
    write_secret(&dir.join("user-pass"), &user_pass(), 0o600);
}

const INSTALLATIONS: [(&str, u64); 2] = [("example-org", 11), ("other-org", 22)];

impl Rig {
    async fn new() -> Rig {
        Rig::with(false).await
    }

    async fn with(tls: bool) -> Rig {
        capture_logs();
        let dir = tempfile::tempdir().unwrap();
        write_secrets(dir.path());
        std::fs::create_dir(dir.path().join("hub")).unwrap();
        let server = tls.then(|| {
            // Roots that sign nothing here, for the upstream that must not trust the code host.
            tls_under(&dir.path().join("other-ca.pem"));
            tls_under(&dir.path().join("ca.pem"))
        });
        let hub = Hub::start(server, Some(dir.path().join("hub")), &INSTALLATIONS).await;
        let cfg = Config::parse(&config_text(dir.path(), &hub.authority(), tls)).unwrap_or_else(|e| panic!("{e:?}"));
        let running = start(&cfg).await.unwrap();
        // Every token in these tests is new when it is used, and what they show of a 403 or
        // a 404 is what a call is once its token is not new: asked once, passed on. So this
        // gateway asks nothing again for a new token, but in the test that turns it on.
        running.gateway.net.minter.set_new_waits(&[]);
        let reg = CapRegistry::new(dir.path().join("register.sock"), Some(uid()));
        Rig { dir, cfg, running: Some(running), reg, hub }
    }

    fn front(&self) -> PathBuf {
        self.dir.path().join("front.sock")
    }

    /// Registers this process's uid as slot 3, as the runner would a guest's front.
    async fn grant(&self, grants: Value) -> Result<u64, SetError> {
        let principal = Principal { client: "agent-a".into(), sandbox: "sw-agent-a-7".into(), session: "s-41".into(), trusted: false };
        self.reg.set_menu(3, uid(), principal, grants).await
    }

    async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        call(&self.front(), &request(method, path, headers, body)).await
    }

    async fn get(&self, path: &str) -> Reply {
        self.send("GET", path, &[], b"").await
    }

    /// A push as Git frames it: the commands and the pack, to `…/git-receive-pack`.
    async fn push(&self, base: &str, body: &[u8]) -> Reply {
        self.send("POST", &format!("{base}/git-receive-pack"), &[("Content-Type", PUSH_TYPE)], body).await
    }

    fn gateway(&self) -> &hostside_gateway::serve::Gateway {
        &self.running.as_ref().unwrap().gateway
    }

    /// The audit's rows, once `n` of them are written.
    async fn audit(&self, n: usize) -> Vec<hostside_gateway::store::AuditRow> {
        let all = || hostside_gateway::store::read(&self.cfg.db_path, &hostside_gateway::store::Query { limit: 1000, ..Default::default() }).unwrap_or_default();
        until("the audit's rows are written", || all().len() >= n).await;
        self.gateway().store.flush().await;
        all()
    }

    fn metrics(&self) -> String {
        let gw = self.gateway();
        gw.metrics.render(gw.table.len(), gw.quotas.inflight(), gw.net.minter.counts(), gw.net.minter.repeats())
    }
}

// ------------------------------------------------------------------ git

const PUSH_TYPE: &str = "application/x-git-receive-pack-request";
const FETCH_TYPE: &str = "application/x-git-upload-pack-request";
const ZERO: &str = "0000000000000000000000000000000000000000";

/// Whether `git` and its `http-backend` are on this machine. A test that
/// needs them says so and passes without them.
fn git_ready() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    let ready = *READY.get_or_init(|| {
        let out = std::process::Command::new("git").arg("--exec-path").output();
        out.ok().filter(|o| o.status.success()).is_some_and(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()).join("git-http-backend").exists())
    });
    if !ready {
        println!("note: git or git http-backend is not on this machine; a test that needs a real Git host was skipped");
    }
    ready
}

async fn git_in(dir: &Path, args: &[&str], stdin: Option<&[u8]>, env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = tokio::process::Command::new("git");
    cmd.current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "A Bot")
        .env("GIT_AUTHOR_EMAIL", "bot@example.org")
        .env("GIT_COMMITTER_NAME", "A Bot")
        .env("GIT_COMMITTER_EMAIL", "bot@example.org")
        .envs(env.iter().copied())
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(bytes) = stdin {
        let mut to = child.stdin.take().unwrap();
        to.write_all(bytes).await.unwrap();
    }
    child.wait_with_output().await.unwrap()
}

async fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_in(dir, args, None, &[]).await;
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A repository at the code host, and the work tree its history came from.
struct Repo {
    work: PathBuf,
    bare: PathBuf,
    /// The commit `main` is at.
    head: String,
}

/// Bytes that do not compress, the same every run.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

impl Rig {
    /// A bare repository at the code host with one commit on `main`, which
    /// holds `blob` bytes that do not compress.
    async fn repo_of(&self, owner: &str, name: &str, blob: usize) -> Repo {
        let work = self.dir.path().join(format!("work-{owner}-{name}"));
        let bare = self.dir.path().join("hub").join(owner).join(format!("{name}.git"));
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&bare).unwrap();
        git(&work, &["init", "-q", "-b", "main"]).await;
        std::fs::write(work.join("README"), format!("{owner}/{name}\n")).unwrap();
        if blob > 0 {
            std::fs::write(work.join("blob"), noise(blob)).unwrap();
        }
        git(&work, &["add", "."]).await;
        git(&work, &["commit", "-q", "-m", "one"]).await;
        let head = git(&work, &["rev-parse", "HEAD"]).await;
        git(&bare, &["init", "-q", "--bare", "-b", "main"]).await;
        git(&bare, &["config", "http.receivepack", "true"]).await;
        git(&work, &["push", "-q", bare.to_str().unwrap(), "main"]).await;
        Repo { work, bare, head }
    }

    async fn repo(&self, owner: &str, name: &str) -> Repo {
        self.repo_of(owner, name, 0).await
    }
}

impl Repo {
    /// A new commit in the work tree, on top of what is there.
    async fn commit(&self, message: &str) -> String {
        git(&self.work, &["commit", "-q", "--allow-empty", "-m", message]).await;
        git(&self.work, &["rev-parse", "HEAD"]).await
    }

    /// The pack a push of `new` sends to a host that has `have`.
    async fn pack(&self, new: &str, have: &str) -> Vec<u8> {
        let out = git_in(&self.work, &["pack-objects", "--stdout", "--revs", "-q"], Some(format!("{new}\n^{have}\n").as_bytes()), &[]).await;
        assert!(out.status.success() && out.stdout.starts_with(b"PACK"));
        out.stdout
    }

    /// What a ref is at, at the code host.
    async fn at(&self, name: &str) -> Option<String> {
        let out = git_in(&self.bare, &["rev-parse", "--verify", "-q", name], None, &[]).await;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    /// Every ref at the code host and what it is at.
    async fn refs(&self) -> String {
        git(&self.bare, &["for-each-ref"]).await
    }

    /// Puts a ref at the code host directly, not through the gateway.
    async fn seed(&self, name: &str, oid: &str) {
        git(&self.work, &["push", "-q", self.bare.to_str().unwrap(), &format!("{oid}:{name}")]).await;
    }
}

fn pkt(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:04x}", data.len() + 4).into_bytes();
    out.extend_from_slice(data);
    out
}

/// The body of `POST …/git-receive-pack`: each command as `(old, new, ref)`,
/// the capabilities after the first, a flush, and the pack.
fn push_body(commands: &[(&str, &str, &str)], caps: &str, pack: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (old, new, name)) in commands.iter().enumerate() {
        let line = if i == 0 { format!("{old} {new} {name}\0{caps}\n") } else { format!("{old} {new} {name}\n") };
        out.extend(pkt(line.as_bytes()));
    }
    out.extend_from_slice(b"0000");
    out.extend_from_slice(pack);
    out
}

/// A pack's header and nothing more: enough for a push that must be refused before its pack is read.
fn stub_pack() -> Vec<u8> {
    let mut out = b"PACK\0\0\0\x02\0\0\0\0".to_vec();
    out.extend_from_slice(&[0u8; 20]);
    out
}

/// The body of `POST …/git-upload-pack` that asks for one commit and all behind it.
fn want(oid: &str) -> Vec<u8> {
    let mut out = pkt(format!("want {oid} ofs-delta agent=git/test\n").as_bytes());
    out.extend_from_slice(b"0000");
    out.extend(pkt(b"done\n"));
    out
}

/// What a ref advertisement says a ref is at.
fn advertised(body: &[u8], name: &str) -> Option<String> {
    let mut rest = body;
    while rest.len() >= 4 {
        let len = usize::from_str_radix(std::str::from_utf8(&rest[..4]).ok()?, 16).ok()?;
        if len < 4 {
            rest = &rest[4..];
            continue;
        }
        let line = rest.get(4..len)?;
        rest = &rest[len..];
        let line = line.split(|b| *b == 0).next().unwrap_or(line);
        let text = String::from_utf8_lossy(line);
        if let Some((oid, r)) = text.trim_end().split_once(' ') {
            if r == name {
                return Some(oid.to_string());
            }
        }
    }
    None
}

/// A body in `pieces` chunks, as `Transfer-Encoding: chunked` frames it.
fn chunked(body: &[u8], pieces: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for part in body.chunks(body.len().div_ceil(pieces).max(1)) {
        out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// A JWT's claims, unverified: whose signature it is, is `src/github.rs`'s own test.
fn claims(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn repos(list: &[&str]) -> Value {
    json!({ "scope": { "repos": list } })
}

// ------------------------------------------------------------------ credentials, and where they go

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_menus_headers_and_the_gateways_credential_reach_an_api() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/one"])})).await.unwrap();
    let body = br#"{"title":"a change","head":"bot/x","base":"main"}"#;
    let r = rig
        .send(
            "POST",
            "/call/hub.pr/repos/example-org/one/pulls",
            &[
                ("Authorization", "Bearer the-guests-own"),
                ("Cookie", "c=1"),
                ("Proxy-Authorization", "Basic eA=="),
                ("Proxy-Connection", "keep-alive"),
                ("X-Forwarded-For", "192.0.2.1"),
                ("X-Forwarded-Host", "elsewhere.example"),
                ("Forwarded", "for=192.0.2.1"),
                ("User-Agent", "the-guests-own-agent"),
                ("X-HTTP-Method-Override", "DELETE"),
                ("X-GitHub-Api-Version", "2022-11-28"),
                ("X-Not-On-The-Menu", "1"),
                ("Connection", "x-hop"),
                ("X-Hop", "1"),
                ("Content-Type", "application/json"),
                ("Accept", "application/vnd.github+json"),
            ],
            body,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.whole);
    assert_eq!(r.json()["target"], "/repos/example-org/one/pulls");

    let (issued, calls) = (rig.hub.issued(), rig.hub.calls());
    assert_eq!((issued.len(), calls.len()), (1, 1));
    let seen = &calls[0];
    // Every header the code host was sent: the two the menu lists, and the gateway's own.
    assert_eq!(seen.names(), ["accept", "authorization", "content-length", "content-type", "host", "user-agent"]);
    assert_eq!(seen.header("authorization"), Some(format!("Bearer {}", issued[0].token).as_str()));
    assert_eq!(seen.header("user-agent"), Some("hostside-gateway"));
    assert_eq!(seen.header("host"), Some(rig.hub.authority().as_str()));
    assert_eq!(seen.header("content-type"), Some("application/json"));
    assert_eq!(seen.header("accept"), Some("application/vnd.github+json"));
    assert_eq!(seen.header("content-length"), Some(body.len().to_string().as_str()));
    assert_eq!((seen.method.as_str(), seen.target().as_str(), seen.body.as_slice()), ("POST", "/repos/example-org/one/pulls", &body[..]));

    // What comes back: the answer, without a cookie and without a header that claims to be the gateway's.
    assert_eq!(r.header("x-hub"), Some("1"));
    for gone in ["set-cookie", "capability-refusal", "capability_client", "authorization", "proxy-authorization"] {
        assert!(r.header(gone).is_none(), "{gone} came back to the caller");
    }

    // A request in absolute form, and a Host of the caller's choosing, name nowhere the gateway goes.
    let asked = b"GET http://elsewhere.example/call/hub.pr/repos/example-org/one/pulls?state=open HTTP/1.1\r\nHost: elsewhere.example\r\nAuthorization: Bearer the-guests-own\r\n\r\n";
    let r = call(&rig.front(), asked).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let calls = rig.hub.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].names(), ["authorization", "host", "user-agent"]);
    assert_eq!(calls[1].header("host"), Some(rig.hub.authority().as_str()));
    assert_eq!(calls[1].header("authorization"), Some(format!("Bearer {}", issued[0].token).as_str()));
    assert_eq!(calls[1].target(), "/repos/example-org/one/pulls?state=open");
    assert_eq!(rig.hub.mints().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_git_call_carries_the_gateways_own_headers_and_no_other() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    rig.grant(json!({"git.fetch": repos(&["example-org/one"])})).await.unwrap();
    let guest = [
        ("Authorization", "Basic Z3Vlc3Q6Z3Vlc3Q="),
        ("Cookie", "c=1"),
        ("User-Agent", "git/guest"),
        ("Accept", "text/html"),
        ("Accept-Encoding", "gzip"),
        ("Accept-Language", "en"),
        ("Pragma", "no-cache"),
        ("X-Forwarded-For", "192.0.2.1"),
        ("Proxy-Authorization", "Basic eA=="),
        ("X-Anything", "1"),
    ];
    let r = rig.send("GET", "/call/git.fetch/example-org/one/info/refs?service=git-upload-pack", &guest, b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(advertised(&r.body, "refs/heads/main"), Some(repo.head.clone()));
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 1);
    assert_eq!((issued[0].installation, issued[0].repo.as_str(), &issued[0].permissions), (11, "one", &json!({"contents": "read"})));
    let seen = &rig.hub.calls()[0];
    assert_eq!(seen.names(), ["accept", "authorization", "host", "user-agent"]);
    assert_eq!(seen.header("authorization"), Some(issued[0].basic().as_str()));
    assert_eq!(seen.header("accept"), Some("*/*"));
    assert_eq!(seen.header("host"), Some(rig.hub.authority().as_str()));
    assert!(seen.header("user-agent").is_some_and(|ua| ua.starts_with("git/") && ua != "git/guest"));
    assert_eq!(seen.target(), "/example-org/one.git/info/refs?service=git-upload-pack");

    let mut headers = guest.to_vec();
    headers.push(("Content-Type", FETCH_TYPE));
    let body = want(&repo.head);
    let r = rig.send("POST", "/call/git.fetch/example-org/one/git-upload-pack", &headers, &body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let seen = &rig.hub.calls()[1];
    assert_eq!(seen.names(), ["accept", "authorization", "content-length", "content-type", "host", "user-agent"]);
    assert_eq!(seen.header("authorization"), Some(issued[0].basic().as_str()));
    assert_eq!(seen.header("content-type"), Some(FETCH_TYPE));
    assert_eq!(seen.header("accept"), Some("application/x-git-upload-pack-result"));
    assert_eq!((seen.target().as_str(), seen.body.as_slice()), ("/example-org/one.git/git-upload-pack", body.as_slice()));
    assert_eq!(rig.hub.mints().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_static_credential_is_attached_in_each_of_its_three_forms() {
    let rig = Rig::new().await;
    rig.grant(json!({"plain.items": {}, "plain.header": {}, "plain.basic": {}})).await.unwrap();
    let guest = [("Authorization", "Bearer the-guests-own"), ("X-Api-Key", "the-guests-own"), ("Cookie", "c=1"), ("Content-Type", "text/plain")];

    let r = rig.send("GET", "/call/plain.items/items/book/7?q=a%20b", &guest, b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = rig.send("GET", "/call/plain.header/items/book/7", &guest, b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    // The upstream echoed the credential under its own name, as `x-api-key`: it does not come back.
    assert_eq!(r.header("x-hub"), Some("1"));
    for gone in ["x-api-key", "authorization", "proxy-authorization"] {
        assert!(r.header(gone).is_none(), "{gone} came back to the caller");
    }
    let r = rig.send("GET", "/call/plain.basic/items/book/7", &guest, b"").await;
    assert_eq!(r.status, 200, "{}", r.text());

    let calls = rig.hub.calls();
    assert_eq!(calls.len(), 3);
    // `Authorization: Bearer <the file's line>`, under the upstream's own prefix, the query as it came.
    assert_eq!(calls[0].target(), "/static/items/book/7?q=a%20b");
    assert_eq!(calls[0].names(), ["authorization", "content-type", "host", "user-agent"]);
    assert_eq!(calls[0].header("authorization"), Some(format!("Bearer {BEARER}").as_str()));
    // `<header>: <the file's line>`: the guest's own value under that name is not what goes on.
    assert_eq!(calls[1].names(), ["host", "user-agent", "x-api-key"]);
    assert_eq!(calls[1].header("x-api-key"), Some(API_KEY));
    // `Authorization: Basic base64(user:password)`.
    assert_eq!(calls[2].names(), ["authorization", "host", "user-agent"]);
    assert_eq!(calls[2].header("authorization"), Some(format!("Basic {}", b64(&user_pass())).as_str()));
    assert!(rig.hub.mints().is_empty(), "a static credential asks no mint");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_api_is_every_path_under_its_prefixes_with_the_credential_and_the_listed_headers_alone() {
    let rig = Rig::new().await;
    rig.grant(json!({"plain.api": {}, "plain.api.any": {}})).await.unwrap();
    let guest = [("Authorization", "Bearer the-guests-own"), ("X-Api-Key", "the-guests-own"), ("Cookie", "c=1"), ("Content-Type", "text/plain"), ("Accept", "*/*"), ("X-Capability-Client", "forged")];

    // Under a prefix, whole segments: the credential in place of the guest's, the listed header
    // alone, the query as it came, and none of the identity stamps a tool is sent.
    let r = rig.send("GET", "/call/plain.api/items/book/7/deep?q=a%20b", &guest, b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = rig.send("GET", "/call/plain.api/read", &[], b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    // A body on another method goes on unjudged, its type only because the menu lists it.
    let r = rig.send("POST", "/call/plain.api/items", &[("Content-Type", "text/plain"), ("Accept", "*/*")], b"hello").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = rig.send("POST", "/call/plain.api/items", &[("Accept", "*/*")], b"hello").await;
    assert_eq!(r.status, 200, "{}", r.text());
    // The other upstream's own form of credential, and any path and query.
    let r = rig.send("GET", "/call/plain.api.any/anything/at/all?x=1&y=2", &guest, b"").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let r = rig.send("GET", "/call/plain.api.any", &[], b"").await;
    assert_eq!(r.status, 200, "{}", r.text());

    let calls = rig.hub.calls();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls[0].target(), "/static/items/book/7/deep?q=a%20b");
    assert_eq!(calls[0].names(), ["authorization", "content-type", "host", "user-agent"]);
    assert_eq!(calls[0].header("authorization"), Some(format!("Bearer {BEARER}").as_str()));
    assert_eq!(calls[0].header("content-type"), Some("text/plain"));
    assert_eq!(calls[0].header("user-agent"), Some("hostside-gateway"));
    assert_eq!(calls[1].target(), "/static/read");
    assert_eq!(calls[2].target(), "/static/items");
    assert_eq!(calls[2].names(), ["authorization", "content-length", "content-type", "host", "user-agent"]);
    assert_eq!(calls[2].body, b"hello");
    assert_eq!(calls[3].names(), ["authorization", "content-length", "host", "user-agent"], "a content type goes on only if the menu lists it");
    assert_eq!(calls[4].target(), "/static/anything/at/all?x=1&y=2");
    assert_eq!(calls[4].names(), ["host", "user-agent", "x-api-key"]);
    assert_eq!(calls[4].header("x-api-key"), Some(API_KEY));
    assert_eq!(calls[5].target(), "/static/");
    assert!(rig.hub.mints().is_empty(), "a static credential asks no mint");
    let seen = rig.hub.seen().len();

    // Outside every prefix, never sent: another segment, a prefix of a segment, a parent.
    for path in ["/call/plain.api/other", "/call/plain.api/itemsx", "/call/plain.api/item", "/call/plain.api/", "/call/plain.api", "/call/plain.api/read2/x"] {
        let want = if path == "/call/plain.api/" { (400, "bad_request") } else { (403, "scope") };
        assert_eq!(rig.get(path).await.refusal(), want, "{path}");
    }
    assert_eq!(rig.get("/call/plain.api/items/../other").await.refusal(), (400, "bad_request"));
    assert_eq!(rig.get("/call/plain.api/items%2f..%2f..%2fother").await.refusal(), (400, "bad_request"));
    // A method that is not listed.
    assert_eq!(rig.send("DELETE", "/call/plain.api/items/1", &[], b"").await.refusal(), (405, "bad_request"));
    assert_eq!(rig.send("POST", "/call/plain.api.any/x", &[], b"").await.refusal(), (405, "bad_request"));
    // A query that is not the menu's: a key not listed, and (with keys) a second separator.
    assert_eq!(rig.get("/call/plain.api/items?admin=1").await.refusal(), (400, "bad_request"));
    assert_eq!(rig.get("/call/plain.api/items?q=1&admin=1").await.refusal(), (400, "bad_request"));
    assert_eq!(rig.get("/call/plain.api/items?q=1;admin=1").await.refusal(), (400, "bad_request"));
    assert_eq!(rig.get("/call/plain.api/items?q=1").await.status, 200);
    // A body on a GET or HEAD.
    assert_eq!(rig.send("GET", "/call/plain.api/items", &[], b"{\"smuggled\":true}").await.refusal(), (400, "bad_request"));
    assert_eq!(rig.send("GET", "/call/plain.api/items", &[("Transfer-Encoding", "chunked")], b"1\r\nx\r\n0\r\n\r\n").await.refusal(), (400, "bad_request"));
    assert_eq!(rig.hub.seen().len(), seen + 1, "a refused call reached the upstream");

    // A grant takes no scope, and limits as any grant.
    for scope in [json!({"repos": ["example-org/one"]}), json!({"prefixes": ["/items"]}), json!({"id": ["1"]})] {
        let r = rig.grant(json!({"plain.api": {"scope": scope}})).await;
        assert!(r.is_err_and(|e| e.to_string().contains("bad_scope")), "registered with {scope}");
    }
    assert!(rig.grant(json!({"plain.api": {"scope": {}, "limits": {"per_day": 3}}})).await.is_ok());
    assert!(rig.grant(json!({"plain.api": {"limits": {"per_day": 1001}}})).await.is_err_and(|e| e.to_string().contains("over_ceiling")));
    rig.grant(json!({"plain.api": {"limits": {"per_day": 3}}})).await.unwrap();

    // `/_grants` shows it as it shows a backend.
    let page = rig.get("/_grants").await.json();
    let cap = &page["capabilities"]["plain.api"];
    assert_eq!(cap["kind"], "http_api");
    assert_eq!((cap["methods"].clone(), cap["paths"].clone(), cap["headers"].clone(), cap["query"].clone()), (json!(["GET", "POST"]), json!(["/items", "/read"]), json!(["content-type"]), json!(["q"])));
    assert_eq!(cap["limits"]["per_day"], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_upstream_that_names_a_user_agent_is_called_with_it_by_each_kind() {
    let rig = Rig::new().await;
    rig.grant(json!({"agent.route": {}, "agent.api": {}, "plain.items": {}, "plain.api": {}})).await.unwrap();
    let guest = [("User-Agent", "the-guests-own/9")];
    for path in ["/call/agent.route/items/book/7", "/call/agent.api/items/book/7"] {
        let r = rig.send("GET", path, &guest, b"").await;
        assert_eq!(r.status, 200, "{}", r.text());
    }
    // An upstream that names none is called as it was, whatever the caller said.
    for path in ["/call/plain.items/items/book/7", "/call/plain.api/items/book/7"] {
        let r = rig.send("GET", path, &guest, b"").await;
        assert_eq!(r.status, 200, "{}", r.text());
    }
    let calls = rig.hub.calls();
    assert_eq!(calls.len(), 4);
    for call in &calls[..2] {
        assert_eq!(call.header("user-agent"), Some("example-bot/1.0 (+https://bot.example.com)"));
    }
    for call in &calls[2..] {
        assert_eq!(call.header("user-agent"), Some("hostside-gateway"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_file_others_can_read_fails_the_start() {
    for wide in ["bearer", "api-key", "user-pass", "app.pem"] {
        let dir = tempfile::tempdir().unwrap();
        write_secrets(dir.path());
        std::fs::set_permissions(dir.path().join(wide), std::fs::Permissions::from_mode(0o644)).unwrap();
        let cfg = Config::parse(&config_text(dir.path(), &format!("{}:9", std::net::Ipv4Addr::LOCALHOST), false)).unwrap_or_else(|e| panic!("{e:?}"));
        let Err(e) = start(&cfg).await else { panic!("a gateway started on a {wide} that others can read") };
        let text = e.to_string();
        assert!(text.contains(wide) && text.contains("group or other"), "{text}");
        for secret in [BEARER, API_KEY, PASSWORD, KEY[3]] {
            assert!(!text.contains(secret), "the refusal quotes the file");
        }
        assert!(!dir.path().join("front.sock").exists(), "a socket was bound before the secrets were read");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_reads_the_secrets_again_and_forgets_every_token() {
    let rig = Rig::new().await;
    rig.grant(json!({"plain.items": {}, "hub.pr": repos(&["example-org/one"])})).await.unwrap();
    let both = || async {
        assert_eq!(rig.get("/call/plain.items/items/book/7").await.status, 200);
        assert_eq!(rig.get("/call/hub.pr/repos/example-org/one/pulls").await.status, 200);
    };
    both().await;

    // The operator writes a new secret and signals the gateway (`SIGHUP`, in `main`).
    let rotated = "static-bearer-rotated-4e1b";
    write_secret(&rig.dir.path().join("bearer"), rotated, 0o600);
    assert!(rig.gateway().net.reload().is_empty());
    both().await;
    let (issued, calls) = (rig.hub.issued(), rig.hub.calls());
    assert_eq!((issued.len(), calls.len()), (2, 4), "a token minted before the reload was used after it");
    let carried: Vec<&str> = calls.iter().map(|c| c.header("authorization").unwrap()).collect();
    assert_eq!(carried, [format!("Bearer {BEARER}"), format!("Bearer {}", issued[0].token), format!("Bearer {rotated}"), format!("Bearer {}", issued[1].token)]);

    // A file that others can now read is not read: what was held is kept, and its upstreams are named.
    write_secret(&rig.dir.path().join("bearer"), "static-bearer-wide-77aa", 0o644);
    assert_eq!(rig.gateway().net.reload(), ["plain-agent", "plain-bearer", "plain-shut", "plain-slow"]);
    assert_eq!(rig.get("/call/plain.items/items/book/7").await.status, 200);
    assert_eq!(rig.hub.calls().last().unwrap().header("authorization"), Some(format!("Bearer {rotated}").as_str()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_is_minted_for_one_repository_with_the_capabilitys_permissions_and_held_for_those_alone() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/*", "other-org/*"]), "hub.issues": repos(&["example-org/one"])})).await.unwrap();
    let pulls = |owner: &str, repo: &str| format!("/call/hub.pr/repos/{owner}/{repo}/pulls");

    assert_eq!(rig.get(&pulls("example-org", "one")).await.status, 200);
    let mints = rig.hub.mints();
    assert_eq!(mints.len(), 1);
    assert_eq!((mints[0].method.as_str(), mints[0].target().as_str()), ("POST", "/app/installations/11/access_tokens"));
    assert_eq!(String::from_utf8_lossy(&mints[0].body), r#"{"repositories":["one"],"permissions":{"pull_requests":"write"}}"#);
    assert_eq!(mints[0].header("accept"), Some("application/vnd.github+json"));
    assert_eq!(mints[0].header("host"), Some(rig.hub.authority().as_str()));
    let jwt = claims(&rig.hub.jwts()[0]);
    assert_eq!(jwt["iss"], 4242);
    assert_eq!(jwt["exp"].as_u64().unwrap() - jwt["iat"].as_u64().unwrap(), 540);

    // The same repository and permissions: the token held is used, however the name is spelt.
    assert_eq!(rig.get(&pulls("example-org", "one")).await.status, 200);
    assert_eq!(rig.send("POST", &pulls("Example-Org", "ONE"), &[], b"{}").await.status, 200);
    assert_eq!(rig.hub.mints().len(), 1);

    // Other permissions on the same repository: another token.
    assert_eq!(rig.send("POST", "/call/hub.issues/repos/example-org/one/issues", &[], b"{}").await.status, 200);
    // Another repository; another owner, which is another installation.
    assert_eq!(rig.get(&pulls("example-org", "two")).await.status, 200);
    assert_eq!(rig.get(&pulls("other-org", "one")).await.status, 200);

    let mints = rig.hub.mints();
    let asked: Vec<(String, String)> = mints.iter().map(|m| (m.path.clone(), String::from_utf8_lossy(&m.body).to_string())).collect();
    assert_eq!(
        asked[1..],
        [
            ("/app/installations/11/access_tokens".to_string(), r#"{"repositories":["one"],"permissions":{"issues":"write"}}"#.to_string()),
            ("/app/installations/11/access_tokens".to_string(), r#"{"repositories":["two"],"permissions":{"pull_requests":"write"}}"#.to_string()),
            ("/app/installations/22/access_tokens".to_string(), r#"{"repositories":["one"],"permissions":{"pull_requests":"write"}}"#.to_string()),
        ]
    );
    // Four tokens, no two the same, and each call went out with the one minted for it.
    let issued = rig.hub.issued();
    let calls = rig.hub.calls();
    let carried: Vec<&str> = calls.iter().map(|c| c.header("authorization").unwrap()).collect();
    let bearer = |n: usize| format!("Bearer {}", issued[n].token);
    assert_eq!(carried, [bearer(0), bearer(0), bearer(0), bearer(1), bearer(2), bearer(3)]);
    for (i, a) in issued.iter().enumerate() {
        assert!(issued[i + 1..].iter().all(|b| b.token != a.token));
    }
    assert_eq!(rig.gateway().net.minter.counts(), (4, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_401_forgets_the_token_and_the_call_is_made_once_more_and_only_once() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/*"]), "git.fetch": repos(&["example-org/*"])})).await.unwrap();

    // The first token is refused once: a second is minted, and the caller sees the answer to that.
    rig.hub.knob(|k| {
        k.reject.insert(1, 1);
    });
    let body = br#"{"title":"sent twice, the same"}"#;
    let r = rig.send("POST", "/call/hub.pr/repos/example-org/one/pulls", &[("Content-Type", "application/json")], body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let (issued, calls) = (rig.hub.issued(), rig.hub.calls());
    assert_eq!((rig.hub.mints().len(), calls.len()), (2, 2));
    assert_eq!(calls[0].header("authorization"), Some(format!("Bearer {}", issued[0].token).as_str()));
    assert_eq!(calls[1].header("authorization"), Some(format!("Bearer {}", issued[1].token).as_str()));
    assert_eq!((calls[0].body.as_slice(), calls[1].body.as_slice()), (&body[..], &body[..]));
    // The fresh token is the one held now.
    assert_eq!(rig.get("/call/hub.pr/repos/example-org/one/pulls").await.status, 200);
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (2, 3));

    // Refused twice: the second 401 is the caller's answer. No third token, no third try.
    rig.hub.knob(|k| {
        k.reject.insert(3, 1);
        k.reject.insert(4, 1);
    });
    let r = rig.get("/call/hub.pr/repos/example-org/two/pulls").await;
    assert_eq!(r.refusal(), (401, "-"), "the code host's own answer, not a refusal of the gateway's");
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (4, 5));
    for i in rig.hub.issued() {
        assert!(!r.text().contains(&i.token));
    }
    // And a token that was refused is not kept: the next call mints its own.
    assert_eq!(rig.get("/call/hub.pr/repos/example-org/two/pulls").await.status, 200);
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (5, 6));

    // Git's Basic credential is forgotten and made again the same way.
    if git_ready() {
        let repo = rig.repo("example-org", "three").await;
        rig.hub.knob(|k| {
            k.reject.insert(6, 1);
        });
        let r = rig.get("/call/git.fetch/example-org/three/info/refs?service=git-upload-pack").await;
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(advertised(&r.body, "refs/heads/main"), Some(repo.head.clone()));
        let (issued, calls) = (rig.hub.issued(), rig.hub.calls());
        assert_eq!((issued.len(), calls.len()), (7, 8));
        assert_eq!(calls[6].header("authorization"), Some(issued[5].basic().as_str()));
        assert_eq!(calls[7].header("authorization"), Some(issued[6].basic().as_str()));
    }
}

/// A test's two waits before a call is made again for a new token: the
/// gateway does as it does when it serves, and no test waits a second.
const SOON: [Duration; 2] = [Duration::from_millis(1), Duration::from_millis(2)];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_token_the_code_host_does_not_know_yet_is_asked_with_again_and_is_one_call_to_its_caller() {
    let rig = Rig::new().await;
    rig.gateway().net.minter.set_new_waits(&SOON);
    rig.grant(json!({"hub.pr": repos(&["example-org/*"]), "git.push": repos(&["example-org/*"])})).await.unwrap();
    let pulls = |repo: &str| format!("/call/hub.pr/repos/example-org/{repo}/pulls");
    let carried = |from: usize| -> Vec<String> { rig.hub.calls()[from..].iter().map(|c| c.header("authorization").unwrap_or("").to_string()).collect() };
    let bearer = |n: usize| format!("Bearer {}", rig.hub.issued()[n].token);

    // A 404 to the request that caused the mint: the caller sees the answer to the same
    // call made again, with the same token and the same body.
    rig.hub.knob(|k| {
        k.unknown.insert(1, (404, 1));
    });
    let body = br#"{"title":"sent twice, the same"}"#;
    let r = rig.send("POST", &pulls("one"), &[("Content-Type", "application/json")], body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let calls = rig.hub.calls();
    assert_eq!((rig.hub.mints().len(), calls.len()), (1, 2), "one token, not forgotten and not minted again");
    assert_eq!(carried(0), vec![bearer(0); 2]);
    assert_eq!((calls[0].body.as_slice(), calls[1].body.as_slice()), (&body[..], &body[..]));

    // Never known: three requests, and the third answer is the caller's as the code host
    // gave it, its own status and its own words.
    rig.hub.knob(|k| {
        k.unknown.insert(2, (404, usize::MAX));
    });
    let r = rig.get(&pulls("two")).await;
    assert_eq!(r.refusal(), (404, "-"), "the code host's own answer, not a refusal of the gateway's");
    assert_eq!(String::from_utf8_lossy(&r.body), NOT_KNOWN_YET);
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (2, 5));
    assert_eq!(carried(2), vec![bearer(1); 3]);

    // A 401 to a token minted a moment ago is the same fault: the same token again, and
    // none minted in its place (the other tests' gateway, for which no token is new, forgets
    // one and mints another).
    rig.hub.knob(|k| {
        k.reject.insert(3, 1);
    });
    let r = rig.get(&pulls("four")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (3, 7));
    assert_eq!(carried(5), vec![bearer(2); 2]);
    // It is the token held: the next call carries it.
    assert_eq!(rig.get(&pulls("four")).await.status, 200);
    assert_eq!((rig.hub.mints().len(), carried(7)), (3, vec![bearer(2)]));

    // The fault this is for: a push's first request, the refs, in the moment its token was minted.
    let mut again = 4;
    if git_ready() {
        let repo = rig.repo("example-org", "three").await;
        rig.hub.knob(|k| {
            k.unknown.insert(4, (404, 2));
        });
        let r = rig.get("/call/git.push/example-org/three/info/refs?service=git-receive-pack").await;
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(advertised(&r.body, "refs/heads/main"), Some(repo.head.clone()));
        assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (4, 11));
        assert_eq!(carried(8), vec![rig.hub.issued()[3].basic(); 3]);
        again += 2;
    }
    let git = again == 6;

    // The API says 403 of a token it does not know yet, where it can be asked: the same.
    let (issued, before) = (rig.hub.mints().len(), rig.hub.calls().len());
    rig.hub.knob(|k| {
        k.unknown.insert(issued + 1, (403, 1));
    });
    let r = rig.get(&pulls("five")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (issued + 1, before + 2));
    assert_eq!(carried(before), vec![bearer(issued); 2]);
    again += 1;

    // To its caller each was one call: a unit of the day, a row of the audit with the
    // answer that was passed on, whatever the code host was asked for it.
    let held = rig.get("/_grants").await.json();
    assert_eq!((&held["capabilities"]["hub.pr"]["used_today"], &held["capabilities"]["git.push"]["used_today"]), (&json!(5), &json!(u64::from(git))));
    let rows = rig.audit(5 + usize::from(git)).await;
    let mut kept: Vec<(&str, &str, u16)> = rows.iter().map(|r| (r.capability.as_str(), r.outcome.as_str(), r.status)).collect();
    kept.sort_unstable();
    let mut want = vec![("hub.pr", "granted", 200), ("hub.pr", "granted", 200), ("hub.pr", "granted", 200), ("hub.pr", "granted", 200), ("hub.pr", "granted", 404)];
    if git {
        want.insert(0, ("git.push", "granted", 200));
    }
    assert_eq!(kept, want);
    // The calls made again are counted, and each is a line of the log: the status and
    // which repeat it was. No upstream, no capability, no repository, no path, no token.
    let metrics = rig.metrics();
    assert!(metrics.contains(&format!("hostside_gateway_github_new_token_retries_total {again}\n")), "{metrics}");
    assert!(metrics.contains(&format!("hostside_gateway_github_token_mints_total{{outcome=\"ok\"}} {}\n", rig.hub.mints().len())), "{metrics}");
    let log = logged();
    let lines: Vec<&str> = log.lines().filter(|l| l.contains("a token minted a moment ago was refused")).collect();
    let said = |status: u16, attempt: usize| lines.iter().filter(|l| l.contains("INFO") && l.ends_with(&format!("after a wait what=\"call\" status={status} attempt={attempt}"))).count();
    assert_eq!((said(404, 1), said(404, 2)), (2 + usize::from(git), 1 + usize::from(git)), "{lines:?}");
    assert_eq!((said(401, 1), said(401, 2)), (1, 0), "{lines:?}");
    assert_eq!((said(403, 1), said(403, 2)), (1, 0), "{lines:?}");
    assert_eq!(lines.len(), again, "{lines:?}");
    for line in &lines {
        for word in ["hub", "example-org", "one", "two", "three", "four", "five", "pulls", "git.push", "info/refs"] {
            assert!(!line.contains(word), "{word}: {line}");
        }
    }
    for i in rig.hub.issued() {
        assert!(!log.contains(&i.token) && !log.contains(&i.basic()) && !metrics.contains(&i.token));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_is_handed_back_and_never_followed() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/one"]), "plain.items": {}, "git.fetch": repos(&["example-org/one"])})).await.unwrap();
    let elsewhere = format!("http://{}/static/elsewhere", rig.hub.authority());

    for (status, method, path) in [
        (302, "GET", "/call/hub.pr/repos/example-org/one/pulls"),
        (307, "POST", "/call/hub.pr/repos/example-org/one/pulls"),
        (301, "GET", "/call/plain.items/items/book/7"),
        (308, "POST", "/call/plain.items/items/book/7"),
        (302, "GET", "/call/git.fetch/example-org/one/info/refs?service=git-upload-pack"),
    ] {
        rig.hub.knob(|k| k.redirect = Some((status, elsewhere.clone())));
        let r = rig.send(method, path, &[], if method == "POST" { &b"{}"[..] } else { &b""[..] }).await;
        assert_eq!(r.refusal(), (status, "-"), "{method} {path}");
        assert_eq!(r.header("location"), Some(elsewhere.as_str()));
    }
    let seen = rig.hub.seen();
    assert!(seen.iter().all(|s| !s.path.contains("elsewhere")), "the gateway went where a redirect pointed");
    // Two mints (the API's token, Git's), five calls, and not one request more.
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len(), rig.hub.conns()), (2, 5, 7));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mint_that_fails_is_key_failed_and_the_code_hosts_words_stay_behind() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/*"]), "git.fetch": repos(&["example-org/*"]), "git.push": repos(&["example-org/*"])})).await.unwrap();
    let said = format!("{{\"message\":\"{HUB_SAYS}\",\"documentation_url\":\"https://docs.example.org/{HUB_SAYS}\"}}");
    for mint in [Mint::Fails(500, said.clone()), Mint::Fails(404, said.clone()), Mint::Fails(422, said.clone()), Mint::Fails(200, said.clone()), Mint::Garbage] {
        rig.hub.knob(|k| k.mint = mint.clone());
        for path in [
            "/call/hub.pr/repos/example-org/one/pulls",
            "/call/git.fetch/example-org/one/info/refs?service=git-upload-pack",
            "/call/git.push/example-org/one/info/refs?service=git-receive-pack",
        ] {
            let r = rig.get(path).await;
            // The mint's failure is the caller's `key_failed` (502), whichever way it
            // failed; the code host's words and status stay behind, in the log alone.
            assert_eq!(r.refusal(), (502, "key_failed"), "{mint:?} {path}");
            assert_eq!(r.json()["error"], "key_failed");
            let text = r.text();
            assert!(text.contains("the key behind this capability could not be used"), "{mint:?} {path}: {text}");
            assert!(!text.contains(HUB_SAYS) && !text.contains(&rig.hub.garbage_token()) && !text.contains("documentation_url"), "{text}");
        }
    }
    assert!(rig.hub.calls().is_empty(), "a call went on without a token");
    assert_eq!(rig.hub.mints().len(), 15, "a failed mint is kept for nobody: each call asks again");
    // Counted under the word, like any refusal: the audit's rows, and the metrics.
    let rows = rig.audit(15).await;
    assert_eq!(rows.len(), 15);
    for row in &rows {
        assert_eq!((row.outcome.as_str(), row.status), ("refused:key_failed", 502), "{row:?}");
    }
    let metrics = rig.metrics();
    assert!(metrics.contains("word=\"key_failed\""), "{metrics}");
    assert!(metrics.contains("hostside_gateway_github_token_mints_total{outcome=\"failed\"} 15"), "{metrics}");
    // And the next one that works is not held back by the ones that failed.
    rig.hub.knob(|k| k.mint = Mint::Grants);
    assert_eq!(rig.get("/call/hub.pr/repos/example-org/one/pulls").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_with_no_installation_is_refused_before_any_network() {
    let rig = Rig::new().await;
    rig.grant(json!({
        "hub.pr": repos(&["nobody-org/thing", "nobody-org/*"]),
        "git.fetch": repos(&["nobody-org/thing"]),
        "git.push": repos(&["nobody-org/thing"]),
    }))
    .await
    .unwrap();
    for path in [
        "/call/hub.pr/repos/nobody-org/thing/pulls",
        "/call/hub.pr/repos/Nobody-Org/other/pulls",
        "/call/git.fetch/nobody-org/thing/info/refs?service=git-upload-pack",
        "/call/git.push/nobody-org/thing/info/refs?service=git-receive-pack",
    ] {
        let r = rig.get(path).await;
        assert_eq!(r.refusal(), (403, "scope"), "{path}");
    }
    let r = rig.push("/call/git.push/nobody-org/thing", &push_body(&[(ZERO, &"1".repeat(40), "refs/heads/bot/x")], "report-status", &stub_pack())).await;
    assert_eq!(r.refusal(), (403, "scope"));
    assert_eq!((rig.hub.conns(), rig.hub.seen().len()), (0, 0));
    assert_eq!(rig.gateway().net.minter.counts(), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_whole_path_works_over_tls_under_the_roots_it_is_given_and_no_others() {
    let rig = Rig::with(true).await;
    rig.grant(json!({
        "hub.pr": repos(&["example-org/one"]),
        "stranger.pr": repos(&["example-org/one"]),
        "git.fetch": repos(&["example-org/one"]),
        "plain.items": {},
    }))
    .await
    .unwrap();

    // The mint and the call, each on a connection of its own, each over TLS.
    let r = rig.get("/call/hub.pr/repos/example-org/one/pulls").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let (issued, calls) = (rig.hub.issued(), rig.hub.calls());
    assert_eq!((issued.len(), calls.len()), (1, 1));
    assert_eq!(calls[0].header("authorization"), Some(format!("Bearer {}", issued[0].token).as_str()));
    assert_eq!(calls[0].header("host"), Some(rig.hub.authority().as_str()));
    // A static credential.
    assert_eq!(rig.get("/call/plain.items/items/book/7").await.status, 200);
    assert_eq!(rig.hub.calls()[1].header("authorization"), Some(format!("Bearer {BEARER}").as_str()));
    // Git.
    if git_ready() {
        let repo = rig.repo("example-org", "one").await;
        let r = rig.get("/call/git.fetch/example-org/one/info/refs?service=git-upload-pack").await;
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(advertised(&r.body, "refs/heads/main"), Some(repo.head.clone()));
        let r = rig.send("POST", "/call/git.fetch/example-org/one/git-upload-pack", &[("Content-Type", FETCH_TYPE)], &want(&repo.head)).await;
        assert!(r.status == 200 && r.whole && r.body.starts_with(b"0008NAK\nPACK"), "{}", r.status);
    }

    // The same code host under roots that did not sign it is nobody: no JWT is shown to it,
    // and its token cannot be minted, which is `key_failed`.
    let (seen, jwts) = (rig.hub.seen().len(), rig.hub.jwts().len());
    assert_eq!(rig.get("/call/stranger.pr/repos/example-org/one/pulls").await.refusal(), (502, "key_failed"));
    assert_eq!((rig.hub.seen().len(), rig.hub.jwts().len()), (seen, jwts));
}

/// Every word that must be nowhere but between the gateway and the code host.
fn secrets_of(rig: &Rig) -> Vec<String> {
    let mut out: Vec<String> = vec![BEARER.into(), API_KEY.into(), PASSWORD.into(), b64(&user_pass()), HUB_SAYS.into(), rig.hub.garbage_token()];
    for i in rig.hub.issued() {
        out.push(i.basic()["Basic ".len()..].to_string());
        out.push(i.token);
    }
    for jwt in rig.hub.jwts() {
        // Each of its three parts: the first is the same for every JWT the gateway signs.
        out.extend(jwt.split('.').map(str::to_string));
        out.push(jwt);
    }
    out.extend(KEY.iter().map(|line| line.to_string()));
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_token_jwt_or_secret_reaches_a_caller_the_audit_the_metrics_or_the_log() {
    let rig = Rig::new().await;
    rig.grant(json!({
        "hub.pr": repos(&["example-org/*", "nobody-org/*"]),
        "git.fetch": repos(&["example-org/leaky-repo"]),
        "git.push": repos(&["example-org/leaky-repo"]),
        "plain.items": {}, "plain.header": {}, "plain.basic": {}, "plain.slow": {}, "plain.shut": {},
    }))
    .await
    .unwrap();
    let pulls = |repo: &str| format!("/call/hub.pr/repos/example-org/{repo}/pulls");
    let mut heard: Vec<Reply> = Vec::new();
    let mut hear = |r: Reply, status: u16| {
        assert_eq!(r.status, status, "{}", r.text());
        heard.push(r);
    };

    // What works.
    hear(rig.send("POST", &pulls("leaky-repo"), &[("Content-Type", "application/json"), ("Authorization", "Bearer the-guests-own")], b"{}").await, 200);
    hear(rig.get("/call/plain.items/items/book/7?q=a-secret-word").await, 200);
    for cap in ["plain.header", "plain.basic"] {
        hear(rig.get(&format!("/call/{cap}/items/book/7")).await, 200);
    }
    hear(rig.get("/_grants").await, 200);
    // A token the code host stops taking: once, and then twice running.
    rig.hub.knob(|k| {
        k.reject.insert(1, 1);
    });
    hear(rig.get(&pulls("leaky-repo")).await, 200);
    rig.hub.knob(|k| {
        k.reject.insert(2, 1);
        k.reject.insert(3, 1);
    });
    hear(rig.get(&pulls("leaky-repo")).await, 401);
    // A mint that fails with something to say, and one that answers a broken token.
    rig.hub.knob(|k| k.mint = Mint::Fails(500, format!("{{\"message\":\"{HUB_SAYS}\"}}")));
    hear(rig.get(&pulls("unminted-repo")).await, 502);
    rig.hub.knob(|k| k.mint = Mint::Garbage);
    hear(rig.get(&pulls("unminted-repo")).await, 502);
    rig.hub.knob(|k| k.mint = Mint::Grants);
    // A redirect.
    rig.hub.knob(|k| k.redirect = Some((302, format!("http://{}/static/elsewhere", rig.hub.authority()))));
    hear(rig.get(&pulls("leaky-repo")).await, 302);
    hear(rig.get("/call/plain.basic/items/book/7").await, 302);
    rig.hub.knob(|k| k.redirect = None);
    // An upstream that cannot be connected to, and one that does not answer in its second.
    hear(rig.get("/call/plain.shut/items/book/7").await, 502);
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(3)));
    hear(rig.get("/call/plain.slow/items/book/7").await, 504);
    rig.hub.knob(|k| k.stall = None);
    // Refusals of the gateway's own.
    hear(rig.get("/call/hub.pr/repos/nobody-org/leaky-repo/pulls").await, 403);
    hear(rig.get("/call/hub.pr/repos/other-org/leaky-repo/pulls").await, 403);
    hear(rig.get(&format!("{}?token=a-secret-word", pulls("leaky-repo"))).await, 400);
    // Git: an advertisement, a push that lands, one that is refused, a token refused once.
    if git_ready() {
        let repo = rig.repo("example-org", "leaky-repo").await;
        let new = repo.commit("two").await;
        let pack = repo.pack(&new, &repo.head).await;
        hear(rig.get("/call/git.fetch/example-org/leaky-repo/info/refs?service=git-upload-pack").await, 200);
        hear(rig.push("/call/git.push/example-org/leaky-repo", &push_body(&[(ZERO, &new, "refs/heads/bot/leaky-branch")], "report-status", &pack)).await, 200);
        hear(rig.push("/call/git.push/example-org/leaky-repo", &push_body(&[(ZERO, &new, "refs/heads/leaky-branch")], "report-status", &pack)).await, 403);
        let next = rig.hub.issued().len() + 1;
        rig.hub.knob(|k| {
            k.reject.insert(next, 1);
        });
        hear(rig.send("POST", "/call/git.fetch/Example-Org/Leaky-Repo.git/git-upload-pack", &[("Content-Type", FETCH_TYPE)], &want(&new)).await, 200);
    }
    // A grant the menu does not allow, refused when it is registered.
    rig.grant(json!({"hub.walled": repos(&["example-org/leaky-repo"])})).await.unwrap_err();
    rig.grant(json!({"hub.pr": {"scope": {"repos": ["example-org/leaky-repo"], "leaky-key": ["x"]}}})).await.unwrap_err();

    let secrets = secrets_of(&rig);
    assert!(rig.hub.issued().len() >= 3 && rig.hub.jwts().len() >= 5, "the scenario minted less than it was written to");
    let clean = |what: &str, text: &str| {
        for s in &secrets {
            assert!(!text.contains(s.as_str()), "{what} holds a secret ({}…): {text}", &s[..6]);
        }
    };
    // What the caller was sent.
    for r in &heard {
        clean("an answer", &r.text());
    }
    // The audit, the metrics.
    let rows = rig.audit(heard.len() - 1).await;
    let audit = format!("{rows:?}");
    clean("the audit", &audit);
    assert!(!audit.contains("a-secret-word") && !audit.contains("the-guests-own") && !audit.contains("Basic") && !audit.contains("Bearer"), "{audit}");
    let metrics = rig.metrics();
    clean("the metrics", &metrics);
    assert!(metrics.contains("hostside_gateway_github_token_mints_total{outcome=\"failed\"} 2"), "{metrics}");
    for name in ["example-org", "leaky", "unminted", "nobody-org"] {
        assert!(!metrics.contains(name), "a repository's name is a label: {metrics}");
    }
    // The log: closed words and counts. Every gateway in this test binary writes to the
    // one buffer, so this reads what every other test here caused to be logged as well.
    let log = logged();
    clean("the log", &log);
    for said in ["a token could not be minted", "an upstream could not be connected to", "set refused"] {
        assert!(log.contains(said), "the log was not captured, or no longer says {said:?}");
    }
    let ours: Vec<&str> = log.lines().filter(|l| l.contains("hostside_gateway")).collect();
    assert!(!ours.is_empty());
    for line in ours {
        for name in ["example-org", "other-org", "nobody-org", "leaky", "unminted", "a-secret-word", "the-guests-own", "/repos/", "/call/", "pulls", "://", rig.hub.authority().as_str()] {
            assert!(!line.contains(name), "the log names {name:?}: {line}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_on_the_host_holds_these_kinds_by_the_configs_word() {
    let rig = Rig::new().await;
    // No slot is registered: the client's grants are config's, by its socket.
    let sock = rig.dir.path().join("agent-h.sock");
    let ask = |method: &'static str, path: &'static str, body: Vec<u8>| {
        let sock = sock.clone();
        async move { call(&sock, &request(method, path, &[("Connection", "close"), ("Content-Type", PUSH_TYPE)], &body)).await }
    };
    let r = ask("GET", "/call/hub.pr/repos/example-org/one/pulls", Vec::new()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let calls = rig.hub.calls();
    assert_eq!(calls[0].names(), ["authorization", "content-type", "host", "user-agent"]);
    assert_eq!(calls[0].header("authorization"), Some(format!("Bearer {}", rig.hub.issued()[0].token).as_str()));

    let before = rig.hub.seen().len();
    assert_eq!(ask("GET", "/call/hub.pr/repos/example-org/two/pulls", Vec::new()).await.refusal(), (403, "scope"));
    assert_eq!(ask("GET", "/call/git.fetch/example-org/one/info/refs?service=git-upload-pack", Vec::new()).await.refusal(), (403, "not_granted"));
    let body = push_body(&[(ZERO, &"1".repeat(40), "refs/heads/bot/other")], "report-status", &stub_pack());
    let r = ask("POST", "/call/git.push/example-org/one/git-receive-pack", body).await;
    assert_eq!(r.refusal(), (403, "scope"));
    fits(&r.json()["message"], "the ref is outside the allowed prefix", Some("bot/host/"));
    assert_eq!(rig.hub.seen().len(), before);

    let page = ask("GET", "/_grants", Vec::new()).await.json();
    assert_eq!((page["caller"].as_str(), page["client"].as_str()), (Some("host"), Some("agent-h")));
    assert_eq!(page["capabilities"]["hub.pr"]["limits"]["per_day"], 5);
    assert_eq!(page["capabilities"]["git.push"]["push"]["branch_prefix"], "bot/host/");

    // A config that grants a client what the menu does not admit is no config.
    let text = config_text(rig.dir.path(), &rig.hub.authority(), false);
    for (from, to) in [
        ("branch_prefix = \"bot/host/\"", "branch_prefix = \"feature/\""),
        ("branch_prefix = \"bot/host/\"", "allow_delete = true"),
        ("scope = { repos = [\"example-org/one\"] }\nlimits", "limits"),
        ("scope = { repos = [\"example-org/one\"] }\nlimits", "scope = { repos = [\"example-org/one\"], ownr = [\"x\"] }\nlimits"),
    ] {
        assert!(text.contains(from));
        assert!(Config::parse(&text.replacen(from, to, 1)).is_err(), "parsed with {to}");
    }
}

// ------------------------------------------------------------------ scope

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grants_repositories_are_the_only_ones_a_call_reaches() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/one"]), "git.fetch": repos(&["example-org/one"]), "git.push": repos(&["example-org/one"])})).await.unwrap();
    for path in [
        "/call/hub.pr/repos/example-org/two/pulls",
        "/call/hub.pr/repos/example-org/one-/pulls",
        "/call/hub.pr/repos/other-org/one/pulls",
        "/call/git.fetch/example-org/two/info/refs?service=git-upload-pack",
        "/call/git.fetch/other-org/one/info/refs?service=git-upload-pack",
        "/call/git.fetch/example-org/one.git.git/info/refs?service=git-upload-pack",
        "/call/git.fetch/example-org/onee/info/refs?service=git-upload-pack",
        "/call/git.push/example-org/two/info/refs?service=git-receive-pack",
    ] {
        assert_eq!(rig.get(path).await.refusal(), (403, "scope"), "{path}");
    }
    let body = push_body(&[(ZERO, &"1".repeat(40), "refs/heads/bot/x")], "report-status", &stub_pack());
    assert_eq!(rig.push("/call/git.push/example-org/two", &body).await.refusal(), (403, "scope"));
    assert_eq!(rig.send("POST", "/call/git.fetch/example-org/two/git-upload-pack", &[("Content-Type", FETCH_TYPE)], &want(&"1".repeat(40))).await.refusal(), (403, "scope"));
    assert_eq!((rig.hub.conns(), rig.hub.seen().len()), (0, 0), "a refused call reached the code host");
    assert_eq!(rig.gateway().net.minter.counts(), (0, 0));

    // Names compare lowercased: the grant's `example-org/one` is the path's `Example-Org/One`.
    let r = rig.get("/call/hub.pr/repos/Example-Org/One/pulls").await;
    assert_eq!(r.status, 200, "{}", r.text());
    let issued = rig.hub.issued();
    assert_eq!((issued[0].installation, issued[0].repo.as_str()), (11, "one"));

    // A whole owner reaches every repository of that owner and no other owner's.
    rig.grant(json!({"hub.pr": repos(&["other-org/*"])})).await.unwrap();
    assert_eq!(rig.get("/call/hub.pr/repos/other-org/anything/pulls").await.status, 200);
    assert_eq!(rig.get("/call/hub.pr/repos/Other-Org/else/pulls").await.status, 200);
    let before = rig.hub.seen().len();
    for path in ["/call/hub.pr/repos/example-org/one/pulls", "/call/hub.pr/repos/other-orgs/one/pulls", "/call/hub.pr/repos/other/one/pulls"] {
        assert_eq!(rig.get(path).await.refusal(), (403, "scope"), "{path}");
    }
    assert_eq!(rig.hub.seen().len(), before);
    let issued = rig.hub.issued();
    assert_eq!(issued[1..].iter().map(|i| (i.installation, i.repo.as_str())).collect::<Vec<_>>(), [(22, "anything"), (22, "else")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_the_menu_does_not_admit_is_refused_when_it_is_registered() {
    let rig = Rig::new().await;
    // The runner's client keeps the gateway's word; its own text is the word alone (HS-9).
    let refused = |r: Result<u64, SetError>, word: &str, what: &str| match r {
        Ok(_) => panic!("registered: {what}"),
        Err(e) => assert!(e.to_string().contains(word), "{what}: {e}"),
    };

    // The menu's `repos` is a ceiling: a grant is inside it or it is no grant.
    for (cap, list) in [
        ("hub.walled", vec!["example-org/two"]),
        ("hub.walled", vec!["example-org/one", "example-org/two"]),
        // A ceiling of named repositories admits no whole owner.
        ("hub.walled", vec!["example-org/*"]),
        ("git.fetch.walled", vec!["example-org/*"]),
        ("git.fetch.walled", vec!["other-org/one"]),
    ] {
        refused(rig.grant(json!({ cap: repos(&list) })).await, "over_ceiling", &format!("{cap} {list:?}"));
    }
    // A scope the gateway enforces holds only keys it knows, in the shapes it knows.
    for (cap, scope) in [
        ("hub.pr", json!({"repos": ["example-org/one"], "branch": ["main"]})),
        ("hub.pr", json!({})),
        ("hub.pr", json!({"owner": ["example-org"]})),
        ("hub.pr", json!({"repos": []})),
        ("hub.pr", json!({"repos": "example-org/one"})),
        ("hub.pr", json!({"repos": ["example-org"]})),
        ("hub.pr", json!({"repos": ["*/one"]})),
        ("hub.pr", json!({"repos": ["example-org/o*"]})),
        ("hub.pr", json!({"repos": ["example-org/*/x"]})),
        ("hub.pr", json!({"repos": ["example-org/one"], "repo": "one"})),
        ("git.fetch", json!({})),
        ("git.fetch", json!({"repos": ["example-org/one"], "branch_prefix": "bot/"})),
        ("git.push", json!({"repos": ["example-org/one"], "force": true})),
        ("git.push", json!({"repos": ["example-org/one"], "branch_prefix": "bot/../"})),
        ("git.push", json!({"repos": ["example-org/one"], "protected_refs": ["main"]})),
        ("plain.items", json!({"colour": ["red"]})),
        ("plain.items", json!({"kind": "book"})),
        ("plain.items", json!({"kind": ["a/b"]})),
        // A static upstream names no repository: a `repos` there would be a rule nothing enforces.
        ("plain.items", json!({"repos": ["example-org/one"]})),
    ] {
        refused(rig.grant(json!({ cap: { "scope": scope } })).await, "bad_scope", &format!("{cap} {scope}"));
    }
    // A push's policy is the menu's, and a grant only tightens it.
    for (key, value) in [("branch_prefix", json!("feature/")), ("branch_prefix", json!("bo")), ("allow_tags", json!(true)), ("allow_delete", json!(true)), ("allow_update_existing", json!(true))] {
        let mut scope = json!({"repos": ["example-org/one"]});
        scope[key] = value.clone();
        let r = rig.grant(json!({"git.push": { "scope": scope }})).await;
        assert!(r.is_err(), "git.push registered with {key} = {value}");
    }
    // One bad grant refuses the whole registration: nothing is held.
    refused(rig.grant(json!({"hub.pr": repos(&["example-org/one"]), "hub.walled": repos(&["example-org/two"])})).await, "over_ceiling", "one good, one bad");
    assert!(common::raw(&rig.front(), &request("GET", "/call/hub.pr/repos/example-org/one/pulls", &[], b"")).await.is_empty());

    // Inside the ceiling, in any spelling; and a whole owner where the ceiling holds the same.
    rig.grant(json!({"hub.walled": repos(&["Example-Org/One.git", "other-org/*", "other-org/x"]), "git.fetch.walled": repos(&["example-org/one"])})).await.unwrap();
    assert_eq!(rig.get("/call/hub.walled/repos/example-org/one/pulls").await.status, 200);
    assert_eq!(rig.get("/call/hub.walled/repos/other-org/whatever/pulls").await.status, 200);
    assert_eq!(rig.get("/call/hub.walled/repos/example-org/two/pulls").await.refusal(), (403, "scope"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_placeholders_list_is_all_it_may_be() {
    let rig = Rig::new().await;
    rig.grant(json!({
        "plain.items": {"scope": {"kind": ["book", "film"], "id": ["7"]}},
        "hub.pr": {"scope": {"repos": ["example-org/*"], "repo": ["one"]}},
    }))
    .await
    .unwrap();
    for path in ["/call/plain.items/items/book/7", "/call/plain.items/items/film/7", "/call/hub.pr/repos/example-org/one/pulls"] {
        assert_eq!(rig.get(path).await.status, 200, "{path}");
    }
    let before = rig.hub.seen().len();
    for path in [
        "/call/plain.items/items/song/7",
        "/call/plain.items/items/book/8",
        "/call/plain.items/items/Book/7",
        "/call/plain.items/items/book/77",
        // Every constraint present holds: the repository is the grant's, the placeholder's list says no.
        "/call/hub.pr/repos/example-org/two/pulls",
    ] {
        assert_eq!(rig.get(path).await.refusal(), (403, "scope"), "{path}");
    }
    assert_eq!(rig.hub.seen().len(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_get_takes_no_body_along_with_the_credential() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/one"])})).await.unwrap();
    let path = "/call/hub.pr/repos/example-org/one/pulls";
    assert_eq!(rig.send("GET", path, &[], b"{\"smuggled\":true}").await.refusal(), (400, "bad_request"));
    assert_eq!(rig.send("GET", path, &[("Transfer-Encoding", "chunked")], b"1\r\nx\r\n0\r\n\r\n").await.refusal(), (400, "bad_request"));
    assert_eq!((rig.hub.mints().len(), rig.hub.calls().len()), (0, 0), "refused before a token was asked for");
    assert_eq!(rig.get(path).await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_or_a_query_that_is_not_the_menus_is_refused_unsent() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/one"]), "plain.items": {}})).await.unwrap();
    let cases: Vec<(&str, &str, (u16, &str))> = vec![
        // The template, segment for segment.
        ("GET", "/call/hub.pr/repos/example-org/one/pulls/7", (403, "scope")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls/7/merge", (403, "scope")),
        ("GET", "/call/hub.pr/repos/example-org/one", (403, "scope")),
        ("GET", "/call/hub.pr/repos/example-org/pulls", (403, "scope")),
        ("GET", "/call/hub.pr", (403, "scope")),
        ("GET", "/call/hub.pr/Repos/example-org/one/pulls", (403, "scope")),
        ("GET", "/call/hub.pr/repos/example-org/one/issues", (403, "scope")),
        ("GET", "/call/hub.pr/user/repos", (403, "scope")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls;x", (403, "scope")),
        ("GET", "/call/hub.pr/repos/example-org/one;x/pulls", (403, "scope")),
        ("GET", "/call/hub.pr/repos/example-org/one.git/pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one.GIT/pulls", (400, "bad_request")),
        // The plain form.
        ("GET", "/call/hub.pr/repos/example-org%2fone/pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one%2f..%2ftwo/pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/%6fne/pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/two/../one/pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls/..", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/./one/pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos//example-org/one/pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one//pulls", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls/", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one\\pulls", (400, "bad_request")),
        // The query: the menu's keys, as their bytes stand.
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?admin=1", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?state=open&admin=1", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?State=open", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?st%61te=open", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?state[]=open", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?state=open&", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?&state=open", (400, "bad_request")),
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?=open", (400, "bad_request")),
        ("GET", "/call/plain.items/items/book/7?q=1&access_token=x", (400, "bad_request")),
        // To some servers `;` parts a query as `&` does: what follows one is a key too.
        ("GET", "/call/hub.pr/repos/example-org/one/pulls?state=open;admin=1", (400, "bad_request")),
        ("GET", "/call/plain.items/items/book/7?q=1;access_token=x", (400, "bad_request")),
        // The method.
        ("DELETE", "/call/hub.pr/repos/example-org/one/pulls", (405, "bad_request")),
        ("PUT", "/call/hub.pr/repos/example-org/one/pulls", (405, "bad_request")),
        ("POST", "/call/plain.items/items/book", (403, "scope")),
    ];
    for (method, path, want) in &cases {
        let r = rig.send(method, path, &[], b"").await;
        assert_eq!(r.refusal(), *want, "{method} {path}");
    }
    assert_eq!((rig.hub.conns(), rig.hub.seen().len()), (0, 0), "a refused call reached the code host");

    // What is the menu's goes on as it came, under the keys the menu lists.
    assert_eq!(rig.get("/call/hub.pr/repos/example-org/one/pulls?state=open&per_page=5&state=closed").await.status, 200);
    assert_eq!(rig.get("/call/plain.items/items/book/7?q=a%3Bb%26c%3Dd").await.status, 200);
    let calls = rig.hub.calls();
    assert_eq!(calls[0].target(), "/repos/example-org/one/pulls?state=open&per_page=5&state=closed");
    assert_eq!(calls[1].target(), "/static/items/book/7?q=a%3Bb%26c%3Dd");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_reaches_an_api_whole_with_one_length_whatever_the_callers_framing() {
    let rig = Rig::new().await;
    rig.grant(json!({"hub.pr": repos(&["example-org/one"])})).await.unwrap();
    let path = "/call/hub.pr/repos/example-org/one/pulls";
    let body = br#"{"title":"in pieces"}"#;
    let r = rig.send("POST", path, &[("Transfer-Encoding", "chunked"), ("Content-Type", "application/json")], &chunked(body, 4)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let seen = &rig.hub.calls()[0];
    assert_eq!(seen.names(), ["authorization", "content-length", "content-type", "host", "user-agent"]);
    assert_eq!((seen.header("content-length"), seen.body.as_slice()), (Some(body.len().to_string().as_str()), &body[..]));

    // A length beside an encoding, or two lengths that disagree: no request at all, or the
    // one body the gateway itself read. Never a second request made of what was left over.
    let smuggled = "GET /repos/example-org/two/pulls HTTP/1.1\r\nHost: x\r\n\r\n";
    let chunk = format!("{:x}\r\n{smuggled}\r\n0\r\n\r\n", smuggled.len());
    for bad in [
        format!("POST {path} HTTP/1.1\r\nHost: cap\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}"),
        format!("POST {path} HTTP/1.1\r\nHost: cap\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n{chunk}"),
        format!("POST {path} HTTP/1.1\r\nHost: cap\r\nContent-Length: 2\r\nContent-Length: {}\r\n\r\n{smuggled}", smuggled.len()),
        format!("POST {path} HTTP/1.1\r\nHost: cap\r\nContent-Length: 2\r\n\r\n{{}}{smuggled}"),
        format!("POST {path} HTTP/1.1\r\nHost: cap\r\nTransfer-Encoding: chunked, identity\r\n\r\n{chunk}"),
        format!("POST {path} HTTP/1.1\r\nHost: cap\r\nTransfer-Encoding: xchunked\r\n\r\n{chunk}"),
    ] {
        let before = rig.hub.calls().len();
        let _ = common::raw(&rig.front(), bad.as_bytes()).await;
        let calls = rig.hub.calls();
        assert!(calls.len() <= before + 1, "one request became {}", calls.len() - before);
        for c in &calls[before..] {
            assert_eq!(c.target(), "/repos/example-org/one/pulls");
            assert_eq!(c.header("content-length"), Some(c.body.len().to_string().as_str()));
            assert!(c.header("transfer-encoding").is_none());
            assert!(c.body == smuggled.as_bytes() || c.body == b"{}", "{}", String::from_utf8_lossy(&c.body));
        }
    }
    assert!(rig.hub.seen().iter().all(|s| !s.path.contains("two")), "a second request reached the code host");
}

// ------------------------------------------------------------------ git

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetch_comes_back_through_the_gateway_as_an_advertisement_and_a_pack() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    rig.grant(json!({"git.fetch": repos(&["example-org/one"])})).await.unwrap();

    let r = rig.get("/call/git.fetch/example-org/one/info/refs?service=git-upload-pack").await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.whole);
    assert_eq!(r.header("content-type"), Some("application/x-git-upload-pack-advertisement"));
    assert!(r.body.starts_with(b"001e# service=git-upload-pack\n0000"), "{}", r.text());
    assert_eq!(advertised(&r.body, "refs/heads/main"), Some(repo.head.clone()));

    let r = rig.send("POST", "/call/git.fetch/example-org/one/git-upload-pack", &[("Content-Type", FETCH_TYPE)], &want(&repo.head)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.whole);
    assert_eq!(r.header("content-type"), Some("application/x-git-upload-pack-result"));
    assert!(r.body.starts_with(b"0008NAK\nPACK"), "{}", r.text());
    // The pack is one Git itself takes, and it holds the commit that was asked for.
    let fresh = rig.dir.path().join("fresh.git");
    std::fs::create_dir(&fresh).unwrap();
    git(&fresh, &["init", "-q", "--bare"]).await;
    let out = git_in(&fresh, &["index-pack", "--stdin"], Some(&r.body[8..]), &[]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(git(&fresh, &["cat-file", "-t", &repo.head]).await, "commit");

    // `.git` on the name and another case in the path are the same repository.
    let r = rig.get("/call/git.fetch/Example-Org/One.git/info/refs?service=git-upload-pack").await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(advertised(&r.body, "refs/heads/main"), Some(repo.head.clone()));
    let r = rig.send("POST", "/call/git.fetch/EXAMPLE-ORG/one.GIT/git-upload-pack", &[("Content-Type", FETCH_TYPE)], &want(&repo.head)).await;
    assert!(r.status == 200 && r.body.starts_with(b"0008NAK\nPACK"), "{}", r.status);
    let calls = rig.hub.calls();
    assert_eq!(calls.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(), [
        "/example-org/one.git/info/refs",
        "/example-org/one.git/git-upload-pack",
        "/example-org/one.git/info/refs",
        "/example-org/one.git/git-upload-pack",
    ]);
    assert_eq!(rig.hub.mints().len(), 1, "one repository, one token, however it is spelt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_git_kind_takes_its_one_service_and_nothing_else_of_the_code_host() {
    let rig = Rig::new().await;
    rig.grant(json!({"git.fetch": repos(&["example-org/one"]), "git.push": repos(&["example-org/one"])})).await.unwrap();
    let (fetch, push) = ("/call/git.fetch/example-org/one", "/call/git.push/example-org/one");
    let (pull, pushed) = (want(&"1".repeat(40)), push_body(&[(ZERO, &"1".repeat(40), "refs/heads/bot/x")], "report-status", &stub_pack()));
    let (pull, pushed, none): (&[u8], &[u8], &[u8]) = (&pull, &pushed, b"");
    // An empty gzip stream.
    let gzip: &[u8] = &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    type Case<'a> = (&'a str, String, Vec<(&'a str, &'a str)>, &'a [u8], (u16, &'a str));
    let cases: Vec<Case> = vec![
        // A fetch cannot push, and a push cannot fetch.
        ("POST", format!("{fetch}/git-receive-pack"), vec![("Content-Type", PUSH_TYPE)], pushed, (404, "bad_request")),
        ("GET", format!("{fetch}/info/refs?service=git-receive-pack"), vec![], none, (400, "bad_request")),
        ("POST", format!("{push}/git-upload-pack"), vec![("Content-Type", FETCH_TYPE)], pull, (404, "bad_request")),
        ("GET", format!("{push}/info/refs?service=git-upload-pack"), vec![], none, (400, "bad_request")),
        // The advertisement's query is its service and nothing else; the exchange has none.
        ("GET", format!("{fetch}/info/refs"), vec![], none, (400, "bad_request")),
        ("GET", format!("{fetch}/info/refs?service=git-upload-pack&x=1"), vec![], none, (400, "bad_request")),
        ("GET", format!("{fetch}/info/refs?x=1&service=git-upload-pack"), vec![], none, (400, "bad_request")),
        ("GET", format!("{fetch}/info/refs?service=git-upload-pack&service=git-receive-pack"), vec![], none, (400, "bad_request")),
        ("GET", format!("{fetch}/info/refs?service=git-upload-archive"), vec![], none, (400, "bad_request")),
        ("GET", format!("{fetch}/info/refs?service=git-upload-pack%00"), vec![], none, (400, "bad_request")),
        ("POST", format!("{fetch}/git-upload-pack?service=git-receive-pack"), vec![("Content-Type", FETCH_TYPE)], pull, (400, "bad_request")),
        ("POST", format!("{push}/git-receive-pack?x=1"), vec![("Content-Type", PUSH_TYPE)], pushed, (400, "bad_request")),
        // The request's type is its service's, exactly.
        ("POST", format!("{fetch}/git-upload-pack"), vec![], pull, (415, "bad_request")),
        ("POST", format!("{fetch}/git-upload-pack"), vec![("Content-Type", "application/json")], pull, (415, "bad_request")),
        ("POST", format!("{fetch}/git-upload-pack"), vec![("Content-Type", PUSH_TYPE)], pull, (415, "bad_request")),
        ("POST", format!("{push}/git-receive-pack"), vec![("Content-Type", FETCH_TYPE)], pushed, (415, "bad_request")),
        ("POST", format!("{push}/git-receive-pack"), vec![("Content-Type", "application/x-git-receive-pack-request; charset=x")], pushed, (415, "bad_request")),
        // No encoding to undo, no other protocol than the one that is judged, no method but the one sent.
        ("POST", format!("{push}/git-receive-pack"), vec![("Content-Type", PUSH_TYPE), ("Content-Encoding", "gzip")], gzip, (400, "bad_request")),
        ("POST", format!("{push}/git-receive-pack"), vec![("Content-Type", PUSH_TYPE), ("Content-Encoding", "identity")], pushed, (400, "bad_request")),
        ("POST", format!("{fetch}/git-upload-pack"), vec![("Content-Type", FETCH_TYPE), ("Content-Encoding", "gzip")], gzip, (400, "bad_request")),
        ("GET", format!("{fetch}/info/refs?service=git-upload-pack"), vec![("Git-Protocol", "version=2")], none, (400, "bad_request")),
        ("POST", format!("{fetch}/git-upload-pack"), vec![("Content-Type", FETCH_TYPE), ("Git-Protocol", "version=2")], pull, (400, "bad_request")),
        ("POST", format!("{push}/git-receive-pack"), vec![("Content-Type", PUSH_TYPE), ("Git-Protocol", "version=1")], pushed, (400, "bad_request")),
        ("GET", format!("{push}/info/refs?service=git-receive-pack"), vec![("X-HTTP-Method-Override", "POST")], none, (400, "bad_request")),
        ("POST", format!("{push}/git-receive-pack"), vec![("Content-Type", PUSH_TYPE), ("X-HTTP-Method", "DELETE")], pushed, (400, "bad_request")),
        ("POST", format!("{push}/git-receive-pack"), vec![("Content-Type", PUSH_TYPE), ("X-Method-Override", "DELETE")], pushed, (400, "bad_request")),
        // An advertisement is a GET and nothing after it: a body there would go on unjudged.
        ("GET", format!("{fetch}/info/refs?service=git-upload-pack"), vec![], pull, (400, "bad_request")),
        ("GET", format!("{push}/info/refs?service=git-receive-pack"), vec![("Content-Type", PUSH_TYPE)], pushed, (400, "bad_request")),
        ("GET", format!("{fetch}/info/refs?service=git-upload-pack"), vec![("Transfer-Encoding", "chunked")], b"1\r\nx\r\n0\r\n\r\n", (400, "bad_request")),
        ("PUT", format!("{fetch}/info/refs?service=git-upload-pack"), vec![], none, (405, "bad_request")),
        ("POST", format!("{fetch}/info/refs?service=git-upload-pack"), vec![("Content-Type", FETCH_TYPE)], pull, (405, "bad_request")),
        ("GET", format!("{fetch}/git-upload-pack"), vec![], none, (405, "bad_request")),
        ("DELETE", format!("{push}/git-receive-pack"), vec![], none, (405, "bad_request")),
        // Nothing else a Git host serves: no file of the repository, no other path of the host.
        ("GET", format!("{fetch}/HEAD"), vec![], none, (404, "bad_request")),
        ("GET", format!("{fetch}/objects/info/packs"), vec![], none, (404, "bad_request")),
        ("GET", format!("{fetch}/info/refs/x?service=git-upload-pack"), vec![], none, (404, "bad_request")),
        ("GET", format!("{fetch}/info/lfs/objects/batch"), vec![], none, (404, "bad_request")),
        ("GET", fetch.to_string(), vec![], none, (404, "bad_request")),
        ("GET", "/call/git.fetch/example-org".to_string(), vec![], none, (404, "bad_request")),
        ("GET", "/call/git.fetch".to_string(), vec![], none, (404, "bad_request")),
        ("GET", "/call/git.fetch/example-org/.git/info/refs?service=git-upload-pack".to_string(), vec![], none, (404, "bad_request")),
        ("GET", "/call/git.fetch/example-org/one/../two/info/refs?service=git-upload-pack".to_string(), vec![], none, (400, "bad_request")),
        ("GET", "/call/git.fetch/example-org%2fone/x/info/refs?service=git-upload-pack".to_string(), vec![], none, (400, "bad_request")),
    ];
    for (method, path, headers, body, want) in &cases {
        let r = rig.send(method, path, headers, body).await;
        assert_eq!(r.refusal(), *want, "{method} {path} {headers:?}");
    }
    assert_eq!((rig.hub.conns(), rig.hub.seen().len()), (0, 0), "a refused call reached the code host");
    assert_eq!(rig.gateway().net.minter.counts(), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_to_an_allowed_branch_lands_in_the_repository() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    rig.grant(json!({"git.push": repos(&["example-org/one"]), "git.push.loose": repos(&["example-org/one"])})).await.unwrap();
    let (strict, loose) = ("/call/git.push/example-org/one", "/call/git.push.loose/Example-Org/One.git");

    let r = rig.get(&format!("{strict}/info/refs?service=git-receive-pack")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(advertised(&r.body, "refs/heads/main"), Some(repo.head.clone()));

    // A new branch under the prefix.
    let new = repo.commit("two").await;
    let body = push_body(&[(ZERO, &new, "refs/heads/bot/x")], "report-status", &repo.pack(&new, &repo.head).await);
    let r = rig.push(strict, &body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.text().contains("unpack ok") && r.text().contains("ok refs/heads/bot/x"), "{}", r.text());
    assert_eq!(repo.at("refs/heads/bot/x").await, Some(new.clone()));
    // What the code host was sent: the bytes that were judged, under one length, with a
    // token minted for this repository to write its contents and nothing else.
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 1);
    assert_eq!((issued[0].installation, issued[0].repo.as_str(), &issued[0].permissions), (11, "one", &json!({"contents": "write"})));
    let calls = rig.hub.calls();
    let seen = calls.last().unwrap();
    assert_eq!((seen.method.as_str(), seen.target().as_str()), ("POST", "/example-org/one.git/git-receive-pack"));
    assert_eq!(seen.names(), ["accept", "authorization", "content-length", "content-type", "host", "user-agent"]);
    assert_eq!(seen.header("authorization"), Some(issued[0].basic().as_str()));
    assert_eq!(seen.header("content-type"), Some(PUSH_TYPE));
    assert_eq!(seen.body, body);

    // The same in chunks: read whole, judged, and sent on with a length.
    let body = push_body(&[(ZERO, &new, "refs/heads/bot/y")], "report-status", &repo.pack(&new, &repo.head).await);
    let r = rig.send("POST", &format!("{strict}/git-receive-pack"), &[("Content-Type", PUSH_TYPE), ("Transfer-Encoding", "chunked")], &chunked(&body, 3)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(repo.at("refs/heads/bot/y").await, Some(new.clone()));
    let calls = rig.hub.calls();
    let seen = calls.last().unwrap();
    assert_eq!(seen.names(), ["accept", "authorization", "content-length", "content-type", "host", "user-agent"]);
    assert_eq!((seen.header("content-length"), &seen.body), (Some(body.len().to_string().as_str()), &body));

    // Where the menu allows them: a move of a branch that exists, a tag, and a delete.
    let newer = repo.commit("three").await;
    let body = push_body(&[(&new, &newer, "refs/heads/bot/y"), (ZERO, &newer, "refs/tags/v1")], "report-status", &repo.pack(&newer, &new).await);
    let r = rig.push(loose, &body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!((repo.at("refs/heads/bot/y").await, repo.at("refs/tags/v1").await), (Some(newer.clone()), Some(newer.clone())));
    let r = rig.push(loose, &push_body(&[(&new, ZERO, "refs/heads/bot/x")], "report-status delete-refs", b"")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(repo.at("refs/heads/bot/x").await, None);
    assert_eq!(repo.at("refs/heads/main").await, Some(repo.head.clone()));
    assert_eq!(rig.hub.mints().len(), 1, "two capabilities with the same permissions on one repository share a token");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_the_policy_forbids_costs_the_code_host_nothing() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    repo.seed("refs/heads/bot/taken", &repo.head).await;
    rig.grant(json!({
        "git.push": {"scope": {"repos": ["example-org/one"]}, "limits": {"body_max_bytes": 4096}},
        "git.push.loose": repos(&["example-org/one"]),
    }))
    .await
    .unwrap();
    let before = repo.refs().await;
    let (strict, loose) = ("/call/git.push/example-org/one", "/call/git.push.loose/example-org/one");
    let new = repo.commit("two").await;
    let (head, new, pack) = (repo.head.as_str(), new.as_str(), stub_pack());
    let one = |old: &str, new: &str, name: &str| push_body(&[(old, new, name)], "report-status", &pack);
    let malformed = "the push is not one this gateway takes";
    let refname = "the push is not one this gateway takes: ref name";

    // Which capability, the push's body, the refusal, and the rule that made it.
    type Case<'a> = (&'a str, Vec<u8>, (u16, &'a str), &'a str);
    let cases: Vec<Case> = vec![
        // Protected, whatever else allows it: as a create, as a move, and in another case.
        (loose, one(ZERO, new, "refs/heads/bot/kept"), (403, "scope"), "the ref is protected"),
        (loose, one(head, new, "refs/heads/bot/kept"), (403, "scope"), "the ref is protected"),
        (loose, one(ZERO, new, "refs/heads/bot/Kept"), (403, "scope"), "the ref is protected"),
        (loose, push_body(&[(head, ZERO, "refs/heads/bot/kept")], "report-status delete-refs", b""), (403, "scope"), "the ref is protected"),
        // The loosest push on a menu still has a prefix: no capability writes `main`.
        (loose, one(ZERO, new, "refs/heads/main"), (403, "scope"), "the ref is outside the allowed prefix"),
        (loose, one(ZERO, new, "refs/heads/gh-pages"), (403, "scope"), "the ref is outside the allowed prefix"),
        // Branches and tags, and nothing else a host keeps under refs/.
        (loose, one(ZERO, new, "refs/pull/1/head"), (403, "scope"), "only branches and tags may be pushed"),
        (loose, one(ZERO, new, "refs/notes/commits"), (403, "scope"), "only branches and tags may be pushed"),
        (loose, one(ZERO, new, "refs/remotes/origin/main"), (403, "scope"), "only branches and tags may be pushed"),
        (loose, one(ZERO, new, "HEAD"), (400, "bad_request"), refname),
        // Outside the prefix.
        (strict, one(ZERO, new, "refs/heads/main"), (403, "scope"), "the ref is outside the allowed prefix"),
        (strict, one(ZERO, new, "refs/heads/feature/x"), (403, "scope"), "the ref is outside the allowed prefix"),
        (strict, one(ZERO, new, "refs/heads/bot"), (403, "scope"), "the ref is outside the allowed prefix"),
        (strict, one(ZERO, new, "refs/heads/bot-x"), (403, "scope"), "the ref is outside the allowed prefix"),
        (strict, one(ZERO, new, "refs/heads/Bot/x"), (403, "scope"), "the ref is outside the allowed prefix"),
        (strict, one(ZERO, new, "refs/heads/bot/../main"), (400, "bad_request"), refname),
        (strict, one(ZERO, new, "refs/heads/bot/x.lock"), (400, "bad_request"), refname),
        (strict, one(ZERO, new, "refs/heads/bot/x y"), (400, "bad_request"), refname),
        // A tag, a delete and a move, where the menu allows none of them.
        (strict, one(ZERO, new, "refs/tags/v1"), (403, "scope"), "tags may not be pushed"),
        (strict, push_body(&[(head, ZERO, "refs/heads/bot/taken")], "report-status delete-refs", b""), (403, "scope"), "deleting a ref is not allowed"),
        (strict, one(head, new, "refs/heads/bot/taken"), (403, "scope"), "moving an existing ref is not allowed"),
        // One ref that may not be written refuses the push whole, wherever it stands in it.
        (strict, push_body(&[(ZERO, new, "refs/heads/bot/fine"), (ZERO, new, "refs/heads/main")], "report-status", &pack), (403, "scope"), "the ref is outside the allowed prefix"),
        (strict, push_body(&[(ZERO, new, "refs/heads/main"), (ZERO, new, "refs/heads/bot/fine")], "report-status", &pack), (403, "scope"), "the ref is outside the allowed prefix"),
        (strict, push_body(&[(ZERO, new, "refs/heads/bot/fine"), (ZERO, new, "refs/heads/bot/fine")], "report-status", &pack), (400, "bad_request"), malformed),
        // What would put bytes between the commands and the pack, or is no push at all.
        (strict, push_body(&[(ZERO, new, "refs/heads/bot/fine")], "report-status push-options", &pack), (400, "bad_request"), malformed),
        (strict, push_body(&[(ZERO, new, "refs/heads/bot/fine")], "report-status\tpush-options", &pack), (400, "bad_request"), malformed),
        (strict, push_body(&[(ZERO, new, "refs/heads/bot/fine")], "report-status", b""), (400, "bad_request"), malformed),
        (strict, push_body(&[(ZERO, new, "refs/heads/bot/fine")], "report-status", b"0000PACK"), (400, "bad_request"), malformed),
        (strict, b"0000".to_vec(), (400, "bad_request"), malformed),
        (strict, b"not a push at all".to_vec(), (400, "bad_request"), malformed),
        (strict, Vec::new(), (400, "bad_request"), malformed),
    ];
    for (base, body, want, why) in &cases {
        let r = rig.push(base, body).await;
        let shown = String::from_utf8_lossy(&body[..body.len().min(120)]).to_string();
        assert_eq!(r.refusal(), *want, "{shown}");
        fits(&r.json()["message"], why, Some("bot/"));
    }
    // Over the pack's limit, whether it says its length or not.
    let mut big = one(ZERO, new, "refs/heads/bot/big");
    big.resize(8192, 0);
    assert_eq!(rig.push(strict, &big).await.refusal(), (413, "too_large"));
    let r = rig.send("POST", &format!("{strict}/git-receive-pack"), &[("Content-Type", PUSH_TYPE), ("Transfer-Encoding", "chunked")], &chunked(&big, 16)).await;
    assert_eq!(r.refusal(), (413, "too_large"));

    // Not a connection, not a mint: a refused push is refused by what the gateway holds alone.
    assert_eq!((rig.hub.conns(), rig.hub.seen().len()), (0, 0), "a refused push reached the code host");
    assert_eq!(rig.gateway().net.minter.counts(), (0, 0));
    assert_eq!(repo.refs().await, before);
}

/// The refusals as a guest gets them, through the front: each says its reason, not that the gateway is
/// gone, and nothing reaches the code host. One over the pack's limit is refused from its head, and the
/// gateway closes with the rest still to come. How much of a forbidden push is read first is not asked here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_push_says_why_through_the_front() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    rig.grant(json!({"git.push": repos(&["example-org/one"])})).await.unwrap();
    let new = repo.commit("two").await;
    let guest = rig.dir.path().join("guest.sock");
    let front = hostside_gateway_front::CapFront::from_listener(std::os::unix::net::UnixListener::bind(&guest).unwrap(), rig.front()).unwrap();
    // Both are far over what the sockets between them hold; the limit is 1 MiB.
    for (name, size, want, why) in [
        ("refs/heads/main", 900 << 10, (403, "scope"), "the ref is outside the allowed prefix"),
        ("refs/heads/bot/big", 8 << 20, (413, "too_large"), "1048576 bytes"),
    ] {
        let mut pack = stub_pack();
        pack.resize(size, 0);
        let ask = request("POST", "/call/git.push/example-org/one/git-receive-pack", &[("Content-Type", PUSH_TYPE)], &push_body(&[(ZERO, &new, name)], "report-status", &pack));
        for round in 0..40 {
            let r = parse(&through_the_front(&guest, &ask).await);
            assert_eq!(r.refusal(), want, "{name}, round {round}: {}", r.text());
            assert!(r.text().contains(why), "{name}, round {round}: {}", r.text());
        }
    }
    assert_eq!(rig.hub.conns(), 0, "a refused push reached the code host");
    front.shutdown().await;
}

/// One request as a guest's agent sends it to the front, in frames; the answer's bytes, which must
/// end as an answer does. The front may hang up on a request it needs no more of.
async fn through_the_front(sock: &Path, request: &[u8]) -> Vec<u8> {
    use hostside_frame::ty;
    let mut s = UnixStream::connect(sock).await.unwrap();
    let frame = |kind: u8, payload: &[u8]| [&hostside_frame::head(payload.len() + 1)[..], &[kind], payload].concat();
    let mut sent = true;
    for chunk in request.chunks(16 << 10) {
        sent = sent && s.write_all(&frame(ty::TUNNEL_DATA, chunk)).await.is_ok();
        tokio::task::yield_now().await;
    }
    let _ = s.write_all(&frame(ty::TUNNEL_FIN, &[])).await;
    let mut out = Vec::new();
    loop {
        let mut head = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(20), s.read_exact(&mut head)).await.expect("the front did not answer").expect("the answer was cut");
        let mut payload = vec![0; hostside_frame::length(head[..4].try_into().unwrap()).unwrap() - 1];
        s.read_exact(&mut payload).await.unwrap();
        match head[4] {
            ty::TUNNEL_DATA => out.extend_from_slice(&payload),
            ty::TUNNEL_FIN => return out,
            other => panic!("frame {other}, after {}", String::from_utf8_lossy(&out)),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grants_tightening_of_the_push_policy_holds() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    // The menu allows `bot/`; this guest's grant, `bot/agent-a/` alone. And where the menu
    // allows a delete and protects one ref, this grant allows none and protects a second.
    rig.grant(json!({
        "git.push": {"scope": {"repos": ["example-org/one"], "branch_prefix": "bot/agent-a/"}},
        "git.push.loose": {"scope": {"repos": ["example-org/one"], "allow_delete": false, "allow_tags": false, "protected_refs": ["refs/heads/bot/release"]}},
    }))
    .await
    .unwrap();
    let (strict, loose) = ("/call/git.push/example-org/one", "/call/git.push.loose/example-org/one");
    let new = repo.commit("two").await;
    let pack = repo.pack(&new, &repo.head).await;
    let one = |old: &str, new: &str, name: &str| push_body(&[(old, new, name)], "report-status", &pack);

    for (base, body, why) in [
        (strict, one(ZERO, &new, "refs/heads/bot/other"), "the ref is outside the allowed prefix"),
        (strict, one(ZERO, &new, "refs/heads/bot/agent-b/x"), "the ref is outside the allowed prefix"),
        (strict, one(ZERO, &new, "refs/heads/bot/agent-a"), "the ref is outside the allowed prefix"),
        (loose, one(ZERO, &new, "refs/heads/bot/release"), "the ref is protected"),
        (loose, one(ZERO, &new, "refs/heads/bot/kept"), "the ref is protected"),
        (loose, one(ZERO, &new, "refs/tags/v1"), "tags may not be pushed"),
        (loose, push_body(&[(&repo.head, ZERO, "refs/heads/bot/anything")], "report-status delete-refs", b""), "deleting a ref is not allowed"),
    ] {
        let r = rig.push(base, &body).await;
        assert_eq!(r.refusal(), (403, "scope"), "{why}");
        fits(&r.json()["message"], why, Some(if base == strict { "bot/agent-a/" } else { "bot/" }));
    }
    assert_eq!((rig.hub.conns(), rig.hub.seen().len()), (0, 0));

    let r = rig.push(strict, &one(ZERO, &new, "refs/heads/bot/agent-a/x")).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(repo.at("refs/heads/bot/agent-a/x").await, Some(new.clone()));
    // What the grant left alone is still the menu's: a branch that exists may be moved.
    let newer = repo.commit("three").await;
    let r = rig.push(loose, &push_body(&[(&new, &newer, "refs/heads/bot/agent-a/x")], "report-status", &repo.pack(&newer, &new).await)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(repo.at("refs/heads/bot/agent-a/x").await, Some(newer));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_push_that_calls_an_existing_branch_new_is_refused_by_the_code_host_itself() {
    if !git_ready() {
        return;
    }
    // What the gateway cannot see (`K-19`): `old` is the caller's word. Where the menu
    // allows no move of an existing ref, a caller may say the ref is new. The gateway
    // takes that; the Git host, which holds the ref, does not.
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    repo.seed("refs/heads/bot/taken", &repo.head).await;
    rig.grant(json!({"git.push": repos(&["example-org/one"])})).await.unwrap();
    let new = repo.commit("two").await;
    let body = push_body(&[(ZERO, &new, "refs/heads/bot/taken")], "report-status", &repo.pack(&new, &repo.head).await);
    let r = rig.push("/call/git.push/example-org/one", &body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.text().contains("ng refs/heads/bot/taken"), "{}", r.text());
    assert_eq!(repo.at("refs/heads/bot/taken").await, Some(repo.head.clone()));
}

/// `git-remote-cap`, if it has been built beside this test (`cargo build -p hostside-agent`).
fn helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let found = exe.parent()?.parent()?.join("git-remote-cap");
    found.exists().then_some(found)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_real_git_pushes_through_the_helper_and_the_gateway() {
    if !git_ready() {
        return;
    }
    let Some(helper) = helper() else {
        println!("note: git-remote-cap is not built; the real `git push` through it was skipped");
        return;
    };
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    rig.grant(json!({"git.push": repos(&["example-org/one"])})).await.unwrap();
    let new = repo.commit("two").await;
    let path = format!("{}:{}", helper.parent().unwrap().display(), std::env::var("PATH").unwrap_or_default());
    let front = rig.front();
    let env = [("PATH", path.as_str()), ("HOSTSIDE_CAP_SOCK", front.to_str().unwrap())];

    let out = git_in(&repo.work, &["push", "cap::github/example-org/one", "HEAD:refs/heads/bot/from-git"], None, &env).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(repo.at("refs/heads/bot/from-git").await, Some(new.clone()));
    let calls = rig.hub.calls();
    assert_eq!(calls.iter().map(|c| c.target()).collect::<Vec<_>>(), ["/example-org/one.git/info/refs?service=git-receive-pack", "/example-org/one.git/git-receive-pack"]);

    // And is told no, by the gateway, for a branch that is not the bot's: the code host hears only the listing.
    let before = repo.refs().await;
    let out = git_in(&repo.work, &["push", "cap::github/example-org/one.git", "HEAD:refs/heads/main"], None, &env).await;
    assert!(!out.status.success(), "a push to main went through");
    assert_eq!(repo.refs().await, before);
    assert!(rig.hub.calls()[2..].iter().all(|c| c.method == "GET"), "a refused push was sent on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_cuts_a_fetch_that_is_streaming() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo_of("example-org", "big", 3 << 20).await;
    let fetch = json!({"git.fetch": repos(&["example-org/big"])});
    rig.grant(fetch.clone()).await.unwrap();
    // The pack leaves the code host a piece at a time: four seconds of it, if nothing cuts it.
    rig.hub.knob(|k| k.trickle = Some((8 << 10, Duration::from_millis(10))));
    let ask = request("POST", "/call/git.fetch/example-org/big/git-upload-pack", &[("Content-Type", FETCH_TYPE)], &want(&repo.head));

    for how in ["clear", "set"] {
        let mut stream = UnixStream::connect(rig.front()).await.unwrap();
        stream.write_all(&ask).await.unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; 64 << 10];
        while !got.windows(4).any(|w| w == b"PACK") {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "the fetch ended before its pack began");
            got.extend_from_slice(&buf[..n]);
        }
        let cut = Instant::now();
        if how == "clear" {
            // The slot's end.
            rig.reg.clear(3).await;
        } else {
            // A grant change that drops the fetch and keeps another capability.
            rig.grant(json!({"git.push": repos(&["example-org/big"])})).await.unwrap();
        }
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest)).await.expect("the fetch went on after the revoke");
        assert!(cut.elapsed() < Duration::from_secs(1), "{how}: the cut took {:?}", cut.elapsed());
        got.extend_from_slice(&rest);
        let r = parse(&got);
        assert_eq!(r.status, 200);
        assert!(!r.whole, "{how}: a cut pack must not read as a whole one");
        assert!(r.body.len() < 3 << 20, "{how}: {} bytes came", r.body.len());
        rig.grant(fetch.clone()).await.unwrap();
    }
    until("the cut calls free their places", || rig.gateway().quotas.inflight() == 0).await;
    let rows = rig.audit(2).await;
    assert_eq!(rows.iter().filter(|r| r.end == "revoked" && r.target == "example-org/big").count(), 2, "{rows:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_ends_a_call_that_is_still_waiting_on_the_code_host() {
    let rig = Rig::new().await;
    let grants = json!({"hub.pr": repos(&["example-org/*"]), "plain.items": {}});
    rig.grant(grants.clone()).await.unwrap();
    let revoked = |mut waiting: UnixStream, cut: Instant| async move {
        let mut raw = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), waiting.read_to_end(&mut raw)).await.expect("the call went on waiting after the revoke");
        assert!(cut.elapsed() < Duration::from_secs(1), "the cut took {:?}", cut.elapsed());
        assert_eq!(parse(&raw).refusal(), (403, "revoked"));
    };

    // Waiting for its token: the slot ends, and the call ends with it. Nothing goes on in its name.
    rig.hub.knob(|k| k.stall_mint = Some(Duration::from_secs(4)));
    let mut waiting = UnixStream::connect(rig.front()).await.unwrap();
    waiting.write_all(&request("POST", "/call/hub.pr/repos/example-org/one/pulls", &[], b"{}")).await.unwrap();
    until("the mint is asked", || rig.hub.mints().len() == 1).await;
    let cut = Instant::now();
    rig.reg.clear(3).await;
    revoked(waiting, cut).await;
    assert!(rig.hub.calls().is_empty());

    // Waiting for the answer's head: the grant is dropped, another kept.
    rig.grant(grants.clone()).await.unwrap();
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(4)));
    let mut waiting = UnixStream::connect(rig.front()).await.unwrap();
    waiting.write_all(&request("GET", "/call/plain.items/items/book/7", &[], b"")).await.unwrap();
    until("the call is with the code host", || rig.hub.calls().len() == 1).await;
    let cut = Instant::now();
    rig.grant(json!({"hub.pr": repos(&["example-org/*"])})).await.unwrap();
    revoked(waiting, cut).await;

    until("the ended calls free their places", || rig.gateway().quotas.inflight() == 0).await;
    let rows = rig.audit(2).await;
    assert_eq!(rows.iter().filter(|r| r.outcome == "refused:revoked" && r.status == 403).count(), 2, "{rows:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_over_the_limit_is_a_broken_response_and_never_a_short_one() {
    let rig = Rig::new().await;
    // An answer that says its length is refused before a byte of it.
    rig.grant(json!({"hub.pr": {"scope": {"repos": ["example-org/one"]}, "limits": {"response_max_bytes": 1024}}})).await.unwrap();
    rig.hub.knob(|k| k.pad = 8192);
    let r = rig.get("/call/hub.pr/repos/example-org/one/pulls").await;
    assert_eq!(r.refusal(), (502, "too_large"));
    assert!(!r.text().contains("pppp"));

    // A pack does not say: it is cut at the limit, and the cut shows.
    if !git_ready() {
        return;
    }
    let repo = rig.repo_of("example-org", "big", 1 << 20).await;
    rig.grant(json!({"git.fetch": {"scope": {"repos": ["example-org/big"]}, "limits": {"response_max_bytes": 65536}}})).await.unwrap();
    let r = rig.send("POST", "/call/git.fetch/example-org/big/git-upload-pack", &[("Content-Type", FETCH_TYPE)], &want(&repo.head)).await;
    assert_eq!(r.status, 200);
    assert!(!r.whole && r.body.len() <= 65536, "{} bytes, whole: {}", r.body.len(), r.whole);
    let rows = rig.audit(2).await;
    assert!(rows.iter().any(|r| r.end == "too_large" && r.target == "example-org/big"), "{rows:?}");
}

// ------------------------------------------------------------------ accounting

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_push_does_not_spend_the_day() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    rig.grant(json!({"git.push": {"scope": {"repos": ["example-org/one"]}, "limits": {"per_day": 2, "body_max_bytes": 65536}}})).await.unwrap();
    let base = "/call/git.push/example-org/one";
    let new = repo.commit("two").await;
    let pack = repo.pack(&new, &repo.head).await;
    let to = |name: &str| push_body(&[(ZERO, &new, name)], "report-status", &pack);
    let used = || async { rig.get("/_grants").await.json()["capabilities"]["git.push"]["used_today"].as_u64() };

    // Refused by the policy, by its form, and by its size: ten of them, where the day holds two.
    for _ in 0..2 {
        for name in ["refs/heads/main", "refs/heads/feature/x", "refs/tags/v1"] {
            assert_eq!(rig.push(base, &to(name)).await.refusal(), (403, "scope"));
        }
        assert_eq!(rig.push(base, b"0000").await.refusal(), (400, "bad_request"));
        let mut big = to("refs/heads/bot/big");
        big.resize(70_000, 0);
        let r = rig.send("POST", &format!("{base}/git-receive-pack"), &[("Content-Type", PUSH_TYPE), ("Transfer-Encoding", "chunked")], &chunked(&big, 8)).await;
        assert_eq!(r.refusal(), (413, "too_large"));
    }
    assert_eq!(used().await, Some(0));
    assert!(rig.hub.seen().is_empty());

    // The two it holds are still there to be spent, and the third is the day's end.
    assert_eq!(rig.push(base, &to("refs/heads/bot/a")).await.status, 200);
    assert_eq!(rig.push(base, &to("refs/heads/bot/b")).await.status, 200);
    assert_eq!(rig.push(base, &to("refs/heads/bot/c")).await.refusal(), (429, "quota"));
    assert_eq!(used().await, Some(2));
    assert_eq!((repo.at("refs/heads/bot/a").await, repo.at("refs/heads/bot/b").await, repo.at("refs/heads/bot/c").await), (Some(new.clone()), Some(new.clone()), None));
    assert_eq!(rig.hub.calls().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_sees_the_kinds_that_carry_a_credential_in_what_it_holds() {
    let rig = Rig::new().await;
    rig.grant(json!({
        "hub.pr": {"scope": {"repos": ["example-org/one"]}, "limits": {"per_day": 7}},
        "git.fetch": repos(&["example-org/*"]),
        "git.push": {"scope": {"repos": ["example-org/one"], "branch_prefix": "bot/agent-a/", "protected_refs": ["refs/heads/release"]}},
        "plain.items": {"scope": {"kind": ["book"]}},
    }))
    .await
    .unwrap();
    let r = rig.get("/_grants").await;
    let page = r.json();
    let caps = &page["capabilities"];
    assert_eq!(caps.as_object().unwrap().len(), 4);

    let pr = &caps["hub.pr"];
    assert_eq!((pr["kind"].as_str(), pr["call"].as_str(), pr["description"].as_str()), (Some("http_route"), Some("/call/hub.pr"), Some("Opens a pull request.")));
    assert_eq!(pr["methods"], json!(["GET", "POST"]));
    assert_eq!(pr["path"], "/repos/{owner}/{repo}/pulls");
    assert_eq!(pr["headers"], json!(["content-type", "accept"]));
    assert_eq!(pr["query"], json!(["state", "per_page"]));
    // The grant sets the day; the minute, the concurrency and the sizes are the ceiling's.
    assert_eq!(pr["limits"], json!({"per_day": 7, "per_minute": 1000, "concurrent": 8, "body_max_bytes": 65536, "response_max_bytes": 1048576, "max_secs": 600}));
    assert_eq!(pr["scope"], json!({"repos": ["example-org/one"]}));
    assert_eq!(pr["used_today"], 0);

    let items = &caps["plain.items"];
    assert_eq!((items["kind"].as_str(), items["path"].as_str()), (Some("http_route"), Some("/items/{kind}/{id}")));
    assert_eq!((&items["scope"], &items["query"]), (&json!({"kind": ["book"]}), &json!(["q"])));

    let fetch = &caps["git.fetch"];
    assert_eq!((fetch["kind"].as_str(), fetch["remote"].as_str()), (Some("git_fetch"), Some("cap::github/<owner>/<repo>")));
    assert_eq!(fetch["scope"], json!({"repos": ["example-org/*"]}));
    assert_eq!(fetch["limits"]["response_max_bytes"], 67108864);
    assert!(fetch.get("push").is_none());

    // A push's policy as it holds for this caller: the menu's, with the grant's tightening.
    let push = &caps["git.push"];
    assert_eq!((push["kind"].as_str(), push["remote"].as_str()), (Some("git_push"), Some("cap::github/<owner>/<repo>")));
    assert_eq!(push["limits"]["body_max_bytes"], 1048576);
    assert_eq!(
        push["push"],
        json!({
            "branch_prefix": "bot/agent-a/",
            "allow_tags": false,
            "tag_prefix": null,
            "allow_delete": false,
            "allow_update_existing": false,
            "protected_refs": ["refs/heads/main", "refs/heads/master", "refs/heads/release"],
        })
    );
    // Nothing of where the calls go or what goes with them.
    let text = r.text();
    for hidden in [rig.hub.authority().as_str(), "app.pem", "bearer", "installation", "4242", "contents", "pull_requests", "upstream"] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    assert!(rig.hub.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audit_names_a_repository_and_never_a_query_or_a_credential() {
    if !git_ready() {
        return;
    }
    let rig = Rig::new().await;
    let repo = rig.repo("example-org", "one").await;
    rig.grant(json!({"git.fetch": repos(&["example-org/one"]), "git.push": repos(&["example-org/one"]), "hub.pr": repos(&["example-org/one"])})).await.unwrap();
    let new = repo.commit("two").await;
    let pack = repo.pack(&new, &repo.head).await;
    let landed = push_body(&[(ZERO, &new, "refs/heads/bot/x")], "report-status", &pack);
    let refused = push_body(&[(ZERO, &new, "refs/heads/main")], "report-status", &pack);

    assert_eq!(rig.get("/call/git.fetch/Example-Org/One.git/info/refs?service=git-upload-pack").await.status, 200);
    assert_eq!(rig.push("/call/git.push/example-org/one.git", &landed).await.status, 200);
    assert_eq!(rig.push("/call/git.push/example-org/one", &refused).await.refusal(), (403, "scope"));
    assert_eq!(rig.get("/call/git.fetch/example-org/two/info/refs?service=git-upload-pack").await.refusal(), (403, "scope"));
    assert_eq!(rig.get("/call/hub.pr/repos/example-org/one/pulls?state=a-secret-word").await.status, 200);

    let rows = rig.audit(5).await;
    let row = |outcome: &str, method: &str, cap: &str| rows.iter().find(|r| r.outcome == outcome && r.method == method && r.capability == cap).unwrap_or_else(|| panic!("no {outcome} {method} {cap} in {rows:?}"));
    // A call that was sent on: the repository, lowercased, without `.git`, whatever the path said.
    let fetched = row("granted", "GET", "git.fetch");
    assert_eq!((fetched.target.as_str(), fetched.status, fetched.end), ("example-org/one", 200, "ok"));
    assert!(fetched.resp_bytes > 0);
    let pushed = row("granted", "POST", "git.push");
    assert_eq!((pushed.target.as_str(), pushed.status, pushed.req_bytes), ("example-org/one", 200, landed.len() as u64));
    // A push the policy refused: the repository, and how much was read to judge it.
    let no = row("refused:scope", "POST", "git.push");
    assert_eq!((no.target.as_str(), no.status, no.req_bytes, no.resp_bytes), ("example-org/one", 403, refused.len() as u64, 0));
    // A call outside the grant: the path it asked for, and no query.
    let outside = row("refused:scope", "GET", "git.fetch");
    assert_eq!(outside.target, "/example-org/two/info/refs");
    assert_eq!(row("granted", "GET", "hub.pr").target, "/repos/example-org/one/pulls");

    let all = format!("{rows:?}");
    for hidden in ["service=", "a-secret-word", "?", "Basic", "Bearer", "x-access-token", "refs/heads"] {
        assert!(!all.contains(hidden), "{hidden}: {all}");
    }
    for s in secrets_of(&rig) {
        assert!(!all.contains(&s));
    }
}

/// A push refusal's message BEGINS with the closed phrase of the rule that made it, holds
/// what to do instead, and is plain ASCII under 300 bytes. A rule that is not one of the
/// push rules (a malformed push) is the whole message. `own_prefix`: the prefix of the
/// CALLER'S grant, which a prefix or protected-ref sentence must name, and never the menu's
/// wider `bot/`.
#[track_caller]
fn fits(message: &serde_json::Value, rule: &str, own_prefix: Option<&str>) {
    let message = message.as_str().expect("a message");
    let advice = match rule {
        "the ref is outside the allowed prefix" => Some("go to branches under "),
        "the ref is protected" => Some("open a pull request instead"),
        "tags may not be pushed" => Some("no other way of pushing"),
        "only branches and tags may be pushed" => Some("can be pushed from this sandbox"),
        "deleting a ref is not allowed" => Some("no ref can be deleted"),
        "moving an existing ref is not allowed" => Some("move one that exists"),
        "the push is not one this gateway takes" | "the push is not one this gateway takes: ref name" => None,
        other => panic!("fits: no rule named {other:?}; add it here with the advice its sentence must carry"),
    };
    if rule == "the push is not one this gateway takes: ref name" {
        assert!(message.starts_with("the push is not one this gateway takes: a ref name in it ") && message.contains("printable ASCII") && message.contains("starting with refs/") && message.contains("separately"), "{message:?}");
        assert!(message.len() < 400 && message.bytes().all(|b| (0x20..0x7f).contains(&b)), "{message:?}");
        return;
    }
    match advice {
        Some(advice) => {
            assert!(message.starts_with(&format!("{rule}: ")), "{message:?} does not begin with {rule:?}");
            assert!(message.contains(advice), "{message:?} lacks {advice:?}");
        }
        None => assert_eq!(message, rule),
    }
    if let (Some(own), true) = (own_prefix, advice.is_some() && rule != "tags may not be pushed" && rule != "deleting a ref is not allowed" && rule != "moving an existing ref is not allowed" && rule != "only branches and tags may be pushed") {
        assert!(message.contains(own), "{message:?} does not name the grant's own prefix {own:?}");
        if own != "bot/" {
            assert!(!message.contains("under bot/ ") && !message.contains("refs/heads/bot/my-change"), "{message:?} names the menu's prefix");
        }
    }
    assert!(message.len() < 300 && message.bytes().all(|b| (0x20..0x7f).contains(&b)), "{message:?}");
}
