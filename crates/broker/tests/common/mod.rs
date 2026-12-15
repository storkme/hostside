//! The harness: a fake runner with a fake agent behind `open`
//! (fake_runner.rs) on a Unix socket, and the real broker against it, with
//! the assistant and the bot's two clients each on a unix socket of its own.
#![allow(dead_code)]

pub mod fake_runner;
#[allow(unused_imports)]
pub use fake_runner::{Fake, FakeRef, FrameRec, Hold, Program, Recorded, Vm};

use axum::body::Bytes;
use axum::http::HeaderMap;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use hostsided::config::Config;
use hostsided::App;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// A broker token of the TCP days (`sbk_…`), still a secret shape. Built from
/// pieces at runtime, so no secret shape sits in the repo.
pub fn old_broker_token() -> String {
    format!("{}{}{}", "sb", "k_", "M".repeat(43))
}

/// A secret shape (a fake GitHub token), built from pieces at runtime.
pub fn a_secret() -> String {
    format!("{}{}{}", "gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
}

/// The broker's test config. Tests tweak it with string replacement.
pub fn base_config(socket: &str, dir: &str, uid: u32) -> String {
    let bot = |name: &str| {
        format!(
            r#"
[clients.{name}]
budget = "bot"
listen = {{ kind = "unix", path = "{dir}/{name}/api.sock", uid = {uid} }}
runner = "host1"
widen = "own-profiles"
persistent_allowed = true
max_persistent = 3
mem_mib_max = 2048
disk_mib_max = 8192
timeout_max_ms = 600000
extend_max_ms = 60000
profiles = ["github", "deps-npm", "deps-rust", "deps-py"]
"#
        )
    };
    format!(
        r#"
db_path = "{dir}/broker.db"
metrics_listen = "127.0.0.1:0"

[runners.host1]
socket = "{socket}"

[limits]
stream_byte_cap = 4096
upload_max_bytes = 65536
# Explicit, though the code default is now 0 (no expiry): the tests and the
# contract goldens are written against the 7-day clamp.
snapshot_expiration_max_ms = 604800000

[sweep]
interval_secs = 0
idle_secs = 600
network_open_secs = 900
network_warn_secs = 300
persistent_unused_secs = 604800
persistent_warn_secs = 86400
reminder_secs = 82800
delete_delay_ms = 0

[budgets.assistant]
max_running = 3

[profiles.github]
allow = ["github.com"]
[profiles.deps-npm]
allow = ["registry.npmjs.org"]
[profiles.deps-rust]
allow = ["index.crates.io", "static.crates.io"]
[profiles.deps-py]
allow = ["pypi.org", "files.pythonhosted.org"]
[profiles.deps-e2e]
allow = ["archive.ubuntu.com", "security.ubuntu.com", "registry.npmjs.org"]
[profiles.docs]
allow = ["registry.npmjs.org", "docs.rs"]
[profiles.open]
mode = "allow-all"

[budgets.bot]
max_running = 2
max_vcpus = 2
cpu_ms_month = 9000000
cpu_ms_day = 1800000

[clients.assistant]
budget = "assistant"
listen = {{ kind = "unix", path = "{dir}/assistant/api.sock", uid = {uid} }}
persistent_allowed = true
max_persistent = 2
timeout_max_ms = 2700000
extend_max_ms = 600000
profiles = ["deps-npm", "deps-e2e", "docs", "open"]
{}{}"#,
        bot("chatbot-a"),
        bot("chatbot-b"),
    )
}

pub struct H {
    pub fake: FakeRef,
    pub app: Arc<App>,
    pub dir: PathBuf,
    /// The broker's config, as a file (for the admin commands).
    pub config: PathBuf,
    pub metrics: SocketAddr,
    /// The fake runner's socket.
    pub socket: PathBuf,
}

/// The fake runner alone, on a fresh socket.
pub async fn start_fake() -> (FakeRef, PathBuf) {
    fake_runner::start_fake().await
}

/// `hostsided --check-config PATH`: (exit code, stdout, stderr).
/// Nothing is started.
/// `option_env!`, not `env!`: this file is also built into hostside's tests
/// (crates/cli/tests/broker.rs), where the broker's binary is not a target.
pub fn check_config(path: &std::path::Path) -> (Option<i32>, String, String) {
    let Some(bin) = option_env!("CARGO_BIN_EXE_hostsided") else {
        panic!("only the broker's own tests run its binary");
    };
    let out = std::process::Command::new(bin)
        .arg("--check-config")
        .arg(path)
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

pub async fn start() -> H {
    start_with(|s| s).await
}

/// A config tweak: `uploads_secret_check = true` on one client, whose uploads are then refused
/// for a secret shape. Every other client keeps the default (taken, and named in the audit).
pub fn upload_check_on(client: &'static str) -> impl FnOnce(String) -> String {
    move |s| {
        let head = format!("[clients.{client}]\n");
        assert_eq!(s.matches(&head).count(), 1, "{client}");
        s.replacen(&head, &format!("{head}uploads_secret_check = true\n"), 1)
    }
}

pub async fn start_with(tweak: impl FnOnce(String) -> String) -> H {
    start_inner(tweak, false, "").await
}

/// `start_ctl_with`, with no tweaks.
pub async fn start_ctl() -> H {
    start_ctl_with(|s| s).await
}

/// Like `start`, plus the operator's `[control]` section on
/// `<dir>/control.sock` (uid = this test process's own, as a single-UID
/// machine's deploy would be, so with `share_client_uid = true`; the broker
/// warns). The config file the H
/// carries has the section too, so the `control` client's `--config` round
/// trip can be tested against the same broker.
pub async fn start_ctl_with(tweak: impl FnOnce(String) -> String) -> H {
    start_inner(tweak, true, "").await
}

/// `start_ctl`, with more lines in the `[control]` table (`stop_holds = false`).
pub async fn start_ctl_extra(extra: &str) -> H {
    start_inner(|s| s, true, extra).await
}

async fn start_inner(tweak: impl FnOnce(String) -> String, control: bool, control_extra: &str) -> H {
    static N: AtomicU32 = AtomicU32::new(0);
    // The broker's log, for a test being debugged: SBX_LOG=debug.
    if let Ok(filter) = std::env::var("SBX_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_test_writer()
            .try_init();
    }
    let (f, socket) = start_fake().await;

    let dir = std::env::temp_dir().join(format!(
        "sbx-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let uid = unsafe { libc::getuid() };
    let mut text = tweak(base_config(socket.to_str().unwrap(), dir.to_str().unwrap(), uid));
    if control {
        text = format!(
            "{}\n[control]\nlisten = {{ kind = \"unix\", path = \"{}/control.sock\", uid = {uid} }}\nshare_client_uid = true\n{control_extra}\n",
            text.trim_end_matches('\n'),
            dir.to_str().unwrap(),
        );
    }
    let cfg = Config::parse(&text).unwrap();
    let config = dir.join("config.toml");
    std::fs::write(&config, &text).unwrap();
    let running = hostsided::start(cfg).await.unwrap();
    H {
        fake: f,
        app: running.app,
        dir,
        config,
        metrics: running.metrics_addr.unwrap(),
        socket,
    }
}

/// A second broker on the first one's database and sockets, on its config as tweaked (the
/// file `start` wrote, changed by `tweak`). Its listeners replace the first one's socket
/// files, so `h.call` reaches it; `h.sweep` still runs the first one, so sweep with
/// `sweep_on` on the returned broker.
pub async fn restart(h: &H, tweak: impl FnOnce(String) -> String) -> hostsided::Running {
    let text = tweak(std::fs::read_to_string(&h.config).unwrap());
    hostsided::start(Config::parse(&text).unwrap()).await.unwrap()
}

/// One sweep pass of a broker from `restart`, at the wall clock plus `offset_secs`.
pub async fn sweep_on(r: &hostsided::Running, offset_secs: i64) {
    hostsided::sweep::run(&r.app, hostsided::now() + offset_secs).await;
}

pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
    pub fn lines(&self) -> Vec<Value> {
        String::from_utf8(self.body.to_vec())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

pub struct Req<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub ctype: &'a str,
    pub body: Vec<u8>,
    pub headers: Vec<(&'a str, String)>,
}

impl<'a> Req<'a> {
    pub fn new(method: &'a str, path: &'a str) -> Self {
        Req {
            method,
            path,
            ctype: "application/json",
            body: vec![],
            headers: vec![],
        }
    }
    pub fn json(mut self, v: &Value) -> Self {
        self.body = v.to_string().into_bytes();
        self
    }
    pub fn gzip(mut self, body: Vec<u8>) -> Self {
        self.ctype = "application/gzip";
        self.body = body;
        self
    }
}

pub async fn send<S>(io: S, req: &Req<'_>) -> Result<Resp, hyper::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut s, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(conn);
    let mut b = hyper::Request::builder()
        .method(req.method)
        .uri(req.path)
        .header("host", "broker");
    if !req.body.is_empty() {
        b = b.header("content-type", req.ctype);
    }
    for (k, v) in &req.headers {
        b = b.header(*k, v);
    }
    let resp = s
        .send_request(b.body(Full::new(Bytes::from(req.body.clone()))).unwrap())
        .await?;
    let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(Resp {
        status,
        headers,
        body,
    })
}

impl H {
    pub fn sock(&self, client: &str) -> PathBuf {
        self.dir.join(client).join("api.sock")
    }

    /// The control socket (`start_ctl`'s brokers).
    pub fn csock(&self) -> PathBuf {
        self.dir.join("control.sock")
    }

    /// Send to the control socket.
    pub async fn ctl(&self, method: &str, path: &str, body: Option<Value>) -> Resp {
        let mut r = Req::new(method, path);
        if let Some(b) = &body {
            r = r.json(b);
        }
        let io = tokio::net::UnixStream::connect(self.csock()).await.unwrap();
        send(io, &r).await.unwrap()
    }

    pub async fn try_send(&self, client: &str, req: &Req<'_>) -> Result<Resp, String> {
        let err = |e: &dyn std::fmt::Display| e.to_string();
        let io = tokio::net::UnixStream::connect(self.sock(client))
            .await
            .map_err(|e| err(&e))?;
        send(io, req).await.map_err(|e| err(&e))
    }

    pub async fn send(&self, client: &str, req: &Req<'_>) -> Resp {
        self.try_send(client, req).await.unwrap()
    }

    /// Send a request on a raw connection to the client's socket, and
    /// hang up without reading an answer as soon as `reached(h)` holds (say,
    /// once the fake runner has the call the request makes).
    pub async fn hang_up(
        &self,
        client: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
        reached: impl Fn(&H) -> bool,
    ) {
        use tokio::io::AsyncWriteExt;
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let mut raw = format!(
            "{method} {path} HTTP/1.1\r\nhost: broker\r\ncontent-length: {}\r\n",
            body.len()
        );
        if !body.is_empty() {
            raw += "content-type: application/json\r\n";
        }
        raw += &format!("\r\n{body}");
        let mut s = tokio::net::UnixStream::connect(self.sock(client))
            .await
            .unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        self.until("the request to get that far", reached).await;
    }

    pub async fn call(&self, client: &str, method: &str, path: &str, body: Option<Value>) -> Resp {
        let mut r = Req::new(method, path);
        if let Some(b) = &body {
            r = r.json(b);
        }
        self.send(client, &r).await
    }

    /// Create through the broker; returns the sandbox's name.
    pub async fn create(&self, client: &str, body: Value) -> String {
        let r = self.call(client, "POST", "/v1/sandboxes", Some(body)).await;
        if r.status != 201 {
            eprintln!("create failed: {} {}", r.status, String::from_utf8_lossy(&r.body));
        }
        assert_eq!(
            r.status,
            201,
            "create: {}",
            String::from_utf8_lossy(&r.body)
        );
        r.json()["name"].as_str().unwrap().into()
    }

    pub async fn stop(&self, client: &str, name: &str) -> Resp {
        let r = self
            .call(client, "POST", &format!("/v1/sandboxes/{name}/stop"), None)
            .await;
        assert_eq!(r.status, 200, "stop: {}", String::from_utf8_lossy(&r.body));
        r
    }

    /// The session behind a sandbox (clients never see it).
    pub fn sid(&self, name: &str) -> String {
        self.sql(&format!(
            "SELECT session_id FROM sandboxes WHERE name = '{name}'"
        ))
    }

    /// The guest's id on the runner (clients never see it).
    pub fn vm_id(&self, name: &str) -> String {
        self.sql(&format!(
            "SELECT vm_id FROM sandboxes WHERE name = '{name}'"
        ))
    }

    /// This database's tag, of the runner's ids `v-<tag>-<n>`.
    pub fn tag(&self) -> String {
        self.sql("SELECT value FROM meta WHERE key = 'tag'")
    }

    /// What the fake runner holds for a sandbox: (state, names, any_name).
    pub fn on_runner(&self, name: &str) -> (String, Vec<String>, bool) {
        let f = self.fake.lock().unwrap();
        let vm = &f.vms[&self.vm_id(name)];
        (vm.state.clone(), vm.names.clone(), vm.any_name)
    }

    pub fn status_of(&self, name: &str) -> String {
        self.sql(&format!(
            "SELECT status FROM sandboxes WHERE name = '{name}'"
        ))
    }

    pub fn reqs(&self) -> Vec<Recorded> {
        self.fake.lock().unwrap().requests.clone()
    }

    pub fn reqs_to(&self, method: &str, path_suffix: &str) -> Vec<Recorded> {
        self.reqs()
            .into_iter()
            .filter(|r| r.method == method && r.path.ends_with(path_suffix))
            .collect()
    }

    /// The runner requests whose `"<METHOD> <path>?<query> <body>"` contains `key`.
    pub fn reqs_with(&self, key: &str) -> Vec<Recorded> {
        self.reqs()
            .into_iter()
            .filter(|r| {
                format!("{} {}?{} {}", r.method, r.path, r.query, String::from_utf8_lossy(&r.body))
                    .contains(key)
            })
            .collect()
    }

    /// Every frame the fake agent exchanged.
    pub fn frames(&self) -> Vec<FrameRec> {
        self.fake.lock().unwrap().frames.clone()
    }

    /// The frames of one type the agent received from the broker, oldest first.
    pub fn frames_to(&self, ty: &str) -> Vec<FrameRec> {
        self.frames()
            .into_iter()
            .filter(|f| f.dir == "recv" && f.ty == ty)
            .collect()
    }

    /// The frames of one type the agent sent to the broker.
    pub fn frames_from(&self, ty: &str) -> Vec<FrameRec> {
        self.frames()
            .into_iter()
            .filter(|f| f.dir == "sent" && f.ty == ty)
            .collect()
    }

    pub fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.join("broker.db")).unwrap()
    }

    pub fn sql<T: rusqlite::types::FromSql>(&self, sql: &str) -> T {
        self.db().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// A write straight to the table (a test-set `last_used`, say).
    pub fn sql_exec(&self, sql: &str, p: impl rusqlite::Params) -> usize {
        self.db().execute(sql, p).unwrap()
    }

    /// Wait (briefly) for a background step, such as the delete after a stop.
    pub async fn until(&self, what: &str, f: impl Fn(&H) -> bool) {
        for _ in 0..1000 {
            if f(self) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    pub async fn notices(&self, client: &str) -> Vec<Value> {
        let r = self.call(client, "GET", "/v1/notices", None).await;
        r.json()["notices"].as_array().unwrap().clone()
    }

    pub async fn metrics(&self) -> String {
        let io = tokio::net::TcpStream::connect(self.metrics).await.unwrap();
        let r = send(io, &Req::new("GET", "/metrics")).await.unwrap();
        String::from_utf8(r.body.to_vec()).unwrap()
    }

    pub async fn sweep(&self, offset_secs: i64) {
        hostsided::sweep::run(&self.app, hostsided::now() + offset_secs).await;
    }
}

impl Drop for H {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A tar.gz of the given files.
pub fn targz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut ar = tar::Builder::new(enc);
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(1_794_178_000);
        h.set_cksum();
        ar.append_data(&mut h, name, *data).unwrap();
    }
    ar.into_inner().unwrap().finish().unwrap()
}
