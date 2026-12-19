//! H-56 for the runner's own log: a client's own capabilities (`own`, proposal 0013) reach the
//! registration line and nothing of the runner's log, across a create, a grants change, a stop
//! and a start that all succeed. In a test binary of its own, so its subscriber is the
//! process's and sees every thread's lines.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hostside_runner::api;
use hostside_runner::config::{Config, Limits};
use hostside_runner::launcher::FakeLauncher;
use hostside_runner::runtime::Runtime;

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn call(sock: &Path, method: &str, path: &str, body: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: runner\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

/// What the stand-in gateway was told: the `own` of every `set` as the line came, and what it
/// holds for a slot until the slot's `clear`.
#[derive(Debug, Default)]
struct StandIn {
    slots: std::collections::BTreeMap<u16, serde_json::Value>,
    owns: Vec<serde_json::Value>,
}

/// A stand-in for the gateway's registration socket: every `claim` and `clear` is answered
/// `ok`, and every `set` is kept as it came and answered `ok`.
fn spawn_standin_cap_server(reg_sock: &Path, state: Arc<Mutex<StandIn>>) -> tokio::task::JoinHandle<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let _ = std::fs::remove_file(reg_sock);
    let listener = tokio::net::UnixListener::bind(reg_sock).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
                    let reply = match v["op"].as_str() {
                        Some("set") => {
                            let mut s = st.lock().unwrap();
                            s.slots.insert(v["slot"].as_u64().unwrap() as u16, v.clone());
                            s.owns.push(v["own"].clone());
                            serde_json::json!({ "ok": true })
                        }
                        Some("claim") => serde_json::json!({ "ok": true }),
                        Some("clear") => {
                            st.lock().unwrap().slots.remove(&(v["slot"].as_u64().unwrap() as u16));
                            serde_json::json!({ "ok": true, "caps": {} })
                        }
                        _ => serde_json::json!({ "error": "bad op" }),
                    };
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    if w.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    })
}

fn setup(name: &str, reg_sock: PathBuf, front_sock: PathBuf) -> (tempfile::TempDir, Arc<Runtime>, Arc<FakeLauncher>, tokio::task::JoinHandle<()>, PathBuf) {
    let dir = tempfile::Builder::new().prefix(&format!("hostside-runner-{name}-")).tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("api.sock");
    let mut cfg = Config::for_tests(state, sock.clone(), Limits::default());
    cfg.slots = 2;
    cfg.cap_front = Some(PathBuf::from("/nonexistent/hostside-gateway-front"));
    cfg.cap_uid_base = Some(920000);
    cfg.cap_front_sock = Some(front_sock);
    cfg.cap_register_sock = Some(reg_sock);
    cfg.cap_service_uid = Some(hostside_runner::config::Uid::Number(hostside_runner::linux::euid()));
    let cfg = Arc::new(cfg);
    let fake = Arc::new(FakeLauncher::new());
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>, None);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (dir, rt, fake, server, sock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runner_logs_nothing_of_a_client_s_own_capabilities() {
    let logs = Logs::default();
    let w = logs.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || w.clone())
        .init();

    let cap_dir = tempfile::tempdir().unwrap();
    let reg_sock = cap_dir.path().join("register.sock");
    let front_sock = cap_dir.path().join("front.sock");
    let st = Arc::new(Mutex::new(StandIn::default()));
    let standin = spawn_standin_cap_server(&reg_sock, Arc::clone(&st));
    let (_dir, rt, fake, server, sock) = setup("own-part-log", reg_sock.clone(), front_sock);

    let dl = hostside_runner::meta::now_ms() + 60_000;
    let principal = r#""principal":{"client":"a","sandbox":"s","session":"1"}"#;
    // A part with a key and an upstream host of its own, as a client sends one.
    let part = serde_json::json!({
        "upstreams": {
            "search": { "kind": "http", "base": "https://log.ownpart.example.com/v1", "auth": { "kind": "bearer", "token": "OWNPART-TOKEN-log" } }
        },
        "capabilities": {
            "own.search.query": { "kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/items/{id}" }
        },
        "keys": { "search": "OWNPART-KEY-log" }
    });
    let own = format!(r#","own":{part}"#);
    let create = format!(r#"{{"id":"v-1","vcpus":1,"mem_mib":256,"disk":{{"new_mib":32}},"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}}}}{own}}}"#);
    let start = format!(r#"{{"vcpus":1,"mem_mib":256,"deadline_ms":{dl},"cap_enabled":true,"own_grants":[],{principal},"grants":{{"git.push":{{}}}}{own}}}"#);

    // The renewal's body: the part as it was, with a fresh key (proposal 0016, `R-112`).
    let mut renewal_part = part.clone();
    renewal_part["keys"]["search"] = serde_json::json!("OWN-RENEW-KEY-a1");
    let renewal = serde_json::json!({ "own": renewal_part }).to_string();
    // Create with the part, change the grants, stop, start with the part again, stop: all succeed.
    let sock2 = sock.clone();
    let answers = tokio::task::spawn_blocking(move || {
        let created = call(&sock2, "POST", "/v1/vms", &create);
        let changed = call(&sock2, "PUT", "/v1/vms/v-1/grants", r#"{"own_grants":[],"grants":{"git.push":{"scope":{"repo":"a/b"}}}}"#);
        let renewed = call(&sock2, "PUT", "/v1/vms/v-1/own/keys", &renewal);
        let stopped = call(&sock2, "POST", "/v1/vms/v-1/stop", "{}");
        let started = call(&sock2, "POST", "/v1/vms/v-1/start", &start);
        let stopped_again = call(&sock2, "POST", "/v1/vms/v-1/stop", "{}");
        (created, changed, stopped, started, stopped_again, renewed)
    })
    .await
    .unwrap();
    assert!(answers.0.starts_with("HTTP/1.1 201"), "{}", answers.0);
    for a in [&answers.1, &answers.2, &answers.3, &answers.4, &answers.5] {
        assert!(a.starts_with("HTTP/1.1 200"), "{a}");
    }
    assert_eq!(rt.slots_free(), 2, "the guest is stopped, its slot given back");
    assert_eq!(fake.state.boots.lock().unwrap().len(), 2, "a boot for the create and one for the start, both with the front");
    assert!(fake.state.boots.lock().unwrap().iter().all(|b| b.cap_enabled));

    // The part did go where it is meant to: on the registration line of the create and of the
    // start and the grants change, as it came; the renewal sends the merged keys.
    let mut renewed = part.clone();
    renewed["keys"]["search"] = serde_json::json!("OWN-RENEW-KEY-a1");
    assert_eq!(st.lock().unwrap().owns, vec![part.clone(), part.clone(), renewed, part]);

    server.abort();
    standin.abort();
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("v-1") && text.contains("ended"), "the guest's lines were captured: {text}");
    for mark in ["OWNPART-KEY-log", "OWN-RENEW-KEY-a1", "OWNPART-TOKEN-log", "ownpart.example.com", "log.ownpart", "\"keys\"", "\"upstreams\"", "own.search.query"] {
        assert!(!text.contains(mark), "the log holds {mark:?} (H-56):\n{text}");
    }
}
