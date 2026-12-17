//! G-9 for the runner's own log where connection records are kept (HS-111): a session's
//! records reach their file and the connections route, and no hostname of them, no outcome,
//! no byte count of a record reaches the log. In a test binary of its own, so its subscriber
//! is the process's and sees every thread's lines.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hostside_runner::api;
use hostside_runner::config::{Config, Limits};
use hostside_runner::launcher::FakeLauncher;
use hostside_runner::records::Collected;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runner_logs_nothing_of_a_sessions_connection_records() {
    let logs = Logs::default();
    let w = logs.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || w.clone())
        .init();
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("api.sock");
    let cfg = Arc::new(Config::for_tests(state, sock.clone(), Limits::default()));
    let fake = Arc::new(FakeLauncher::new());
    let mut records = Collected::on();
    records.merge(&serde_json::json!({"connections": [
        {"seq": 1, "at_ms": 1765000000001u64, "host": "secret-records.example.com", "port": 443, "outcome": "both_fin", "egress_bytes": 123456789, "ingress_bytes": 42, "duration_ms": 30},
        {"seq": 2, "at_ms": 1765000000002u64, "host": null, "port": null, "outcome": "made_up_word", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 2},
    ], "more": false, "total": {"count": 3, "at_ms": 1765000000000u64, "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3}}));
    records.finish();
    assert!(records.lost(), "the second row is not the proxy's: lost, and still the first is kept");
    fake.set(|b| b.connections = records);
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>, None);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let deadline = hostside_runner::meta::now_ms() + 60_000;
    let create = format!(r#"{{"id":"v-1","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":["policy-host.example.com"],"any_name":false,"deadline_ms":{deadline},"audit_connections":true}}"#);
    let sock2 = sock.clone();
    let answers = tokio::task::spawn_blocking(move || {
        let created = call(&sock2, "POST", "/v1/vms", &create);
        let stopped = call(&sock2, "POST", "/v1/vms/v-1/stop", "{}");
        let connections = call(&sock2, "GET", "/v1/vms/v-1/connections", "");
        (created, stopped, connections)
    })
    .await
    .unwrap();
    assert!(answers.0.starts_with("HTTP/1.1 201"), "{}", answers.0);
    assert!(answers.2.starts_with("HTTP/1.1 200"), "{}", answers.2);
    assert!(answers.2.contains("secret-records.example.com"), "the route carries the records: {}", answers.2);
    assert!(answers.2.contains("\"lost\":true"), "and says they are lost: {}", answers.2);
    assert!(!answers.1.contains("secret-records") && !answers.0.contains("secret-records"), "no other answer does");
    server.abort();
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("ended"), "the end was logged: {text}");
    assert!(!text.contains("secret-records") && !text.contains("made_up_word") && !text.contains("123456789"), "never a host, an outcome or a count of a record (G-9):\n{text}");
}
