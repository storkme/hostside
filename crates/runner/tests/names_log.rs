//! G-9 for the runner's own log: a guest's names reach its `last_end.usage` and nothing of the
//! runner's log. In a test binary of its own, so its subscriber is the process's and sees every
//! thread's lines.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hostside_runner::api;
use hostside_runner::config::{Config, Limits};
use hostside_runner::launcher::FakeLauncher;
use hostside_runner::meta::NameCounts;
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
async fn the_runner_logs_no_name_a_guest_asked_for() {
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
    *fake.state.names.lock().unwrap() = [("secret-host.example.com".to_string(), NameCounts { granted: 4, refused: [("not_allowed".to_string(), 1)].into_iter().collect(), warned: Default::default() })].into_iter().collect();
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>, None);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let deadline = hostside_runner::meta::now_ms() + 60_000;
    let create = format!(r#"{{"id":"v-1","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":["policy-host.example.com"],"any_name":false,"deadline_ms":{deadline}}}"#);
    let sock2 = sock.clone();
    let answers = tokio::task::spawn_blocking(move || {
        let created = call(&sock2, "POST", "/v1/vms", &create);
        let stopped = call(&sock2, "POST", "/v1/vms/v-1/stop", "{}");
        let listed = call(&sock2, "GET", "/v1/vms", "");
        (created, stopped, listed)
    })
    .await
    .unwrap();
    assert!(answers.0.starts_with("HTTP/1.1 201"), "{}", answers.0);
    assert!(answers.1.contains("secret-host.example.com"), "the stop's answer carries the names: {}", answers.1);
    assert!(answers.2.contains("secret-host.example.com"), "and the list: {}", answers.2);
    server.abort();
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("ended"), "the end was logged: {text}");
    assert!(!text.contains("secret-host") && !text.contains("policy-host"), "never a name (G-9):\n{text}");
}
