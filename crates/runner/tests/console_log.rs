//! G-9 for a failed boot's console (HS-268): the runner's log says that it was kept and where,
//! and never a byte of it. In a test binary of its own, as `names_log.rs` is.

use std::io::{Read, Write};
use std::path::Path;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_runner_logs_where_a_failed_boots_console_is_and_nothing_of_it() {
    let logs = Logs::default();
    let w = logs.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || w.clone())
        .init();
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let sock = dir.path().join("api.sock");
    let cfg = Arc::new(Config::for_tests(state.clone(), sock.clone(), Limits::default()));
    let fake = Arc::new(FakeLauncher::new());
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let fail = |id: &'static str, console: Option<&[u8]>| {
        fake.set(|b| {
            b.fail_boot = true;
            b.boot_console = console.map(<[u8]>::to_vec);
        });
        let deadline = hostside_runner::meta::now_ms() + 60_000;
        let create = format!(r#"{{"id":"{id}","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":[],"any_name":false,"deadline_ms":{deadline}}}"#);
        let sock = sock.clone();
        tokio::task::spawn_blocking(move || call(&sock, "POST", "/v1/vms", &create))
    };
    let with = fail("v-1", Some(b"guest-secret-text\n")).await.unwrap();
    let without = fail("v-2", None).await.unwrap();
    server.abort();
    for answer in [&with, &without] {
        assert!(answer.starts_with("HTTP/1.1 502") && !answer.contains("console") && !answer.contains("guest-secret"), "{answer}");
    }
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let line = |id: &str| text.lines().find(|l| l.contains("the boot failed") && l.contains(id)).unwrap_or_else(|| panic!("{id}:\n{text}")).to_string();
    assert!(line("v-1").contains(&format!("console={}", state.join("kept/v-1/console.log").display())), "{}", line("v-1"));
    assert!(line("v-2").contains("no console is kept"), "{}", line("v-2"));
    assert!(!text.contains("guest-secret"), "never a byte of it (G-9):\n{text}");
}
