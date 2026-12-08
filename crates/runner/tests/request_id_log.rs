//! The broker's request id in the runner's log (docs/runner.md, *What it logs*): a call that
//! carries `Broker-Request-Id` has its lines marked with it and one `answered` line of its own;
//! a call without one has neither; a header that is not the id's shape is read as none, so
//! nothing but hex reaches the log. In a test binary of its own, so its subscriber is the
//! process's and sees every thread's lines.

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

fn call(sock: &Path, method: &str, path: &str, request_id: Option<&str>, body: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let id = request_id.map(|v| format!("Broker-Request-Id: {v}\r\n")).unwrap_or_default();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: runner\r\nConnection: close\r\n{id}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_with_the_brokers_request_id_is_logged_with_it() {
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
    let rt = Runtime::new(cfg, fake.clone() as Arc<dyn hostside_runner::launcher::Launcher>, None);
    rt.reconcile();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = api::router(rt.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let deadline = hostside_runner::meta::now_ms() + 60_000;
    let create = format!(r#"{{"id":"v-1","vcpus":1,"mem_mib":1024,"disk":{{"new_mib":64}},"names":[],"any_name":false,"deadline_ms":{deadline}}}"#);
    let sock2 = sock.clone();
    let answers = tokio::task::spawn_blocking(move || {
        let created = call(&sock2, "POST", "/v1/vms", Some("0123456789abcdef"), &create);
        // No id: the broker's own sweep.
        let listed = call(&sock2, "GET", "/v1/vms", None, "");
        // Not an id's shape: read as none.
        let got = call(&sock2, "GET", "/v1/vms/v-1", Some("Not-Hex zzz"), "");
        let stopped = call(&sock2, "POST", "/v1/vms/v-1/stop", Some("fedcba9876543210"), "{}");
        // A path that is no route of the API's, with an id: its line names no path.
        let lost = call(&sock2, "GET", "/v1/Some-Path", Some("00ff"), "");
        (created, listed, got, stopped, lost)
    })
    .await
    .unwrap();
    assert!(answers.0.starts_with("HTTP/1.1 201"), "{}", answers.0);
    assert!(answers.1.starts_with("HTTP/1.1 200"), "{}", answers.1);
    assert!(answers.2.starts_with("HTTP/1.1 200"), "{}", answers.2);
    assert!(answers.3.starts_with("HTTP/1.1 200"), "{}", answers.3);
    assert!(answers.4.starts_with("HTTP/1.1 404"), "{}", answers.4);

    // A call whose caller hangs up in it: the work goes on to its end, and the answer nobody
    // waited for has its line all the same, written when the work ends.
    fake.set(|b| b.boot_delay = Duration::from_millis(500));
    let start = format!(r#"{{"vcpus":1,"mem_mib":1024,"names":[],"any_name":false,"deadline_ms":{deadline}}}"#);
    let mut caller = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    let req = format!(
        "POST /v1/vms/v-1/start HTTP/1.1\r\nHost: runner\r\nBroker-Request-Id: aaaa1111\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{start}",
        start.len()
    );
    caller.write_all(req.as_bytes()).unwrap();
    let t0 = std::time::Instant::now();
    while fake.state.boots.lock().unwrap().len() < 2 {
        assert!(t0.elapsed() < Duration::from_secs(5), "the start did not reach its boot within 5 s");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(caller);
    let line_of_the_start = |text: &str| text.lines().any(|l| l.contains("request_id=aaaa1111") && l.contains("answered"));
    while !line_of_the_start(&String::from_utf8_lossy(&logs.0.lock().unwrap())) {
        assert!(t0.elapsed() < Duration::from_secs(10), "no `answered` line for the call whose caller hung up:\n{}", String::from_utf8_lossy(&logs.0.lock().unwrap()));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await; // a second line, were there one, would be here by now
    server.abort();
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let lines_of = |id: &str| -> Vec<&str> { text.lines().filter(|l| l.contains(&format!("request_id={id}"))).collect() };

    // The create: the handler's own line carries the id, and the answer is a line more.
    let create = lines_of("0123456789abcdef");
    assert!(create.iter().any(|l| l.contains("created") && l.contains("v-1")), "the handler's line, marked:\n{text}");
    let answered: Vec<_> = create.iter().filter(|l| l.contains("answered")).collect();
    assert_eq!(answered.len(), 1, "{text}");
    assert!(answered[0].contains("method=POST") && answered[0].contains("route=\"/v1/vms\"") && answered[0].contains("status=201"), "{}", answered[0]);

    // The stop: its guest's id is in the answer's line, from the path.
    let stop = lines_of("fedcba9876543210");
    assert!(stop.iter().any(|l| l.contains("ended")), "the end, marked:\n{text}");
    assert!(
        stop.iter().any(|l| l.contains("answered") && l.contains("route=\"/v1/vms/{id}/stop\"") && l.contains("id=\"v-1\"") && l.contains("status=200")),
        "{text}"
    );

    // The start whose caller hung up: one line, with what the answer would have said.
    let left = lines_of("aaaa1111");
    let answered: Vec<_> = left.iter().filter(|l| l.contains("answered")).collect();
    assert_eq!(answered.len(), 1, "{text}");
    assert!(
        answered[0].contains("method=POST") && answered[0].contains("route=\"/v1/vms/{id}/start\"") && answered[0].contains("id=\"v-1\"") && answered[0].contains("status=200"),
        "{}",
        answered[0]
    );
    assert!(left.iter().any(|l| l.contains("started")), "the work's own line, marked still:\n{text}");

    // Four calls carried an id of the shape, so four answers are logged: the list and the
    // call whose header was not hex have none, and that header's bytes are nowhere.
    assert_eq!(text.lines().filter(|l| l.contains("answered")).count(), 4, "{text}");
    assert!(!text.contains("Not-Hex") && !text.contains("zzz"), "{text}");
    // No route, so no path: only that there was none.
    let lost = lines_of("00ff");
    assert!(lost.iter().any(|l| l.contains("answered") && l.contains("route=\"none\"") && l.contains("status=404")), "{text}");
    assert!(!text.contains("Some-Path"), "{text}");
}
