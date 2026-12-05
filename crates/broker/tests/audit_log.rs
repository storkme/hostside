//! The audit is never logged (ADR-0009; G-9 for the host's shared logs): what
//! it keeps of a command, a file transfer and a session's names reaches the
//! table and no line of the broker's log. In a test binary of its own, so its
//! subscriber is the process's and sees every thread's lines.

mod common;
use common::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

#[tokio::test]
async fn nothing_the_audit_keeps_is_logged() {
    let logs = Logs::default();
    let w = logs.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::new("sandbox_broker=debug,info"))
        .with_writer(move || w.clone())
        .init();
    let h = start().await;
    let me = "chatbot-a";
    h.fake.lock().unwrap().names = json!({"names-marker-55.example.com": {"granted": 1, "refused": {"not_allowed": 2}}});
    let name = h
        .create(me, json!({"profile": "github", "persistent": true, "source": {"git": {"url": "https://github.com/gitmarker55/r"}}}))
        .await;
    let r = h
        .call(me, "POST", &sb(&name, "/commands"), Some(json!({"command": "argv-marker-55", "args": ["arg-marker-55"], "env": {"ENVNAME_MARKER_55": "v"}, "cwd": "/work/sandbox/cwdmarker55"})))
        .await;
    assert_eq!(r.status, 200);
    let tree = targz(&[("putmarker55.txt", &b"x"[..])]);
    let r = h.send(me, &Req::new("PUT", &format!("{}?cwd=/work/sandbox/dirmarker55", sb(&name, "/files"))).gzip(tree)).await;
    assert_eq!(r.status, 204);
    let r = h.call(me, "GET", &format!("{}?path=putmarker55.txt&cwd=/work/sandbox/dirmarker55", sb(&name, "/files")), None).await;
    assert_eq!(r.status, 200);
    let r = h.call(me, "POST", &sb(&name, "/commands"), Some(json!({"command": "echo", "args": [a_secret()]}))).await;
    assert_eq!(r.code(), "broker_secret");
    h.stop(me, &name).await;

    let kept: String = {
        let db = h.db();
        let mut st = db.prepare("SELECT details FROM audit").unwrap();
        st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect()
    };
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("call") && text.contains("refused"), "the calls were logged: {text}");
    for marker in ["gitmarker55", "argv-marker-55", "arg-marker-55", "ENVNAME_MARKER_55", "cwdmarker55", "dirmarker55", "putmarker55", "names-marker-55"] {
        assert!(kept.contains(marker), "{marker} is in the audit");
        assert!(!text.contains(marker), "{marker} is in the log:\n{text}");
    }
    assert!(!text.contains(&a_secret()), "nor a refused secret");
}
