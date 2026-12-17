//! G-9 for the broker's own log where connection records are kept (HS-111):
//! what the audit keeps of a session's connection attempts, and what it drops
//! (an address a taken runner gave for a host, a made-up outcome), reaches the
//! table or nowhere, and no line of the log. In a test binary of its own, so
//! its subscriber is the process's and sees every thread's lines.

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

fn on(c: String) -> String {
    c.replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\naudit_connections = true\n", 1)
}

#[tokio::test]
async fn nothing_of_a_sessions_connection_records_is_logged() {
    let logs = Logs::default();
    let w = logs.clone();
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::new("hostsided=debug,info"))
        .with_writer(move || w.clone())
        .init();
    let h = start_with(on).await;
    let me = "chatbot-a";
    h.sweep(0).await; // the broker's first read of its runner's health: it keeps records
    let name = h.create(me, json!({"persistent": true})).await;
    // The records as the runner answers them: one kept, one dropped for its host (an address),
    // one for its outcome, and a runner that did not answer at all for a second session.
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().connections = json!({"session": 1, "connections": [
        {"at_ms": hostsided::now() * 1000 - 9_000, "host": "logmarker111.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 123456789, "ingress_bytes": 42, "duration_ms": 30},
        {"at_ms": hostsided::now() * 1000 - 8_000, "host": "192.0.2.111", "port": 443, "outcome": "both_fin", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3},
        {"at_ms": hostsided::now() * 1000 - 7_000, "host": "wordmarker111.example.net", "outcome": "logwordmarker111", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3},
    ], "total": {"count": 2, "at_ms": 1, "egress_bytes": 987654321, "ingress_bytes": 1, "duration_ms": 2}, "lost": false});
    let stopped = h.stop(me, &name).await;
    assert_eq!(stopped.status, 200);
    let deaf = h.create(me, json!({})).await;
    let vm = h.vm_id(&deaf);
    h.fake.lock().unwrap().fail_on = Some((format!("GET /v1/vms/{vm}/connections"), 500, json!({"error": {"code": "internal", "message": "nomsgmarker111"}})));
    let stopped = h.stop(me, &deaf).await;
    assert_eq!(stopped.status, 200);
    // A runner that refuses with words of its own (a taken runner could put a hostname in its
    // code, and anything in its message): the log has the status and the broker's category.
    let refused = h.create(me, json!({})).await;
    let vm = h.vm_id(&refused);
    h.fake.lock().unwrap().fail_on = Some((format!("GET /v1/vms/{vm}/connections"), 403, json!({"error": {"code": "secretmarker111.example.net", "message": "nomsgmarker112"}})));
    let stopped = h.stop(me, &refused).await;
    assert_eq!(stopped.status, 200);

    let kept: String = {
        let db = h.db();
        let mut st = db.prepare("SELECT details FROM audit WHERE kind IN ('connection', 'connection_total')").unwrap();
        st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect::<Vec<_>>().join("\n")
    };
    assert!(kept.contains("logmarker111.example.net") && kept.contains("123456789") && kept.contains("987654321"), "the records are in the audit: {kept}");
    assert!(!kept.contains("192.0.2.111") && !kept.contains("logwordmarker111"), "the dropped ones are not");
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("call") && text.contains("stopped") && text.contains("connection records"), "the calls, the ends and the loss were logged: {text}");
    for marker in ["logmarker111", "123456789", "987654321", "192.0.2.111", "logwordmarker111", "nomsgmarker111", "secretmarker111", "nomsgmarker112"] {
        assert!(!text.contains(marker), "{marker} is in the log:\n{text}");
    }
    assert!(text.contains("category=\"refused\"") && text.contains("status=403") && text.contains("status=500"), "the broker's category and the status are the log's, never the runner's words: {text}");
}
