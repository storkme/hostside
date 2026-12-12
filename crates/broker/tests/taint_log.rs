//! Taint's log line, in a test binary of its own. The test reads the log
//! through a subscriber set for its own thread. Run alongside the other
//! taint tests it captured none of the lines about once in sixty runs
//! (probably tracing's per-call-site interest cache, shared across
//! threads; not confirmed). Alone, it passed 150 runs in a row.

mod common;
use common::*;
use serde_json::json;
use std::sync::{Arc, Mutex};

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

async fn upload(h: &H, client: &str, name: &str) {
    let tree = targz(&[("notes.txt", &b"private notes\n"[..])]);
    let r = h
        .send(client, &Req::new("PUT", &sb(name, "/files")).gzip(tree))
        .await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
}

async fn profile(h: &H, client: &str, name: &str, p: &str) {
    let r = h
        .call(
            client,
            "PUT",
            &sb(name, "/profile"),
            Some(json!({"profile": p})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

/// Log lines written on this test's thread (a `#[tokio::test]` runs the
/// broker and the fake on it too).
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

#[tokio::test]
async fn entering_tainted_and_open_is_logged_once_with_names_only() {
    let logs = Logs::default();
    let w = logs.clone();
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || w.clone())
        .finish();
    let _on_this_thread = tracing::subscriber::set_default(sub);
    let h = start().await;
    let (me, set) = ("chatbot-b", "a tainted sandbox is running off deny-all");
    let name = h
        .create(me, json!({"profile": "github", "persistent": true}))
        .await;
    upload(&h, me, &name).await; // 1: an upload while off deny-all
    upload(&h, me, &name).await;
    profile(&h, me, &name, "deny-all").await;
    profile(&h, me, &name, "deps-rust").await; // 2: moved off deny-all
    profile(&h, me, &name, "github").await;
    h.stop(me, &name).await;
    let r = h.call(me, "POST", &sb(&name, "/resume"), None).await; // 3: resumed
    assert_eq!(r.status, 200);
    h.stop(me, &name).await;
    let from = |p: &str| json!({"profile": p, "source": {"from": name}});
    h.create(me, from("deps-py")).await; // 4: created from it
    h.create(me, from("deny-all")).await;

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().filter(|l| l.contains(set)).collect();
    let want = [
        (name.as_str(), "github", "an upload while off deny-all"),
        (name.as_str(), "deps-rust", "moved off deny-all"),
        (name.as_str(), "github", "resumed off deny-all"),
        (
            "sw-chatbot-b-2",
            "deps-py",
            "created off deny-all from a tainted sandbox",
        ),
    ];
    assert_eq!(lines.len(), want.len(), "{text}");
    for (line, (sandbox, profile, how)) in lines.iter().zip(want) {
        assert!(line.contains(" WARN "), "{line}");
        assert!(
            line.contains(&format!("sandbox={sandbox} "))
                && line.contains(&format!("profile={profile} "))
                && line.contains(how),
            "{line}"
        );
    }
    assert!(!text.contains("private notes"), "never content");
}
