//! A config swapped while the sweep takes a sandbox back, and the one log line that says why a
//! sandbox stays gone. In a test binary of its own, as `taint_log.rs` is and for its reason.

mod common;
use common::*;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Log lines written on this test's thread, the broker's and the fake's too.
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
async fn a_swap_during_a_give_back_keeps_the_line_that_says_why_for_the_next_pass() {
    let logs = Logs::default();
    let w = logs.clone();
    let sub = tracing_subscriber::fmt().with_ansi(false).with_writer(move || w.clone()).finish();
    let _on_this_thread = tracing::subscriber::set_default(sub);
    let told = || {
        let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        text.lines().filter(|l| l.contains("its sandbox stays gone")).map(str::to_string).collect::<Vec<_>>()
    };
    let h = Arc::new(start().await);
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.sql_exec("UPDATE sandboxes SET status = 'gone' WHERE name = ?1", rusqlite::params![name]);

    // The pass has its version, and waits for the sandbox's turn while the next one is swapped in.
    let turn = h.app.turn_for_tests(h.sql(&format!("SELECT id FROM sandboxes WHERE name = '{name}'"))).await;
    let app = h.app.clone();
    let pass = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now()).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!pass.is_finished(), "waiting for the turn");
    let text = std::fs::read_to_string(&h.config).unwrap();
    let none = text.replace("max_persistent = 2\n", "max_persistent = 0\n");
    assert_ne!(none, text);
    let swap = |text: &str| h.app.put_in_force_for_tests(hostsided::config::Config::parse(text).unwrap());
    swap(&none);
    drop(turn);
    pass.await.unwrap();
    assert_eq!((h.status_of(&name), told()), ("gone".into(), vec![]), "left to the next pass, with nothing said");

    h.sweep(0).await;
    let said = told();
    assert_eq!((h.status_of(&name).as_str(), said.len()), ("gone", 1), "{said:?}");
    assert!(said[0].contains("its client is at its limit of kept sandboxes"), "{said:?}");

    // Room for it again: the next pass gives it back.
    swap(&text);
    h.sweep(0).await;
    assert_eq!((h.status_of(&name).as_str(), told().len()), ("stopped", 1));
}
