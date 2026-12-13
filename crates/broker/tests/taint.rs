//! Taint: a sandbox that has had an upload from its client. The broker records
//! it as a fact (SPEC.md, *State* and *Metrics*); nothing is refused on it.

mod common;
use common::*;
use serde_json::json;

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn tainted(h: &H, name: &str) -> bool {
    h.sql(&format!(
        "SELECT tainted FROM sandboxes WHERE name = '{name}'"
    ))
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

fn gauge(metrics: &str, client: &str) -> Option<i64> {
    let key = format!("hostside_tainted_open{{client=\"{client}\"}} ");
    metrics
        .lines()
        .find_map(|l| l.strip_prefix(&key))
        .map(|v| v.parse().unwrap())
}

#[tokio::test]
async fn an_upload_taints_for_good_and_a_snapshot_carries_it() {
    // With the upload check on, so there is a refused upload to show.
    let h = start_with(upload_check_on("assistant")).await;
    let name = h
        .create("assistant", json!({"profile": "deps-npm", "persistent": true}))
        .await;
    let clean = h.create("assistant", json!({"persistent": true})).await;
    assert!(!tainted(&h, &name));
    upload(&h, "assistant", &name).await;
    assert!(tainted(&h, &name));
    // A refused upload never reached the VM, so it doesn't taint.
    let secret = format!("{}{}", "aws=AK", "IAIOSFODNN7EXAMPLE\n");
    let r = h
        .send(
            "assistant",
            &Req::new("PUT", &sb(&clean, "/files")).gzip(targz(&[("x", secret.as_bytes())])),
        )
        .await;
    assert_eq!(r.code(), "broker_secret");
    assert!(!tainted(&h, &clean));

    // Never cleared: not by narrowing, a stop or a resume.
    profile(&h, "assistant", &name, "deny-all").await;
    h.stop("assistant", &name).await;
    assert!(tainted(&h, &name));
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200);
    assert!(tainted(&h, &name));
    h.stop("assistant", &name).await;
    assert!(tainted(&h, &name));

    // A sandbox started from a tainted one's snapshot is tainted; from a
    // clean one's, not.
    let child = h.create("assistant", json!({"source": {"from": name}})).await;
    assert!(tainted(&h, &child));
    h.stop("assistant", &clean).await;
    let other = h.create("assistant", json!({"source": {"from": clean}})).await;
    assert!(!tainted(&h, &other));
}

#[tokio::test]
async fn a_client_with_uploads_taint_off_taints_nothing() {
    // chatbot-a's section comes first in the test config.
    let h = start_with(|s| {
        s.replacen(
            "widen = \"own-profiles\"",
            "widen = \"own-profiles\"\nuploads_taint = false",
            1,
        )
    })
    .await;
    let off = h.create("chatbot-a", json!({"profile": "github"})).await;
    let on = h.create("chatbot-b", json!({"profile": "github"})).await;
    upload(&h, "chatbot-a", &off).await;
    upload(&h, "chatbot-b", &on).await;
    assert!(!tainted(&h, &off));
    assert!(tainted(&h, &on), "the default is on");
}

#[tokio::test]
async fn the_gauge_counts_tainted_sandboxes_running_off_deny_all() {
    let h = start_with(|s| s.replace("idle_secs = 600", "idle_secs = 99999")).await;
    // Tainted but stopped: not counted.
    let stopped = h
        .create("assistant", json!({"profile": "deps-npm", "persistent": true}))
        .await;
    upload(&h, "assistant", &stopped).await;
    h.stop("assistant", &stopped).await;
    // Tainted and open: counted.
    let open = h.create("assistant", json!({"profile": "deps-npm"})).await;
    upload(&h, "assistant", &open).await;
    // Tainted on deny-all, and open but clean: not counted.
    let cut = h.create("assistant", json!({})).await;
    upload(&h, "assistant", &cut).await;
    h.create("assistant", json!({"profile": "deps-npm"})).await;
    h.sweep(0).await;
    let m = h.metrics().await;
    assert_eq!(gauge(&m, "assistant"), Some(1), "{m}");
    assert_eq!(gauge(&m, "chatbot-a"), Some(0), "{m}");
    profile(&h, "assistant", &open, "deny-all").await;
    h.sweep(0).await;
    assert_eq!(gauge(&h.metrics().await, "assistant"), Some(0));
}

/// The whole schema as the first deployed broker made it (src/db.rs at
/// fd3f7d9), before `started_ms` and `tainted`.
const FIRST_SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
CREATE TABLE IF NOT EXISTS sandboxes (
    id               INTEGER PRIMARY KEY,
    name             TEXT UNIQUE,
    agent            TEXT NOT NULL,
    task             TEXT,
    session_id       TEXT,
    profile          TEXT NOT NULL,
    persistent       INTEGER NOT NULL,
    vcpus            INTEGER NOT NULL,
    created          INTEGER NOT NULL,
    last_used        INTEGER NOT NULL,
    -- starting | running | stopped | failed | deleted | gone
    status           TEXT NOT NULL,
    net_since        INTEGER,         -- when the network last left deny-all
    net_warned       INTEGER NOT NULL DEFAULT 0,
    delete_warned    INTEGER NOT NULL DEFAULT 0,
    reminded         INTEGER NOT NULL,
    snapshot_id      TEXT,            -- currentSnapshotId after the last stop
    snapshot_size    INTEGER,         -- bytes, from the snapshot list
    snapshot_expires INTEGER,         -- unix ms, from the snapshot list
    cwd              TEXT,            -- what the image reports
    expires_ms       INTEGER          -- unix ms the running session times out
);
-- Every Vercel session the broker has seen, so a snapshot's source session
-- can be traced to its sandbox. Never shown to agents.
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, sandbox INTEGER NOT NULL, created INTEGER NOT NULL
);
-- Commands the broker started, so a command ID is only usable on its own
-- sandbox's session.
CREATE TABLE IF NOT EXISTS commands (
    id TEXT PRIMARY KEY, sandbox INTEGER NOT NULL, session TEXT NOT NULL, created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sandboxes_session ON sandboxes(session_id);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, time INTEGER NOT NULL, agent TEXT NOT NULL, op TEXT NOT NULL,
    sandbox TEXT, status INTEGER, exit_code INTEGER, bytes_in INTEGER, bytes_out INTEGER
);
-- Per agent per UTC day; months are sums of days.
CREATE TABLE IF NOT EXISTS usage (
    agent TEXT NOT NULL, day TEXT NOT NULL, cpu_ms INTEGER NOT NULL, PRIMARY KEY (agent, day)
);
CREATE TABLE IF NOT EXISTS notices (
    id INTEGER PRIMARY KEY, agent TEXT NOT NULL, created INTEGER NOT NULL, acked INTEGER,
    body TEXT NOT NULL, stale_logged INTEGER NOT NULL DEFAULT 0
);
INSERT INTO sandboxes (name, agent, task, profile, persistent, vcpus, created, last_used,
                       status, reminded, snapshot_id)
VALUES ('sw-assistant-1', 'assistant', 'web', 'deny-all', 1, 1, 0, 0, 'stopped', 0, 'snap_first');
";

#[tokio::test]
async fn a_database_from_the_first_broker_opens_and_records_taint() {
    let h = start_with(|s| {
        let path = s
            .lines()
            .find_map(|l| l.strip_prefix("db_path = \""))
            .unwrap()
            .trim_end_matches('"')
            .to_string();
        let first = rusqlite::Connection::open(path).unwrap();
        first.execute_batch(FIRST_SCHEMA).unwrap();
        s
    })
    .await;
    let r = h.call("assistant", "GET", &sb("sw-assistant-1", ""), None).await;
    assert_eq!(
        (
            r.status,
            r.json()["status"].as_str(),
            r.json()["task"].as_str()
        ),
        (200, Some("stopped"), Some("web"))
    );
    assert!(!tainted(&h, "sw-assistant-1"), "an older row reads as untainted");
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    assert_eq!(name, "sw-assistant-2");
    upload(&h, "assistant", &name).await;
    assert!(tainted(&h, &name));
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/extend"),
            Some(json!({"ms": 1000})),
        )
        .await;
    assert_eq!(r.status, 200, "started_ms is there too");
}
