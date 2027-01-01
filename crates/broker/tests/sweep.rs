//! The sweep and notices. Time moves by passing `now + offset` to the sweep.

mod common;
use common::*;
use serde_json::{json, Value};
use std::time::Duration;

const MIN: i64 = 60;
/// A sweep that wants a threshold crossed is run a little past it, not on it:
/// the sweep's clock is the test's `now() + offset`, read a moment after the
/// row's stamps, and a stamp made by a background task (a watcher's touch of
/// `last_used`, say) can land after that read, by a second under load. At the
/// threshold itself the test then depends on the machine's speed.
const SLACK: i64 = 30;
const HOUR: i64 = 3600;
const DAY: i64 = 86_400;

fn kinds(ns: &[Value]) -> Vec<String> {
    ns.iter()
        .map(|n| {
            let detail = n["reason"].as_str().or(n["action"].as_str()).unwrap_or("");
            format!("{}/{detail}", n["type"].as_str().unwrap())
        })
        .collect()
}

async fn ack_all(h: &H, client: &str) {
    for n in h.notices(client).await {
        let r = h
            .call(client, "POST", &format!("/v1/notices/{}/ack", n["id"]), None)
            .await;
        assert_eq!(r.status, 204);
    }
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

/// A guest on the fake runner that the table does not have, by id (the
/// caller holds the fake's lock).
fn stray_guest(f: &mut Fake, id: &str, state: &str) {
    let vm = Vm {
        state: state.into(),
        vcpus: 1,
        mem_mib: 1024,
        disk_mib: 2048,
        fs_mib: 2048,
        session_start_ms: Some(hostsided::now_ms()),
        no_end: false,
        started_ms: Some(hostsided::now_ms()),
        deadline_ms: Some(hostsided::now_ms() + 3_600_000),
        boot_ms: Some(0),
        names: vec![],
        any_name: false,
        last_end: None,
        cpu_so_far: None,
        work: "rw".into(),
        disk_used_base: 0,
        ws: Default::default(),
        tunnels: vec![],
        daemon_entrypoint: None,
        bundle: None,
        cap_enabled: false,
        principal: None,
        grants: None,
        own: None,
        next_caps: Value::Null,
        next_names: Value::Null,
        next_counts_lost: false,
        console: vec![],
        console_cut: false,
        sealed: false,
        image: None,
        audit_connections: false,
        connections: serde_json::json!({"session": 1, "connections": [], "total": null, "lost": false}),
    };
    f.vms.insert(id.into(), vm);
}

#[tokio::test]
async fn notices_long_poll_redeliver_and_ack() {
    let h = std::sync::Arc::new(start().await);
    let name = h.create("assistant", json!({})).await;
    let h2 = h.clone();
    let poll =
        tokio::spawn(async move { h2.call("assistant", "GET", "/v1/notices?wait=10", None).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!poll.is_finished(), "nothing to deliver yet");
    let t = std::time::Instant::now();
    h.sweep(11 * MIN).await; // idle: stops it
    let r = poll.await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(5));
    let n = r.json()["notices"][0].clone();
    assert_eq!(
        (
            n["type"].as_str(),
            n["reason"].as_str(),
            n["sandbox"].as_str()
        ),
        (Some("stopped"), Some("idle"), Some(name.as_str()))
    );
    assert_eq!(n["persistent"], false);
    let keys: Vec<&String> = n.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        [
            "at",
            "id",
            "idle_min",
            "logs_until",
            "persistent",
            "reason",
            "sandbox",
            "type"
        ],
        "broker-made fields only"
    );

    let again = h.notices("assistant").await;
    assert_eq!(
        again[0]["id"], n["id"],
        "redelivered with the same id until acked"
    );
    let ack = format!("/v1/notices/{}/ack", n["id"]);
    assert_eq!(
        h.call("chatbot-a", "POST", &ack, None).await.code(),
        "broker_not_found"
    );
    let r = h
        .call("assistant", "POST", &ack, Some(json!({"anything": 1})))
        .await;
    assert_eq!((r.status, r.body.len()), (204, 0));
    assert_eq!(
        h.call("assistant", "POST", &ack, None).await.status,
        204,
        "acking twice is fine"
    );
    assert!(h.notices("assistant").await.is_empty());
}

#[tokio::test]
async fn only_this_databases_own_ids_are_deleted_as_orphans() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    let tag = h.tag();
    // An orphan: this database's tag, and its row says it was deleted.
    let orphan = h.create("chatbot-a", json!({})).await;
    let orphan_vm = h.vm_id(&orphan);
    h.sql_exec("UPDATE sandboxes SET status = 'deleted' WHERE name = ?1", [&orphan]);
    {
        let mut f = h.fake.lock().unwrap();
        // This database's tag, and no record of it at all: kept, and stopped (HS-317).
        let mut x = f.vms[&vm].clone_vms();
        x.state = "running".into();
        f.vms.insert(format!("v-{tag}-77"), x);
        // Another broker's guest, and a hand-run one: never touched.
        stray_guest(&mut f, "v-zzzzzz-1", "running");
        stray_guest(&mut f, "hand-run-1", "running");
        // The row's own guest is gone from the runner.
        f.vms.remove(&vm);
    }
    h.sweep(0).await;
    let mut left = h
        .fake
        .lock()
        .unwrap()
        .vms
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    left.sort();
    assert_eq!(
        left,
        ["hand-run-1".to_string(), format!("v-{tag}-77"), "v-zzzzzz-1".to_string()],
        "only a v-<this tag>-<n> whose row was ended is deleted"
    );
    let del: Vec<Recorded> = h.reqs().into_iter().filter(|r| r.method == "DELETE").collect();
    assert_eq!(del.len(), 1);
    assert_eq!(
        del[0].path,
        format!("/v1/vms/{orphan_vm}"),
    );
    let stops: Vec<String> = h.reqs_to("POST", "/stop").into_iter().map(|r| r.path).collect();
    assert_eq!(stops.len(), 2, "the orphan before its delete, and the guest that is kept: {stops:?}");
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/sweep"]);
    let r = h.call("assistant", "GET", &sb(&name, ""), None).await;
    assert_eq!(
        r.json()["status"],
        "gone",
        "a vanished sandbox stays visible as gone"
    );
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "ls"})),
        )
        .await;
    assert_eq!(r.code(), "broker_not_running");
    let m = h.metrics().await;
    assert!(m.contains("hostside_orphans_total 1"), "{m}");
    assert!(m.contains("hostside_foreign_sandboxes 2"), "{m}");
}

impl Vm {
    fn clone_vms(&self) -> Vm {
        Vm {
            state: self.state.clone(),
            vcpus: self.vcpus,
            mem_mib: self.mem_mib,
            disk_mib: self.disk_mib,
            fs_mib: self.fs_mib,
            session_start_ms: self.session_start_ms,
            no_end: self.no_end,
            started_ms: self.started_ms,
            deadline_ms: self.deadline_ms,
            boot_ms: self.boot_ms,
            names: self.names.clone(),
            any_name: self.any_name,
            last_end: self.last_end.clone(),
            cpu_so_far: self.cpu_so_far,
            work: self.work.clone(),
            disk_used_base: self.disk_used_base,
            ws: Default::default(),
            tunnels: vec![],
            daemon_entrypoint: self.daemon_entrypoint.clone(),
            bundle: self.bundle.clone(),
            cap_enabled: self.cap_enabled,
            principal: self.principal.clone(),
            grants: self.grants.clone(),
            own: self.own.clone(),
            next_caps: self.next_caps.clone(),
            next_names: self.next_names.clone(),
            next_counts_lost: self.next_counts_lost,
            console: self.console.clone(),
            console_cut: self.console_cut,
            sealed: self.sealed,
            image: self.image.clone(),
            audit_connections: false,
            connections: serde_json::json!({"session": 1, "connections": [], "total": null, "lost": false}),
        }
    }
}

#[tokio::test]
async fn a_guest_that_hit_its_deadline_is_a_timeout() {
    let h = start().await;
    let plain = h.create("assistant", json!({})).await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    // The runner ended them at their deadline; the table still says running.
    {
        let mut f = h.fake.lock().unwrap();
        for n in [&plain, &kept] {
            f.vms.get_mut(&h.vm_id(n)).unwrap().deadline_ms = Some(1);
        }
        f.tick();
    }
    h.sweep(0).await;
    assert_eq!(
        h.sql::<i64>("SELECT cpu_ms FROM usage"),
        2 * 1433,
        "usage from the runner's last_end"
    );
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["stopped/timeout", "stopped/timeout"]);
    assert_eq!(
        (ns[0]["persistent"].as_bool(), ns[1]["persistent"].as_bool()),
        (Some(false), Some(true))
    );
    assert_eq!(h.status_of(&plain), "deleted", "not persistent: deleted");
    assert_eq!(h.status_of(&kept), "stopped");
    assert_eq!(h.sql::<i64>("SELECT snapshot_size FROM sandboxes WHERE name = 'assistant-2'"), 183500800);
    h.sweep(0).await;
    assert_eq!(h.notices("assistant").await.len(), 2, "once");
    // A crash and a runner's restart have their own reasons.
    let again = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&again);
    h.fake.lock().unwrap().crash(&vm);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await)[2..], ["stopped/crash"]);
    // (the assistant keeps two persistent sandboxes at most: this one is not.)
    let last = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().restart();
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await)[3..], ["stopped/host_restart"]);
    assert_eq!(h.status_of(&last), "deleted", "not persistent: deleted");
    assert_eq!(h.status_of(&again), "stopped");
}

#[tokio::test]
async fn a_stop_or_a_delete_that_finds_the_guest_ended_records_that_end() {
    // HS-96. The runner ended each guest (one at its deadline, one by a crash) and no sweep has
    // run: the table still says running, and the runner refuses a stop of a stopped guest
    // (`conflict`, docs/runner.md). The client's stop and its delete go on with the guest's end.
    let h = start().await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    let plain = h.create("assistant", json!({})).await;
    let (kept_vm, plain_vm) = (h.vm_id(&kept), h.vm_id(&plain));
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&kept_vm).unwrap().deadline_ms = Some(1);
        f.tick();
        f.crash(&plain_vm);
    }
    assert_eq!((h.status_of(&kept).as_str(), h.status_of(&plain).as_str()), ("running", "running"), "no sweep ran");

    // The stop: the sandbox object and that session's usage, from the runner's `last_end`.
    let gets = |h: &H| h.reqs_to("GET", &format!("/v1/vms/{kept_vm}")).len();
    let gets_before = gets(&h);
    let r = h.call("assistant", "POST", &sb(&kept, "/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let o = r.json();
    assert_eq!((o["status"].as_str(), o["usage"]["active_cpu_ms"].as_i64()), (Some("stopped"), Some(1433)), "{o}");
    assert_eq!(h.status_of(&kept), "stopped");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "ledgered from the runner's last_end");
    assert_eq!(h.sql::<i64>(&format!("SELECT snapshot_size FROM sandboxes WHERE name = '{kept}'")), 183500800);
    // The guest had ended on its own, so the client is told, as the sweep would tell it.
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/timeout"]);
    // The runner was asked to stop it once, refused, and was read once for the end.
    assert_eq!(h.reqs_to("POST", &format!("{kept_vm}/stop")).len(), 1);
    assert_eq!(gets(&h) - gets_before, 1, "the guest was read more than once, or not at all");

    // The delete: the usage ledgered first, then the guest and the row go.
    let r = h.call("assistant", "DELETE", &sb(&plain, ""), None).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&plain), "deleted");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&plain_vm), "the guest is still on the runner");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433);

    // Each end is counted once, under the runner's word, not as the client's stop or delete.
    let counted = |m: &str| ends(m).into_iter().filter(|(_, n)| *n > 0).collect::<Vec<_>>();
    let want = [("crash".to_string(), 1), ("timeout".to_string(), 1)];
    assert_eq!(counted(&h.metrics().await), want);
    // A sweep finds nothing left to record or to tell.
    h.sweep(0).await;
    assert_eq!(counted(&h.metrics().await), want);
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/timeout"]);
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "ledgered twice");
}

#[tokio::test]
async fn a_stop_of_a_sandbox_not_kept_that_the_runners_restart_ended_is_a_host_restart() {
    // HS-96, the other kind of sandbox and another of the runner's reasons: the notice carries
    // `logs_until`, and the sandbox is deleted after the stop as after any stop of its kind.
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().restart();
    assert_eq!(h.status_of(&name), "running", "no sweep ran");
    let r = h.call("assistant", "POST", &sb(&name, "/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["usage"]["active_cpu_ms"].as_i64(), Some(1433), "{}", r.json());
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["stopped/host_restart"]);
    assert!(ns[0]["logs_until"].is_string(), "{}", ns[0]);
    h.until("the delete after the stop", |h| h.status_of(&name) == "deleted").await;
    let ended: Vec<_> = ends(&h.metrics().await).into_iter().filter(|(_, n)| *n > 0).collect();
    assert_eq!(ended, [("host_restart".to_string(), 1)]);
}

#[tokio::test]
async fn a_refused_stop_whose_read_of_the_guest_fails_is_answered_by_that_failure() {
    // HS-96: after the runner's `conflict` the guest is read. A read the runner fails is the
    // runner's failure (`broker_upstream`), with nothing recorded, and a retry works; a guest
    // the runner no longer has makes the row `gone`, as at any call.
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    {
        let mut f = h.fake.lock().unwrap();
        f.crash(&vm);
        f.get_fails.insert(vm.clone(), (500, "internal"));
    }
    let r = h.call("assistant", "POST", &sb(&name, "/stop"), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "running", "the row was changed");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM usage"), 0, "a session was ledgered");
    assert!(h.notices("assistant").await.is_empty());
    // The same call once the runner answers: the end is recorded.
    h.fake.lock().unwrap().get_fails.clear();
    let r = h.call("assistant", "POST", &sb(&name, "/stop"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/crash"]);

    // A guest the runner does not have when it is read.
    let lost = h.create("assistant", json!({"persistent": true})).await;
    let lost_vm = h.vm_id(&lost);
    {
        let mut f = h.fake.lock().unwrap();
        f.crash(&lost_vm);
        f.get_fails.insert(lost_vm.clone(), (404, "not_found"));
    }
    let r = h.call("assistant", "DELETE", &sb(&lost, ""), None).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&lost), "gone");
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/crash", "stopped/sweep"]);
}

#[tokio::test]
async fn a_stop_the_runner_refuses_for_a_guest_that_is_not_stopped_is_still_the_brokers_fault() {
    // The runner's `conflict` is also its word for a guest that is `starting`. Only a guest that
    // reads back `stopped` is an end to record: here nothing is recorded, and the call is the
    // broker's fault as before (`broker_internal`).
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "starting".into();
    for (method, path) in [("POST", sb(&name, "/stop")), ("DELETE", sb(&name, ""))] {
        let r = h.call("assistant", method, &path, None).await;
        assert_eq!((r.status, r.code().as_str()), (500, "broker_internal"), "{method}: {}", String::from_utf8_lossy(&r.body));
    }
    assert_eq!(h.status_of(&name), "running", "the row was changed");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM usage"), 0, "a session was ledgered");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm), "the guest was deleted");
    assert!(h.notices("assistant").await.is_empty());
}

#[tokio::test]
async fn a_guest_running_behind_the_tables_back_is_stopped_and_ledgered() {
    let h = std::sync::Arc::new(start().await);
    let name = h
        .create(
            "chatbot-a",
            json!({"persistent": true, "profile": "github"}),
        )
        .await;
    h.stop("chatbot-a", &name).await;
    let usage = |h: &H, client: &str| {
        h.sql::<i64>(&format!(
            "SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = '{client}'"
        ))
    };
    assert_eq!(usage(&h, "chatbot-a"), 1433);
    // The runner boots a guest the table never recorded (a resume whose
    // handler was lost, say); the table still says stopped, under the session
    // id the resume wrote before it asked the runner (F-17 & F-6): a new one,
    // whose end the audit does not hold yet (the stopped one's is there).
    {
        let mut f = h.fake.lock().unwrap();
        let vm = h.vm_id(&name);
        let v = f.vms.get_mut(&vm).unwrap();
        v.state = "running".into();
        v.started_ms = Some(hostsided::now_ms());
        v.deadline_ms = Some(hostsided::now_ms() + 600_000);
        v.last_end = None;
    }
    h.sql_exec("UPDATE sandboxes SET session_id = 's-lost-resume' WHERE name = ?1", [&name]);
    h.sweep(0).await;
    assert_eq!(h.reqs_to("POST", "/stop").len(), 2, "the client's stop and the sweep's");
    assert_eq!(usage(&h, "chatbot-a"), 2 * 1433, "its usage is ledgered");
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(h.status_of(&name), "stopped");
    assert!(
        h.notices("chatbot-a").await.is_empty(),
        "nothing changed that the client could see"
    );
    h.sweep(0).await;
    assert_eq!(
        (h.reqs_to("POST", "/stop").len(), usage(&h, "chatbot-a")),
        (2, 2 * 1433),
        "once"
    );

    // A resume in flight is left alone, though the runner already runs the
    // guest while the table still says stopped.
    h.fake.lock().unwrap().delay = vec![("/start".into(), 500)];
    let (h2, n2) = (h.clone(), name.clone());
    let resume = tokio::spawn(async move {
        h2.call("chatbot-a", "POST", &sb(&n2, "/resume"), None)
            .await
    });
    h.until("the resume to reach the runner", |h| {
        !h.reqs_to("POST", "/start").is_empty()
    })
    .await;
    assert_eq!(
        (h.status_of(&name), h.on_runner(&name).0),
        ("stopped".to_string(), "running".to_string())
    );
    h.sweep(0).await;
    assert_eq!(resume.await.unwrap().status, 200);
    assert_eq!(
        (h.status_of(&name), h.on_runner(&name).0),
        ("running".to_string(), "running".to_string())
    );
    assert_eq!(h.reqs_to("POST", "/stop").len(), 2, "not stopped by the sweep");

    // A create the broker gave up on (its row failed) whose guest runs
    // anyway: the guest is stopped and ledgered before the orphan delete.
    let lost = h.create("chatbot-b", json!({})).await;
    let lost_vm = h.vm_id(&lost);
    h.db()
        .execute(
            &format!(
                "UPDATE sandboxes SET status = 'failed', session_id = NULL WHERE name = '{lost}'"
            ),
            [],
        )
        .unwrap();
    h.sweep(0).await;
    assert_eq!(h.reqs_to("POST", &format!("/v1/vms/{lost_vm}/stop")).len(), 1);
    assert_eq!(usage(&h, "chatbot-b"), 1433);
    assert!(!h.fake.lock().unwrap().vms.contains_key(&lost_vm));
    // Two guests that ran behind the table's back, and the client's stop.
    let m = ends(&h.metrics().await);
    assert_eq!((m["stray"], m["stop"]), (2, 1), "{m:?}");
}

/// A row the broker gave up on may name a runner the config no longer has (a rename): its
/// guest is stopped, and ledgered, through the runner that listed it, before the delete.
#[tokio::test]
async fn an_abandoned_guest_is_stopped_through_the_runner_that_listed_it() {
    let h = start().await;
    let lost = h.create("chatbot-b", json!({})).await;
    let lost_vm = h.vm_id(&lost);
    h.sql_exec(
        "UPDATE sandboxes SET status = 'failed', session_id = NULL, runner = 'host-that-left' WHERE name = ?1",
        [&lost],
    );
    h.sweep(0).await;
    assert_eq!(h.reqs_to("POST", &format!("/v1/vms/{lost_vm}/stop")).len(), 1, "deleted without its stop");
    let usage: i64 = h.sql("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = 'chatbot-b'");
    assert_eq!(usage, 1433, "its usage was not ledgered");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&lost_vm));
    let m = ends(&h.metrics().await);
    assert_eq!(m["stray"], 1, "{m:?}");
}

/// The audit's rows of these kinds, one column each, oldest first.
fn audit_kinds(h: &H, col: &str, kinds: &str) -> Vec<String> {
    let db = h.db();
    let mut st = db.prepare(&format!("SELECT {col} FROM audit WHERE kind IN ({kinds}) ORDER BY id")).unwrap();
    st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect()
}

/// A stray guest's end (HS-111): its session row, its connection rows and the ledger are one
/// transaction, as any end's are, and no state of the row changes for it (the row stays what
/// it was: a persistent sandbox an abandoned create left `failed` is never made `running`, so
/// its retry can not resurrect it as a stopped workspace). With the audit refusing a
/// `connection` row, nothing is written half: the guest is stopped, its delete waits (its
/// records are still at the runner), and the next pass that can write records the end from
/// the stopped guest, once, and only then is the guest deleted, persistent or not. A row
/// whose session the table never knew (`session_id` NULL) gets the empty id, as before.
#[tokio::test]
async fn a_stray_end_whose_rows_fail_is_retried_whole_never_written_half() {
    let h = start_with(|c| c.replacen("[clients.chatbot-a]\n", "[clients.chatbot-a]\naudit_connections = true\n", 1)).await;
    h.sweep(0).await;
    let lost = h.create("chatbot-a", json!({"persistent": true})).await;
    let lost_vm = h.vm_id(&lost);
    let sid = h.sid(&lost);
    {
        let mut f = h.fake.lock().unwrap();
        let vm = f.vms.get_mut(&lost_vm).unwrap();
        vm.connections = json!({"session": 1, "connections": [
            {"at_ms": hostsided::now() * 1000 - 9_000, "host": "stray.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 1, "ingress_bytes": 2, "duration_ms": 3}
        ], "total": null, "lost": false});
    }
    // A create the broker gave up on, whose guest runs anyway: a stray.
    h.sql_exec("UPDATE sandboxes SET status = 'failed' WHERE name = ?1", [&lost]);
    h.fake.lock().unwrap().vms.get_mut(&lost_vm).unwrap().state = "running".into();
    h.sql_exec("CREATE TRIGGER no_connection BEFORE INSERT ON audit WHEN NEW.kind = 'connection' BEGIN SELECT RAISE(ABORT, 'refused'); END", []);
    h.sweep(0).await;
    assert_eq!(h.reqs_to("POST", &format!("/v1/vms/{lost_vm}/stop")).len(), 1, "stopped once");
    assert_eq!(h.status_of(&lost), "failed", "no state of the row changes for a stray: still the abandoned create's");
    assert!(h.fake.lock().unwrap().vms.contains_key(&lost_vm), "the guest is kept: its records are still at the runner");
    assert!(h.reqs_to("DELETE", &format!("/v1/vms/{lost_vm}")).is_empty(), "no delete before the end is written");
    assert!(audit_kinds(&h, "kind", "'session', 'connection', 'connection_total'").is_empty(), "nothing half-recorded");
    let usage: i64 = h.sql("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = 'chatbot-a'");
    assert_eq!(usage, 0, "the ledger is in the same transaction");
    // Still refused: the guest is stopped now, and the end is written from the list's guest, not a second stop.
    h.sweep(0).await;
    assert_eq!(h.reqs_to("POST", &format!("/v1/vms/{lost_vm}/stop")).len(), 1, "not stopped twice");
    assert!(h.fake.lock().unwrap().vms.contains_key(&lost_vm), "still kept");
    assert!(h.reqs_to("DELETE", &format!("/v1/vms/{lost_vm}")).is_empty(), "and still no delete");
    assert!(audit_kinds(&h, "kind", "'session', 'connection', 'connection_total'").is_empty(), "still nothing half-recorded");
    h.sql_exec("DROP TRIGGER no_connection", []);
    h.sweep(0).await;
    let audit = audit_kinds(&h, "details", "'session', 'connection'");
    assert_eq!(audit.len(), 2, "the session's row and its one record: {audit:?}");
    assert!(audit[0].contains("\"connections\":\"on\"") && audit[0].contains(&sid) && audit[1].contains("stray.example.net"), "{audit:?}");
    let usage: i64 = h.sql("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = 'chatbot-a'");
    assert!(usage > 0, "ledgered once, with it: {usage}");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&lost_vm), "deleted once its end is written, persistent or not: an abandoned create's disk is no workspace");
    assert_eq!(h.reqs_to("DELETE", &format!("/v1/vms/{lost_vm}")).len(), 1, "deleted once");
    assert_eq!(h.status_of(&lost), "failed", "the row is as it was");
    assert!(kinds(&h.notices("chatbot-a").await).is_empty(), "no notice for a stray, as ever");
    assert_eq!(ends(&h.metrics().await)["stray"], 1);
    h.sweep(0).await;
    let again = audit_kinds(&h, "details", "'session'");
    assert_eq!(again.len(), 1, "once: a later pass adds nothing");
    assert_eq!(h.reqs_to("DELETE", &format!("/v1/vms/{lost_vm}")).len(), 1, "and deletes nothing more");
}

/// The sessions whose ends the audit holds, under this sandbox, oldest first: each row's
/// details JSON, with the session id and the usage in it.
fn session_rows(h: &H, name: &str) -> Vec<String> {
    let db = h.db();
    let mut st = db
        .prepare(&format!(
            "SELECT details FROM audit WHERE kind = 'session' AND sandbox = '{name}' ORDER BY id"
        ))
        .unwrap();
    st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect()
}

/// HS-251, test 1: the start's answer is lost (the guest boots), the guest ends, then a sweep:
/// one `session` audit row under the session id the resume wrote before it asked the runner,
/// with its CPU, the ledger charged once; a second sweep adds nothing. Without the mark, this
/// session was lost: the row said stopped, the runner said stopped, and neither the sweep's
/// `ended` nor its `stray` rule looked at it again.
#[tokio::test]
async fn a_lost_boots_session_whose_guest_ended_is_recorded_once_by_a_sweep() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "the first session's charge");
    // The resume's start boots the guest and its answer is lost (a 500 after the boot): the
    // row keeps the pending session id, the guest runs under it on the runner.
    h.fake.lock().unwrap().fail_start_after_boot = true;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 502);
    let sid = h.sid(&name);
    assert_ne!(sid, "s-1", "a new session id was written before the start");
    // The guest ends by itself: row and runner both say stopped, and no sweep has run.
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "nothing recorded yet");
    h.sweep(0).await;
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{sid}\"")), "{sessions:?}");
    assert!(sessions[1].contains("\"active_cpu_ms\":1433"), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "the lost session's CPU ledgered");
    assert_eq!(h.on_runner(&name).0, "stopped");
    assert_eq!(h.status_of(&name), "stopped", "no state of the row changes for a stray");
    assert!(h.notices("assistant").await.is_empty(), "no client notice");
    // Once: a second pass adds nothing.
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 2, "recorded once");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "charged once");
}

/// HS-251, test 2: the write that would record the boot fails (a trigger on the row's
/// `running` write, as the tests fail a write), and the resume stops its guest, fail closed as
/// it must: the row keeps the pending session id and the mark, the guest's end is the stop's
/// answer, and the next sweep records the session, once.
#[tokio::test]
async fn a_lost_boot_whose_recording_write_failed_is_recorded_by_the_next_sweep() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    let sid1 = h.sid(&name);
    h.sql_exec(
        "CREATE TRIGGER fail_row BEFORE UPDATE OF status ON sandboxes WHEN NEW.status = 'running' BEGIN SELECT RAISE(FAIL, 'injected'); END",
        [],
    );
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    h.sql_exec("DROP TRIGGER fail_row", []);
    assert_eq!(r.status, 500, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.status_of(&name), "stopped", "the row_write failed: the row was not written");
    assert_eq!(h.on_runner(&name).0, "stopped", "the resume stopped its guest, fail closed");
    let sid = h.sid(&name);
    assert_ne!(sid, sid1, "the pending session id stayed on the row");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "nothing recorded yet");
    h.sweep(0).await;
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{sid}\"")), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "the lost session's CPU ledgered");
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 2, "once");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433);
}

/// HS-251, test 3: as the lost boot above, but a resume comes before any sweep: the lost
/// session is recorded at the resume's start, and the new one runs under its own id.
#[tokio::test]
async fn a_resume_before_the_sweep_records_the_lost_session_and_boots_its_own() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 502);
    let lost = h.sid(&name);
    // The lost boot's guest ends by itself; no sweep has run.
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    // The next resume settles the lost session before it writes its own session id and mark.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "the lost session's CPU ledgered");
    let new = h.sid(&name);
    assert_ne!(new, lost);
    assert_eq!(h.status_of(&name), "running", "the new session runs");
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'")), None, "the new boot's mark was cleared by its row_write");
    // Once: the sweep that follows adds nothing, and the new session is the row's own.
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 2);
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433);
}

/// HS-251, test 4: as the lost boot above, but a delete comes before any sweep: the lost
/// session is recorded before the guest is deleted, which would take its records with it.
#[tokio::test]
async fn a_delete_before_the_sweep_records_the_lost_session() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 502);
    let lost = h.sid(&name);
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    let vm = h.vm_id(&name);
    let r = h.call("assistant", "DELETE", &sb(&name, ""), None).await;
    assert_eq!(r.status, 204);
    assert_eq!(h.status_of(&name), "deleted");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm), "the guest was deleted");
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "recorded before the delete took the records");
}

/// HS-251: the lost boot's guest still runs when the client's retry comes. The retry stops and
/// records it, then boots its own; before, the runner refused the retry (`conflict`) with its
/// session id and mark already written over the lost boot's, which was then never recorded if the
/// guest ended before a sweep.
#[tokio::test]
async fn a_resume_while_the_lost_boots_guest_still_runs_records_it_and_boots_its_own() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 502);
    let lost = h.sid(&name);
    assert_eq!(h.on_runner(&name).0, "running", "the lost boot's guest runs");
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert_ne!(h.sid(&name), lost);
    assert_eq!((h.status_of(&name).as_str(), h.on_runner(&name).0.as_str()), ("running", "running"));
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 2, "once");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433);
}

/// HS-251: a retry that cannot settle the lost boot (the runner's answer fails) is refused and
/// writes nothing over its session id and mark; the next pass still records it.
#[tokio::test]
async fn a_resume_that_cannot_settle_the_lost_boot_leaves_its_mark() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 502);
    let (lost, vm) = (h.sid(&name), h.vm_id(&name));
    let starts = h.reqs_to("POST", "/start").len();
    h.fake.lock().unwrap().crash(&vm);
    h.fake.lock().unwrap().get_fails.insert(vm.clone(), (500, "internal"));
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert!(r.status >= 500, "{}: {}", r.status, String::from_utf8_lossy(&r.body));
    assert_eq!(h.reqs_to("POST", "/start").len(), starts, "no start was asked");
    assert_eq!(h.sid(&name), lost, "the lost boot's session id stays");
    h.fake.lock().unwrap().get_fails.clear();
    h.sweep(0).await;
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "{sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
}

/// HS-251: a delete while the lost boot's guest still runs: the runner's delete would end it and
/// take its records, so it is stopped and recorded first.
#[tokio::test]
async fn a_delete_while_the_lost_boots_guest_still_runs_records_it() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 502);
    let lost = h.sid(&name);
    assert_eq!(h.on_runner(&name).0, "running");
    assert_eq!(h.call("assistant", "DELETE", &sb(&name, ""), None).await.status, 204);
    assert_eq!(h.status_of(&name), "deleted");
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "{sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433);
}

/// HS-251, test 5: the start was refused before the guest booted: nothing is recorded, the
/// mark is cleared, and the PREVIOUS session is not charged again.
#[tokio::test]
async fn a_refused_start_records_nothing_and_clears_the_mark() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    let sid1 = h.sid(&name);
    // No slot free: the runner refuses the start before the guest boots, and the guest is
    // exactly as it was: stopped, the first session's end its last.
    h.fake.lock().unwrap().limits.slots = 0;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{}", String::from_utf8_lossy(&r.body));
    let sid = h.sid(&name);
    assert_ne!(sid, sid1, "the pending session id was written before the refused start");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433);
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 1, "nothing recorded for the refused boot");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "the previous session is not charged again");
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(h.on_runner(&name).0, "stopped");
}

/// HS-251, test 6: the mark, not the audit's silence, is the only trigger. A normally stopped
/// sandbox's audit rows are pruned after `audit.retention_days`; a sweep after that records
/// nothing again and charges nothing again.
#[tokio::test]
async fn a_normally_stopped_sandbox_whose_audit_rows_are_pruned_is_not_recorded_again() {
    // No time limit deletes the sandbox here: the unused expiry off, and the snapshot
    // expiry's max 0, which makes an omitted `snapshot_expiry_ms` no expiry at all.
    let h = start_with(|s| {
        s.replace("persistent_unused_secs = 604800", "persistent_unused_secs = 0")
            .replace("snapshot_expiration_max_ms = 604800000", "snapshot_expiration_max_ms = 0")
    })
    .await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    assert_eq!(session_rows(&h, &name).len(), 1, "the stop's own session row");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433);
    // A sweep far enough on prunes the audit (30 days' retention), and the kept sandbox stays.
    h.sweep(40 * DAY).await;
    assert_eq!(session_rows(&h, &name).len(), 0, "the audit rows are pruned");
    assert_eq!(h.status_of(&name), "stopped", "the sandbox stays");
    // And a sweep records nothing again, though the audit holds no end of this session.
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 0, "not recorded again from the audit's silence");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "not charged again");
}

/// HS-251, review finding 1: the lost boot's guest the runner has STOPPED without an end the
/// broker can read (`last_end` none) is recorded as a lost usage, as `record_end` records the
/// others': on the runner a guest's `stopped` state and its `last_end` are written together
/// (runtime.rs), so none is not "its end not told yet" and the mark may not answer "not
/// settled" for ever — before, every sweep and every resume refused to go on, and the sandbox
/// could never be resumed again.
#[tokio::test]
async fn a_lost_boot_stopped_without_its_end_is_recorded_lost_and_resumes() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 502);
    let (lost, vm) = (h.sid(&name), h.vm_id(&name));
    // The guest stopped with no end reported: as after a runner restart whose record of the
    // end was lost with it.
    {
        let mut f = h.fake.lock().unwrap();
        let vm_stopped = f.vms.get_mut(&vm).unwrap();
        vm_stopped.state = "stopped".into();
        vm_stopped.last_end = None;
    }
    assert_eq!(h.on_runner(&name).0, "stopped");
    // A resume settles the mark first: the session is recorded once, as a lost usage, and the
    // resume then boots its own.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(h.metrics().await.contains("hostside_usage_lost_total 1"), "a lost usage counted: {}", h.metrics().await);
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert!(sessions[1].contains("\"usage_lost\":true"), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "a lost usage is charged nothing");
    assert_eq!((h.status_of(&name).as_str(), h.on_runner(&name).0.as_str()), ("running", "running"), "the resume booted its own");
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'")), None, "the mark went with the recorded end");
    // Once: the sweep that follows adds nothing.
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 2, "recorded once");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433);
}

/// HS-251, review finding 3: a delete of a sandbox whose lost boot's guest the runner still
/// has is settled first, whatever the guest's state: one `stopping`, whose interrupted end the
/// stop takes up (as the runner's stop does, waiting for the guest's turn), and one that ran
/// when the settle read it but had ended by the time its stop had the turn (`conflict`: read
/// again, record). Before, both deletes went straight on and the sessions' records went with
/// the guests.
#[tokio::test]
async fn a_delete_settles_a_stopping_guest_and_one_ended_between_read_and_stop() {
    let h = start().await;
    let stopping = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &stopping).await;
    let raced = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &raced).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&stopping, "/resume"), None).await.status, 502);
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&raced, "/resume"), None).await.status, 502);
    let (s_stopping, s_raced) = (h.sid(&stopping), h.sid(&raced));
    let (vm_stopping, vm_raced) = (h.vm_id(&stopping), h.vm_id(&raced));
    // `stopping`: an end under way that never finished (its answer lost, say).
    h.fake.lock().unwrap().vms.get_mut(&vm_stopping).unwrap().state = "stopping".into();
    h.fake.lock().unwrap().end_interrupted.insert(vm_stopping.clone());
    // `raced`: running at the settle's read, ended by the time its stop had the turn.
    h.fake.lock().unwrap().end_before = Some((format!("POST /v1/vms/{vm_raced}/stop"), vm_raced.clone()));
    assert_eq!(h.call("assistant", "DELETE", &sb(&stopping, ""), None).await.status, 204);
    assert_eq!(h.call("assistant", "DELETE", &sb(&raced, ""), None).await.status, 204);
    assert_eq!(h.status_of(&stopping), "deleted");
    assert_eq!(h.status_of(&raced), "deleted");
    for (name, sid) in [(&stopping, &s_stopping), (&raced, &s_raced)] {
        let sessions = session_rows(&h, name);
        assert_eq!(sessions.len(), 2, "{name}: the first stop's row and the lost boot's: {sessions:?}");
        assert!(sessions[1].contains(&format!("\"session\":\"{sid}\"")), "{sessions:?}");
    }
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 4 * 1433, "both settled sessions' CPU ledgered");
}

/// HS-251, review finding 4: the mark is cleared in the same transaction that records the end
/// (`App::stray_ended`), also when it finds the end already in the audit: a clear that fails
/// commits nothing, so an end is never in the audit with its mark left behind it — audit rows
/// are pruned, and a later settle of a mark that outlived its end charges the session again.
/// Before, the end committed and the clear was a statement of its own whose failure was
/// logged and ignored: the first sweep below recorded the session and left the mark.
#[tokio::test]
async fn a_stray_end_and_its_mark_clear_commit_together() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 502);
    let lost = h.sid(&name);
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    // The clear of the mark fails: nothing of the end may commit with it.
    h.sql_exec(
        "CREATE TRIGGER fail_mark BEFORE UPDATE OF boot_asked_ms ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END",
        [],
    );
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 1, "the end did not commit without the clear: {:#?}", session_rows(&h, &name));
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "nothing charged");
    assert_ne!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'")), None, "the mark is left, for the next pass");
    h.sql_exec("DROP TRIGGER fail_mark", []);
    h.sweep(0).await;
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the next pass records it, once: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433);
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'")), None, "the mark went with the end");
}

/// HS-251, review finding 5: a settle whose stop the runner refuses, or never answers, comes
/// back as the stop's own error, as a start's failure would be answered: a 500 the runner
/// answered is `broker_upstream` with its status and code, a lost answer `broker_upstream`
/// without them. Before, the failure was collapsed into "not settled" and the resume answered
/// the broker's own conflict mapping, `broker_internal`, accusing the broker of a call the
/// runner refused.
#[tokio::test]
async fn a_settling_stops_failure_is_answered_as_the_stops_error() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 502);
    let (lost, vm) = (h.sid(&name), h.vm_id(&name));
    assert_eq!(h.on_runner(&name).0, "running");
    let starts = h.reqs_to("POST", "/start").len();
    // The stop the settle asks for fails with a 500 the runner answered.
    h.fake.lock().unwrap().fail_on = Some((format!("POST /v1/vms/{vm}/stop"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["upstream_status"], 500, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["upstream_code"], "internal", "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(h.reqs_to("POST", "/start").len(), starts, "no start was asked");
    assert_eq!(h.sid(&name), lost, "the lost boot's session id stays");
    // An answer that never comes is the same shape, without the runner's words.
    h.fake.lock().unwrap().fail_on = None;
    h.fake.lock().unwrap().lose_reply = Some(format!("POST /v1/vms/{vm}/stop"));
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"]["message"], "the runner did not answer a resume", "{}", String::from_utf8_lossy(&r.body));
    h.fake.lock().unwrap().lose_reply = None;
    // Settled once the stop answers: the lost session recorded, the retry boots its own.
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let sessions = session_rows(&h, &name);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433);
    assert_eq!(h.status_of(&name), "running");
}

/// HS-251, review finding 6: a start the runner refused before it booted anything clears its
/// mark there and then. Every 4xx of the runner's `start` is returned before `boot`, so a 4xx
/// refusal proves nothing was booted; a mark left on one would take a guest whose
/// `started_ms` stands at or past the mark (the same millisecond, a runner's clock a hair
/// ahead) for the refused boot's, and charge the session before it a second time.
#[tokio::test]
async fn a_refused_start_clears_its_mark_at_once() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    let sid1 = h.sid(&name);
    // The stopped guest's `started_ms` is at the mark a refused resume would write.
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&name)).unwrap().started_ms = Some(hostsided::now_ms() + 60_000);
    // The runner refuses the start before it boots anything: no slot free.
    h.fake.lock().unwrap().limits.slots = 0;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_quota"), "{}", String::from_utf8_lossy(&r.body));
    let pending = h.sid(&name);
    assert_ne!(pending, sid1, "the pending session id was written before the refused start");
    assert_eq!(h.sql::<Option<i64>>(&format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'")), None, "the refused start's mark went at once");
    h.fake.lock().unwrap().limits.slots = 8;
    h.sweep(0).await;
    assert_eq!(session_rows(&h, &name).len(), 1, "the earlier session is not recorded again");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433, "nor charged again");
    assert_eq!(h.sid(&name), pending, "the pending session id stays on the row, harmless now");
}

/// HS-251: the lost start still waits for the guest's turn on the runner, so a read shows the
/// guest `stopped`, never booted past the mark. The settle's stop comes after that start: its
/// session is recorded, by a sweep, a retry and a delete alike.
#[tokio::test]
async fn a_lost_start_still_queued_on_the_runner_is_recorded() {
    for by in ["sweep", "resume", "delete"] {
        let h = start().await;
        let name = h.create("assistant", json!({"persistent": true})).await;
        h.stop("assistant", &name).await;
        let vm = h.vm_id(&name);
        // No answer to the start, which the runner has not begun.
        h.fake.lock().unwrap().fail_on = Some((format!("POST /v1/vms/{vm}/start"), 500, json!({"error": {"code": "internal", "message": "no"}})));
        assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 502);
        h.fake.lock().unwrap().fail_on = None;
        h.fake.lock().unwrap().start_queued.insert(vm);
        let lost = h.sid(&name);
        assert_eq!(h.on_runner(&name).0, "stopped", "{by}: not begun");
        match by {
            "sweep" => h.sweep(0).await,
            "resume" => assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 200),
            _ => assert_eq!(h.call("assistant", "DELETE", &sb(&name, ""), None).await.status, 204),
        }
        let sessions = session_rows(&h, &name);
        assert_eq!(sessions.len(), 2, "{by}: {sessions:?}");
        assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{by}: {sessions:?}");
        assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "{by}");
    }
}

/// HS-251: a start refused with `conflict` says the guest runs, not that nothing booted: the mark
/// stays, and the next pass settles it.
#[tokio::test]
async fn a_start_refused_with_conflict_keeps_its_mark() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    let vm = h.vm_id(&name);
    let mark = format!("SELECT boot_asked_ms FROM sandboxes WHERE name = '{name}'");
    h.fake.lock().unwrap().fail_on = Some((format!("POST /v1/vms/{vm}/start"), 409, json!({"error": {"code": "conflict", "message": "the guest is running"}})));
    assert!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status >= 400);
    h.fake.lock().unwrap().fail_on = None;
    assert!(h.sql::<Option<i64>>(&mark).is_some(), "kept");
    h.sweep(0).await;
    assert_eq!(h.sql::<Option<i64>>(&mark), None, "the guest never booted: cleared");
    assert_eq!(session_rows(&h, &name).len(), 1);
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433);
}

#[tokio::test]
async fn idle_sandboxes_are_stopped() {
    let h = start().await;
    let plain = h.create("assistant", json!({})).await;
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.sweep(9 * MIN).await;
    assert!(h.notices("assistant").await.is_empty());
    h.sweep(10 * MIN + SLACK).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["stopped/idle", "stopped/idle"]);
    assert_eq!(
        (ns[0]["sandbox"].as_str(), ns[0]["persistent"].as_bool()),
        (Some(plain.as_str()), Some(false))
    );
    assert_eq!(
        (ns[1]["sandbox"].as_str(), ns[1]["persistent"].as_bool()),
        (Some(kept.as_str()), Some(true))
    );
    assert_eq!(h.status_of(&plain), "deleted");
    assert_eq!(h.status_of(&kept), "stopped");
    let r = h.call("assistant", "GET", &sb(&kept, ""), None).await;
    assert_eq!(r.json()["snapshot"]["size_bytes"], 183500800);
}

/// HS-140: the network a sandbox's guest uses is use the broker does not see: the proxy's
/// names and the capability calls, granted and refused alike. Before an idle stop the sweep
/// asks the runner for the session's network counts, and a total that rose since its last
/// look is a touch. The fake's guest reports capability calls as its caps, granted and
/// `too_large`-refused, and proxy traffic as its names, granted and `not_in_names`-refused.
fn set_caps(h: &H, name: &str, granted: u64, refused: u64) {
    let vm = h.vm_id(name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().next_caps = json!({
        "github.pr": {"granted": granted, "refused": {"too_large": refused}},
    });
}

fn set_names(h: &H, name: &str, granted: u64, refused: u64) {
    let vm = h.vm_id(name);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().next_names = json!({
        "registry.npmjs.org": {"granted": granted, "refused": {"not_in_names": refused}},
    });
}

/// `last_used` back far enough that the next sweep finds the sandbox idle.
fn backdate(h: &H, name: &str) {
    h.sql_exec(
        "UPDATE sandboxes SET last_used = ?1 WHERE name = ?2",
        rusqlite::params![hostsided::now() - 700, name],
    );
}

/// Whether the row's `last_used` is within the idle time: a touch moved it.
fn touched(h: &H, name: &str) -> bool {
    let last: i64 = h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    hostsided::now() - last < 600
}

#[tokio::test]
async fn network_activity_since_the_last_look_keeps_an_idle_sandbox_running() {
    let h = start().await;
    let calling = h.create("assistant", json!({"persistent": true})).await;
    let quiet = h.create("assistant", json!({"persistent": true})).await;
    set_caps(&h, &calling, 2, 1);
    backdate(&h, &calling);
    backdate(&h, &quiet);
    let looks = h.reqs_to("GET", "/network").len();
    h.sweep(0).await;
    // The first look finds a session that has called a capability: a rise from the nothing a
    // broker that has just started knows (as after a restart, below). Touched, not stopped.
    // A session that used no network is idle as before. Both are asked: the sweep cannot know
    // which made calls without asking.
    assert_eq!(h.status_of(&calling), "running");
    assert!(touched(&h, &calling), "touched for its calls");
    assert_eq!(h.status_of(&quiet), "stopped", "no network activity: idle as before");
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 2, "asked about each about to be stopped");
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["stopped/idle"]);
    assert_eq!(ns[0]["sandbox"], quiet.as_str());

    // The count rose between passes (a refusal is a call too): touched again, not stopped.
    set_caps(&h, &calling, 3, 2);
    backdate(&h, &calling);
    h.sweep(0).await;
    assert_eq!(h.status_of(&calling), "running");
    assert!(touched(&h, &calling), "touched again");
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 3);
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle"]);

    // The count did not rise: idle, stopped, as before.
    backdate(&h, &calling);
    h.sweep(0).await;
    assert_eq!(h.status_of(&calling), "stopped");
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 4);
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["stopped/idle", "stopped/idle"]);
    assert_eq!(ns[1]["sandbox"], calling.as_str());
}

/// The proxy's traffic counts too (the owner's decision of 2026-12-14, after the capability
/// calls did): a sandbox whose guest only polls through the proxy, with no capability call,
/// is kept while its names' counts rise, refusals included, and stopped once they hold still.
#[tokio::test]
async fn proxy_traffic_alone_since_the_last_look_keeps_an_idle_sandbox_running() {
    let h = start().await;
    let polling = h.create("assistant", json!({"persistent": true})).await;
    let quiet = h.create("assistant", json!({"persistent": true})).await;
    set_caps(&h, &polling, 0, 0);
    set_names(&h, &polling, 1, 0);
    backdate(&h, &polling);
    backdate(&h, &quiet);
    let looks = h.reqs_to("GET", "/network").len();
    h.sweep(0).await;
    assert_eq!(h.status_of(&polling), "running", "a name granted: use");
    assert!(touched(&h, &polling));
    assert_eq!(h.status_of(&quiet), "stopped", "nothing crossed the proxy: idle as before");
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 2);
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle"]);

    // Only a refused name more (a guest asking for what its profile does not allow): a rise too.
    set_names(&h, &polling, 1, 2);
    backdate(&h, &polling);
    h.sweep(0).await;
    assert_eq!(h.status_of(&polling), "running", "refused names count too");
    assert!(touched(&h, &polling), "touched again");
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 3);
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle"]);

    // The names held still and no capability was called: idle, stopped.
    backdate(&h, &polling);
    h.sweep(0).await;
    assert_eq!(h.status_of(&polling), "stopped");
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 4);
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle", "stopped/idle"]);
}

/// A broker that starts again knows nothing of the totals it saw: its first look at a session
/// that used the network is a rise, so an agent calling across the restart is never stopped by
/// it, where the broker that went would have stopped it; the look after that judges as before.
#[tokio::test]
async fn a_restarted_brokers_first_look_at_a_session_with_activity_is_a_rise() {
    let h = start().await;
    let calling = h.create("assistant", json!({"persistent": true})).await;
    set_caps(&h, &calling, 4, 0);
    backdate(&h, &calling);
    h.sweep(0).await;
    assert_eq!(h.status_of(&calling), "running", "the first look");
    let again = restart(&h, |s| s).await;
    backdate(&h, &calling);
    sweep_on(&again, 0).await;
    assert_eq!(h.status_of(&calling), "running", "the same count, but a broker that never saw it: a rise");
    assert!(touched(&h, &calling));
    backdate(&h, &calling);
    sweep_on(&again, 0).await;
    assert_eq!(h.status_of(&calling), "stopped", "not risen since its own last look");
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle"]);
}

/// A runner that will not say a sandbox's counts: the idle stop goes on as before, and says so
/// in the log.
#[tokio::test]
async fn an_idle_sandbox_whose_runner_will_not_say_its_counts_is_stopped_as_before() {
    let h = start().await;
    let calling = h.create("assistant", json!({"persistent": true})).await;
    set_caps(&h, &calling, 2, 1);
    backdate(&h, &calling);
    h.fake
        .lock()
        .unwrap()
        .fail_on = Some(("/network".into(), 500, json!({"error": {"code": "internal", "message": "down"}})));
    h.sweep(0).await;
    assert_eq!(h.status_of(&calling), "stopped");
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle"]);
    assert_eq!(h.reqs_to("GET", "/network").len(), 1, "asked, and refused");
}

/// A sandbox kept for its network use is held to its network's deadline all the same (round 3:
/// the keep used to skip the rest of the pass for it, so with `idle_secs` no longer than the
/// sweep's interval a polling sandbox's network was never cut): in the same pass, one past its
/// open limit is cut and one inside the warning window is warned, neither stopped for idle.
#[tokio::test]
async fn a_sandbox_kept_for_its_network_use_is_held_to_its_network_deadline() {
    let h = start_with(|s| docs_and_npm(s).replace("idle_secs = 99999", "idle_secs = 60")).await;
    let cut = h.create("assistant", json!({"profile": "docs", "persistent": true})).await;
    let warn = h.create("assistant", json!({"profile": "docs", "persistent": true})).await;
    for (name, back) in [(&cut, 15 * MIN + SLACK), (&warn, 700)] {
        set_caps(&h, name, 2, 0);
        backdate(&h, name);
        h.sql_exec("UPDATE sandboxes SET net_since = net_since - ?1 WHERE name = ?2", rusqlite::params![back, name]);
    }
    h.sweep(0).await;
    let ns = h.notices("assistant").await;
    let mut got = kinds(&ns);
    got.sort();
    assert_eq!(got, ["done/cut_network", "warning/cut_network"], "both in the pass that kept them");
    for n in &ns {
        assert!(n["sandbox"] == cut.as_str() || n["sandbox"] == warn.as_str());
    }
    assert_eq!(h.status_of(&cut), "running", "kept for activity, not stopped for idle");
    assert_eq!(h.status_of(&warn), "running");
    assert_eq!(h.on_runner(&cut).1, Vec::<String>::new(), "the one past its limit: cut");
    assert_eq!(h.on_runner(&warn).1.len(), 2, "the one inside the window: still open");
    assert!(touched(&h, &cut) && touched(&h, &warn), "both touched for their calls");
}

/// The sweep's reads of the counts before an idle stop have one budget, a short wait of their own
/// (10 s; 300 ms here, set for the test), not the runner call's 180 s: a read whose answer
/// stalls past it is given up on and that sandbox is stopped as before, while the other
/// candidates' reads, made at once with it, are answered in the same pass (round 5: the reads
/// go at once; until round 4 the next candidate on the runner was not asked at all; round 6:
/// one budget for them all, not one each).
#[tokio::test]
async fn a_network_read_that_stalls_is_given_up_on_within_the_sweeps_own_wait() {
    let h = start().await;
    let stalled = h.create("assistant", json!({"persistent": true})).await;
    let next = h.create("assistant", json!({"persistent": true})).await;
    backdate(&h, &stalled);
    backdate(&h, &next);
    h.app.set_network_read_wait(Duration::from_millis(300));
    let vm = h.vm_id(&stalled);
    // The stalled one's read: the status and head, half the body, and the rest never comes.
    h.fake.lock().unwrap().stall_body = Some(format!("GET /v1/vms/{vm}/network"));
    let started = std::time::Instant::now();
    h.sweep(0).await;
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300), "waited out its own wait: {took:?}");
    assert!(took < Duration::from_secs(5), "not the runner call's 180 s limit: {took:?}");
    assert_eq!(h.status_of(&stalled), "stopped", "a stalled read: stopped as before");
    assert_eq!(h.status_of(&next), "stopped", "and the next candidate handled in the same pass");
    let mut got = kinds(&h.notices("assistant").await);
    got.sort();
    assert_eq!(got, ["stopped/idle", "stopped/idle"]);
    assert_eq!(h.reqs_to("GET", "/network").len(), 2, "both asked, at once: neither waits for the other");
}

/// A row that stops running while the sweep's read waits (gone, stopped or deleted by a path
/// that takes no lock) is left alone (round 4; since round 5 the read is made under no row lock,
/// and the row is read under `hold()` once the reads are over): no idle stop, and no network
/// warning or cut either, though its open network would otherwise be due in this pass.
#[tokio::test]
async fn a_row_no_longer_running_after_the_read_is_left_alone() {
    let h = start().await;
    let name = h.create("assistant", json!({"profile": "docs", "persistent": true})).await;
    backdate(&h, &name);
    // Its network is past its limit: a cut would be due in this pass.
    h.sql_exec(
        "UPDATE sandboxes SET net_since = net_since - ?1 WHERE name = ?2",
        rusqlite::params![15 * MIN + SLACK, &name],
    );
    let held = Hold::new(format!("GET /v1/vms/{}/network", h.vm_id(&name)));
    h.fake.lock().unwrap().holds.push(held.clone());
    let names_calls = h.reqs_to("PUT", "/names").len();
    let app = h.app.clone();
    let sweep = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now()).await });
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified()).await.expect("the sweep's read of the counts");
    // Gone while the read waits.
    h.sql_exec("UPDATE sandboxes SET status = 'gone' WHERE name = ?1", rusqlite::params![&name]);
    held.open.notify_one();
    tokio::time::timeout(Duration::from_secs(10), sweep).await.unwrap().unwrap();
    assert_eq!(h.status_of(&name), "gone");
    assert_eq!(h.reqs_to("PUT", "/names").len(), names_calls, "its network is not cut");
    assert_eq!(h.on_runner(&name).1.len(), 2, "still open on the runner");
    assert!(h.notices("assistant").await.is_empty(), "no notice: neither stopped nor cut");
}

/// Three idle candidates on one runner whose reads stall past the wait, and a fourth on it whose
/// counts rise (round 5; it replaces `a_stalled_runner_is_asked_once_a_pass`, whose skip of a
/// stalled runner stopped that runner's active guests too, the runner's read being per guest):
/// the reads go at once within one budget (round 6), so the pass takes about one wait, not
/// three; the fourth is asked all the same, and kept and touched; the three are stopped as
/// before.
#[tokio::test]
async fn stalled_reads_take_one_wait_and_the_active_guest_beside_them_is_kept() {
    let h = start_with(|s| {
        s.replace("max_running = 3\n", "max_running = 5\n").replace("max_persistent = 2\n", "max_persistent = 4\n")
    })
    .await;
    let mut stalled = vec![];
    for _ in 0..3 {
        stalled.push(h.create("assistant", json!({"persistent": true})).await);
    }
    let calling = h.create("assistant", json!({"persistent": true})).await;
    set_caps(&h, &calling, 2, 0);
    for name in stalled.iter().chain([&calling]) {
        backdate(&h, name);
    }
    // Long, so that three waits are told from one on a busy machine too.
    let wait = Duration::from_secs(3);
    h.app.set_network_read_wait(wait);
    // Each of the three: its read reaches the runner, which holds its answer until the sweep
    // has given up on it.
    let mut holds = vec![];
    for name in &stalled {
        let held = Hold::new(format!("GET /v1/vms/{}/network", h.vm_id(name)));
        h.fake.lock().unwrap().holds.push(held.clone());
        holds.push(held);
    }
    let looks = h.reqs_to("GET", "/network").len();
    let started = std::time::Instant::now();
    h.sweep(0).await;
    let took = started.elapsed();
    assert!(took >= wait, "one wait: {took:?}");
    assert!(took < 3 * wait, "one wait for the three, not one each: {took:?}");
    for (name, held) in stalled.iter().zip(&holds) {
        assert_eq!(h.status_of(name), "stopped", "its read stalled: stopped as before");
        held.open.notify_one();
    }
    assert_eq!(h.status_of(&calling), "running", "asked all the same, and kept for its counts");
    assert!(touched(&h, &calling));
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 4, "each of the four asked once");
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle"; 3]);
}

/// More stalled reads than the sweep ever had in flight at once (round 7: no limit in flight
/// any more, since round 6's 64 would have left the candidates behind it unread, and stopped
/// them), and an active sandbox listed after them all: every candidate is asked, the active one
/// is kept and touched, the stalled ones are stopped as before, and the pass takes about one
/// wait, the one budget all the reads share.
#[tokio::test]
async fn every_candidate_is_read_whatever_the_stalled_reads_before_it() {
    let h = start_with(|s| {
        s.replace("max_running = 3\n", "max_running = 80\n").replace("max_persistent = 2\n", "max_persistent = 80\n")
    })
    .await;
    // Room for them all at the runner: its slots and its disks.
    {
        let mut fake = h.fake.lock().unwrap();
        fake.limits.slots = 80;
        fake.limits.disks_max_bytes = 1 << 40;
        fake.limits.state_free_bytes = 1 << 40;
    }
    let mut stalled = vec![];
    for _ in 0..70 {
        stalled.push(h.create("assistant", json!({"persistent": true})).await);
    }
    // Created last, so listed last: behind every stalled read.
    let calling = h.create("assistant", json!({"persistent": true})).await;
    set_caps(&h, &calling, 2, 0);
    for name in stalled.iter().chain([&calling]) {
        backdate(&h, name);
    }
    h.app.set_network_read_wait(Duration::from_millis(1000));
    let mut holds = vec![];
    for name in &stalled {
        let held = Hold::new(format!("GET /v1/vms/{}/network", h.vm_id(name)));
        h.fake.lock().unwrap().holds.push(held.clone());
        holds.push(held);
    }
    let looks = h.reqs_to("GET", "/network").len();
    let started = std::time::Instant::now();
    h.sweep(0).await;
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(1000), "one wait: {took:?}");
    // Allow for load while distinguishing one ~1 s budget from 70 separate 1 s budgets.
    assert!(took < Duration::from_secs(10), "one budget for them all, not one each: {took:?}");
    for (name, held) in stalled.iter().zip(&holds) {
        assert_eq!(h.status_of(name), "stopped", "its read did not finish: stopped as before");
        held.open.notify_one();
    }
    assert_eq!(h.status_of(&calling), "running", "listed last, read all the same, and kept for its counts");
    assert!(touched(&h, &calling));
    assert_eq!(h.reqs_to("GET", "/network").len(), looks + 71, "every candidate asked");
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/idle"; 70]);
}

/// The touch from a read is for the session read, and only while the row still runs it (round 7;
/// the review's finding 2 of round 6: the read waits under no row lock, and a late answer touched
/// the row by its id alone). The rising reads of three rows are held at the runner. Meanwhile one
/// row is stopped and another stopped and resumed into a new session; `last_used` and
/// `delete_warned` of both are then set by hand, so that a touch (to now, to 0) would show. On
/// release the third row, still running the session it read, is touched; the other two are not.
#[tokio::test]
async fn a_late_rising_read_touches_neither_a_stopped_row_nor_a_new_session() {
    let h = start().await;
    let stopped = h.create("assistant", json!({"persistent": true})).await;
    let resumed = h.create("assistant", json!({"persistent": true})).await;
    let running = h.create("assistant", json!({})).await;
    let mut holds = vec![];
    for name in [&stopped, &resumed, &running] {
        set_caps(&h, name, 2, 0);
        backdate(&h, name);
        let held = Hold::new(format!("GET /v1/vms/{}/network", h.vm_id(name)));
        h.fake.lock().unwrap().holds.push(held.clone());
        holds.push(held);
    }
    let app = h.app.clone();
    let sweep = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now()).await });
    for held in &holds {
        tokio::time::timeout(Duration::from_secs(10), held.reached.notified()).await.expect("the sweep's read of the counts");
    }
    // Meanwhile: one row stopped, another stopped and resumed into a new session. (The runner
    // computed each held answer before the hold: a live rise, of the session that ran then.)
    h.stop("assistant", &stopped).await;
    h.stop("assistant", &resumed).await;
    let r = h.call("assistant", "POST", &sb(&resumed, "/resume"), None).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // Set by hand after the stops' own touches, so that one more would show.
    let stale = hostsided::now() - 100;
    for name in [&stopped, &resumed] {
        h.sql_exec(
            "UPDATE sandboxes SET last_used = ?1, delete_warned = 1 WHERE name = ?2",
            rusqlite::params![stale, name],
        );
    }
    for held in &holds {
        held.open.notify_one();
    }
    tokio::time::timeout(Duration::from_secs(10), sweep).await.unwrap().unwrap();
    for name in [&stopped, &resumed] {
        let (last, warned): (i64, i64) = h
            .db()
            .query_row("SELECT last_used, delete_warned FROM sandboxes WHERE name = ?1", rusqlite::params![name], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((last, warned), (stale, 1), "{name}: a late answer touched a row no longer running the session read");
    }
    assert_eq!(h.status_of(&stopped), "stopped");
    assert_eq!(h.status_of(&resumed), "running");
    assert!(touched(&h, &running), "still running the session it read: touched");
    assert_eq!(h.status_of(&running), "running", "and so not stopped");
    assert_eq!(h.reqs_to("GET", "/network").len(), 3, "each asked once");
}

/// A rise seen while the row is busy is kept (round 6; the review's finding 2: the round-5 loop
/// touched only a row idle and not busy at its turn, and discarded the rise otherwise). The
/// touch is made when the read sees it, busy or not: a detached command runs, the sweep reads a
/// rise and moves `last_used` though the row is busy; once the command has ended, the next pass
/// finds the row within `idle_secs` of that touch and does not stop it; one past it, with the
/// counts flat, does.
#[tokio::test]
async fn a_rise_seen_while_busy_touches_the_row_and_keeps_it_from_the_next_idle_stop() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    // A detached command that runs until the test lets it go: the row is busy meanwhile.
    h.fake.lock().unwrap().programs.insert(
        "held".into(),
        Program::Held { stdout: b"working\n".to_vec(), exit: 0 },
    );
    let r = h
        .call("assistant", "POST", &sb(&name, "/commands"), Some(json!({"command": "held", "detach": true})))
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    set_caps(&h, &name, 2, 0);
    backdate(&h, &name);
    h.sweep(0).await;
    assert!(touched(&h, &name), "touched for its calls, though a command runs");
    let touch: i64 = h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    assert_eq!(h.status_of(&name), "running");
    assert!(h.notices("assistant").await.is_empty(), "busy: not stopped, and nothing else");

    // The command ends. Its end touches the row too (the watcher's): that touch is set aside
    // here, that the next pass judge the read's alone.
    h.fake.lock().unwrap().release = true;
    let running = format!("SELECT COUNT(*) FROM commands WHERE id = '{id}' AND status = 'running'");
    h.until("the command's end", |h| h.sql::<i64>(&running) == 0).await;
    h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name = ?2", rusqlite::params![touch, &name]);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "running", "within idle_secs of the touch: not stopped");
    // (The command's end has its own notice, `cmd_finished`.)
    assert!(h.notices("assistant").await.iter().all(|n| n["type"] != "stopped"), "no idle stop");

    // Past the touch, the counts flat (the same two): idle, stopped as before.
    backdate(&h, &name);
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "stopped");
    assert!(kinds(&h.notices("assistant").await).contains(&"stopped/idle".to_string()));
}

#[tokio::test]
async fn a_stopped_non_persistent_sandbox_left_behind_is_deleted() {
    let h = start_with(|s| s.replace("delete_delay_ms = 0", "delete_delay_ms = 600000")).await;
    let name = h.create("assistant", json!({})).await;
    h.stop("assistant", &name).await;
    assert_eq!(
        h.status_of(&name),
        "stopped",
        "the background delete is still waiting"
    );
    h.sweep(0).await;
    assert_eq!(h.status_of(&name), "deleted");
    assert!(h.notices("assistant").await.is_empty(), "no notice for this one");
}

#[tokio::test]
async fn an_open_stream_or_a_running_command_is_not_idle() {
    let h = std::sync::Arc::new(start().await);
    let name = h.create("assistant", json!({})).await;
    // A detached command that takes a while: the sandbox is not idle.
    h.fake.lock().unwrap().programs.insert(
        "e2e".into(),
        Program::Slow { every_ms: 1500, lines: 2, exit: 0 },
    );
    let r = h
        .call(
            "assistant",
            "POST",
            &sb(&name, "/commands"),
            Some(json!({"command": "e2e", "detach": true})),
        )
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    let h2 = h.clone();
    let path = sb(&name, &format!("/commands/{id}/logs"));
    let t = tokio::spawn(async move { h2.call("assistant", "GET", &path, None).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    h.sweep(11 * MIN).await;
    assert_eq!(h.status_of(&name), "running", "a command runs: not idle");
    let r = t.await.unwrap();
    assert_eq!(
        r.body.iter().filter(|b| **b == b'\n').count(),
        3,
        "two lines and the exit code"
    );
    h.sweep(11 * MIN).await;
    assert_eq!(h.status_of(&name), "deleted", "idle once the command ended");
}

#[tokio::test]
async fn open_networks_are_warned_then_cut() {
    let h = start_with(|s| s.replace("idle_secs = 600", "idle_secs = 99999")).await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    h.create("assistant", json!({})).await; // deny-all: never warned
    h.sweep(9 * MIN).await;
    assert!(h.notices("assistant").await.is_empty());
    h.sweep(10 * MIN + SLACK).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network"]);
    let w = &ns[0];
    assert_eq!(
        (
            w["profile"].as_str(),
            w["open_min"].as_i64(),
            w["in_min"].as_i64()
        ),
        (Some("deps-npm"), Some(10), Some(5))
    );
    h.sweep(12 * MIN).await;
    assert_eq!(h.notices("assistant").await.len(), 1, "warned once");
    h.sweep(15 * MIN + SLACK).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network", "done/cut_network"]);
    assert_eq!(ns[1]["profile"], "deny-all");
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new());
    let r = h.call("assistant", "GET", &sb(&name, ""), None).await;
    assert_eq!(r.json()["profile"], "deny-all");
    h.sweep(30 * MIN).await;
    assert_eq!(
        h.notices("assistant").await.len(),
        2,
        "nothing more once deny-all"
    );
}

#[tokio::test]
async fn the_network_clock_is_wall_clock_since_leaving_deny_all() {
    let h = start_with(|s| s.replace("idle_secs = 600", "idle_secs = 99999")).await;
    let name = h.create("chatbot-a", json!({"profile": "github"})).await;
    let set = |p: &str| Some(json!({"profile": p}));
    // Opened 14 minutes ago; switching between open profiles doesn't reset it.
    h.db()
        .execute("UPDATE sandboxes SET net_since = net_since - 840", [])
        .unwrap();
    assert_eq!(
        h.call(
            "chatbot-a",
            "PUT",
            &sb(&name, "/profile"),
            set("deps-rust")
        )
        .await
        .status,
        200
    );
    // Run past the 15-minute mark, not on it: the sweep's clock is the wall clock, and on a
    // loaded WSL2 guest it has been seen to step back by about two seconds, which at the exact
    // threshold would leave the network open for one more pass (a warning, no cut).
    h.sweep(MIN + SLACK).await;
    assert_eq!(kinds(&h.notices("chatbot-a").await), ["done/cut_network"]);
    // Out of deny-all again: a fresh 15 minutes.
    assert_eq!(
        h.call("chatbot-a", "PUT", &sb(&name, "/profile"), set("deps-py"))
            .await
            .status,
        200
    );
    h.sweep(9 * MIN).await;
    assert_eq!(h.notices("chatbot-a").await.len(), 1);
}

/// `deps-npm` may stay open four hours; every other profile keeps `[sweep]`'s 15 minutes.
fn long_npm(s: String) -> String {
    s.replace("idle_secs = 600", "idle_secs = 99999").replace(
        "[profiles.deps-npm]\nallow = [\"registry.npmjs.org\"]",
        "[profiles.deps-npm]\nallow = [\"registry.npmjs.org\"]\nopen_secs = 14400",
    )
}

#[tokio::test]
async fn a_profile_may_keep_the_network_open_longer() {
    let h = start_with(long_npm).await;
    let name = h.create("assistant", json!({"profile": "deps-npm"})).await;
    let other = h.create("assistant", json!({"profile": "docs"})).await;
    // The global 15 minutes cuts the other one, not this one.
    h.sweep(16 * MIN).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["done/cut_network"]);
    assert_eq!(h.on_runner(&other).1, Vec::<String>::new());
    assert_eq!(h.on_runner(&name).1, vec!["registry.npmjs.org".to_string()]);
    ack_all(&h, "assistant").await;
    h.sweep(4 * HOUR - 6 * MIN).await;
    assert!(h.notices("assistant").await.is_empty(), "no warning before 5 minutes ahead of the cut");
    h.sweep(4 * HOUR - 5 * MIN + SLACK).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network"]);
    assert_eq!(ns[0]["sandbox"], name.as_str());
    assert_eq!(ns[0]["open_min"].as_i64(), Some(235));
    assert_eq!(ns[0]["in_min"].as_i64(), Some(5));
    h.sweep(4 * HOUR + SLACK).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network", "done/cut_network"]);
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new());
}

#[tokio::test]
async fn a_switch_between_open_profiles_is_held_to_the_new_profiles_limit() {
    let h = start_with(docs_and_npm).await;
    let set = |p: &str| Some(json!({"profile": p}));
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    // Open 14 minutes on a 15-minute profile, then onto the four-hour one:
    // the same clock, the longer limit, so it is not cut a minute on.
    h.db().execute("UPDATE sandboxes SET net_since = net_since - 840", []).unwrap();
    assert_eq!(h.call("assistant", "PUT", &sb(&name, "/profile"), set("deps-npm")).await.status, 200);
    h.sweep(2 * MIN).await;
    assert!(h.notices("assistant").await.is_empty());
    assert_eq!(h.sql::<i64>("SELECT net_since IS NOT NULL FROM sandboxes"), 1);
    // And back to a 15-minute profile when the clock is past it: cut at once.
    h.db().execute("UPDATE sandboxes SET net_since = net_since - 3600", []).unwrap();
    assert_eq!(h.call("assistant", "PUT", &sb(&name, "/profile"), set("docs")).await.status, 200);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["done/cut_network"]);
}

#[tokio::test]
async fn a_warning_given_under_one_limit_is_given_again_under_another() {
    let h = start_with(docs_and_npm).await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    h.db().execute("UPDATE sandboxes SET net_since = net_since - 700", []).unwrap();
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    ack_all(&h, "assistant").await;
    let r = h.call("assistant", "PUT", &sb(&name, "/profile"), Some(json!({"profile": "deps-npm"}))).await;
    assert_eq!(r.status, 200);
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 900, "kept: the warning was given under 900 s");
    h.sweep(MIN).await;
    assert!(h.notices("assistant").await.is_empty(), "far from the four-hour cut");
    // Back inside deps-npm's warning period (warned from 14100 s open of its 14400 s): the stored
    // limit is docs', 900, so the warning under deps-npm's limit is given again.
    h.db().execute("UPDATE sandboxes SET net_since = net_since - 13400", []).unwrap();
    h.sweep(SLACK).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 4 * 3600, "now the warning under deps-npm's limit");
}

/// `docs` as the base config has it, `deps-npm` four hours, and the assistant may switch between
/// them (`own-profiles`), as the test above does.
fn docs_and_npm(s: String) -> String {
    long_npm(s).replacen("[clients.assistant]\n", "[clients.assistant]\nwiden = \"own-profiles\"\n", 1)
}

const DOCS: &str = "[profiles.docs]\nallow = [\"registry.npmjs.org\", \"docs.rs\"]";

/// `docs` with an `open_secs` of its own.
fn docs_open(secs: i64) -> String {
    format!("[profiles.docs]\nallow = [\"registry.npmjs.org\", \"docs.rs\"]\nopen_secs = {secs}")
}

/// `from` replaced by `to` in a config, which must hold it.
fn replace_once(text: String, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from} is not in the config");
    let mut out = text.replace(from, to);
    if to.is_empty() {
        if let Some(name) = from.strip_prefix("[profiles.").and_then(|n| n.split(']').next()) {
            out = out.replace(&format!(", \"{name}\""), "").replace(&format!("\"{name}\", "), "");
        }
    }
    out
}

/// A limit lengthened by a config edit and a restart: a warning given under the old limit is
/// not the warning for the new one, so the new limit's warning period gets its own.
#[tokio::test]
async fn a_limit_lengthened_by_an_edited_profile_is_warned_again() {
    let h = start_with(docs_and_npm).await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 700", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    // Restarted with docs held for 1800 s: the warning period starts at 1500 s open.
    let again = restart(&h, |t| replace_once(t, DOCS, &docs_open(1800))).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 830", []);
    sweep_on(&again, 0).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network", "warning/cut_network"]);
    assert_eq!(ns[1]["sandbox"], name.as_str());
    assert_eq!((ns[1]["open_min"].as_i64(), ns[1]["in_min"].as_i64()), (Some(25), Some(5)));
}

/// The same on a list: its limit is the smallest of its profiles', so lengthening `docs` lengthens it.
#[tokio::test]
async fn a_limit_lengthened_by_an_edited_member_of_a_list_is_warned_again() {
    let h = start_with(docs_and_npm).await;
    let name = h.create("assistant", json!({"profiles": ["docs", "deps-npm"]})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 700", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let again = restart(&h, |t| replace_once(t, DOCS, &docs_open(1800))).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 830", []);
    sweep_on(&again, 0).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network", "warning/cut_network"]);
    assert_eq!(ns[1]["sandbox"], name.as_str());
    assert_eq!((ns[1]["open_min"].as_i64(), ns[1]["in_min"].as_i64()), (Some(25), Some(5)));
}

/// A profile removed from the config by a restart: its sandbox's limit falls back to the sweep's
/// 900 s (the profile counts as one without `open_secs`), so the warning given under 600 s is
/// given again at 600 s open.
#[tokio::test]
async fn a_limit_lengthened_by_a_removed_profile_is_warned_again() {
    let h = start_with(|s| docs_and_npm(s).replace(DOCS, &docs_open(600))).await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 350", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let again = restart(&h, |t| replace_once(t, &docs_open(600), "")).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 280", []);
    sweep_on(&again, 0).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network", "warning/cut_network"]);
    assert_eq!(ns[1]["sandbox"], name.as_str());
    assert_eq!((ns[1]["open_min"].as_i64(), ns[1]["in_min"].as_i64()), (Some(10), Some(5)));
}

/// The same for a list: `docs` removed from ["docs", "deps-npm"] falls the list back to 900 s.
#[tokio::test]
async fn a_limit_lengthened_by_a_removed_member_of_a_list_is_warned_again() {
    let h = start_with(|s| docs_and_npm(s).replace(DOCS, &docs_open(600))).await;
    let name = h.create("assistant", json!({"profiles": ["docs", "deps-npm"]})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 350", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let again = restart(&h, |t| replace_once(t, &docs_open(600), "")).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 280", []);
    sweep_on(&again, 0).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network", "warning/cut_network"]);
    assert_eq!(ns[1]["sandbox"], name.as_str());
    assert_eq!((ns[1]["open_min"].as_i64(), ns[1]["in_min"].as_i64()), (Some(10), Some(5)));
}

/// A limit shortened by a config edit: the clock is already past the new limit, so the next sweep
/// cuts the network (SPEC.md, *The network clock and profile limits*), and no second warning is given.
#[tokio::test]
async fn a_limit_shortened_by_a_config_edit_cuts_at_the_next_sweep() {
    let h = start_with(docs_and_npm).await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 700", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let again = restart(&h, |t| replace_once(t, DOCS, &docs_open(600))).await;
    sweep_on(&again, 0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network", "done/cut_network"]);
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new());
}

/// A resume after a restart on a config that lengthened a profile's limit keeps the stored limit
/// (a resume takes no profile: it re-reads the stored list), so the warning given under the old
/// limit is not the one for the new: the sweep gives the warning under the new limit again.
#[tokio::test]
async fn a_resume_after_a_restart_keeps_the_stored_limit_and_warns_under_the_new_one() {
    let h = start_with(docs_and_npm).await;
    let name = h.create("assistant", json!({"profile": "docs", "persistent": true})).await;
    let sid = h.sid(&name);
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 700", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let again = restart(&h, |t| replace_once(t, DOCS, &docs_open(1800))).await;
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(h.sid(&name), sid, "already running: the same session");
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 900, "the resume keeps the stored limit");
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 830", []);
    sweep_on(&again, 0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network", "warning/cut_network"]);
}

/// A limit shortened by a config edit into its warning period, the network still inside the new
/// limit: the warning given under the old limit is not the one for the new, so it is given again.
/// Warned under 1800 s (from 1500 s); restarted at 1680 s (warning from 1380 s); the clock at 1550 s
/// is 170 s into the new period and 130 s short of the cut.
#[tokio::test]
async fn a_limit_shortened_by_a_config_edit_into_its_warning_period_is_warned_again() {
    let h = start_with(|s| docs_and_npm(s).replace(DOCS, &docs_open(1800))).await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 1530", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let again = restart(&h, |t| replace_once(t, &docs_open(1800), &docs_open(1680))).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 20", []);
    sweep_on(&again, 0).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network", "warning/cut_network"]);
    assert_eq!(ns[1]["sandbox"], name.as_str());
    assert_eq!((ns[1]["open_min"].as_i64(), ns[1]["in_min"].as_i64()), (Some(25), Some(3)));
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 1680);
}

/// `[sweep].network_open_secs` edited at a restart, for a sandbox on a profile with no `open_secs`
/// of its own: the limit it is held against is the sweep's, so a warning under 900 s is given
/// again under 1800 s, inside its warning period (from 1500 s, the clock at 1530 s).
#[tokio::test]
async fn a_sweep_network_open_secs_lengthened_at_a_restart_is_warned_again() {
    let h = start_with(docs_and_npm).await;
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 700", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let again = restart(&h, |t| replace_once(t, "network_open_secs = 900", "network_open_secs = 1800")).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 830", []);
    sweep_on(&again, 0).await;
    let ns = h.notices("assistant").await;
    assert_eq!(kinds(&ns), ["warning/cut_network", "warning/cut_network"]);
    assert_eq!(ns[1]["sandbox"], name.as_str());
    assert_eq!((ns[1]["open_min"].as_i64(), ns[1]["in_min"].as_i64()), (Some(25), Some(5)));
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 1800);
}

/// A row an older release left with `net_warned = 1` (the flag), open and inside its warning
/// period: one warning at the next sweep, under its limit, and no more while it stays so.
#[tokio::test]
async fn a_row_warned_under_an_older_release_is_warned_once_under_its_limit() {
    let h = start_with(docs_and_npm).await;
    h.create("assistant", json!({"profile": "docs"})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 700, net_warned = 1", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 900);
    h.sweep(MIN).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"], "no second warning");
}

/// Switched away and back inside the first limit's warning period: the first warning still says
/// the truth (the network has been open since then), so no second one is given.
#[tokio::test]
async fn a_switch_away_and_back_keeps_the_warning_given_under_the_first_limit() {
    let h = start_with(docs_and_npm).await;
    let set = |p: &str| Some(json!({"profile": p}));
    let name = h.create("assistant", json!({"profile": "docs"})).await;
    h.sql_exec("UPDATE sandboxes SET net_since = net_since - 700", []);
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    assert_eq!(h.call("assistant", "PUT", &sb(&name, "/profile"), set("deps-npm")).await.status, 200);
    assert_eq!(h.call("assistant", "PUT", &sb(&name, "/profile"), set("docs")).await.status, 200);
    h.sweep(MIN).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"], "no second warning inside the first period");
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 900, "the warning given under 900 s");
}

#[tokio::test]
async fn resuming_a_running_sandbox_keeps_the_network_clock() {
    let h = start_with(|s| s.replace("idle_secs = 600", "idle_secs = 99999")).await;
    let name = h
        .create("assistant", json!({"profile": "deps-npm", "persistent": true}))
        .await;
    let sid = h.sid(&name);
    h.db()
        .execute("UPDATE sandboxes SET net_since = net_since - 840", [])
        .unwrap();
    h.sweep(0).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["warning/cut_network"]);
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(h.sid(&name), sid, "already running: the same session");
    assert!(h.reqs_to("POST", "/start").is_empty(), "nothing booted");
    assert_eq!(h.sql::<i64>("SELECT net_warned FROM sandboxes"), 900, "the warning given under 900 s, kept");
    h.sweep(MIN + SLACK).await;
    assert_eq!(
        kinds(&h.notices("assistant").await),
        ["warning/cut_network", "done/cut_network"]
    );
}

#[tokio::test]
async fn a_cut_that_does_not_hold_stops_the_guest() {
    let h = start_with(|s| s.replace("idle_secs = 600", "idle_secs = 99999")).await;
    let name = h.create("assistant", json!({"profile": "open"})).await;
    // The runner will not take the names swap: the broker stops the guest.
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((format!("PUT /v1/vms/{vm}/names"), 500, json!({"error": {"code": "internal"}})));
    h.sweep(15 * MIN + SLACK).await;
    assert_eq!(kinds(&h.notices("assistant").await), ["stopped/sweep"]);
    assert!(
        !h.fake.lock().unwrap().vms.contains_key(&h.vm_id(&name)),
        "stopped, then deleted"
    );
    assert_eq!(ends(&h.metrics().await)["cut_network"], 1);
}

#[tokio::test]
async fn persistent_reminders_warning_and_delete() {
    let h = start().await;
    let name = h
        .create(
            "chatbot-b",
            json!({"persistent": true, "profile": "github"}),
        )
        .await;
    h.stop("chatbot-b", &name).await;
    h.sweep(22 * HOUR).await;
    assert!(h.notices("chatbot-b").await.is_empty());
    h.sweep(23 * HOUR + SLACK).await;
    let ns = h.notices("chatbot-b").await;
    assert_eq!(kinds(&ns), ["reminder/"]);
    let n = &ns[0];
    assert_eq!(
        (
            n["status"].as_str(),
            n["profile"].as_str(),
            n["persistent"].as_bool()
        ),
        (Some("stopped"), Some("github"), Some(true))
    );
    h.sweep(23 * HOUR + 10 * MIN).await;
    assert_eq!(
        h.notices("chatbot-b").await.len(),
        1,
        "not again within the interval"
    );
    ack_all(&h, "chatbot-b").await;
    h.sweep(2 * DAY).await;
    assert_eq!(
        kinds(&h.notices("chatbot-b").await),
        ["reminder/"],
        "daily, acked or not"
    );
    ack_all(&h, "chatbot-b").await;
    h.sweep(6 * DAY + SLACK).await;
    assert_eq!(
        kinds(&h.notices("chatbot-b").await),
        ["warning/delete", "reminder/"]
    );
    ack_all(&h, "chatbot-b").await;
    let vm = h.vm_id(&name);
    h.sweep(7 * DAY + SLACK).await;
    let ns = h.notices("chatbot-b").await;
    assert_eq!(
        (kinds(&ns), ns[0]["action"].as_str()),
        (vec!["done/delete".to_string()], Some("delete"))
    );
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm), "its workspace too");
    assert_eq!(h.reqs_to("DELETE", &format!("/v1/vms/{vm}")).len(), 1);
    assert_eq!(h.status_of(&name), "deleted");
}

/// A kept workspace's own expiry (the stop's time plus the create's
/// `snapshot_expiry_ms`) comes before the seven unused days when it is
/// shorter: warned a day before, deleted then.
#[tokio::test]
async fn a_kept_workspace_is_deleted_at_its_expiry() {
    let h = start().await;
    let name = h
        .create("chatbot-b", json!({"persistent": true, "snapshot_expiry_ms": 2 * DAY * 1000}))
        .await;
    h.stop("chatbot-b", &name).await;
    h.sweep(HOUR).await;
    assert!(h.notices("chatbot-b").await.is_empty());
    h.sweep(DAY + MIN).await;
    assert_eq!(kinds(&h.notices("chatbot-b").await), ["warning/delete", "reminder/"]);
    ack_all(&h, "chatbot-b").await;
    let vm = h.vm_id(&name);
    h.sweep(2 * DAY + MIN).await;
    assert_eq!(kinds(&h.notices("chatbot-b").await)[0], "done/delete");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm), "its workspace with it");
    assert_eq!(h.status_of(&name), "deleted");
}

#[tokio::test]
async fn use_resets_the_delete_warning() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.sweep(6 * DAY + SLACK).await;
    assert!(kinds(&h.notices("assistant").await).contains(&"warning/delete".to_string()));
    let r = h.call("assistant", "POST", &sb(&name, "/resume"), None).await;
    assert_eq!(r.status, 200);
    assert_eq!(h.sql::<i64>("SELECT delete_warned FROM sandboxes"), 0);
    h.db()
        .execute("UPDATE sandboxes SET last_used = last_used - 60", [])
        .unwrap();
    h.sweep(7 * DAY - 120).await; // from the original clock this would delete
    assert!(h.fake.lock().unwrap().vms.contains_key(&h.vm_id(&name)));
}

/// The client's notices of a deletion, as `type/action`, the reminders left out.
async fn of_delete(h: &H, client: &str) -> Vec<String> {
    kinds(&h.notices(client).await).into_iter().filter(|k| k.ends_with("/delete")).collect()
}

/// The harness's config with no kept workspace expiry (`snapshot_expiration_max_ms` 0), so
/// that only the unused time deletes a sandbox however far a test moves the clock.
fn no_expiry(s: String) -> String {
    s.replace("snapshot_expiration_max_ms = 604800000\n", "")
}

/// The time a deletion's warning gave a sandbox, as the row holds it (0: none stands).
fn warned_until(h: &H, name: &str) -> i64 {
    h.sql(&format!("SELECT delete_warned FROM sandboxes WHERE name = '{name}'"))
}

/// A kept sandbox already unused past `persistent_unused_secs` when that time is made shorter,
/// or turned on from 0, across a restart of the broker, is not deleted at the first pass: it is
/// warned then, and deleted a full warning period later.
#[tokio::test]
async fn a_shorter_unused_time_across_a_restart_warns_before_it_deletes() {
    for (case, from, to, used) in [("seven days to one", "604800", "86400", 3 * DAY), ("turned on from 0", "0", "604800", 30 * DAY)] {
        let h = start_with(|s| s.replace("persistent_unused_secs = 604800", &format!("persistent_unused_secs = {from}"))).await;
        let name = h.create("assistant", json!({"persistent": true})).await;
        h.stop("assistant", &name).await;
        used_ago(&h, &name, used);
        h.sweep(0).await;
        assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("stopped".to_string(), vec![]), "{case}: within its time before the restart");
        let r = restart(&h, |s| s.replace(&format!("persistent_unused_secs = {from}\n"), &format!("persistent_unused_secs = {to}\n"))).await;
        sweep_on(&r, 0).await;
        assert_eq!(h.status_of(&name), "stopped", "{case}: not deleted at the first pass");
        let ns: Vec<Value> = h.notices("assistant").await.into_iter().filter(|n| n["type"] == "warning").collect();
        assert_eq!((ns.len(), ns[0]["action"].as_str(), ns[0]["in_min"].as_i64()), (1, Some("delete"), Some(DAY / 60)), "{case}: warned of a full period");
        let until = warned_until(&h, &name);
        assert!((until - hostsided::now() - DAY).abs() <= SLACK, "{case}: the row holds the time the warning gave: {until}");
        sweep_on(&r, DAY - HOUR).await;
        assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await.len()), ("stopped".to_string(), 1), "{case}: kept within it, and warned once");
        sweep_on(&r, DAY + SLACK).await;
        assert_eq!(h.status_of(&name), "deleted", "{case}: deleted at the time the warning gave");
        assert_eq!(of_delete(&h, "assistant").await, ["warning/delete", "done/delete"], "{case}");
    }
}

/// The host off across the whole warning period: the first pass after finds a sandbox past its
/// time and never warned, and warns it; a use after that warning takes it back.
#[tokio::test]
async fn a_sandbox_past_its_time_with_no_warning_is_warned_first() {
    let h = start_with(no_expiry).await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.sweep(5 * DAY).await;
    assert_eq!(of_delete(&h, "assistant").await, Vec::<String>::new());
    // Off from the fifth day to the tenth.
    h.sweep(10 * DAY).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("stopped".to_string(), vec!["warning/delete".to_string()]));
    h.sweep(11 * DAY - HOUR).await;
    assert_eq!(h.status_of(&name), "stopped", "within the warning's period");
    h.sweep(11 * DAY + SLACK).await;
    assert_eq!(h.status_of(&name), "deleted", "a full period after the warning");

    // The same, with a use after the warning: it is taken back, and nothing is deleted then.
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    used_ago(&h, &name, 10 * DAY);
    ack_all(&h, "assistant").await;
    h.sweep(0).await;
    assert_eq!(of_delete(&h, "assistant").await, ["warning/delete"]);
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 200);
    h.stop("assistant", &name).await;
    assert_eq!(warned_until(&h, &name), 0, "a use takes the warning back");
    h.sweep(DAY + SLACK).await;
    assert_eq!(h.status_of(&name), "stopped", "used since: not deleted at the time the warning gave");
}

/// An unused time made shorter after the warning was given does not bring the deletion forward
/// of the time the warning gave.
#[tokio::test]
async fn a_time_shortened_after_the_warning_keeps_the_warnings_time() {
    let h = start_with(no_expiry).await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    h.sweep(6 * DAY + SLACK).await;
    assert_eq!(of_delete(&h, "assistant").await, ["warning/delete"]);
    let r = restart(&h, |s| s.replace("persistent_unused_secs = 604800", "persistent_unused_secs = 86400")).await;
    sweep_on(&r, 6 * DAY + 2 * MIN).await;
    assert_eq!(h.status_of(&name), "stopped", "five days past the new time, but not yet the warning's");
    sweep_on(&r, 7 * DAY - HOUR).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await.len()), ("stopped".to_string(), 1), "kept, and not warned again");
    sweep_on(&r, 7 * DAY + 2 * SLACK).await;
    assert_eq!(h.status_of(&name), "deleted", "at the warning's time");
}

/// An operator's release gives a sandbox past its time a full warning period, and never brings
/// forward a later time a warning standing from before the hold gave: here the warning period
/// was made shorter across a restart. Its notice says the time that stands, and `last_used`
/// stays the last use.
#[tokio::test]
async fn a_release_keeps_the_later_time_of_a_warning_from_before() {
    let h = start_ctl_with(no_expiry).await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    used_ago(&h, &name, 8 * DAY);
    let used: i64 = h.sql(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'"));
    h.sweep(0).await;
    let until = warned_until(&h, &name);
    assert!(until > hostsided::now() + DAY - SLACK, "warned: {until}");
    let r = restart(&h, |s| s.replace("persistent_warn_secs = 86400", "persistent_warn_secs = 3600")).await;
    h.sql_exec("UPDATE sandboxes SET held = 1 WHERE name = ?1", [&name]);
    ack_all(&h, "assistant").await;
    let released = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/release"), None).await;
    assert_eq!(released.json()["changed"], true);
    assert_eq!(warned_until(&h, &name), until, "the earlier warning's time stands");
    let ns = h.notices("assistant").await;
    assert_eq!(of_delete(&h, "assistant").await, ["warning/delete"]);
    let in_min = ns.iter().find(|n| n["type"] == "warning").unwrap()["in_min"].as_i64().unwrap();
    assert!((in_min - (until - hostsided::now() + 59) / 60).abs() <= 1, "the time that stands, not an hour: {in_min}");
    assert_eq!(h.sql::<i64>(&format!("SELECT last_used FROM sandboxes WHERE name = '{name}'")), used, "a release is no use");
    sweep_on(&r, 2 * HOUR).await;
    assert_eq!(h.status_of(&name), "stopped", "past the hour the release would give");
    sweep_on(&r, DAY + SLACK).await;
    assert_eq!(h.status_of(&name), "deleted");
}

/// With `persistent_warn_secs = 0` no warning is given, and a sandbox past its time is deleted
/// at the first pass, as before. A warning from an older broker, which stored 1 for it, is a time
/// long past: the sandbox is judged by its time alone.
#[tokio::test]
async fn with_no_warning_period_or_an_older_warning_a_sandbox_is_deleted_at_its_time() {
    let h = start_with(|s| s.replace("persistent_warn_secs = 86400", "persistent_warn_secs = 0")).await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    used_ago(&h, &name, 8 * DAY);
    h.sweep(0).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("deleted".to_string(), vec!["done/delete".to_string()]));

    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    used_ago(&h, &name, 8 * DAY);
    h.sql_exec("UPDATE sandboxes SET delete_warned = 1 WHERE name = ?1", [&name]);
    h.sweep(0).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("deleted".to_string(), vec!["done/delete".to_string()]));
}

/// A kept workspace's own expiry, the client's choice, does not wait for a warning: found past
/// it by the first pass after the host was off across its warning, it is deleted then.
#[tokio::test]
async fn a_kept_workspace_past_its_own_expiry_is_deleted_without_waiting() {
    let h = start().await;
    let name = h.create("chatbot-b", json!({"persistent": true, "snapshot_expiry_ms": 2 * DAY * 1000})).await;
    h.stop("chatbot-b", &name).await;
    h.sweep(HOUR).await;
    h.sweep(2 * DAY + MIN).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "chatbot-b").await), ("deleted".to_string(), vec!["done/delete".to_string()]));
}

/// A warning given while a resume waits for room (the sweep's, of the old expiry) is taken back by
/// the resume: the sandbox is warned again before it is deleted for the time unused since.
#[tokio::test]
async fn a_resume_takes_back_a_warning_given_while_it_waited() {
    let h = start_with(no_expiry).await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    // The warning lands between the resume's first touch and its boot.
    h.sql_exec("CREATE TRIGGER warned AFTER UPDATE OF boot_asked_ms ON sandboxes WHEN NEW.boot_asked_ms IS NOT NULL
                BEGIN UPDATE sandboxes SET delete_warned = 12345 WHERE id = NEW.id; END", []);
    assert_eq!(h.call("assistant", "POST", &sb(&name, "/resume"), None).await.status, 200);
    h.sql_exec("DROP TRIGGER warned", []);
    assert_eq!(warned_until(&h, &name), 0);
    h.stop("assistant", &name).await;
    used_ago(&h, &name, 8 * DAY);
    h.sweep(0).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("stopped".to_string(), vec!["warning/delete".to_string()]));
}

/// With no warning period a release gives none and records none: turned on again before the next
/// pass, the sandbox is warned first. With the longest one the config takes, the row stays
/// readable and nothing is deleted.
#[tokio::test]
async fn a_release_with_no_warning_period_and_with_the_longest() {
    for warn in ["0", "-3600", "9223362036854775807"] {
        let h = start_ctl_with(|s| s.replace("persistent_warn_secs = 86400", &format!("persistent_warn_secs = {warn}"))).await;
        let name = h.create("assistant", json!({"persistent": true})).await;
        h.stop("assistant", &name).await;
        used_ago(&h, &name, 8 * DAY);
        h.sql_exec("UPDATE sandboxes SET held = 1 WHERE name = ?1", [&name]);
        let released = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/release"), None).await;
        assert_eq!(released.json()["changed"], true, "{warn}");
        assert_eq!(h.call("assistant", "GET", &sb(&name, ""), None).await.status, 200, "{warn}: readable");
        used_ago(&h, &name, 8 * DAY);
        if warn.len() > 5 {
            h.sweep(0).await;
            // The release's warning, taken back by the read above, then the pass's.
            assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("stopped".to_string(), vec!["warning/delete".to_string(); 2]));
            continue;
        }
        assert_eq!((warned_until(&h, &name), of_delete(&h, "assistant").await), (0, vec![]), "{warn}");
        let r = restart(&h, |s| s.replace(&format!("persistent_warn_secs = {warn}"), "persistent_warn_secs = 86400")).await;
        sweep_on(&r, 0).await;
        assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("stopped".to_string(), vec!["warning/delete".to_string()]), "{warn}");
    }
}

/// A warning whose write the row does not take is not given, and the sandbox is not deleted for
/// its unused time, however long the writes fail; the first pass that writes it warns.
#[tokio::test]
async fn a_warning_not_written_is_not_given_and_nothing_is_deleted() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &name).await;
    used_ago(&h, &name, 8 * DAY);
    h.sql_exec("CREATE TRIGGER fail_write BEFORE UPDATE OF delete_warned ON sandboxes BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    h.sweep(0).await;
    h.sweep(2 * DAY).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("stopped".to_string(), vec![]), "neither warned nor deleted");
    h.sql_exec("DROP TRIGGER fail_write", []);
    h.sweep(2 * DAY).await;
    assert_eq!((h.status_of(&name), of_delete(&h, "assistant").await), ("stopped".to_string(), vec!["warning/delete".to_string()]));
    h.sweep(3 * DAY + SLACK).await;
    assert_eq!(h.status_of(&name), "deleted");
}

#[tokio::test]
async fn stale_creates_fail_and_stale_notices_count() {
    // A notice is stale after five minutes here, so the sweep's clock moves minutes, not days.
    let h = start_with(|s| s.replace("delete_delay_ms = 0", "delete_delay_ms = 0\nnotice_stale_secs = 300")).await;
    h.db()
        .execute(
            "INSERT INTO sandboxes (name, agent, profile, persistent, vcpus, created, last_used, status, reminded)
             VALUES ('sw-assistant-99', 'assistant', 'deny-all', 0, 1, 0, 0, 'starting', 0)",
            [],
        )
        .unwrap();
    h.create("assistant", json!({})).await;
    h.sweep(11 * MIN).await; // and an idle notice
    assert_eq!(h.status_of("sw-assistant-99"), "failed");
    h.sweep(17 * MIN).await;
    let m = h.metrics().await;
    assert!(
        m.contains("hostside_stale_notices{client=\"assistant\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("hostside_unacked_notices{client=\"assistant\"} 1"),
        "{m}"
    );
    // The gauge is of the sweep's month, which in a month's last minutes is not the one the
    // CPU was charged in: so it is held to the ledger's days of that month.
    let month = hostsided::month(hostsided::now() + 17 * MIN);
    let charged = h.sql::<i64>(&format!("SELECT COALESCE(SUM(cpu_ms), 0) FROM usage WHERE agent = 'assistant' AND day LIKE '{month}-%'"));
    assert!(m.contains(&format!("hostside_cpu_ms_month{{client=\"assistant\"}} {charged}")), "{charged}: {m}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 1433);
    assert_eq!(h.sql::<i64>("SELECT stale_logged FROM notices"), 1);
}

/// Every `hostside_guest_ends_total` series, by its reason.
fn ends(metrics: &str) -> std::collections::BTreeMap<String, i64> {
    metrics
        .lines()
        .filter_map(|l| l.strip_prefix("hostside_guest_ends_total{reason=\""))
        .map(|l| {
            let (reason, n) = l.split_once("\"} ").unwrap();
            (reason.to_string(), n.parse().unwrap())
        })
        .collect()
}

/// The series of one runner's gauge, if it is there.
fn gauge(metrics: &str, family: &str, runner: &str) -> Option<i64> {
    let head = format!("{family}{{runner=\"{runner}\"}} ");
    metrics.lines().find_map(|l| l.strip_prefix(head.as_str())).map(|n| n.parse().unwrap())
}

#[tokio::test]
async fn the_runners_health_is_read_by_the_sweep_never_by_a_scrape() {
    let h = start().await;
    let healths = |h: &H| h.reqs_to("GET", "/v1/health").len();
    let m = h.metrics().await;
    assert_eq!(gauge(&m, "hostside_runner_up", "host1"), None, "nothing before a sweep");
    let a = h.create("assistant", json!({})).await;
    let b = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &b).await;
    h.sweep(0).await;
    assert_eq!(healths(&h), 1, "one health a sweep");
    for _ in 0..3 {
        h.metrics().await;
    }
    assert_eq!(healths(&h), 1, "a scrape asks the runner nothing");
    let m = h.metrics().await;
    let (slots, state) = {
        let f = h.fake.lock().unwrap();
        (f.limits.slots as i64, f.limits.state_free_bytes)
    };
    let disks = 2 * (2048 << 20);
    for (family, want) in [
        ("hostside_runner_up", 1),
        ("hostside_runner_slots_free", slots - 1),
        ("hostside_runner_guests_running", 1),
        ("hostside_runner_state_free_bytes", state - disks),
        ("hostside_runner_disks_bytes", disks),
        ("hostside_runner_mem_available_bytes", 8 << 30),
        ("hostside_runner_mem_budget_free_bytes", (3584 - 704) << 20),
        ("hostside_runner_kvm", 1),
    ] {
        assert_eq!(gauge(&m, family, "host1"), Some(want), "{family}: {m}");
    }
    // The runner's name is the only label: nothing of a sandbox's.
    let runner_lines: Vec<&str> = m.lines().filter(|l| l.starts_with("hostside_runner_")).collect();
    assert_eq!(runner_lines.len(), 8, "{runner_lines:?}");
    assert!(runner_lines.iter().all(|l| l.contains("{runner=\"host1\"} ")), "{runner_lines:?}");
    assert!(!m.contains(&a) && !m.contains(&b) && !m.contains(&h.tag()), "{m}");

    // A runner that does not answer its health: up 0, and no figures of an
    // earlier pass.
    h.fake.lock().unwrap().fail_on = Some(("GET /v1/health".into(), 500, json!({"error": {"code": "internal"}})));
    h.sweep(0).await;
    let m = h.metrics().await;
    assert_eq!(gauge(&m, "hostside_runner_up", "host1"), Some(0));
    assert!(!m.contains("hostside_runner_slots_free") && !m.contains("hostside_runner_disks_bytes"), "{m}");
    // Nor its list.
    h.fake.lock().unwrap().fail_on = Some(("GET /v1/vms ".into(), 500, json!({"error": {"code": "internal"}})));
    let before = healths(&h);
    h.sweep(0).await;
    assert_eq!(healths(&h), before, "a runner that did not answer its list is not asked its health: one timeout a sweep, not two");
    let m = h.metrics().await;
    assert_eq!(gauge(&m, "hostside_runner_up", "host1"), Some(0));
    assert_eq!(gauge(&m, "hostside_runner_guests_running", "host1"), None);
    h.sweep(0).await;
    let m = h.metrics().await;
    assert_eq!(gauge(&m, "hostside_runner_up", "host1"), Some(1), "back");
    assert_eq!(gauge(&m, "hostside_runner_guests_running", "host1"), Some(1));
}

/// A guest the host's OOM killer killed, as the runner says it: the sweep's notice, the metric
/// and the audit's session row all say `out_of_memory`, and a crash beside it stays `crash`.
#[tokio::test]
async fn an_out_of_memory_end_has_its_own_word_in_the_notice_the_metric_and_the_audit() {
    let h = start().await;
    let oom = h.create("assistant", json!({"persistent": true})).await;
    let crashed = h.create("assistant", json!({"persistent": true})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.out_of_memory(&h.vm_id(&oom));
        f.crash(&h.vm_id(&crashed));
    }
    h.sweep(0).await;
    assert_eq!((h.status_of(&oom).as_str(), h.status_of(&crashed).as_str()), ("stopped", "stopped"));
    let mut said = kinds(&h.notices("assistant").await);
    said.sort();
    assert_eq!(said, ["stopped/crash", "stopped/out_of_memory"]);
    let counted: Vec<_> = ends(&h.metrics().await).into_iter().filter(|(_, n)| *n > 0).collect();
    assert_eq!(counted, [("crash".to_string(), 1), ("out_of_memory".to_string(), 1)]);
    let session = |name: &str| {
        h.sql::<String>(&format!("SELECT details FROM audit WHERE kind = 'session' AND sandbox = '{name}'"))
    };
    let d: Value = serde_json::from_str(&session(&oom)).unwrap();
    assert_eq!((d["end"].as_str(), d["runner_reason"].as_str()), (Some("out_of_memory"), Some("out_of_memory")), "{d}");
    let d: Value = serde_json::from_str(&session(&crashed)).unwrap();
    assert_eq!((d["end"].as_str(), d["runner_reason"].as_str()), (Some("crash"), Some("crash")), "{d}");
}

#[tokio::test]
async fn every_sessions_end_is_counted_by_its_reason() {
    let h = start().await;
    let words = [
        "stop", "delete", "idle", "cut_network", "create_failed", "create_undone", "timeout", "crash",
        "out_of_memory", "host_restart", "halt", "stray", "gone", "other",
    ];
    let zero: std::collections::BTreeMap<String, i64> = words.iter().map(|w| (w.to_string(), 0)).collect();
    assert_eq!(ends(&h.metrics().await), zero, "every word from the start");
    let counted = |m: &str| ends(m).into_iter().filter(|(_, n)| *n > 0).collect::<Vec<_>>();
    let one = |w: &str| (w.to_string(), 1);

    // The client's stop, and its delete of a running sandbox.
    let kept = h.create("assistant", json!({"persistent": true})).await;
    h.stop("assistant", &kept).await;
    let gone = h.create("assistant", json!({})).await;
    assert_eq!(h.call("assistant", "DELETE", &sb(&gone, ""), None).await.status, 204);
    // A stop of a stopped sandbox ends nothing.
    h.call("assistant", "POST", &sb(&kept, "/stop"), None).await;
    assert_eq!(counted(&h.metrics().await), [one("delete"), one("stop")]);

    // Ends the runner saw first, then the sweep: the runner's word wins.
    let vm = |n: &str| h.vm_id(n);
    let timed = h.create("assistant", json!({})).await;
    let crashed = h.create("assistant", json!({})).await;
    let halted = h.create("assistant", json!({})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm(&timed)).unwrap().deadline_ms = Some(1);
        f.tick();
        f.crash(&vm(&crashed));
        f.stop_vm(&vm(&halted));
    }
    h.sweep(0).await;
    let restarted = h.create("assistant", json!({})).await;
    let lost = h.create("assistant", json!({})).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.remove(&vm(&lost));
        f.restart();
    }
    h.sweep(0).await;
    assert_eq!(h.status_of(&restarted), "deleted");
    assert_eq!(
        counted(&h.metrics().await),
        [one("crash"), one("delete"), one("gone"), one("halt"), one("host_restart"), one("stop"), one("timeout")]
    );
    // Seen twice, counted once.
    h.sweep(0).await;
    // The sweep's own stop.
    let idle = h.create("assistant", json!({})).await;
    h.sweep(10 * MIN + SLACK).await;
    assert_eq!(h.status_of(&idle), "deleted");
    let m = h.metrics().await;
    assert_eq!(
        counted(&m),
        [one("crash"), one("delete"), one("gone"), one("halt"), one("host_restart"), one("idle"), one("stop"), one("timeout")]
    );
    assert_eq!(ends(&m).len(), words.len(), "closed words only: {m}");
}

// Disk-pressure retention: no time expiry by default, LRU reclamation
// instead (notes/workspace-retention.md).

/// Every `hostside_sweep_actions_total` series, by its action.
fn actions(metrics: &str) -> std::collections::BTreeMap<String, i64> {
    metrics
        .lines()
        .filter_map(|l| l.strip_prefix("hostside_sweep_actions_total{action=\""))
        .map(|l| {
            let (action, n) = l.split_once("\"} ").unwrap();
            (action.to_string(), n.parse().unwrap())
        })
        .collect()
}

/// `[runners.host1]` gains disk-pressure keys; the config is otherwise the
/// harness's own.
fn with_reclaim(s: String, keys: &str) -> String {
    assert!(s.contains("[runners.host1]\nsocket = "));
    s.replacen("[runners.host1]\nsocket = ", &format!("[runners.host1]\n{keys}socket = "), 1)
}

/// A sandbox's `last_used`, set straight in the table: its age, in seconds,
/// from now.
fn used_ago(h: &H, name: &str, secs: i64) {
    let n = h.sql_exec(
        "UPDATE sandboxes SET last_used = ?1 WHERE name = ?2",
        rusqlite::params![hostsided::now() - secs, name],
    );
    assert_eq!(n, 1, "{name} in the table");
}

const GIB: i64 = 1 << 30;

/// The code's defaults, not the harness's pin: the tests below that are
/// about the defaults take this config.
fn start_defaults() -> impl std::future::Future<Output = H> {
    start_with(|s| {
        s.replace("persistent_unused_secs = 604800", "persistent_unused_secs = 0")
            .replace("snapshot_expiration_max_ms = 604800000\n", "")
    })
}

/// The defaults set no time expiry at all: a stopped persistent sandbox
/// unused for 90 days is neither deleted nor warned, and a stop under the
/// defaults stores no workspace expiry.
#[tokio::test]
async fn defaults_keep_a_workspace_past_ninety_idle_days() {
    let h = start_defaults().await;
    let name = h
        .create("chatbot-b", json!({"persistent": true, "profile": "github"}))
        .await;
    h.stop("chatbot-b", &name).await;
    let vm = h.vm_id(&name);
    assert_eq!(
        h.sql::<Option<i64>>(&format!(
            "SELECT snapshot_expires FROM sandboxes WHERE name = '{name}'"
        )),
        None,
        "no expiry stored"
    );
    h.sweep(90 * DAY + SLACK).await;
    assert_eq!(h.status_of(&name), "stopped", "kept, whatever its idle days");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm), "its workspace too");
    assert!(
        h.reqs_to("DELETE", &format!("/v1/vms/{vm}")).is_empty(),
        "no delete was asked of the runner"
    );
    assert!(
        h.notices("chatbot-b").await.iter().all(|n| n["action"] != json!("delete")),
        "no delete warning, no delete done: {:?}", h.notices("chatbot-b").await
    );
}

/// The snapshot expiry still deletes on its own when the idle expiry is
/// off: an explicit `snapshot_expiry_ms` is honored whatever the defaults.
#[tokio::test]
async fn the_snapshot_expiry_holds_without_the_idle_one() {
    let h = start_defaults().await;
    let name = h
        .create(
            "chatbot-b",
            json!({"persistent": true, "profile": "github", "snapshot_expiry_ms": 2 * DAY * 1000}),
        )
        .await;
    h.stop("chatbot-b", &name).await;
    h.sweep(DAY + MIN).await;
    assert_eq!(
        kinds(&h.notices("chatbot-b").await)[0],
        "warning/delete",
        "warned a day before, no idle limit involved"
    );
    ack_all(&h, "chatbot-b").await;
    let vm = h.vm_id(&name);
    h.sweep(2 * DAY + MIN).await;
    assert_eq!(h.status_of(&name), "deleted", "its own expiry deletes it");
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm));
}

/// A per-client override: the global default deletes after a day; the
/// client's own 0 keeps its sandboxes for good.
#[tokio::test]
async fn a_client_may_opt_out_of_the_idle_expiry() {
    let h = start_with(|s| {
        let s = s.replace("persistent_unused_secs = 604800", "persistent_unused_secs = 86400");
        // The two bots' blocks are identical but for their names, and
        // chatbot-a's comes first.
        s.replacen(
            "persistent_allowed = true\nmax_persistent = 3",
            "persistent_allowed = true\nmax_persistent = 3\npersistent_unused_secs = 0",
            1,
        )
    })
    .await;
    let a = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    let b = h.create("chatbot-b", json!({"persistent": true, "profile": "github"})).await;
    h.stop("chatbot-a", &a).await;
    h.stop("chatbot-b", &b).await;
    // Warned at the first pass, a day before its deletion.
    h.sweep(MIN).await;
    h.sweep(DAY + 2 * MIN).await;
    assert_eq!(h.status_of(&a), "stopped", "its own 0: idle time never deletes it");
    assert_eq!(h.status_of(&b), "deleted", "the global default still deletes it");
}

/// Disk pressure on the runner's state filesystem: the stopped persistent
/// sandboxes go least-recently-used first, and the pass stops once the
/// target is reached; a running sandbox is never a candidate.
#[tokio::test]
async fn disk_pressure_reclaims_stopped_workspaces_lru() {
    let h = start_with(|s| {
        // The running sandbox is aged to the acceptance scenario's 10 hours;
        // the idle stop is held off so nothing disturbs its runningness.
        with_reclaim(s, "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n")
            .replace("idle_secs = 600", "idle_secs = 1000000")
    })
    .await;
    let busy = h.create("assistant", json!({"persistent": true})).await;
    let old = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 3072})).await;
    h.stop("chatbot-b", &old).await;
    let mid = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &mid).await;
    let new = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &new).await;
    {
        let mut f = h.fake.lock().unwrap();
        for (name, mib) in [(&old, 3072), (&mid, 2048), (&new, 2048), (&busy, 2048)] {
            f.vms.get_mut(&h.vm_id(name)).unwrap().disk_mib = mib;
        }
        // 10 GiB of state for 9 GiB of disks: 1 GiB free, under the 3 GiB
        // trigger.
        f.limits.state_free_bytes = 10 * GIB;
    }
    used_ago(&h, &old, 5 * HOUR);
    used_ago(&h, &mid, 3 * HOUR);
    used_ago(&h, &new, 2 * HOUR);
    used_ago(&h, &busy, 10 * HOUR);
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&old), "deleted", "the least-recently-used goes first");
    assert_eq!(h.status_of(&mid), "stopped");
    assert_eq!(h.status_of(&new), "stopped");
    assert_eq!(
        h.status_of(&busy),
        "running",
        "a running sandbox is never a candidate, its age regardless"
    );
    assert_eq!(actions(&h.metrics().await)["disk_pressure_delete"], 1);
    let ns = h.notices("chatbot-b").await;
    assert_eq!(kinds(&ns), ["done/disk_pressure"]);
    assert_eq!(
        (ns[0]["action"].as_str(), ns[0]["reason"].as_str(), ns[0]["sandbox"].as_str(), ns[0]["unused_days"].as_i64()),
        (Some("delete"), Some("disk_pressure"), Some(old.as_str()), Some(0))
    );
    // Relieved: 4 GiB free is the 3 GiB target, so the rest stays.
    h.sweep(MIN).await;
    h.sweep(MIN).await;
    assert_eq!(
        actions(&h.metrics().await)["disk_pressure_delete"], 1,
        "relieved: no more evictions"
    );
    assert_eq!(h.status_of(&mid), "stopped");
    assert_eq!(h.status_of(&new), "stopped");
}

/// The same on the runner's total disk bytes, down to its target.
#[tokio::test]
async fn disk_pressure_on_total_disk_bytes() {
    let h = start_with(|s| {
        with_reclaim(
            s,
            "disks_reclaim_above_bytes = 5368709120\ndisks_reclaim_target_bytes = 4294967296\ndisk_reclaim_min_age_secs = 0\n",
        )
    })
    .await;
    let old = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &old).await;
    let mid = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &mid).await;
    let new = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &new).await;
    used_ago(&h, &old, 5 * HOUR);
    used_ago(&h, &mid, 3 * HOUR);
    used_ago(&h, &new, 2 * HOUR);
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&old), "deleted", "6 GiB of disks is over the 5 GiB trigger");
    assert_eq!(
        (h.status_of(&mid).as_str(), h.status_of(&new).as_str()),
        ("stopped", "stopped"),
        "4 GiB is at the target: relieved"
    );
    assert_eq!(actions(&h.metrics().await)["disk_pressure_delete"], 1);
}

/// A client with `evictable = false` is skipped; the next-oldest evictable
/// goes instead.
#[tokio::test]
async fn a_protected_client_is_not_evicted() {
    let h = start_with(|s| {
        let s = with_reclaim(
            s,
            "disk_reclaim_below_bytes = 4294967296\ndisk_reclaim_min_age_secs = 0\ndisk_reclaim_max_per_sweep = 1\n",
        );
        s.replacen(
            "persistent_allowed = true\nmax_persistent = 3",
            "persistent_allowed = true\nmax_persistent = 3\nevictable = false",
            1,
        )
    })
    .await;
    let kept = h.create("chatbot-a", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-a", &kept).await;
    let gone = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &gone).await;
    let later = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &later).await;
    used_ago(&h, &kept, 5 * HOUR);
    used_ago(&h, &gone, 3 * HOUR);
    used_ago(&h, &later, 2 * HOUR);
    {
        // 7 GiB of state for 6 GiB of disks: 1 GiB free, under the 4 GiB
        // trigger.
        h.fake.lock().unwrap().limits.state_free_bytes = 7 * GIB;
    }
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&kept), "stopped", "protected, though the oldest");
    assert_eq!(h.status_of(&gone), "deleted", "the next-oldest evictable goes instead");
    assert_eq!(h.status_of(&later), "stopped", "the pass's cap of one");
    assert_eq!(actions(&h.metrics().await)["disk_pressure_delete"], 1);
    assert!(
        h.notices("chatbot-a").await.iter().all(|n| n["action"] != json!("delete")),
        "the protected client hears of no eviction"
    );
}

/// A workspace used more recently than `disk_reclaim_min_age_secs` is
/// skipped, even under sustained pressure.
#[tokio::test]
async fn a_fresh_workspace_is_not_evicted() {
    let h = start_with(|s| {
        with_reclaim(
            s,
            "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_target_bytes = 4294967296\ndisk_reclaim_min_age_secs = 3600\n",
        )
    })
    .await;
    let older = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &older).await;
    let mid = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &mid).await;
    used_ago(&h, &older, 2 * HOUR);
    used_ago(&h, &mid, HOUR);
    // No pressure while they age past the min.
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&older), "stopped");
    let fresh = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &fresh).await;
    {
        // 7 GiB of state for 6 GiB of disks.
        h.fake.lock().unwrap().limits.state_free_bytes = 7 * GIB;
    }
    h.sweep(SLACK).await;
    assert_eq!(h.status_of(&older), "deleted");
    assert_eq!(h.status_of(&mid), "deleted", "the pressure holds: 3 GiB free is under the 4 GiB target");
    assert_eq!(
        h.status_of(&fresh),
        "stopped",
        "younger than the min age, even under pressure"
    );
}

/// At most `disk_reclaim_max_per_sweep` evictions a pass, whatever the
/// pressure.
#[tokio::test]
async fn the_eviction_cap_holds_per_pass() {
    let h = start_with(|s| {
        with_reclaim(
            s,
            "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_target_bytes = 8589934592\ndisk_reclaim_min_age_secs = 0\ndisk_reclaim_max_per_sweep = 2\n",
        )
    })
    .await;
    let mut names = vec![];
    for i in 0..6 {
        let client = if i < 3 { "chatbot-a" } else { "chatbot-b" };
        let n = h
            .create(client, json!({"persistent": true, "profile": "github", "disk_mb": 512}))
            .await;
        h.stop(client, &n).await;
        // The oldest is the first made.
        used_ago(&h, &n, (16 - i) * HOUR);
        names.push(n);
    }
    // 4 GiB of state for 3 GiB of disks; the target is far off, so the
    // pressure would take all six if the cap let it, and a pass's two
    // evictions free under the 3 GiB trigger, so the pressure holds into
    // the next pass.
    h.fake.lock().unwrap().limits.state_free_bytes = 4 * GIB;
    h.sweep(MIN).await;
    assert_eq!(actions(&h.metrics().await)["disk_pressure_delete"], 2, "the cap");
    for (i, n) in names.iter().enumerate() {
        assert_eq!(
            h.status_of(n),
            if i < 2 { "deleted" } else { "stopped" },
            "{n}: the two oldest go first"
        );
    }
    h.sweep(MIN).await;
    assert_eq!(actions(&h.metrics().await)["disk_pressure_delete"], 4);
    for (i, n) in names.iter().enumerate() {
        assert_eq!(
            h.status_of(n),
            if i < 4 { "deleted" } else { "stopped" },
            "{n}: two more, then the target"
        );
    }
    h.sweep(MIN).await;
    assert_eq!(
        actions(&h.metrics().await)["disk_pressure_delete"], 4,
        "relieved: 9 GiB free is over the 3 GiB trigger"
    );
}
/// A row of a client no longer in config (the config was edited under a
/// running table): the sweep judges it by the global default and by
/// `evictable`'s default, and never stops the sweep.
#[tokio::test]
async fn a_row_of_a_removed_client_is_judged_by_the_defaults() {
    let h = start().await;
    let name = h
        .create("chatbot-b", json!({"persistent": true, "profile": "github"}))
        .await;
    h.stop("chatbot-b", &name).await;
    used_ago(&h, &name, 8 * DAY);
    // The config edit that drops the client, under a table that keeps its
    // row: the client column points at no `[clients.x]` any more.
    h.sql_exec(
        "UPDATE sandboxes SET agent = 'moved' WHERE name = ?1",
        rusqlite::params![name],
    );
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&name), "stopped", "warned first");
    h.sweep(DAY + 2 * MIN).await;
    assert_eq!(h.status_of(&name), "deleted", "8 days unused against the global 7: deleted, by the defaults");
}

#[tokio::test]
async fn a_client_with_idle_secs_zero_stays_running_past_global_idle() {
    let h = start_with(|s| {
        s.replace(
            "[clients.chatbot-a]\n",
            "[clients.chatbot-a]\nidle_secs = 0\n",
        )
    })
    .await;
    let exempt = h.create("chatbot-a", json!({})).await;
    let global = h.create("chatbot-b", json!({})).await;

    h.sweep(10 * MIN + SLACK).await;
    assert_eq!(h.status_of(&global), "deleted", "global idle_secs still stops chatbot-b");
    assert_eq!(kinds(&h.notices("chatbot-b").await), ["stopped/idle"]);
    assert_eq!(h.status_of(&exempt), "running", "idle_secs = 0 disables idle stop");
    assert!(h.notices("chatbot-a").await.is_empty());

    h.sweep(2 * HOUR + SLACK).await;
    assert_eq!(h.status_of(&exempt), "running", "still running well past global idle_secs");
    assert!(h.notices("chatbot-a").await.is_empty());
}

#[tokio::test]
async fn a_client_with_idle_secs_zero_still_has_open_network_cut() {
    let h = start_with(|s| {
        s.replace(
            "[clients.chatbot-a]\n",
            "[clients.chatbot-a]\nidle_secs = 0\n",
        )
    })
    .await;
    let name = h.create("chatbot-a", json!({"profile": "github"})).await;

    h.sweep(10 * MIN + SLACK).await;
    assert_eq!(h.status_of(&name), "running", "past global idle_secs, not idle-stopped");
    assert_eq!(kinds(&h.notices("chatbot-a").await), ["warning/cut_network"]);

    h.sweep(15 * MIN + SLACK).await;
    assert_eq!(h.status_of(&name), "running");
    assert_eq!(
        kinds(&h.notices("chatbot-a").await),
        ["warning/cut_network", "done/cut_network"]
    );
    assert_eq!(h.on_runner(&name).1, Vec::<String>::new());
    let r = h.call("chatbot-a", "GET", &sb(&name, ""), None).await;
    assert_eq!(r.json()["profile"], "deny-all");
}

#[tokio::test]
async fn a_client_with_custom_positive_idle_secs_uses_its_own_threshold() {
    let h = start_with(|s| {
        s.replace(
            "[clients.chatbot-a]\n",
            "[clients.chatbot-a]\nidle_secs = 3600\n",
        )
    })
    .await;
    let custom = h.create("chatbot-a", json!({})).await;
    let global = h.create("chatbot-b", json!({})).await;

    h.sweep(10 * MIN + SLACK).await;
    assert_eq!(h.status_of(&global), "deleted");
    assert_eq!(h.status_of(&custom), "running", "past global 10m, under custom 60m");
    assert!(h.notices("chatbot-a").await.is_empty());

    h.sweep(59 * MIN).await;
    assert_eq!(h.status_of(&custom), "running", "still under custom 60m");
    assert!(h.notices("chatbot-a").await.is_empty());

    h.sweep(HOUR + SLACK).await;
    assert_eq!(h.status_of(&custom), "deleted", "stopped once custom idle_secs elapsed");
    assert_eq!(kinds(&h.notices("chatbot-a").await), ["stopped/idle"]);
}

/// A row whose runner the config no longer has (an operator's edit) is that row's error, at the
/// sweep and at a call: the pass goes on to the other rows, and the call is answered.
#[tokio::test]
async fn a_row_whose_runner_left_the_config_does_not_stop_the_sweep() {
    let h = start().await;
    let orphan = h.create("assistant", json!({})).await;
    let other = h.create("assistant", json!({})).await;
    h.sql_exec("UPDATE sandboxes SET runner = 'host-that-left' WHERE name = ?1", [&orphan]);
    // Past idle_secs: both are due their idle stop. The orphan's cannot be made; the other's is.
    h.sweep(10 * MIN + SLACK).await;
    assert_eq!(h.status_of(&other), "deleted", "stopped for idle and, not being kept, deleted");
    assert_eq!(h.status_of(&orphan), "running", "left as it is: its guest cannot be reached");
    // The client's own call on it is answered, as a failure of what is behind the broker.
    let r = h.call("assistant", "POST", &sb(&orphan, "/stop"), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    let r = h.call("assistant", "DELETE", &sb(&orphan, ""), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", r.json());
    // And the next pass still runs.
    h.sweep(10 * MIN + SLACK).await;
}

#[tokio::test]
async fn the_runner_kvm_gauge_is_1_or_0_and_absent_from_an_older_runner() {
    let h = start().await;
    let kvm = |m: &str| gauge(m, "hostside_runner_kvm", "host1");
    h.sweep(0).await;
    assert_eq!(kvm(&h.metrics().await), Some(1), "kvm true by default");

    h.fake.lock().unwrap().kvm = Some(false);
    h.sweep(0).await;
    assert_eq!(kvm(&h.metrics().await), Some(0), "kvm false");

    // A runner older than the field has no such key: no series at all, and the rest are still there.
    h.fake.lock().unwrap().kvm = None;
    h.sweep(0).await;
    let m = h.metrics().await;
    assert_eq!(kvm(&m), None, "{m}");
    assert_eq!(gauge(&m, "hostside_runner_up", "host1"), Some(1), "{m}");
    let slots = gauge(&m, "hostside_runner_slots_free", "host1");
    assert!(slots.is_some(), "{m}");
}

// ---------------------------------------------------------------- HS-88: environments

/// A kept sandbox of `client`'s made an environment by hand, as a `PUT`'s commit leaves it:
/// the sandbox's row deleted, its stopped guest the environment's disk. Its guest's id.
async fn env_by_hand(h: &H, client: &str, name: &str, build: i64) -> String {
    let sandbox = h.create(client, json!({"persistent": true, "profile": "github"})).await;
    h.stop(client, &sandbox).await;
    let vm = h.vm_id(&sandbox);
    h.sql_exec("UPDATE sandboxes SET status = 'deleted' WHERE name = ?1", rusqlite::params![sandbox]);
    h.sql_exec(
        "INSERT INTO environments (client, name, runner, vm_id, build, built_ms, made_from, disk_mb, defaults, profile)
         VALUES (?1, ?2, 'host1', ?3, ?4, ?5, ?6, 2048, '{}', 'github')",
        rusqlite::params![client, name, vm, build, hostsided::now_ms(), sandbox],
    );
    vm
}

/// A kept sandbox's guest owed a delete by hand (`disks_to_delete`), its row deleted.
async fn owed_by_hand(h: &H, client: &str) -> String {
    let sandbox = h.create(client, json!({"persistent": true, "profile": "github"})).await;
    h.stop(client, &sandbox).await;
    let vm = h.vm_id(&sandbox);
    h.sql_exec("UPDATE sandboxes SET status = 'deleted' WHERE name = ?1", rusqlite::params![sandbox]);
    h.sql_exec(
        "INSERT INTO disks_to_delete (vm_id, client, runner, since_ms, logs_until) VALUES (?1, ?2, 'host1', ?3, NULL)",
        rusqlite::params![vm, client, hostsided::now_ms()],
    );
    vm
}

/// HS-88, the riskiest rule: the sweep's orphan rule takes neither an environment's disk nor
/// a disk awaiting deletion (SPEC.md, *The sweep and the operator*). A guest whose row says it
/// was deleted is one; a guest with no row at all is kept (HS-317).
#[tokio::test]
async fn orphan_rule_spares_environments() {
    let h = start().await;
    let env_vm = env_by_hand(&h, "chatbot-a", "rust", 1).await;
    let owed_vm = owed_by_hand(&h, "chatbot-a").await;
    // The owed disk's own delete fails this pass, so it stays on the runner, owed.
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{owed_vm} "), 500, json!({"error": {"code": "internal", "message": "busy"}})));
    // A real orphan: a guest of this database's whose row says it was deleted.
    let lost = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    h.stop("chatbot-a", &lost).await;
    let lost_vm = h.vm_id(&lost);
    h.sql_exec("UPDATE sandboxes SET status = 'deleted' WHERE name = ?1", rusqlite::params![lost]);
    let unknown = h.create("chatbot-a", json!({"persistent": true, "profile": "github"})).await;
    h.stop("chatbot-a", &unknown).await;
    let unknown_vm = h.vm_id(&unknown);
    h.sql_exec("DELETE FROM sandboxes WHERE name = ?1", rusqlite::params![unknown]);
    h.sweep(0).await;
    h.sweep(0).await;
    {
        let f = h.fake.lock().unwrap();
        assert!(f.vms.contains_key(&env_vm), "an environment's disk is never an orphan");
        assert!(!f.vms.contains_key(&lost_vm), "a guest whose row was deleted is");
        assert!(f.vms.contains_key(&unknown_vm), "a guest with no row is not");
        assert!(!f.vms.contains_key(&owed_vm), "the owed disk went by the owed pass's second try");
    }
    let m = h.metrics().await;
    assert!(m.contains("hostside_orphans_total 1"), "only the deleted row's guest: {m}");
    assert_eq!(actions(&m).get("orphan_delete"), Some(&1));
    assert_eq!(actions(&m).get("owed_disk_delete"), Some(&1), "{m}");
    // Its delete was the owed pass's: under its name, never the orphan rule's.
    let dels: Vec<String> = h.reqs_to("DELETE", &format!("/v1/vms/{owed_vm}")).iter().map(|r| r.query.clone()).collect();
    assert_eq!(dels.len(), 2, "one refused, one done: {dels:?}");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 0, "no longer owed");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 1, "the environment stays");
    assert!(h.notices("chatbot-a").await.iter().all(|n| n["type"] != "environment_deleted"));
}

/// HS-88: an environment whose disk its runner no longer has is removed, only on that
/// runner's own `not_found` for that disk, asked under the lock: one notice, reason `sweep`,
/// the metric `environment_gone`. One whose disk the list left out but whose `GET` finds it,
/// or whose `GET` fails, is left.
#[tokio::test]
async fn an_environment_whose_disk_is_gone_is_removed() {
    let h = start().await;
    let gone = env_by_hand(&h, "chatbot-a", "gone", 1).await;
    let flaky = env_by_hand(&h, "chatbot-a", "flaky", 2).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.remove(&gone);
        f.unlisted.insert(flaky.clone());
        f.get_fails.insert(flaky.clone(), (500, "internal"));
    }
    h.sweep(0).await;
    let left: Vec<String> = {
        let db = rusqlite::Connection::open(h.dir.join("broker.db")).unwrap();
        let mut st = db.prepare("SELECT name FROM environments ORDER BY name").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(left, ["flaky"], "removed on not_found alone; a GET that failed leaves it");
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{gone}")).len(), 1, "asked for that disk");
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{flaky}")).len(), 1);
    let ns = h.notices("chatbot-a").await;
    let gone_ns: Vec<&Value> = ns.iter().filter(|n| n["type"] == "environment_deleted").collect();
    assert_eq!(gone_ns.len(), 1, "{ns:?}");
    let n = gone_ns[0];
    assert_eq!((n["environment"].as_str(), n["build"].as_i64(), n["reason"].as_str()), (Some("gone"), Some(1), Some("sweep")));
    assert!(n.get("sandbox").is_none() && n.get("logs_until").is_none(), "{n}");
    let mut keys: Vec<&str> = n.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["at", "build", "environment", "id", "reason", "type"]);
    assert_eq!(actions(&h.metrics().await).get("environment_gone"), Some(&1));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 0, "nothing owed: there is no disk");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind LIKE 'environment%'"), 0, "the sweep writes no audit row");
    // A second pass sends nothing more.
    h.sweep(0).await;
    assert_eq!(h.notices("chatbot-a").await.iter().filter(|n| n["type"] == "environment_deleted").count(), 1);
}

/// HS-88: a disk the runner's list left out (a `PUT` committed after the list was read makes
/// an environment of a guest the list may not hold) but whose own `GET` finds it is kept: the
/// list nominates, the `GET` under the lock decides.
#[tokio::test]
async fn a_disk_left_out_of_the_list_is_kept() {
    let h = start().await;
    let vm = env_by_hand(&h, "chatbot-a", "rust", 1).await;
    h.fake.lock().unwrap().unlisted.insert(vm.clone());
    h.sweep(0).await;
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 1, "kept");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm), "and its disk");
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{vm}")).len(), 1, "its GET decided");
    assert!(h.notices("chatbot-a").await.iter().all(|n| n["type"] != "environment_deleted"));
    assert_eq!(actions(&h.metrics().await).get("environment_gone"), None);
    // Listed again: no GET at all.
    h.fake.lock().unwrap().unlisted.clear();
    h.sweep(0).await;
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{vm}")).len(), 1, "a listed disk is not asked about");
}

/// HS-88: an environment, and a disk awaiting deletion, on a runner the config no longer has
/// are left as they are, the sweep going on (an error in the log at every pass).
#[tokio::test]
async fn a_runner_gone_from_the_config_leaves_environments_and_owed_disks() {
    let h = start().await;
    let vm = env_by_hand(&h, "chatbot-a", "rust", 1).await;
    let owed = owed_by_hand(&h, "chatbot-a").await;
    h.sql_exec("UPDATE environments SET runner = 'old-host'", []);
    h.sql_exec("UPDATE disks_to_delete SET runner = 'old-host'", []);
    h.fake.lock().unwrap().vms.remove(&vm);
    h.sweep(0).await;
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 1, "not removed: its runner was never asked");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 1, "still owed");
    assert!(h.reqs_to("DELETE", &format!("/v1/vms/{owed}")).is_empty());
    assert!(h.reqs_to("GET", &format!("/v1/vms/{vm}")).is_empty());
}

/// Every client may hold three environments.
fn env_cap(s: String) -> String {
    s.replace("persistent_allowed = true\n", "persistent_allowed = true\nenvironments_max = 3\n")
}

/// An environment of `client`'s made through the API from a stopped kept sandbox of
/// `disk_mb`: its guest's id.
async fn env_by_put(h: &H, client: &str, name: &str, disk_mb: i64) -> String {
    let s = h.create(client, json!({"persistent": true, "profile": "github", "disk_mb": disk_mb})).await;
    h.stop(client, &s).await;
    let r = h.call(client, "PUT", &format!("/v1/environments/{name}"), Some(json!({"source": {"sandbox": s}}))).await;
    assert!(r.status == 201 || r.status == 200, "{}", String::from_utf8_lossy(&r.body));
    h.vm_id(&s)
}

/// An environment's age, set in the table: built `built` seconds ago, last created from
/// `created` seconds ago (none: never).
fn env_aged(h: &H, name: &str, built: i64, created: Option<i64>) {
    let now = hostsided::now_ms();
    let n = h.sql_exec(
        "UPDATE environments SET built_ms = ?1, last_create_ms = ?2 WHERE name = ?3",
        rusqlite::params![now - built * 1000, created.map(|c| now - c * 1000), name],
    );
    assert_eq!(n, 1, "{name}");
}

/// Under the runner's disk-pressure trigger, for as long as the disks stay as they are.
fn pressed(h: &H) {
    let mut f = h.fake.lock().unwrap();
    let disks: i64 = f.vms.values().map(|v| v.disk_mib << 20).sum();
    f.limits.state_free_bytes = disks + GIB;
}

fn env_notices(ns: &[Value]) -> Vec<Value> {
    ns.iter().filter(|n| n["type"] == "environment_deleted").cloned().collect()
}

/// R-51: the runner's delete of a replaced disk failed after the commit: the environment is
/// made, and a later sweep deletes the old disk (keeping the build sandbox's console).
#[tokio::test]
async fn owed_disk_deleted_by_the_sweep() {
    let h = start_with(env_cap).await;
    let vm1 = env_by_put(&h, "chatbot-a", "e", 2048).await;
    let logs: i64 = h.sql("SELECT logs_until FROM environments WHERE name = 'e'");
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm1}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    env_by_put(&h, "chatbot-a", "e", 2048).await;
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 1);
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm1));
    h.sweep(0).await;
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm1), "deleted by the sweep");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 0);
    let q = h.reqs_to("DELETE", &format!("/v1/vms/{vm1}")).last().unwrap().query.clone();
    assert_eq!(q, format!("keep_until_ms={}", logs * 1000));
    assert_eq!(actions(&h.metrics().await).get("owed_disk_delete"), Some(&1));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 1, "the environment stays");
    h.sweep(0).await;
    assert_eq!(h.reqs_to("DELETE", &format!("/v1/vms/{vm1}")).len(), 2, "asked once more, not again");
}

/// R-51: a sweep that chose an environment which a `PUT` replaces before the sweep has the lock
/// deletes nothing: the second read, under the lock, finds another build.
#[tokio::test]
async fn disk_pressure_second_read_spares_a_replaced_environment() {
    let h = start_with(|s| with_reclaim(env_cap(s), "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n")).await;
    env_by_put(&h, "chatbot-a", "e", 2048).await;
    let build: i64 = h.sql("SELECT build FROM environments WHERE name = 'e'");
    pressed(&h);
    let (chosen, go) = (std::sync::Arc::new(tokio::sync::Notify::new()), std::sync::Arc::new(tokio::sync::Notify::new()));
    h.app.gate_env_reclaim(chosen.clone(), go.clone());
    let app = h.app.clone();
    let sweep = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now() + MIN).await });
    tokio::time::timeout(Duration::from_secs(10), chosen.notified()).await.expect("the sweep chose the environment");
    // The PUT replaces it while the sweep waits between its choice and the lock (the runner
    // given room for its sandbox's create meanwhile; the sweep reads its health again only
    // after a delete).
    h.fake.lock().unwrap().limits.state_free_bytes = 100 * GIB;
    let vm2 = env_by_put(&h, "chatbot-a", "e", 2048).await;
    let build2: i64 = h.sql("SELECT build FROM environments WHERE name = 'e'");
    assert!(build2 > build);
    go.notify_one();
    sweep.await.unwrap();
    assert_eq!(h.sql::<i64>("SELECT build FROM environments WHERE name = 'e'"), build2, "the new build stays");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm2));
    assert!(env_notices(&h.notices("chatbot-a").await).is_empty());
    assert_eq!(actions(&h.metrics().await).get("environment_delete").copied().unwrap_or(0), 0);
}

/// A client with `evictable = false` loses none of its environments; another's goes, after the
/// unprotected stopped sandboxes, with its notice.
#[tokio::test]
async fn disk_pressure_spares_unevictable_environments() {
    let h = start_with(|s| {
        let at = s.find("[clients.chatbot-a]").unwrap();
        let (head, tail) = s.split_at(at);
        let s = format!("{head}{}", tail.replacen("max_persistent = 3\n", "max_persistent = 3\nevictable = false\n", 1));
        with_reclaim(env_cap(s), "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\ndisk_reclaim_max_per_sweep = 1\n")
    })
    .await;
    env_by_put(&h, "chatbot-a", "a", 2048).await;
    env_by_put(&h, "chatbot-b", "b", 2048).await;
    env_aged(&h, "a", 30 * DAY, None);
    env_aged(&h, "b", 2 * DAY, None);
    let k = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &k).await;
    used_ago(&h, &k, HOUR);
    pressed(&h);
    h.sweep(MIN).await;
    assert_eq!(h.status_of(&k), "deleted", "an unprotected stopped sandbox goes before any environment");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 2);
    pressed(&h);
    h.sweep(MIN).await;
    let left: Vec<String> = {
        let db = h.db();
        let mut st = db.prepare("SELECT name FROM environments ORDER BY name").unwrap();
        st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(left, ["a"], "the unevictable client's stays, though the oldest");
    let ns = env_notices(&h.notices("chatbot-b").await);
    assert_eq!(ns.len(), 1);
    assert_eq!((ns[0]["environment"].clone(), ns[0]["reason"].clone()), (json!("b"), json!("disk_pressure")));
    assert!(ns[0]["build"].is_i64() && ns[0].get("sandbox").is_none() && ns[0].get("logs_until").is_none(), "{}", ns[0]);
    pressed(&h);
    h.sweep(MIN).await;
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 1);
    assert!(env_notices(&h.notices("chatbot-a").await).is_empty());
    let a = actions(&h.metrics().await);
    assert_eq!((a.get("environment_delete"), a.get("disk_pressure_delete")), (Some(&1), Some(&1)));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'environment_delete'"), 0, "the sweep writes no audit row");
}

/// Environments under disk pressure go least recently used first (the later of the build and
/// the last create), before protected sandboxes; the minimum age counts from the same time.
#[tokio::test]
async fn disk_pressure_takes_the_least_recently_used_environment() {
    let h = start_with(|s| {
        with_reclaim(env_cap(s), "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 3600\ndisk_reclaim_max_per_sweep = 1\n")
    })
    .await;
    env_by_put(&h, "chatbot-b", "used", 2048).await;
    env_by_put(&h, "chatbot-b", "unused", 2048).await;
    env_by_put(&h, "chatbot-b", "fresh", 2048).await;
    // Built long ago, created from a day ago; built two days ago, never created from;
    // built long ago, created from ten minutes ago (under the minimum age).
    env_aged(&h, "used", 30 * DAY, Some(DAY));
    env_aged(&h, "unused", 2 * DAY, None);
    env_aged(&h, "fresh", 30 * DAY, Some(10 * MIN));
    let p = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &p).await;
    let r = h.call("chatbot-b", "PUT", &sb(&p, "/protected"), Some(json!({"protected": true}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    used_ago(&h, &p, 90 * DAY);
    let mut order = Vec::new();
    for _ in 0..3 {
        pressed(&h);
        h.sweep(MIN).await;
        let ns = env_notices(&h.notices("chatbot-b").await);
        order = ns.iter().map(|n| n["environment"].as_str().unwrap().to_string()).collect();
    }
    assert_eq!(order, ["unused", "used"], "least recently used first; the fresh one spared");
    assert_eq!(h.status_of(&p), "deleted", "the protected sandbox after the environments it could take");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 1);
}

/// B101: the owed deletes come before the pressure is judged, and it is judged on a health read
/// after them: a replaced disk's delete that relieves it leaves the current environment.
#[tokio::test]
async fn disk_pressure_judged_after_the_owed_deletes() {
    let h = start_with(|s| with_reclaim(env_cap(s), "disks_reclaim_above_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n")).await;
    let vm1 = env_by_put(&h, "chatbot-a", "e", 2048).await;
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm1}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    let vm2 = env_by_put(&h, "chatbot-a", "e", 2048).await;
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 1);
    h.sweep(MIN).await;
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm1), "the owed disk deleted");
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm2), "the current one stays: the pressure was relieved");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 1);
    assert!(env_notices(&h.notices("chatbot-a").await).is_empty());
    assert_eq!(actions(&h.metrics().await).get("environment_delete").copied().unwrap_or(0), 0);
}

/// B101: a runner whose health does not answer after its owed deletes has no reclamation in that
/// pass, though the pressure stays.
#[tokio::test]
async fn no_reclaim_when_the_health_after_the_owed_deletes_fails() {
    let h = start_with(|s| with_reclaim(env_cap(s), "disks_reclaim_above_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\n")).await;
    let vm1 = env_by_put(&h, "chatbot-a", "e", 2048).await;
    env_by_put(&h, "chatbot-a", "g", 2048).await;
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm1}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    env_by_put(&h, "chatbot-a", "e", 2048).await;
    let held = Hold::new(format!("DELETE /v1/vms/{vm1}"));
    h.fake.lock().unwrap().holds.push(held.clone());
    let app = h.app.clone();
    let sweep = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now() + MIN).await });
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified()).await.expect("the owed disk's delete");
    h.fake.lock().unwrap().fail_on = Some(("GET /v1/health".into(), 500, json!({"error": {"code": "internal", "message": "no"}})));
    held.open.notify_one();
    sweep.await.unwrap();
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm1));
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM environments"), 2, "4 GiB left, but no reading to judge it by");
    assert!(env_notices(&h.notices("chatbot-a").await).is_empty());
}

/// B109 (SPEC.md as of 1c4d99b, *Environments under disk pressure*): an environment's use is one
/// time, the later of its build and its last create, for the order and the minimum age alike: one
/// last created from before the clock stepped back is ordered by its build.
#[tokio::test]
async fn disk_pressure_orders_by_the_later_of_build_and_last_create() {
    let h = start_with(|s| {
        with_reclaim(env_cap(s), "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 3600\ndisk_reclaim_max_per_sweep = 1\n")
    })
    .await;
    env_by_put(&h, "chatbot-b", "stepped", 2048).await;
    env_by_put(&h, "chatbot-b", "plain", 2048).await;
    env_aged(&h, "stepped", 10 * DAY, Some(20 * DAY));
    env_aged(&h, "plain", 15 * DAY, None);
    pressed(&h);
    h.sweep(MIN).await;
    let gone: Vec<Value> = env_notices(&h.notices("chatbot-b").await).iter().map(|n| n["environment"].clone()).collect();
    assert_eq!(gone, [json!("plain")]);
}

/// R1: the minimum age is judged in one unit: an environment built late in the very second of the
/// pass is not too fresh at a minimum age of 0, and goes before a protected sandbox.
#[tokio::test]
async fn disk_pressure_takes_an_environment_of_this_second() {
    let h = start_with(|s| {
        with_reclaim(env_cap(s), "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\ndisk_reclaim_max_per_sweep = 1\n")
    })
    .await;
    env_by_put(&h, "chatbot-b", "e", 2048).await;
    let p = h.create("chatbot-b", json!({"persistent": true, "profile": "github", "disk_mb": 2048})).await;
    h.stop("chatbot-b", &p).await;
    let r = h.call("chatbot-b", "PUT", &sb(&p, "/protected"), Some(json!({"protected": true}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let now = hostsided::now();
    h.sql_exec("UPDATE environments SET built_ms = ?1, last_create_ms = NULL WHERE name = 'e'", [now * 1000 + 999]);
    h.sql_exec("UPDATE sandboxes SET last_used = ?1 WHERE name = ?2", rusqlite::params![now, p]);
    pressed(&h);
    hostsided::sweep::run(&h.app, now).await;
    let gone: Vec<Value> = env_notices(&h.notices("chatbot-b").await).iter().map(|n| n["environment"].clone()).collect();
    assert_eq!(gone, [json!("e")], "the environment, before the protected sandbox");
    assert_eq!(h.status_of(&p), "stopped");
}

/// B109: every health the sweep reads is its reading of the runner's image, the one after a
/// reclamation's delete too.
#[tokio::test]
async fn the_health_after_a_reclaim_is_the_image_read() {
    let (a, b) = ("a".repeat(64), "b".repeat(64));
    let h = start_with(|s| {
        with_reclaim(env_cap(s), "disk_reclaim_below_bytes = 3221225472\ndisk_reclaim_min_age_secs = 0\ndisk_reclaim_max_per_sweep = 1\n")
    })
    .await;
    h.fake.lock().unwrap().image = Some(a.clone());
    env_by_put(&h, "chatbot-b", "old", 2048).await;
    env_by_put(&h, "chatbot-b", "kept", 2048).await;
    env_aged(&h, "old", 2 * DAY, None);
    env_aged(&h, "kept", DAY, None);
    pressed(&h);
    let (chosen, go) = (std::sync::Arc::new(tokio::sync::Notify::new()), std::sync::Arc::new(tokio::sync::Notify::new()));
    h.app.gate_env_reclaim(chosen.clone(), go.clone());
    let app = h.app.clone();
    let sweep = tokio::spawn(async move { hostsided::sweep::run(&app, hostsided::now() + MIN).await });
    tokio::time::timeout(Duration::from_secs(10), chosen.notified()).await.expect("the sweep chose an environment");
    h.fake.lock().unwrap().image = Some(b);
    go.notify_one();
    sweep.await.unwrap();
    let gone: Vec<Value> = env_notices(&h.notices("chatbot-b").await).iter().map(|n| n["environment"].clone()).collect();
    assert_eq!(gone, [json!("old")]);
    let r = h.call("chatbot-b", "GET", "/v1/environments/kept", None).await;
    assert_eq!((r.json()["base"].clone(), r.json()["stale"].clone()), (json!(a), json!(true)), "{}", String::from_utf8_lossy(&r.body));
}

/// A broker whose sweep runs on its own every `interval` seconds, on the paused clock. The runner names an
/// architecture and an image; it is `away` from before the first pass if asked (the pass is
/// spawned and runs when the test first waits, on this runtime's one thread).
async fn start_swept(away: bool, interval: u64) -> H {
    let h = start_with(|s| s.replace("interval_secs = 0", &format!("interval_secs = {interval}"))).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.arch = Some("x86_64".into());
        f.image = Some("sha256:abc".into());
        f.away = away;
    }
    h
}

async fn status_arch(h: &H) -> Value {
    h.call("assistant", "GET", "/v1/status", None).await.json()["arch"].clone()
}

/// Steps the paused clock by 100 ms until `done`, with the real time bounded; the runner's
/// answers come over real sockets, so each step yields.
async fn step_until(limit: Duration, mut done: impl FnMut() -> bool) {
    let real = std::time::Instant::now();
    let mut stepped = Duration::ZERO;
    while !done() {
        assert!(real.elapsed() < Duration::from_secs(20) && stepped <= limit, "not done within {limit:?} of the clock");
        tokio::time::advance(Duration::from_millis(100)).await;
        stepped += Duration::from_millis(100);
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_runner_away_at_the_start_has_its_arch_and_base_in_the_status_within_seconds() {
    let h = start_swept(true, 30).await;
    let health = |h: &H| h.reqs_to("GET", "/v1/health").len();
    let lists = |h: &H| h.reqs_to("GET", "/v1/vms").len();
    step_until(Duration::from_secs(1), || lists(&h) >= 1).await;
    assert_eq!(status_arch(&h).await, Value::Null, "away: no reading");
    h.fake.lock().unwrap().away = false;
    step_until(Duration::from_secs(10), || health(&h) >= 1).await;
    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    // Not an interval later: the early look read the health, and a pass did not.
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!((s["arch"].as_str(), s["base"].as_str()), (Some("x86_64"), Some("sha256:abc")), "{s}");
    assert_eq!(h.reqs_to("GET", "/v1/vms").len(), 1, "only the first pass listed");
}

#[tokio::test(start_paused = true)]
async fn the_early_looks_at_a_runner_away_back_off_until_the_next_pass() {
    let h = start_swept(true, 30).await;
    let health = |h: &H| h.reqs_to("GET", "/v1/health").len();
    let passes = |h: &H| h.reqs_to("GET", "/v1/vms").len();
    let began = tokio::time::Instant::now();
    let mut looks = vec![];
    step_until(Duration::from_secs(100), || {
        if health(&h) > looks.len() {
            looks.push(began.elapsed().as_secs_f64());
        }
        passes(&h) >= 4
    })
    .await;
    // 2, 4 and 8 s apart after each pass; the next would come with the pass 30 s on.
    let at: Vec<i64> = looks.iter().map(|s| s.round() as i64).collect();
    assert_eq!(at, [2, 6, 14, 32, 36, 44, 62, 66, 74], "{looks:?}");
}

#[tokio::test(start_paused = true)]
async fn a_healthy_host_makes_one_pass_an_interval_and_no_early_look() {
    let h = start_swept(false, 30).await;
    let passes = |h: &H| h.reqs_to("GET", "/v1/vms").len();
    step_until(Duration::from_secs(100), || passes(&h) >= 4).await;
    assert_eq!(passes(&h), 4, "0, 30, 60 and 90 s");
    assert_eq!(h.reqs_to("GET", "/v1/health").len(), 4, "a health to each pass and none besides");
}

/// An early look whose runner takes the call and says nothing holds up no pass, and is given up in
/// time for the next look, which finds the runner answering.
#[tokio::test(start_paused = true)]
async fn an_early_look_that_hangs_holds_up_no_pass_and_no_later_look() {
    let h = start_swept(true, 30).await;
    let passes = |h: &H| h.reqs_to("GET", "/v1/vms").len();
    let health = |h: &H| h.reqs_to("GET", "/v1/health").len();
    step_until(Duration::from_secs(1), || passes(&h) >= 1).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.away = false;
        f.delay.push(("GET /v1/health".into(), 600_000));
    }
    let began = tokio::time::Instant::now();
    step_until(Duration::from_secs(10), || health(&h) >= 1).await;
    h.fake.lock().unwrap().delay.clear();
    // 4 s after the first began, not after it was given up.
    step_until(Duration::from_secs(5), || health(&h) >= 2).await;
    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(status_arch(&h).await, json!("x86_64"));
    assert_eq!(passes(&h), 1, "no pass has come yet");
    step_until(Duration::from_secs(40), || passes(&h) >= 2).await;
    assert!(began.elapsed() < Duration::from_secs(31), "{:?}", began.elapsed());
}

/// A runner that went away, came back and went away again is looked at early again.
#[tokio::test(start_paused = true)]
async fn a_runner_away_a_second_time_is_looked_at_early_again() {
    let h = start_swept(true, 30).await;
    let passes = |h: &H| h.reqs_to("GET", "/v1/vms").len();
    let health = |h: &H| h.reqs_to("GET", "/v1/health").len();
    step_until(Duration::from_secs(1), || passes(&h) >= 1).await;
    h.fake.lock().unwrap().away = false;
    // The look at 2 s answers; the pass at 30 finds the runner there and reads its health.
    step_until(Duration::from_secs(40), || passes(&h) >= 2 && health(&h) >= 2).await;
    h.fake.lock().unwrap().away = true;
    step_until(Duration::from_secs(40), || passes(&h) >= 3).await;
    let before = health(&h);
    step_until(Duration::from_secs(5), || health(&h) > before).await;
}

/// An early look still waiting for its answer when a pass reads the runner's health: the answer is
/// the older of the two, and is not noted.
#[tokio::test(start_paused = true)]
async fn an_early_look_answered_after_a_pass_does_not_replace_its_reading() {
    // Looks at 2 and 6 s, the second given 4 s to answer; a pass at 7.
    let h = start_swept(true, 7).await;
    let health = |h: &H| h.reqs_to("GET", "/v1/health").len();
    step_until(Duration::from_secs(4), || health(&h) >= 1).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.away = false;
        f.delay.push(("GET /v1/health".into(), 3_000));
    }
    step_until(Duration::from_secs(6), || health(&h) >= 2).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.delay.clear();
        f.image = Some("sha256:new".into());
    }
    step_until(Duration::from_secs(2), || health(&h) >= 3).await;
    let began = tokio::time::Instant::now();
    step_until(Duration::from_secs(5), || began.elapsed() >= Duration::from_secs(4)).await;
    let s = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(s["base"], "sha256:new", "{s}");
}

/// A pass that finds the runner there ends the looks still to come.
#[tokio::test(start_paused = true)]
async fn a_pass_that_finds_the_runner_there_ends_its_early_looks() {
    // A look at 2 s and the next due at 6; a pass at 5.
    let h = start_swept(true, 5).await;
    let passes = |h: &H| h.reqs_to("GET", "/v1/vms").len();
    let health = |h: &H| h.reqs_to("GET", "/v1/health").len();
    step_until(Duration::from_secs(4), || health(&h) >= 1).await;
    h.fake.lock().unwrap().away = false;
    step_until(Duration::from_secs(5), || passes(&h) >= 2 && health(&h) >= 2).await;
    let began = tokio::time::Instant::now();
    step_until(Duration::from_secs(4), || began.elapsed() >= Duration::from_secs(3)).await;
    assert_eq!((passes(&h), health(&h)), (2, 2), "no read between the passes at 5 and 10 s");
}
