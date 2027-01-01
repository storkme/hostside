//! HS-272: the runner says why it answered `conflict`. The fake runner's refusals are the listed
//! ones, each at its own case; and the broker answers the same whatever the reason, or with none,
//! and does not ask for the guest where the reason is final and is all it wanted to know.

mod common;
use common::fake_runner::{refusals, Hold};
use common::*;
use serde_json::{json, Value};

const ME: &str = "assistant";

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn state(h: &H, vm: &str, state: &str) {
    h.fake.lock().unwrap().vms.get_mut(vm).unwrap().state = state.into();
}

async fn started() -> H {
    start_ctl_with(|b| format!("{b}\n[clients.assistant.grants.\"local.kv\"]\negress = false\n")).await
}

/// Each row but the one the fake does not model (a delete that an unfinished start's process
/// holds up): the guest is brought to the row's case and the fake's whole answer is the row's,
/// which the runner's own test holds to the real runner's.
#[tokio::test]
async fn the_fake_answers_each_listed_refusal_at_its_own_case() {
    let h = started().await;
    let name = h.create(ME, json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    let later = hostsided::now_ms() + 60_000;
    let mut not_modelled = vec![];
    for row in refusals().iter().filter(|r| r["code"] == "conflict") {
        let (call, guest) = (row["call"].as_str().unwrap(), row["guest"].as_str().unwrap());
        if call == "delete" {
            not_modelled.push(guest);
            continue;
        }
        {
            let mut g = h.fake.lock().unwrap();
            let v = g.vms.get_mut(&vm).unwrap();
            v.state = match guest { "sealed" => "stopped", "no_capabilities" => "running", s => s }.into();
            v.sealed = guest == "sealed";
            v.cap_enabled = guest != "no_capabilities";
        }
        let at = |rest: &str| format!("/v1/vms/{vm}{rest}");
        let (method, path, body) = match call {
            "create" => ("POST", "/v1/vms".into(), Some(json!({"id": "v-copy", "vcpus": 1, "mem_mib": 512, "disk": {"copy_of": vm}, "names": [], "any_name": false, "deadline_ms": later}))),
            "start" => ("POST", at("/start"), Some(json!({"vcpus": 1, "mem_mib": 512, "names": [], "any_name": false, "deadline_ms": later}))),
            "stop" => ("POST", at("/stop"), None),
            "connections" => ("GET", at("/connections"), None),
            "deadline" => ("POST", at("/deadline"), Some(json!({"deadline_ms": later}))),
            "seal" => ("POST", at("/seal"), None),
            "disk" => ("POST", at("/disk"), Some(json!({"new_mib": 8192}))),
            "names" => ("PUT", at("/names"), Some(json!({"names": [], "any_name": false}))),
            "grants" => ("PUT", at("/grants"), Some(json!({"grants": {}, "own_grants": []}))),
            "own_keys" => ("PUT", at("/own/keys"), Some(json!({"own": {"upstreams": {}, "capabilities": {}, "keys": {}}}))),
            "open" => ("POST", at("/open"), None),
            other => panic!("no such call: {other}"),
        };
        let mut req = Req::new(method, &path);
        if let Some(b) = &body {
            req = req.json(b);
        }
        if call == "open" {
            req.headers.push(("connection", "upgrade".into()));
            req.headers.push(("upgrade", "hostside-agent".into()));
        }
        let io = tokio::net::UnixStream::connect(&h.socket).await.unwrap();
        let r = send(io, &req).await.unwrap();
        let want = json!({"error": {"code": row["code"], "message": row["message"], "reason": row["reason"]}});
        assert_eq!((r.status as u64, r.json()), (row["status"].as_u64().unwrap(), want), "{call} at {guest}");
    }
    assert_eq!(not_modelled, ["unfinished_start"]);
}

/// The same for each limit, at each call the row lists: the fake's own number, in the field and in
/// the message. A disk over the limit as it lies is the fake's to be told ([`disk_too_big`]).
#[tokio::test]
async fn the_fake_answers_each_listed_limit_with_its_number() {
    let h = started().await;
    let name = h.create(ME, json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    let mut not_modelled = vec![];
    for row in refusals().iter().filter(|r| !r["limit"].is_null()) {
        if row["code"] == "disk_too_big" {
            not_modelled.push(row["calls"].clone());
            continue;
        }
        for call in row["calls"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()) {
            let limit = row["limit"].as_str().unwrap();
            state(&h, &vm, if call == "deadline" { "running" } else { "stopped" });
            let (mut vcpus, mut mem, mut disk, mut deadline) = (1, 512, 1024, hostsided::now_ms() + 60_000);
            let (max, actual) = {
                let mut g = h.fake.lock().unwrap();
                g.limits = Default::default();
                match limit {
                    "vcpus_max" => { vcpus = 99; (g.limits.vcpus_max, 0) }
                    "mem_mib_max" => { mem = 999_999; (g.limits.mem_mib_max, 0) }
                    "mem_budget_mib" => { mem = 3500; g.limits.mem_mib_max = 4096; (3584, 3692) }
                    "disk_mib_max" => { disk = 999_999; (g.limits.disk_mib_max, 0) }
                    "disks_max_bytes" => { disk = 8192; g.limits.disks_max_bytes = 100 << 20; (100 << 20, 8192i64 << 20) }
                    "max_lifetime_secs" => { deadline += 86_400_000; g.limits.max_lifetime_secs = 120; (120, 0) }
                    other => panic!("no such limit: {other}"),
                }
            };
            let (path, body) = match call {
                "create" => ("/v1/vms".to_string(), json!({"id": "v-over", "vcpus": vcpus, "mem_mib": mem, "disk": {"new_mib": disk}, "names": [], "any_name": false, "deadline_ms": deadline})),
                "start" => (format!("/v1/vms/{vm}/start"), json!({"vcpus": vcpus, "mem_mib": mem, "names": [], "any_name": false, "deadline_ms": deadline})),
                "disk" => (format!("/v1/vms/{vm}/disk"), json!({"new_mib": disk})),
                "deadline" => (format!("/v1/vms/{vm}/deadline"), json!({"deadline_ms": deadline})),
                other => panic!("no such call: {other}"),
            };
            let io = tokio::net::UnixStream::connect(&h.socket).await.unwrap();
            let r = send(io, &Req::new("POST", &path).json(&body)).await.unwrap();
            let message = row["message"].as_str().unwrap().replace("{max}", &max.to_string()).replace("{actual}", &actual.to_string()).replace("{asked}", &mem.to_string());
            let want = json!({"error": {"code": row["code"], "message": message, "limit": limit, "max": max}});
            assert_eq!((r.status as u64, r.json()), (row["status"].as_u64().unwrap(), want), "{call} over {limit}");
        }
    }
    assert_eq!(not_modelled, [json!(["start"])]);
}

/// Answers that are no listed row, each as crates/runner/src/runtime.rs and api.rs give it (HS-254).
#[tokio::test]
async fn the_fake_answers_as_the_runner_where_it_did_not() {
    let h = started().await;
    let name = h.create(ME, json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    let ask = |method: &'static str, path: String, body: Option<Value>| {
        let socket = h.socket.to_path_buf();
        async move {
            let mut req = Req::new(method, &path);
            if let Some(b) = &body {
                req = req.json(b);
            }
            let r = send(tokio::net::UnixStream::connect(&socket).await.unwrap(), &req).await.unwrap();
            (r.status, r.json())
        }
    };
    let at = |rest: &str| format!("/v1/vms/{vm}{rest}");
    let code = |v: &Value| v["error"]["code"].as_str().unwrap_or("").to_string();

    // A console's tail is a whole number, and one below 0 is none.
    let (status, v) = ask("GET", at("/console?tail_bytes=-1"), None).await;
    assert_eq!((status, code(&v)), (400, "bad_request".into()));

    // A guest `stopping` is not stopped: it counts, and holds its slot.
    let health = ask("GET", "/v1/health".into(), None).await.1;
    state(&h, &vm, "stopping");
    let ending = ask("GET", "/v1/health".into(), None).await.1;
    for k in ["running", "slots_free", "mem_budget_free_mib"] {
        assert_eq!(ending[k], health[k], "{k}");
    }
    assert_eq!(ending["running"], 1);

    // Its counts and a stop wait for the end under way: the counts are that end's, and the stop
    // finds the guest stopped.
    h.fake.lock().unwrap().end_wait_ms = 30_000;
    let (counts, stop, ()) = tokio::join!(ask("GET", at("/network"), None), ask("POST", at("/stop"), None), async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut f = h.fake.lock().unwrap();
        f.names = json!({"seen.example.com": 3});
        f.vms.get_mut(&vm).unwrap().state = "running".into();
        f.crash(&vm);
    });
    assert_eq!((counts.0, &counts.1["names"], &counts.1["live"]), (200, &json!({"seen.example.com": 3}), &json!(false)));
    assert_eq!((stop.0, &stop.1["error"]["reason"]), (409, &json!("stopped")), "{}", stop.1);

    // A disk grows only while the filesystem has its reserve free, and the same size is no change.
    let mib = {
        let mut f = h.fake.lock().unwrap();
        f.limits.state_free_bytes = f.limits.state_reserve_bytes;
        f.vms[&vm].disk_mib
    };
    let (status, v) = ask("POST", at("/disk"), Some(json!({"new_mib": mib + 1}))).await;
    assert_eq!((status, code(&v)), (429, "limit".into()), "{v}");
    assert!(v["error"]["reason"].is_null(), "not the disks' limit: {v}");
    assert_eq!(ask("POST", at("/disk"), Some(json!({"new_mib": mib}))).await.0, 200);
    // The reserve is asked of what is free before the disk, whatever its size.
    h.fake.lock().unwrap().limits.state_free_bytes += (mib << 20) + 1;
    assert_eq!(ask("POST", at("/disk"), Some(json!({"new_mib": mib + 1}))).await.0, 200);

    // A start whose boot fails leaves the guest stopped, its disk kept.
    h.fake.lock().unwrap().boot_fail = true;
    let start = json!({"vcpus": 1, "mem_mib": 512, "names": [], "any_name": false, "deadline_ms": hostsided::now_ms() + 60_000});
    let (status, v) = ask("POST", at("/start"), Some(start)).await;
    assert_eq!((status, code(&v)), (502, "boot_failed".into()));
    let (status, v) = ask("GET", at(""), None).await;
    assert_eq!((status, v["state"].clone(), v["last_end"]["reason"].clone()), (200, json!("stopped"), json!("crash")), "{v}");
}

/// A resume whose boot fails leaves the sandbox stopped with its disk, and the next one starts it.
#[tokio::test]
async fn a_resume_whose_boot_fails_can_be_asked_again() {
    let h = started().await;
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    h.fake.lock().unwrap().boot_fail = true;
    let r = h.call(ME, "POST", &sb(&name, "/resume"), None).await;
    assert_eq!((r.status, r.json()["error"]["upstream_code"].clone()), (502, json!("boot_failed")), "{}", r.json());
    assert_eq!(h.status_of(&name), "stopped");
    let r = h.call(ME, "POST", &sb(&name, "/resume"), None).await;
    assert_eq!((r.status, r.json()["status"].clone()), (200, json!("running")), "{}", r.json());
}

/// A stop that comes while the guest's own end is under way: the runner answers once that end is
/// done, and the end is recorded as the guest's own.
#[tokio::test]
async fn a_stop_during_the_guest_s_own_end_records_that_end() {
    let h = std::sync::Arc::new(started().await);
    let name = h.create(ME, json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    state(&h, &vm, "stopping");
    h.fake.lock().unwrap().end_wait_ms = 30_000;
    let call = {
        let (h, name) = (h.clone(), name.clone());
        tokio::spawn(async move { h.call(ME, "POST", &sb(&name, "/stop"), None).await })
    };
    h.until("the runner is asked", |h| !h.reqs_to("POST", &format!("/v1/vms/{vm}/stop")).is_empty()).await;
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm).unwrap().state = "running".into();
        f.crash(&vm);
    }
    let r = call.await.unwrap();
    assert_eq!((r.status, r.json()["status"].clone()), (200, json!("stopped")), "{}", r.json());
    let end: String = h.sql(&format!("SELECT json_extract(details, '$.runner_reason') FROM audit WHERE kind = 'session' AND sandbox = '{name}'"));
    assert_eq!(end, "crash");
}

/// What the runner says of its reason: its own word, no field (a runner from before the reasons),
/// and a word this broker does not know (a runner with more of them).
fn ways() -> [(Option<Value>, bool); 3] {
    [(None, true), (Some(Value::Null), false), (Some(json!("paused")), false)]
}

/// One case: the sandbox made, the guest brought to its state, the call, its status, and how many
/// times the guest is asked for when the runner gave its reason, and when it gave none.
struct Case {
    what: &'static str,
    guest: &'static str,
    call: (&'static str, &'static str, Option<Value>),
    status: u16,
    gets: (usize, usize),
    stops: usize,
}

#[tokio::test]
async fn a_reason_changes_no_answer() {
    let cases = [
        Case { what: "a resume of a sealed guest", guest: "sealed", call: ("POST", "/resume", None), status: 403, gets: (0, 1), stops: 0 },
        Case { what: "a resume of a guest that runs", guest: "row stopped", call: ("POST", "/resume", None), status: 500, gets: (1, 1), stops: 0 },
        Case { what: "a grants change of an ended guest", guest: "stopped", call: ("PUT", "/grants", Some(json!({"grants": []}))), status: 409, gets: (0, 1), stops: 0 },
        Case { what: "a grants change of a guest without capabilities", guest: "no_capabilities", call: ("PUT", "/grants", Some(json!({"grants": []}))), status: 500, gets: (1, 1), stops: 1 },
        Case { what: "a stop of an ended guest: its end is read", guest: "stopped", call: ("POST", "/stop", None), status: 200, gets: (1, 1), stops: 1 },
        Case { what: "a stop of a guest that is ending", guest: "stopping", call: ("POST", "/stop", None), status: 500, gets: (1, 1), stops: 1 },
        Case { what: "the operator's stop of an ended guest: its end is read", guest: "stopped", call: ("CTL", "/stop", None), status: 200, gets: (1, 1), stops: 1 },
        Case { what: "the operator's stop of a guest that is ending", guest: "stopping", call: ("CTL", "/stop", None), status: 502, gets: (1, 1), stops: 1 },
        Case { what: "a revoke of an ended guest: its end is read", guest: "stopped", call: ("CTL", "/revoke", None), status: 200, gets: (1, 1), stops: 0 },
        Case { what: "a revoke of a guest without capabilities", guest: "no_capabilities", call: ("CTL", "/revoke", None), status: 200, gets: (1, 1), stops: 1 },
        Case { what: "a delete that settles a lost boot of a guest that is ending", guest: "lost boot", call: ("DELETE", "", None), status: 204, gets: (1, 1), stops: 1 },
    ];
    for c in &cases {
        let mut answers = vec![];
        for (said, known) in ways() {
            let h = started().await;
            let name = h.create(ME, json!({"persistent": true, "grants": ["local.kv"]})).await;
            let vm = h.vm_id(&name);
            match c.guest {
                "sealed" => {
                    h.stop(ME, &name).await;
                    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().sealed = true;
                }
                "row stopped" => {
                    h.stop(ME, &name).await;
                    state(&h, &vm, "running");
                }
                "lost boot" => {
                    h.stop(ME, &name).await;
                    h.fake.lock().unwrap().fail_start_after_boot = true;
                    assert_eq!(h.call(ME, "POST", &sb(&name, "/resume"), None).await.status, 502);
                    state(&h, &vm, "stopping");
                }
                "stopped" => h.fake.lock().unwrap().crash(&vm),
                "no_capabilities" => h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().cap_enabled = false,
                s => state(&h, &vm, s),
            }
            h.fake.lock().unwrap().conflict_reason = said.clone();
            let at = format!("/v1/vms/{vm}");
            let seen = |h: &H| (h.reqs_to("GET", &at).len(), h.reqs_to("POST", &format!("{at}/stop")).len());
            let before = seen(&h);
            let (method, rest, body) = c.call.clone();
            let r = match method {
                "CTL" => h.ctl("POST", &format!("/control{}", sb(&name, rest)), body).await,
                _ => h.call(ME, method, &sb(&name, rest), body).await,
            };
            let after = seen(&h);
            let text = String::from_utf8_lossy(&r.body).to_string();
            assert_eq!(r.status, c.status, "{} ({said:?}): {text}", c.what);
            assert_eq!(after.0 - before.0, if known { c.gets.0 } else { c.gets.1 }, "{} ({said:?}): the guest asked for", c.what);
            assert_eq!(after.1 - before.1, c.stops, "{} ({said:?}): stops", c.what);
            answers.push((r.code(), r.json()["error"]["message"].to_string().replace(&name, "NAME"), h.status_of(&name)));
        }
        assert!(answers.iter().all(|a| *a == answers[0]), "{}: {answers:?}", c.what);
    }
}

/// The guest ends by itself between the runner's refusal and the broker's `GET` of it. A reason
/// that is not final (its state then, a session without capabilities) was true and is so no longer:
/// the answer is the one of a guest that has ended, with a reason as without. The runner's answer
/// is held, the guest ended, and the answer let go.
#[tokio::test]
async fn a_guest_that_ends_after_its_refusal_is_answered_as_ended() {
    // What the call is, the guest's state at the refusal, and: the status and the code, how the
    // row reads after, how many ends are recorded, and how many stops the broker asked for.
    let cases = [
        ("a grants change", "no_capabilities", (409, "broker_not_running"), "running", 0, 0),
        ("a grants change", "starting", (409, "broker_not_running"), "running", 0, 0),
        ("a grants change", "stopping", (409, "broker_not_running"), "running", 0, 0),
        ("a revoke", "no_capabilities", (200, ""), "stopped", 1, 0),
        ("a running resume", "no_capabilities", (200, ""), "running", 1, 0),
        ("an expiry", "no_capabilities", (0, ""), "stopped", 1, 0),
    ];
    for (what, guest, (status, code), after, ends, stops) in cases {
        for (said, _) in ways() {
            let h = std::sync::Arc::new(started().await);
            let name = h.create(ME, json!({"persistent": true, "grants": ["local.kv"]})).await;
            let vm = h.vm_id(&name);
            if what == "an expiry" {
                let r = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["local.kv"], "for_ms": {"local.kv": 1000}}))).await;
                assert_eq!(r.status, 200, "{}", r.json());
            }
            let hold = Hold::new(format!("PUT /v1/vms/{vm}/grants"));
            {
                let mut f = h.fake.lock().unwrap();
                f.conflict_reason = said.clone();
                let v = f.vms.get_mut(&vm).unwrap();
                match guest {
                    "no_capabilities" => v.cap_enabled = false,
                    s => v.state = s.into(),
                }
                f.holds.push(hold.clone());
            }
            let call = {
                let (h, name) = (h.clone(), name.clone());
                tokio::spawn(async move {
                    match what {
                        "a grants change" => Some(h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": []}))).await),
                        "a revoke" => Some(h.ctl("POST", &format!("/control{}", sb(&name, "/revoke")), None).await),
                        "a running resume" => Some(h.call(ME, "POST", &sb(&name, "/resume"), Some(json!({"grants": []}))).await),
                        _ => None,
                    }
                })
            };
            tokio::time::timeout(std::time::Duration::from_secs(20), hold.reached.notified()).await.expect("the runner was asked");
            {
                let mut f = h.fake.lock().unwrap();
                f.vms.get_mut(&vm).unwrap().state = "running".into();
                f.crash(&vm);
            }
            hold.open.notify_one();
            let r = call.await.unwrap();
            if r.is_none() {
                h.until("the expiry is done", |h| h.status_of(&name) == "stopped").await;
            }
            let text = r.as_ref().map(|r| String::from_utf8_lossy(&r.body).to_string());
            let recorded: i64 = h.sql(&format!("SELECT COUNT(*) FROM audit WHERE kind = 'session' AND sandbox = '{name}'"));
            let got = (r.as_ref().map_or(0, |r| r.status), r.as_ref().map_or(String::new(), |r| r.code()), h.status_of(&name), recorded, h.reqs_to("POST", &format!("/v1/vms/{vm}/stop")).len());
            assert_eq!(got, (status, code.to_string(), after.to_string(), ends, stops), "{what} at {guest} ({said:?}): {text:?}");
        }
    }
}

/// The guest cannot be read after the refusal (the runner fails, or has lost it): the reason was
/// already the answer. Each case's status, code and what the row says after.
#[tokio::test]
async fn a_known_reason_answers_when_the_guest_cannot_be_read() {
    let cases = [
        ("a resume of a sealed guest", "sealed", ("POST", "/resume", None), (403, "broker_refused"), "stopped"),
        ("a grants change of an ended guest", "stopped", ("PUT", "/grants", Some(json!({"grants": []}))), (409, "broker_not_running"), "running"),
    ];
    let mut wrong = vec![];
    for (what, guest, (method, rest, body), (status, code), after) in &cases {
        for fail in [(500, "internal"), (404, "not_found")] {
            let h = started().await;
            let name = h.create(ME, json!({"persistent": true, "grants": ["local.kv"]})).await;
            let vm = h.vm_id(&name);
            if *guest == "sealed" {
                h.stop(ME, &name).await;
                h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().sealed = true;
            } else {
                h.fake.lock().unwrap().crash(&vm);
            }
            h.fake.lock().unwrap().get_fails.insert(vm, fail);
            let r = h.call(ME, method, &sb(&name, rest), body.clone()).await;
            let got = (r.status, r.code(), h.status_of(&name));
            if got != (*status, code.to_string(), after.to_string()) {
                wrong.push(format!("{what}, the read {fail:?}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
