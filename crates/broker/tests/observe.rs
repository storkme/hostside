//! What the broker lets an operator see of itself (SPEC.md, *Metrics*; *The
//! runner*): a `/v1` call's id reaches the runner with every call made for
//! it, and the broker's own calls carry none; every refusal code is there at
//! 0 from the start; a sweep's pass leaves its end and its time; a call's
//! time and its steps' are kept, but not a wait's and not a refusal that is
//! the caller's own. No assertion here is on how long anything took.

mod common;
use common::*;
use serde_json::json;

fn value(metrics: &str, series: &str) -> Option<f64> {
    metrics
        .lines()
        .find_map(|l| l.strip_prefix(series)?.strip_prefix(' ')?.parse().ok())
}

#[tokio::test]
async fn a_calls_id_reaches_the_runner_and_the_brokers_own_calls_carry_none() {
    let h = start().await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let create_id = r.headers["broker-request-id"].to_str().unwrap().to_string();
    assert!(create_id.len() == 16 && create_id.bytes().all(|b| b.is_ascii_hexdigit()));
    let name = r.json()["name"].as_str().unwrap().to_string();
    let vm = h.vm_id(&name);

    // The create's own calls: the boot, and the `open` its `mkdir` ran over.
    let boot = h.reqs_to("POST", "/v1/vms");
    assert_eq!(boot.len(), 1);
    assert_eq!(boot[0].request_id.as_deref(), Some(create_id.as_str()));
    let opens = h.reqs_to("POST", &format!("/v1/vms/{vm}/open"));
    assert!(!opens.is_empty(), "the create's mkdir went over an open");
    assert!(
        opens.iter().any(|o| o.request_id.as_deref() == Some(create_id.as_str())),
        "an open of the create's carries its id: {opens:?}"
    );

    // Another call is another id, and its runner call carries that one.
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!(r.status, 200);
    let stop_id = r.headers["broker-request-id"].to_str().unwrap().to_string();
    assert_ne!(stop_id, create_id);
    let stops = h.reqs_to("POST", &format!("/v1/vms/{vm}/stop"));
    assert_eq!(stops.len(), 1);
    assert_eq!(stops[0].request_id.as_deref(), Some(stop_id.as_str()));

    // The sweep is the broker's own work: its list and health name no call.
    let before = h.reqs().len();
    h.sweep(0).await;
    let swept: Vec<_> = h.reqs().split_off(before);
    assert!(swept.iter().any(|q| q.path == "/v1/vms"), "the sweep listed: {swept:?}");
    assert!(swept.iter().all(|q| q.request_id.is_none()), "no id on the sweep's calls: {swept:?}");
}

#[tokio::test]
async fn every_refusal_code_is_there_at_zero_from_the_start() {
    let h = start().await;
    let m = h.metrics().await;
    for agent in ["assistant", "chatbot-a", "chatbot-b"] {
        for code in sandbox_broker::error::CODES {
            let series = format!("sandbox_broker_refusals_total{{agent=\"{agent}\",code=\"{code}\"}}");
            assert_eq!(value(&m, &series), Some(0.0), "{series}\n{m}");
        }
    }
    // A refusal counts on the series that was already there.
    let r = h.call("assistant", "GET", "/v1/sandboxes/sw-assistant-99", None).await;
    assert_eq!(r.status, 404);
    let m = h.metrics().await;
    let series = format!("sandbox_broker_refusals_total{{agent=\"assistant\",code=\"{}\"}}", r.code());
    assert_eq!(value(&m, &series), Some(1.0), "{m}");
}

#[tokio::test]
async fn a_sweeps_pass_leaves_its_end_and_its_time() {
    // The sweep is off in the harness: nothing of it is exported until a pass ends.
    let h = start().await;
    let m = h.metrics().await;
    assert!(!m.contains("sandbox_broker_sweep_"), "{m}");
    let t0 = sandbox_broker::now();
    // The pass's `now` is a day ahead; its end is the wall clock's all the same.
    h.sweep(86_400).await;
    let m = h.metrics().await;
    let end = value(&m, "sandbox_broker_sweep_last_end_timestamp_seconds").expect("the pass's end");
    assert!(end >= t0 as f64 && end < (t0 + 86_400) as f64, "the wall clock's: {end}");
    assert_eq!(value(&m, "sandbox_broker_sweep_seconds_count"), Some(1.0), "{m}");
    h.sweep(0).await;
    let m = h.metrics().await;
    assert_eq!(value(&m, "sandbox_broker_sweep_seconds_count"), Some(2.0), "{m}");
}

#[tokio::test]
async fn a_sweep_that_is_on_is_exported_before_its_first_pass_ends() {
    // With the sweep on, the timestamp is there from the start (0, then a
    // pass's end), so a rule on its age also fires for a first pass that
    // never ended.
    let h = start_with(|s| s.replace("interval_secs = 0", "interval_secs = 3600")).await;
    let m = h.metrics().await;
    assert!(value(&m, "sandbox_broker_sweep_last_end_timestamp_seconds").is_some(), "{m}");
    assert!(value(&m, "sandbox_broker_sweep_seconds_count").is_some(), "{m}");
}

#[tokio::test]
async fn a_calls_time_and_its_steps_are_kept() {
    let h = start().await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let m = h.metrics().await;
    assert_eq!(value(&m, "sandbox_broker_request_seconds_count{op=\"create\"}"), Some(1.0), "{m}");
    assert_eq!(value(&m, "sandbox_broker_request_seconds_bucket{op=\"create\",le=\"+Inf\"}"), Some(1.0), "{m}");
    // The create's steps, as its `Server-Timing` named them.
    for step in ["runner", "boot", "exec"] {
        let series = format!("sandbox_broker_step_seconds_count{{op=\"create\",step=\"{step}\"}}");
        assert_eq!(value(&m, &series), Some(1.0), "{series}\n{m}");
    }

    // A refusal that is the caller's own is counted, not timed.
    let r = h.call("assistant", "GET", "/v1/sandboxes/sw-assistant-99", None).await;
    assert_eq!(r.status, 404);
    // A call that asked to wait is not timed either: the time is the wait's.
    let r = h.call("assistant", "GET", "/v1/notices?wait=0", None).await;
    assert_eq!(r.status, 200);
    let m = h.metrics().await;
    assert!(!m.contains("sandbox_broker_request_seconds_count{op=\"get\"}"), "{m}");
    assert!(!m.contains("sandbox_broker_request_seconds_count{op=\"notices\"}"), "{m}");

    // The same calls, answered and not waiting, are.
    let r = h.call("assistant", "GET", &format!("/v1/sandboxes/{name}"), None).await;
    assert_eq!(r.status, 200);
    let r = h.call("assistant", "GET", "/v1/notices", None).await;
    assert_eq!(r.status, 200);
    let m = h.metrics().await;
    assert_eq!(value(&m, "sandbox_broker_request_seconds_count{op=\"get\"}"), Some(1.0), "{m}");
    assert_eq!(value(&m, "sandbox_broker_request_seconds_count{op=\"notices\"}"), Some(1.0), "{m}");

    // An answer that is the broker's or the runner's fault is timed: its
    // caller waited for it.
    h.fake.lock().unwrap().fail_next = Some((500, json!({"error": {"code": "internal", "message": "x"}})));
    let r = h.call("assistant", "POST", &format!("/v1/sandboxes/{name}/stop"), None).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"));
    let m = h.metrics().await;
    assert_eq!(value(&m, "sandbox_broker_request_seconds_count{op=\"stop\"}"), Some(1.0), "{m}");
}
