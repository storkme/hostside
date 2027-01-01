//! A trusted client's own capabilities (proposal 0013, stage 1, the broker's part; SPEC.md,
//! *A client's own capabilities*; docs/cap.md, *A trusted client's own capabilities*): `own`
//! in a create and in a resume, judged for who may send it and for its shape, carried to the
//! runner as it came, and written nowhere but as capability names, in the audit rows and the
//! sandbox's row (H-56);
//! the gateway's refusal, answered in its closed words; a runner from before the field, failed
//! closed.
//!
//! In this config `chatbot-a` is trusted with neither `profiles` nor `widen` written, so it may
//! send its own (H-62); `chatbot-b` is not trusted. `profiled` and `widened` write one of the
//! two under `chatbot-a`.
//!
//! The broker's log, and every file under its directory, are read in `own_log.rs`: a log
//! capture is not trusted beside other tests (`taint_log.rs`).

mod common;
use common::fake_runner::Own;
use common::*;
use serde_json::{json, Value};

const ME: &str = "chatbot-a";
const OTHER: &str = "chatbot-b";
/// A host of the test's own (reserved, as the scrub check allows) and a path template.
const HOST: &str = "api.ownsandbox.example";
const PATH: &str = "/items/{id}";

// ------------------------------------------------------------------ the sentences

const NOT_TRUSTED: &str = "only a trusted client may send its own capabilities (own); a grant from the operator's menu would do";
const PROFILES_WRITTEN: &str = "this client's profiles are written in its config, so it may not send its own capabilities (own); a grant from the operator's menu would do";
const WIDEN_WRITTEN: &str = "this client's widen is written in its config, so it may not send its own capabilities (own); a grant from the operator's menu would do";
const NOT_AN_OBJECT: &str = "own must be a JSON object";
const A_FOURTH_KEY: &str = "own may only contain upstreams, capabilities and keys";
const PART_NOT_AN_OBJECT: &str = "own's upstreams, capabilities and keys must each be a JSON object, or absent";
const NINE: &str = "own may name at most 8 upstreams and at most 8 capabilities";
const NOT_A_NAME: &str = "each capability in own must be named as a grant is (^[a-z0-9][a-z0-9._-]{0,63}$)";
const KEY_FOR_NO_UPSTREAM: &str = "each name in own's keys must name an upstream of own's upstreams";
const TOO_BIG: &str = "own is over 48 KiB (49152 bytes) written compactly, as the broker sends it to the runner";
/// The answer to a create's or a start's body over the runner's 64 KiB, built as it is sent: never sent.
const TOO_BIG_FOR_RUNNER: &str = "this request is too big for the host's runner once its names, grants and own capabilities are written out";
const RUNNING: &str = ": a resume of a running sandbox boots nothing, so its own capabilities are given when a resume boots it, from stopped";
const REVOKED_RESUME: &str = "this sandbox was revoked by an operator: a resume may not give it the client's own capabilities";
const REVOKED_COPY: &str =
    "source.from is a sandbox an operator revoked: a copy of it may not carry the client's own capabilities";
const OLD_RUNNER: &str =
    "this host's runner is from before a client's own capabilities: it refused {what} at the body's own field. An operator's fix: the runner's version";
const OLD_RUNNER_RENEWAL: &str =
    "this host's runner is from before key renewals and has no such call. An operator's fix: the runner's version";

// ------------------------------------------------------------------ the config

/// `chatbot-a` trusted with neither `profiles` nor `widen` written, so it may send its own
/// capabilities; room for many sandboxes, kept ones too; environments allowed.
fn may(s: String) -> String {
    let s = s.replace("max_running = 2\n", "max_running = 40\n").replace("max_persistent = 3\n", "max_persistent = 20\n");
    let s = s.replacen("widen = \"own-profiles\"\n", "trusted = true\nenvironments_max = 5\n", 1);
    s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)
}

/// [`may`], and `profiles` written under `chatbot-a`.
fn profiled(s: String) -> String {
    may(s).replacen("trusted = true\nenvironments_max = 5\n", "trusted = true\nenvironments_max = 5\nprofiles = [\"github\"]\n", 1)
}

/// [`may`], and `widen` written under it.
fn widened(s: String) -> String {
    may(s).replacen("trusted = true\nenvironments_max = 5\n", "trusted = true\nenvironments_max = 5\nwiden = \"tighten-only\"\n", 1)
}

// ------------------------------------------------------------------ the part

/// The key of the test's part, built from pieces so that no key's shape sits in the repository.
fn key() -> String {
    format!("{}{}", "t_", "0wn-K9e2F6a1B4c7D8e3F5a0")
}

/// A part as a trusted client sends one, in the gateway's shape (docs/cap.md): an upstream
/// with its key, two capabilities on it. `size` grows the upstream by a `padding` of exactly
/// as many bytes as make the part, as the broker writes it, `size` bytes.
fn own(size: Option<usize>) -> Value {
    let mut v = json!({
        "upstreams": {"search": {"kind": "http", "base": format!("https://{HOST}/v1"), "auth": {"kind": "bearer"}}},
        "capabilities": {
            "search.items": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": PATH},
            "weather.now": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": "/weather"},
        },
        "keys": {"search": key()},
    });
    if let Some(size) = size {
        v["upstreams"]["search"]["padding"] = json!("");
        let bare = serde_json::to_vec(&v).unwrap().len();
        assert!(size > bare, "{size} is under the part's own {bare} bytes");
        v["upstreams"]["search"]["padding"] = json!("a".repeat(size - bare));
        assert_eq!(serde_json::to_vec(&v).unwrap().len(), size);
    }
    v
}

/// The needles: the part's key, its host and its path template, which nothing of the broker's
/// may hold (the capability names alone are the audit rows').
fn needles() -> [String; 3] {
    [key(), HOST.to_string(), PATH.to_string()]
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

async fn create(h: &H, client: &str, body: Value) -> Resp {
    h.call(client, "POST", "/v1/sandboxes", Some(body)).await
}

/// A create whose request body is these bytes, as a client sends them (whitespace included).
async fn create_bytes(h: &H, client: &str, body: Vec<u8>) -> Resp {
    let mut req = Req::new("POST", "/v1/sandboxes");
    req.body = body;
    h.send(client, &req).await
}

/// A value as the broker writes it to the runner: compact.
fn compact(v: &Value) -> usize {
    serde_json::to_vec(v).unwrap().len()
}

async fn resume(h: &H, client: &str, name: &str, body: Value) -> Resp {
    h.call(client, "POST", &sb(name, "/resume"), Some(body)).await
}

/// The runner's bodies of a method and path: what the fake was asked, as it read them.
fn bodies(h: &H, method: &str, path_suffix: &str) -> Vec<Value> {
    h.reqs_to(method, path_suffix).iter().map(|r| r.json()).collect()
}

struct AuditRow {
    sandbox: Option<String>,
    details: Value,
}

fn audited(h: &H, kind: &str) -> Vec<AuditRow> {
    let db = h.db();
    let mut st = db.prepare("SELECT sandbox, details FROM audit WHERE kind = ?1 ORDER BY id").unwrap();
    st.query_map([kind], |r| {
        let d: String = r.get(1)?;
        Ok(AuditRow { sandbox: r.get(0)?, details: serde_json::from_str(&d).unwrap() })
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// Every byte the database holds, its WAL too, and every audit row's.
fn db_bytes(h: &H) -> Vec<u8> {
    let mut all = std::fs::read(h.dir.join("broker.db")).unwrap();
    if let Ok(wal) = std::fs::read(h.dir.join("broker.db-wal")) {
        all.extend(wal);
    }
    all
}

/// A renewal's part (proposal 0016, `R-112`): [`own`]'s definitions with `keys`.
fn renewal(keys: Value) -> Value {
    let mut v = own(None);
    v["keys"] = keys;
    v
}

/// The disk refusal keeps its two numbers when the resume carries the client's own
/// capabilities: they are not a secret of the own part, and the sentence a client sees is the
/// one a resume without a part shows.
#[tokio::test]
async fn a_disk_over_the_hosts_limit_keeps_its_numbers_when_the_resume_carries_own() {
    let h = start_with(may).await;
    let made = create(&h, ME, json!({"own": own(None), "persistent": true})).await;
    assert_eq!(made.status, 201, "{}", text(&made));
    let name = made.json()["name"].as_str().unwrap().to_owned();
    h.call(ME, "POST", &sb(&name, "/stop"), None).await;
    let vm = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/start"),
        409,
        common::fake_runner::disk_too_big(4097, 4096),
    ));
    let r = resume(&h, ME, &name, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code()), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(
        r.json()["error"]["message"],
        format!("{name}'s disk is 4097 MiB, over this host's limit of 4096 MiB a disk: it cannot be started here; delete it (hostside rm {name})")
    );
}

#[tokio::test]
async fn renew_sends_the_part_and_audits_names_and_refusals_leave_the_guest_running() {
    let h = start_with(may).await;
    let made = create(&h, ME, json!({"own": own(None), "persistent": true})).await;
    assert_eq!(made.status, 201);
    let name = made.json()["name"].as_str().unwrap().to_owned();
    let path = sb(&name, "/own/keys");
    // HS-197's body, keys alone, is refused naming what it lacks; so is any other body that
    // leaves a table out, and one that does not pass a create's rules for a part.
    let r = h.call(ME, "PUT", &path, Some(json!({"keys": {"search": "OWN-RENEW-KEY-a1"}}))).await;
    assert_eq!((r.status, r.code()), (400, "broker_bad_request".into()));
    assert!(text(&r).contains("upstreams, capabilities and keys; it has no upstreams and no capabilities"), "{}", text(&r));
    assert!(!text(&r).contains("OWN-RENEW-KEY-a1"));
    let mut no_keys = own(None);
    no_keys.as_object_mut().unwrap().remove("keys");
    for body in [json!({}), no_keys, renewal(json!([])), renewal(json!({"search": 1})), {
        let mut v = own(None);
        v["own"] = json!({});
        v
    }] {
        let r = h.call(ME, "PUT", &path, Some(body.clone())).await;
        assert_eq!((r.status, r.code()), (400, "broker_bad_request".into()), "{body}");
    }
    assert_eq!(h.reqs_to("PUT", "/own/keys").len(), 0, "nothing refused reached the runner");
    // A client that may not send a part is refused as at a create, whatever the body holds.
    for body in [renewal(json!({})), json!({"keys": {}})] {
        let r = h.call(OTHER, "PUT", &path, Some(body)).await;
        assert_eq!((r.status, r.code()), (403, "broker_refused".into()));
    }
    let keys = json!({"search": "OWN-RENEW-KEY-a1"});
    let too_large = h.call(ME, "PUT", &path, Some(renewal(json!({"search": "a".repeat(65536)})))).await;
    assert_eq!((too_large.status, too_large.code()), (413, "broker_too_large".into()), "{}", text(&too_large));
    assert_eq!(h.reqs_to("PUT", "/own/keys").len(), 0);
    let r = h.call(ME, "PUT", &path, Some(renewal(keys.clone()))).await;
    assert_eq!(r.status, 204);
    assert_eq!(bodies(&h, "PUT", "/own/keys").last().unwrap(), &json!({"own": renewal(keys.clone())}));
    let rows = audited(&h, "own_keys");
    assert_eq!(rows.iter().filter(|r| r.details.get("upstreams").is_some()).count(), 1);
    assert_eq!(rows.last().unwrap().details, json!({"upstreams": ["search"]}));
    assert!(!db_bytes(&h).windows(b"OWN-RENEW-KEY-a1".len()).any(|w| w == b"OWN-RENEW-KEY-a1"));
    // The gateway's `changed`: definitions not the ones held. 422 with the place and the word.
    h.fake.lock().unwrap().own = Own::Refused { r#where: "upstream search".into(), word: "changed".into() };
    let mut moved = renewal(keys.clone());
    moved["upstreams"]["search"]["base"] = json!("https://elsewhere.example.com/v1");
    let r = h.call(ME, "PUT", &path, Some(moved)).await;
    assert_eq!((r.status, r.code()), (422, "broker_own_refused".into()), "{}", text(&r));
    assert_eq!((r.json()["error"]["where"].as_str(), r.json()["error"]["word"].as_str()), (Some("upstream search"), Some("changed")));
    assert_eq!(h.status_of(&name), "running");
    h.fake.lock().unwrap().own = Own::Refused { r#where: "key search".into(), word: "key".into() };
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"search": "a".repeat(4097)})))).await;
    assert_eq!((r.status, r.code()), (422, "broker_own_refused".into()));
    assert_eq!(r.json()["error"]["word"], "key");
    h.fake.lock().unwrap().own = Own::Take;
    h.fake.lock().unwrap().fail_next = Some((500, json!({"error": {"code": "internal", "message": "OWN-RENEW-KEY-b1"}})));
    let r = h.call(ME, "PUT", &path, Some(renewal(keys.clone()))).await;
    assert_eq!((r.status, r.code()), (502, "broker_upstream".into()));
    assert_eq!(h.status_of(&name), "running");
    assert!(!text(&r).contains("OWN-RENEW-KEY-b1"));
    // An answer the broker cannot read is no answer: 502 `broker_upstream` with no runner status,
    // the guest left running, nothing of the body said back.
    h.fake.lock().unwrap().fail_next_raw = Some((500, b"not an answer OWN-RENEW-KEY-b1".to_vec()));
    let r = h.call(ME, "PUT", &path, Some(renewal(keys.clone()))).await;
    assert_eq!((r.status, r.code()), (502, "broker_upstream".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], "the runner did not answer a key renewal");
    assert!(r.json()["error"]["upstream_status"].is_null(), "{}", text(&r));
    assert_eq!(h.status_of(&name), "running");
    assert!(!text(&r).contains("OWN-RENEW-KEY-b1"));
    let bare = create(&h, ME, json!({"persistent": true})).await;
    let bare_name = bare.json()["name"].as_str().unwrap().to_owned();
    let r = h.call(ME, "PUT", &sb(&bare_name, "/own/keys"), Some(renewal(json!({})))).await;
    assert_eq!((r.status, r.code()), (403, "broker_refused".into()));
    h.stop(ME, &name).await;
    let r = h.call(ME, "PUT", &path, Some(renewal(keys))).await;
    assert_eq!((r.status, r.code()), (409, "broker_not_running".into()));
    assert!(text(&r).contains("resume") && text(&r).contains("own"));
}

#[tokio::test]
async fn renew_a_session_with_no_runner_says_a_resume_carries_own() {
    let h = start_with(may).await;
    let missing_runner = h.create(ME, json!({"own": own(None)})).await;
    h.db().execute("UPDATE sandboxes SET runner = NULL WHERE name = ?1", [&missing_runner]).unwrap();
    let r = h.call(ME, "PUT", &sb(&missing_runner, "/own/keys"), Some(renewal(json!({"search": "OWN-RENEW-KEY-a1"})))).await;
    assert_eq!((r.status, r.code()), (409, "broker_not_running".into()));
    assert!(text(&r).contains("resume") && text(&r).contains("own"));
}

#[tokio::test]
async fn renew_on_an_old_runner_says_no_such_call() {
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(None)})).await;
    h.fake.lock().unwrap().fail_next = Some((404, json!({"error": {"code": "not_found", "message": "no such call"}})));
    let r = h.call(ME, "PUT", &sb(&name, "/own/keys"), Some(renewal(json!({"search": "OWN-RENEW-KEY-a1"})))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], OLD_RUNNER_RENEWAL);
    assert!(!text(&r).contains("own field") && !text(&r).contains("OWN-RENEW-KEY-a1"), "{}", text(&r));
    assert_eq!(h.status_of(&name), "running", "the guest is not stopped or marked gone for an old runner");
    assert!(h.notices(ME).await.is_empty(), "no sweep notice for an old runner");
    // A create's old-runner answer is unchanged.
    h.fake.lock().unwrap().own = Own::Older;
    let c = create(&h, ME, json!({"own": own(None)})).await;
    assert_eq!((c.status, c.code().as_str()), (502, "broker_upstream"), "{}", text(&c));
    assert_eq!(c.json()["error"]["message"], OLD_RUNNER.replace("{what}", "a create"));
    assert_eq!((c.json()["error"]["upstream_status"].as_u64(), c.json()["error"]["upstream_code"].as_str()), (Some(400), Some("bad_request")));
}

#[tokio::test]
async fn renew_on_an_old_runner_reports_404_not_found() {
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(None)})).await;
    h.fake.lock().unwrap().fail_next = Some((404, json!({"error": {"code": "not_found", "message": "no such call"}})));
    let r = h.call(ME, "PUT", &sb(&name, "/own/keys"), Some(renewal(json!({"search": "OWN-RENEW-KEY-a1"})))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!((r.json()["error"]["upstream_status"].as_u64(), r.json()["error"]["upstream_code"].as_str()), (Some(404), Some("not_found")));
    assert_eq!(h.status_of(&name), "running", "the guest is not stopped for it");
    // A create's, resume's and grants call's old-runner answers stay 400 `bad_request`.
    h.fake.lock().unwrap().own = Own::Older;
    let c = create(&h, ME, json!({"own": own(None)})).await;
    assert_eq!((c.status, c.code().as_str()), (502, "broker_upstream"), "{}", text(&c));
    assert_eq!(c.json()["error"]["message"], OLD_RUNNER.replace("{what}", "a create"));
    assert_eq!((c.json()["error"]["upstream_status"].as_u64(), c.json()["error"]["upstream_code"].as_str()), (Some(400), Some("bad_request")));
    let g = h.call(ME, "PUT", &sb(&name, "/grants"), Some(json!({"grants": ["search.items"]}))).await;
    assert_eq!((g.status, g.code().as_str()), (502, "broker_upstream"), "{}", text(&g));
    assert_eq!(g.json()["error"]["message"], OLD_RUNNER.replace("{what}", "a grants change"));
    assert_eq!((g.json()["error"]["upstream_status"].as_u64(), g.json()["error"]["upstream_code"].as_str()), (Some(400), Some("bad_request")));
}

#[tokio::test]
async fn renew_on_a_missing_guest_marks_gone_and_notifies_while_conflict_leaves_row() {
    let h = start_with(may).await;
    let missing = h.create(ME, json!({"own": own(None), "persistent": true})).await;
    let ended = h.create(ME, json!({"own": own(None), "persistent": true})).await;
    let missing_vm = h.vm_id(&missing);
    let ended_vm = h.vm_id(&ended);
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.remove(&missing_vm);
        f.vms.get_mut(&ended_vm).unwrap().state = "stopped".into();
    }
    // Missing guest (`not_found` other than the router's): marks the row `gone` with the
    // sweep's notice and answers 404 `broker_not_found`, as other calls on a missing guest do.
    let r = h.call(ME, "PUT", &sb(&missing, "/own/keys"), Some(renewal(json!({"search": "OWN-RENEW-KEY-a1"})))).await;
    assert_eq!((r.status, r.code().as_str()), (404, "broker_not_found"), "{}", text(&r));
    assert!(!text(&r).contains("OWN-RENEW-KEY-a1"), "{}", text(&r));
    assert_eq!(h.status_of(&missing), "gone");
    let ns = h.notices(ME).await;
    assert_eq!(ns.len(), 1, "{ns:?}");
    assert_eq!(
        (ns[0]["type"].as_str(), ns[0]["reason"].as_str(), ns[0]["sandbox"].as_str(), ns[0]["persistent"].as_bool()),
        (Some("stopped"), Some("sweep"), Some(missing.as_str()), Some(true))
    );
    let m = h.metrics().await;
    assert!(m.contains("hostside_guest_ends_total{reason=\"gone\"} 1"), "{m}");
    // A second renewal on the now-`gone` row does not ask the runner and answers `broker_not_running`.
    let reqs_before = h.reqs_to("PUT", "/own/keys").len();
    let again = h.call(ME, "PUT", &sb(&missing, "/own/keys"), Some(renewal(json!({"search": "OWN-RENEW-KEY-a1"})))).await;
    assert_eq!((again.status, again.code().as_str()), (409, "broker_not_running"), "{}", text(&again));
    assert_eq!(h.reqs_to("PUT", "/own/keys").len(), reqs_before);
    // `conflict` (guest stopped or ending): stays 409 `broker_not_running` and leaves the row as it is.
    let r = h.call(ME, "PUT", &sb(&ended, "/own/keys"), Some(renewal(json!({"search": "OWN-RENEW-KEY-a1"})))).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", text(&r));
    assert!(text(&r).contains("resume") && text(&r).contains("own"), "{}", text(&r));
    assert_eq!(h.status_of(&ended), "running", "conflict leaves the row as it is");
    assert_eq!(h.notices(ME).await.len(), 1, "conflict emits no sweep notice");
}

fn holds(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Nothing of the part is in the database, its WAL, or any audit row.
fn nothing_stored(h: &H) {
    let bytes = db_bytes(h);
    for n in needles() {
        assert!(!holds(&bytes, &n), "the database holds {n:?}");
    }
}

/// A refused create: the status and the code, the sentence, nothing made, and the row says the code alone.
async fn refused(h: &H, client: &str, body: Value, status: u16, code: &str, sentence: &str) {
    let before = h.reqs().len();
    let r = create(h, client, body).await;
    assert_eq!((r.status, r.code().as_str()), (status, code), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], sentence, "{}", text(&r));
    assert_eq!(r.json()["error"].as_object().unwrap().len(), 2, "the code and the sentence alone: {}", text(&r));
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes"), 0, "nothing was made");
    assert_eq!(h.reqs().len(), before, "the runner was not asked");
    let rows = audited(h, "create");
    assert_eq!(rows.len(), 1, "one refused row");
    assert_eq!(rows[0].details, json!({"refused": code}), "{}", rows[0].details);
    for n in needles() {
        assert!(!holds(&db_bytes(h), &n), "the database holds {n:?}");
    }
}

// ------------------------------------------------------------------ who may (H-62)

#[tokio::test]
async fn own_from_a_client_that_is_not_trusted_is_refused() {
    let h = start_with(may).await;
    refused(&h, OTHER, json!({"own": own(None)}), 403, "broker_refused", NOT_TRUSTED).await;
    // The same for a resume, whoever's sandbox it names: who may is judged before anything is looked up.
    let name = h.create(ME, json!({"own": own(None), "persistent": true})).await;
    h.stop(ME, &name).await;
    let before = h.reqs().len();
    let r = resume(&h, OTHER, &name, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], NOT_TRUSTED);
    assert_eq!(h.reqs().len(), before, "the runner was not asked");
    assert_eq!(h.status_of(&name), "stopped");
}

#[tokio::test]
async fn own_from_a_trusted_client_whose_profiles_are_written_is_refused() {
    let h = start_with(profiled).await;
    refused(&h, ME, json!({"profile": "github", "own": own(None)}), 403, "broker_refused", PROFILES_WRITTEN).await;
}

#[tokio::test]
async fn own_from_a_trusted_client_whose_widen_is_written_is_refused() {
    let h = start_with(widened).await;
    refused(&h, ME, json!({"own": own(None)}), 403, "broker_refused", WIDEN_WRITTEN).await;
}

// ------------------------------------------------------------------ the shape

#[tokio::test]
async fn own_that_is_not_an_object_is_refused() {
    let h = start_with(may).await;
    for v in [json!([]), json!("own"), json!(5), json!(true), Value::Null] {
        refused(&h, ME, json!({"own": v}), 400, "broker_bad_request", NOT_AN_OBJECT).await;
        h.sql_exec("DELETE FROM audit", []);
    }
}

#[tokio::test]
async fn own_takes_upstreams_capabilities_and_keys_alone() {
    let h = start_with(may).await;
    let mut v = own(None);
    v["grants"] = json!({"git.push": {}});
    refused(&h, ME, json!({"own": v}), 400, "broker_bad_request", A_FOURTH_KEY).await;
    h.sql_exec("DELETE FROM audit", []);
    for (part, bad) in [("upstreams", json!([])), ("capabilities", json!("own.x")), ("keys", json!(null))] {
        let mut v = own(None);
        v[part] = bad;
        refused(&h, ME, json!({"own": v}), 400, "broker_bad_request", PART_NOT_AN_OBJECT).await;
        h.sql_exec("DELETE FROM audit", []);
    }
    // Each part absent is empty: a part of capabilities alone is taken.
    let name = h.create(ME, json!({"own": json!({"capabilities": {"search.items": {"upstream": "search"}}})})).await;
    assert_eq!(bodies(&h, "POST", "/v1/vms")[0]["own"], json!({"capabilities": {"search.items": {"upstream": "search"}}}), "{name}");
}

#[tokio::test]
async fn own_names_at_most_eight_upstreams_and_eight_capabilities() {
    let h = start_with(may).await;
    let caps = |from: usize| (from..from + 9).map(|i| (format!("c{i}"), json!({"upstream": "search"}))).collect::<serde_json::Map<String, Value>>();
    refused(&h, ME, json!({"own": {"capabilities": caps(0)}}), 400, "broker_bad_request", NINE).await;
    h.sql_exec("DELETE FROM audit", []);
    let ups = (0..9).map(|i| (format!("u{i}"), json!({"kind": "http", "base": "https://api.ownsandbox.example"}))).collect::<serde_json::Map<String, Value>>();
    refused(&h, ME, json!({"own": {"upstreams": ups}}), 400, "broker_bad_request", NINE).await;
}

#[tokio::test]
async fn own_capabilities_are_named_as_grants_are_with_no_prefix() {
    let h = start_with(may).await;
    for name in ["Search", "own.Search", "own.a b", ""] {
        refused(&h, ME, json!({"own": {"capabilities": {name: {}}}}), 400, "broker_bad_request", NOT_A_NAME).await;
        h.sql_exec("DELETE FROM audit", []);
    }
    // Proposal 0016, `R-86`: any name by the rule, `own.x` among them.
    for name in ["search", "own", "own.x"] {
        let r = create(&h, ME, json!({"own": {"capabilities": {name: {"upstream": "search"}}}})).await;
        assert_eq!(r.status, 201, "{name}: {}", text(&r));
    }
    // A name the gateway's rule takes is taken: the gateway judges the definition.
    let eight = (0..8).map(|i| (format!("c{i}"), json!({"upstream": "search"}))).collect::<serde_json::Map<String, Value>>();
    let r = create(&h, ME, json!({"own": {"capabilities": eight}})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
}

#[tokio::test]
async fn own_keys_name_an_upstream_of_the_part() {
    let h = start_with(may).await;
    let mut v = own(None);
    v["keys"] = json!({"nowhere": key()});
    refused(&h, ME, json!({"own": v}), 400, "broker_bad_request", KEY_FOR_NO_UPSTREAM).await;
}

#[tokio::test]
async fn own_is_capped_at_48_kib_written_compactly() {
    // The limit is on the part as the broker writes it to the runner, compact (what `rules.rs`
    // measures): the client's value with its whitespace gone, not the bytes as the request sent
    // them. The request's own size is the broker's 1 MiB for a JSON body.
    let h = start_with(may).await;
    refused(&h, ME, json!({"own": own(Some(48 * 1024 + 1))}), 413, "broker_too_large", TOO_BIG).await;
    h.sql_exec("DELETE FROM audit", []);
    // At the limit, and just under, written with 10 KiB of JSON whitespace before the field in
    // the request: taken, and the runner is asked for the part compact, as it was measured.
    for size in [47 * 1024, 48 * 1024] {
        let part = own(Some(size));
        let body = format!("{{{}\"own\":{}}}", " ".repeat(10 * 1024), serde_json::to_string(&part).unwrap()).into_bytes();
        assert_eq!(body.len(), 10 * 1024 + size + 8, "the request as the client sends it");
        let r = create_bytes(&h, ME, body).await;
        assert_eq!(r.status, 201, "{size}: {}", text(&r));
        let asked = h.reqs_to("POST", "/v1/vms");
        let last = asked.last().unwrap();
        assert_eq!(last.json()["own"], part, "the part as it came");
        assert_eq!(compact(&last.json()["own"]), size, "the part reaches the runner compact, as it was measured");
        assert!(last.body.len() <= 64 * 1024 && last.body.len() >= size, "the whole body: {}", last.body.len());
        assert!(!String::from_utf8_lossy(&last.body).contains("  "), "no whitespace of the request reaches the runner");
        eprintln!("a {size}-byte part with 10 KiB of whitespace in the request: the runner was asked for a create body of {} bytes", last.body.len());
    }
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
}

/// [`may`], and three grants of `chatbot-a`'s whose scopes are `padding` bytes written out each:
/// a create that names them carries all of that in its body, beside the part.
fn with_big_grants(padding: usize) -> impl FnOnce(String) -> String {
    move |s| {
        let mut s = may(s);
        for grant in ["git.push", "git.fetch", "git.merge"] {
            s.push_str(&format!("\n[clients.{ME}.grants.\"{grant}\"]\nscope = {{ repos = [\"{}\"] }}\n", "a".repeat(padding)));
        }
        s
    }
}

#[tokio::test]
async fn a_body_over_the_runner_s_limit_is_refused_by_the_broker_and_never_sent() {
    // The runner takes 64 KiB for a whole body, and judges it before it reads a field. The broker
    // writes a create's and a start's body once, measures those bytes against that limit where it
    // sends them, and over it fails the call before anything is sent: `broker_bad_request`, in
    // one sentence of its own. (Before, an estimate refused 413 `broker_too_large` when it saw
    // the part over with the names; a body the estimate let past, the runner refused `bad_request`
    // unread, and the client got 500 `broker_internal`.) The same for a body with no part.
    let h = start_with(with_big_grants(16_500)).await;
    // What is live now (sandboxes the test made on purpose) is all that is live after a refusal.
    let live = |h: &H| {
        let rows = h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status IN ('running', 'starting')");
        let running = h.fake.lock().unwrap().vms.values().filter(|v| v.running()).count();
        (rows, running)
    };
    let refused_whole = |r: &Resp, what: &str, was: (i64, usize)| {
        assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{what}: {}", text(r));
        assert_eq!(r.json()["error"], json!({"code": "broker_bad_request", "message": TOO_BIG_FOR_RUNNER}), "{what}");
        assert_eq!(live(&h), was, "{what}: nothing more is live");
        for n in needles() {
            assert!(!holds(&db_bytes(&h), &n), "{what}: the database holds {n:?}");
        }
    };
    // The body a create of this client's sends, with the part at its bare size: the rest is the
    // grant, the principal and the sandbox's fields. The ids grow by a digit now and then, so a
    // body is aimed a few bytes under the limit, and the one over is one past what was sent.
    let bare = compact(&own(None));
    h.create(ME, json!({"grants": ["git.push"], "own": own(None)})).await;
    let l0 = h.reqs_to("POST", "/v1/vms")[0].body.len();
    assert!(l0 > 16_500 && l0 < 20_000, "{l0}");
    let near = 64 * 1024 - l0 + bare - 4;
    assert!(near > 47 * 1024 && near <= 48 * 1024, "a part just under 48 KiB: {near}");
    // Just under: sent, a body within a few bytes of the limit. One byte past what was sent:
    // over, and nothing is sent.
    let r = create(&h, ME, json!({"grants": ["git.push"], "own": own(Some(near))})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let sent = h.reqs_to("POST", "/v1/vms")[1].body.len();
    assert!(sent <= 64 * 1024 && sent > 64 * 1024 - 16, "{sent}");
    let over = near + (64 * 1024 - sent) + 1;
    let (before, was) = (h.reqs().len(), live(&h));
    let r = create(&h, ME, json!({"grants": ["git.push"], "own": own(Some(over))})).await;
    refused_whole(&r, "a create with the part", was);
    assert_eq!(h.reqs().len(), before, "the runner was not asked at all");
    let rows = audited(&h, "create");
    assert_eq!(rows.last().unwrap().details, json!({"refused": "broker_bad_request"}), "{}", rows.last().unwrap().details);
    assert!(rows.last().unwrap().details.get("own").is_none(), "the names are a made row's alone");
    eprintln!("with a grant of about 16.5 KiB beside it: a {near}-byte part made a body of {sent} bytes, sent; one of {over} bytes is over, and was not sent");
    // The same at a resume that boots: measured on the start's body, refused unsent, the sandbox
    // left stopped; just under, sent.
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    // Measured on the start's body, which has no `id` and no `disk` of its own.
    resume(&h, ME, &name, json!({"grants": ["git.push"], "own": own(None)})).await;
    let l1 = h.reqs_to("POST", "/start")[0].body.len();
    assert!(l1 < l0 && l0 - l1 < 100, "the start's body: {l1}, the create's: {l0}");
    let near_resume = 64 * 1024 - l1 + bare - 4;
    assert!(near_resume > 47 * 1024 && near_resume <= 48 * 1024, "a part just under 48 KiB: {near_resume}");
    h.stop(ME, &name).await;
    let r = resume(&h, ME, &name, json!({"grants": ["git.push"], "own": own(Some(near_resume))})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let sent = h.reqs_to("POST", "/start")[1].body.len();
    assert!(sent <= 64 * 1024 && sent > 64 * 1024 - 16, "{sent}");
    let over_resume = near_resume + (64 * 1024 - sent) + 1;
    h.stop(ME, &name).await;
    let (before, was) = (h.reqs().len(), live(&h));
    let r = resume(&h, ME, &name, json!({"grants": ["git.push"], "own": own(Some(over_resume))})).await;
    refused_whole(&r, "a resume with the part", was);
    assert_eq!(h.reqs().len(), before, "the runner was not asked at all");
    assert_eq!(h.status_of(&name), "stopped");
    // A body with no part is measured the same: the grants and names alone, over the limit.
    let names: Vec<String> = (0..100).map(|i| format!("n{i}.{}.{}.{}.example", "a".repeat(62), "b".repeat(62), "c".repeat(62))).collect();
    let asked = h.reqs_to("POST", "/v1/vms").len();
    let r = create(&h, ME, json!({"allow": names, "grants": ["git.push", "git.fetch", "git.merge"]})).await;
    assert_eq!((r.status, r.code().as_str()), (400, "broker_bad_request"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], TOO_BIG_FOR_RUNNER, "{}", text(&r));
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), asked, "the runner was not asked for it");
    // The same names with one grant go under, and are sent.
    let r = create(&h, ME, json!({"allow": names, "grants": ["git.push"]})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let last = h.reqs_to("POST", "/v1/vms").last().unwrap().body.len();
    assert!(last <= 64 * 1024, "{last}");
    eprintln!("with three grants of about 16.5 KiB and a hundred names, and no part: over, not sent; with one grant: a body of {last} bytes, sent");
    // The limit itself, on the runner client against the runner's own rule (a body over 64 KiB is
    // `bad_request` there): a body of exactly 64 KiB is sent and taken, and one byte more is not
    // sent.
    let runner = hostsided::runner::Runner::new("host1", &h.socket);
    let opts = |pad: usize| hostsided::runner::GuestOpts {
        daemon_entrypoint: None,
        bundle: None,
        cap_enabled: true,
        principal: Some(json!({"client": ME})),
        grants: Some(json!({"git.push": {"scope": {"pad": "a".repeat(pad)}, "limits": {}}})),
        own_grants: vec![],
        audit_connections: false,
        own: None,
        share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
    };
    let deadline_ms = hostsided::runner::Deadline::At(hostsided::now_ms() + 60_000);
    let disk = json!({"new_mib": 1024});
    runner.create("v-t-0", 1, 512, disk.clone(), &[], false, deadline_ms, opts(0)).await.unwrap();
    let len0 = h.reqs_to("POST", "/v1/vms").last().unwrap().body.len();
    let r = runner.create("v-t-1", 1, 512, disk.clone(), &[], false, deadline_ms, opts(64 * 1024 - len0)).await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(h.reqs_to("POST", "/v1/vms").last().unwrap().body.len(), 64 * 1024, "exactly at the limit: sent, and taken");
    let before = h.reqs().len();
    let r = runner.create("v-t-2", 1, 512, disk, &[], false, deadline_ms, opts(64 * 1024 - len0 + 1)).await;
    assert!(matches!(&r, Err(hostsided::runner::RunnerError::TooBig(n)) if *n == 64 * 1024 + 1), "{r:?}");
    assert_eq!(h.reqs().len(), before, "one byte over: not sent");
    assert!(!h.fake.lock().unwrap().vms.contains_key("v-t-2"), "and nothing was made");
}

// ------------------------------------------------------------------ carried, not kept (H-56)

#[tokio::test]
async fn a_trusted_create_carries_the_part_to_the_runner_and_keeps_it_nowhere() {
    let h = start_with(may).await;
    let part = own(None);
    let r = create(&h, ME, json!({"own": part, "persistent": true})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    let name = o["name"].as_str().unwrap().to_string();
    // The runner was asked for exactly it, with capabilities on and a principal, and no grant.
    let asked = bodies(&h, "POST", "/v1/vms");
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["own"], part);
    assert_eq!(asked[0]["cap_enabled"], true, "own turns capabilities on");
    assert_eq!(asked[0]["principal"]["client"], ME);
    assert_eq!(asked[0]["grants"], json!({}), "no grant, as the client has none: {}", asked[0]);
    // The answer, the object, the database and its audit rows hold the names alone (the object and
    // the row say them since stage 2: the names, and nothing else of the part).
    assert_eq!(o["own"], json!(["search.items", "weather.now"]), "the names, sorted, and no other key of its own: {o}");
    assert_eq!(o.as_object().unwrap().keys().filter(|k| k.starts_with("own")).count(), 1, "{o}");
    assert_eq!(h.sql::<String>(&format!("SELECT own FROM sandboxes WHERE name = '{name}'")), r#"["search.items","weather.now"]"#, "the row keeps the names alone, sorted");
    for n in needles() {
        assert!(!text(&r).contains(&n), "the answer holds {n:?}");
    }
    assert_eq!(h.sql::<i64>(&format!("SELECT cap_enabled FROM sandboxes WHERE name = '{name}'")), 1);
    let rows = audited(&h, "create");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].sandbox.as_deref(), Some(name.as_str()));
    assert_eq!(rows[0].details["own"], json!(["search.items", "weather.now"]), "the names, sorted: {}", rows[0].details);
    // Sent with no `grants`, they are held and none granted (proposal 0016, `R-90`): the row's
    // grants, had the client a menu, would say none.
    assert!(rows[0].details.get("grants").is_none(), "{}", rows[0].details);
    nothing_stored(&h);
    // The admin's line says the names and nothing more.
    let args = || ["--config".to_string(), h.config.to_str().unwrap().to_string(), "--kind".into(), "create".into()];
    let line = hostsided::admin::audit(&args(), hostsided::now_ms()).unwrap();
    assert!(line.contains(&name) && line.contains("own capabilities search.items,weather.now") && !line.contains(HOST), "{line}");
}

#[tokio::test]
async fn a_resume_of_a_stopped_sandbox_carries_the_part_and_one_without_it_carries_none() {
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(None), "persistent": true})).await;
    h.stop(ME, &name).await;
    let r = resume(&h, ME, &name, json!({"own": own(None)})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let asked = bodies(&h, "POST", "/start");
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["own"], own(None));
    assert_eq!(asked[0]["cap_enabled"], true);
    assert_eq!(h.sql::<i64>(&format!("SELECT cap_enabled FROM sandboxes WHERE name = '{name}'")), 1);
    let rows = audited(&h, "resume");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].details["own"], json!(["search.items", "weather.now"]), "{}", rows[0].details);
    nothing_stored(&h);
    // Nothing is restored: a resume without the field boots without it.
    h.stop(ME, &name).await;
    let r = resume(&h, ME, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let asked = bodies(&h, "POST", "/start");
    assert_eq!(asked.len(), 2);
    assert!(asked[1].get("own").is_none(), "{}", asked[1]);
    assert!(asked[1].get("cap_enabled").is_none(), "{}", asked[1]);
    assert_eq!(h.sql::<i64>(&format!("SELECT cap_enabled FROM sandboxes WHERE name = '{name}'")), 0);
    assert_eq!(audited(&h, "resume")[1].details.get("own"), None, "the second resume gave none");
}

#[tokio::test]
async fn a_resume_of_a_running_sandbox_takes_no_own() {
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(None)})).await;
    let before = h.reqs().len();
    let r = resume(&h, ME, &name, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_not_running"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], format!("{name}{RUNNING}"));
    assert!(h.reqs().iter().skip(before).all(|r| r.method == "GET"), "nothing but the guest's state is read");
    let rows = audited(&h, "resume");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].details, json!({"refused": "broker_not_running"}), "{}", rows[0].details);
    // A guest booted with the part keeps it for its session: the object says its names while it runs.
    let r = h.call(ME, "GET", &sb(&name, ""), None).await;
    assert_eq!(r.json()["own"], json!(["search.items", "weather.now"]), "the session keeps its own: {}", text(&r));
}

#[tokio::test]
async fn a_revoked_sandbox_gains_no_own_at_a_resume_and_a_copy_of_it_carries_none() {
    // H-63: an operator's revoke is the operator's, and a copy or a resume is not a way back.
    let h = start_ctl_with(may).await;
    let name = h.create(ME, json!({"own": own(None), "persistent": true})).await;
    h.stop(ME, &name).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{name}/revoke"), None).await;
    assert_eq!((r.status, r.json()["changed"].as_bool()), (200, Some(true)), "{}", text(&r));
    let before = h.reqs().len();
    let r = resume(&h, ME, &name, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], REVOKED_RESUME);
    assert_eq!(h.reqs().len(), before, "the runner was not asked");
    assert_eq!(h.status_of(&name), "stopped");
    // A copy of it with a part of its own is refused; one without is made with none.
    let r = create(&h, ME, json!({"source": {"from": name}, "persistent": true, "own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_widen"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], REVOKED_COPY);
    let copy = h.create(ME, json!({"source": {"from": name}, "persistent": true})).await;
    let asked = bodies(&h, "POST", "/v1/vms");
    let made = asked.iter().filter(|b| b["disk"].get("copy_of").is_some()).collect::<Vec<_>>();
    assert_eq!(made.len(), 1, "one copy was made: {copy}");
    assert!(made[0].get("own").is_none() && made[0].get("cap_enabled").is_none(), "{}", made[0]);
    // A resume without the field is the revoked sandbox's, as ever: none, and capabilities off.
    let r = resume(&h, ME, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let asked = bodies(&h, "POST", "/start");
    assert!(asked[0].get("own").is_none() && asked[0].get("cap_enabled").is_none(), "{}", asked[0]);
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
}

#[tokio::test]
async fn a_copy_carries_only_what_its_own_create_sends() {
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(None), "persistent": true})).await;
    h.stop(ME, &name).await;
    // Without the field: none, though its source was made with some.
    let copy = h.create(ME, json!({"source": {"from": name}, "persistent": true})).await;
    let made = bodies(&h, "POST", "/v1/vms").into_iter().filter(|b| b["disk"].get("copy_of").is_some()).collect::<Vec<_>>();
    assert_eq!(made.len(), 1, "one copy was made: {copy}");
    assert!(made[0].get("own").is_none() && made[0].get("cap_enabled").is_none(), "{}", made[0]);
    assert_eq!(audited(&h, "create").len(), 2);
    assert_eq!(audited(&h, "create")[1].details.get("own"), None);
    // With the field: its own, as any create's.
    let r = create(&h, ME, json!({"source": {"from": name}, "persistent": true, "own": json!({"capabilities": {"copy": {}}})})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let asked = bodies(&h, "POST", "/v1/vms");
    assert_eq!(asked[2]["own"], json!({"capabilities": {"copy": {}}}));
    assert_eq!(asked[2]["cap_enabled"], true);
    assert_eq!(audited(&h, "create")[2].details["own"], json!(["copy"]));
}

#[tokio::test]
async fn an_environment_s_defaults_cannot_hold_own() {
    // The existing rule: a default is one of a closed list, and `own` is not one.
    let h = start_with(may).await;
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    let r = h
        .call(ME, "PUT", "/v1/environments/e1", Some(json!({"source": {"sandbox": name}, "sandbox": {"own": own(None)}})))
        .await;
    assert_eq!((r.status, r.code().as_str()), (403, "broker_refused"), "{}", text(&r));
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(m.starts_with("sandbox.own is not a default an environment keeps; it keeps profile, profiles, allow, "), "{m}");
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
}

// ------------------------------------------------------------------ the gateway's refusal

#[tokio::test]
async fn a_resume_whose_part_the_gateway_refuses_fails_whole_and_its_disk_growth_stays_made() {
    // SPEC.md, *Resume*, step 1: a resume grows the disk first, then boots; a start the gateway
    // refuses at the part fails the resume whole (the sandbox is stopped and kept, as after any
    // refusal at the start), and the growth already made stays made.
    let h = start_with(may).await;
    let name = h.create(ME, json!({"persistent": true, "disk_mib": 1024})).await;
    h.stop(ME, &name).await;
    h.fake.lock().unwrap().own = Own::Refused { r#where: "capability search.items".into(), word: "per_day".into() };
    let r = resume(&h, ME, &name, json!({"disk_mib": 2048, "own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (422, "broker_own_refused"), "{}", text(&r));
    assert_eq!(h.status_of(&name), "stopped", "the session fails whole");
    assert_eq!(audited(&h, "resume").last().unwrap().details, json!({"refused": "broker_own_refused"}), "{}", audited(&h, "resume").last().unwrap().details);
    // The growth was asked for, once, and made: on the row and on the runner's guest.
    let vm_id = h.vm_id(&name);
    assert_eq!(h.reqs_to("POST", "/disk").len(), 1, "the growth was asked for");
    assert_eq!(h.reqs_to("POST", "/disk")[0].json(), json!({"new_mib": 2048}));
    assert_eq!(h.sql::<i64>(&format!("SELECT disk_mb FROM sandboxes WHERE name = '{name}'")), 2048, "the row keeps the growth");
    {
        let f = h.fake.lock().unwrap();
        let vm = &f.vms[&vm_id];
        assert_eq!((vm.disk_mib, vm.state.as_str()), (2048, "stopped"), "the guest's disk grew, and nothing booted");
    }
    // A later resume without the field boots on the grown disk.
    h.fake.lock().unwrap().own = Own::Take;
    let r = resume(&h, ME, &name, json!({})).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(h.reqs_to("POST", "/start").len(), 2, "the refused start was the runner's answer to one ask; this is the next");
    {
        let f = h.fake.lock().unwrap();
        assert_eq!((f.vms[&vm_id].disk_mib, f.vms[&vm_id].running()), (2048, true), "the growth stays made");
    }
    let r = h.call(ME, "GET", &sb(&name, ""), None).await;
    assert_eq!((r.json()["disk_mib"].clone(), r.json()["status"].clone()), (json!(2048), json!("running")), "{}", text(&r));
}

#[tokio::test]
async fn the_gateway_s_refusal_of_a_part_is_answered_in_closed_words() {
    let h = start_with(may).await;
    h.fake.lock().unwrap().own = Own::Refused { r#where: "capability search.items".into(), word: "per_day".into() };
    let r = create(&h, ME, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (422, "broker_own_refused"), "{}", text(&r));
    assert_eq!(
        r.json()["error"],
        json!({
            "code": "broker_own_refused",
            "message": "the sandbox's own capabilities were refused at capability search.items: per_day",
            "where": "capability search.items",
            "word": "per_day",
        })
    );
    // The create failed whole: no live row, no guest, nothing stored.
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status IN ('running', 'starting')"), 0);
    assert!(h.fake.lock().unwrap().vms.values().all(|v| !v.running()));
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
    assert_eq!(audited(&h, "create")[0].details, json!({"refused": "broker_own_refused"}));

    // At a resume that boots: the same answer, the row left stopped.
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    let r = resume(&h, ME, &name, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (422, "broker_own_refused"), "{}", text(&r));
    assert_eq!(r.json()["error"]["where"], "capability search.items");
    assert_eq!(r.json()["error"]["word"], "per_day");
    assert_eq!(h.status_of(&name), "stopped");

    // The other closed places pass as they are.
    for (place, word) in [("part", "not_a_part"), ("upstream (name)", "bad_definition"), ("key search", "no_key"), ("capability search.items", "kind")] {
        h.fake.lock().unwrap().own = Own::Refused { r#where: place.into(), word: word.into() };
        let r = create(&h, ME, json!({"own": own(None)})).await;
        assert_eq!((r.status, r.code().as_str()), (422, "broker_own_refused"), "{place}: {}", text(&r));
        assert_eq!((r.json()["error"]["where"].as_str(), r.json()["error"]["word"].as_str()), (Some(place), Some(word)));
    }
}

/// HS-204: a create whose own part asks a ceiling over the host's `[own] ceiling` is answered
/// `broker_own_refused` (422) with `where` naming the capability, the gateway's `over_` word,
/// and the broker's one fixed sentence for that word. The rig's runner is a stand-in that
/// returns a canned refusal (it judges nothing of a definition: the gateway's place is not
/// its), so what is end to end here is the broker's pass-through of the runner's answer and
/// the broker's mapping of each of the five words to its code and sentence; the
/// gateway-to-runner leg — the real refusal of a written key over the host's — is covered by
/// the gateway's own tests (`crates/cap-gateway/tests/own.rs`, `over_per_minute` and its four
/// against a built `[own] ceiling`) and the runner's (its `OWN_WORDS` parse, a copy held to
/// the gateway's list by a test).
#[tokio::test]
async fn a_ceiling_over_the_host_s_is_answered_in_the_word_s_own_sentence() {
    const SENTENCE: &str = "a capability of this sandbox's own asks for WHAT than this host allows a client's own capabilities; the host's limits are its operator's ([own] ceiling in the gateway's config)";
    let h = start_with(may).await;
    for (key, asked, word, what) in [
        ("per_minute", json!(5), "over_per_minute", "more calls a minute"),
        ("concurrent", json!(5), "over_concurrent", "more calls at once"),
        ("body_max_bytes", json!(1 << 20), "over_body_max_bytes", "a larger request body"),
        ("response_max_bytes", json!(1 << 20), "over_response_max_bytes", "a larger response"),
        ("max_secs", json!(7200), "over_max_secs", "a longer call"),
    ] {
        let mut part = own(None);
        part["capabilities"]["search.items"]["ceiling"] = json!({ key: asked });
        h.fake.lock().unwrap().own = Own::Refused { r#where: "capability search.items".into(), word: word.into() };
        let r = create(&h, ME, json!({"own": part})).await;
        assert_eq!((r.status, r.code().as_str()), (422, "broker_own_refused"), "{word}: {}", text(&r));
        let e = r.json()["error"].clone();
        assert_eq!(e["where"], "capability search.items", "{word}");
        assert_eq!(e["word"], word, "{word}");
        assert_eq!(e["message"], SENTENCE.replace("WHAT", what), "{word}: {}", text(&r));
        // The create failed whole: nothing live, and the word is not stored (the row says the code alone).
        assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status IN ('running', 'starting')"), 0, "{word}");
        assert_eq!(audited(&h, "create").last().unwrap().details, json!({"refused": "broker_own_refused"}), "{word}");
        h.sql_exec("DELETE FROM audit", []);
    }
}

#[tokio::test]
async fn an_own_refusal_off_the_gateway_s_forms_is_a_plain_failure() {
    let h = start_with(may).await;
    for (place, word) in [
        ("capability search.items", "per day"),
        ("capability search.items", "s3cr3t"),
        ("capability Own.Search", "per_day"),
        ("upstream api.ownsandbox.example/v1?key=1", "no_key"),
        ("", "per_day"),
        ("capability search.items", ""),
    ] {
        h.fake.lock().unwrap().own = Own::Refused { r#where: place.into(), word: word.into() };
        let r = create(&h, ME, json!({"own": own(None)})).await;
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{place} {word}: {}", text(&r));
        let e = r.json()["error"].clone();
        assert_eq!((e["upstream_status"].as_u64(), e["upstream_code"].as_str()), (Some(400), Some("own_refused")));
        assert_eq!(e["message"], "the runner failed a create (400, own_refused)");
        assert!(e.get("where").is_none() && e.get("word").is_none(), "nothing is passed on: {e}");
        assert!(e.as_object().unwrap().len() == 4, "{e}");
    }
    // An `own_refused` to a call that carried no part is the runner's own oddity: today's answer.
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    h.fake.lock().unwrap().fail_next = Some((400, json!({"error": {"code": "own_refused", "message": "m", "where": "part", "word": "per_day"}})));
    let r = resume(&h, ME, &name, json!({})).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert!(r.json()["error"].get("where").is_none() && r.json()["error"].get("word").is_none(), "{}", text(&r));
}

// ------------------------------------------------------------------ a runner from before

#[tokio::test]
async fn a_runner_from_before_the_field_fails_the_call_closed() {
    let h = start_with(may).await;
    h.fake.lock().unwrap().own = Own::Older;
    let r = create(&h, ME, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], OLD_RUNNER.replace("{what}", "a create"));
    assert_eq!((r.json()["error"]["upstream_status"].as_u64(), r.json()["error"]["upstream_code"].as_str()), (Some(400), Some("bad_request")));
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status IN ('running', 'starting')"), 0, "nothing is live");
    assert!(h.fake.lock().unwrap().vms.is_empty(), "no guest was made");
    assert_eq!(audited(&h, "create")[0].details, json!({"refused": "broker_upstream"}));
    for n in needles() {
        assert!(!holds(&db_bytes(&h), &n), "the database holds {n:?}");
    }
    // A resume of a stopped sandbox: the same, said of a resume.
    h.fake.lock().unwrap().own = Own::Take;
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    h.fake.lock().unwrap().own = Own::Older;
    let r = resume(&h, ME, &name, json!({"own": own(None)})).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
    assert_eq!(r.json()["error"]["message"], OLD_RUNNER.replace("{what}", "a resume"));
    assert_eq!(h.status_of(&name), "stopped");
    // A call without the field is refused the same way since HS-206 when it has capabilities
    // on (its body carries `own_grants`, which such a runner does not know either), and served
    // as ever when it has none.
    let r = resume(&h, ME, &name, json!({})).await;
    let caps = h.sql::<i64>(&format!("SELECT cap_enabled FROM sandboxes WHERE name = '{name}'")) == 1;
    if caps {
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", text(&r));
        assert_eq!(r.json()["error"]["message"], OLD_RUNNER.replace("{what}", "a resume"));
        assert_eq!(h.status_of(&name), "stopped");
    } else {
        assert_eq!(r.status, 200, "{}", text(&r));
    }
}

// ------------------------------------------------------------------ metrics

#[tokio::test]
async fn the_new_refusal_is_counted() {
    let h = start_with(may).await;
    let m = h.metrics().await;
    let line = |m: &str| m.lines().find(|l| l.starts_with("hostside_refusals_total{client=\"chatbot-a\",code=\"broker_own_refused\"}")).map(|l| l.to_string());
    assert_eq!(line(&m), Some("hostside_refusals_total{client=\"chatbot-a\",code=\"broker_own_refused\"} 0".into()), "{m}");
    h.fake.lock().unwrap().own = Own::Refused { r#where: "part".into(), word: "too_many".into() };
    let r = create(&h, ME, json!({"own": own(None)})).await;
    assert_eq!(r.code(), "broker_own_refused");
    let m = h.metrics().await;
    assert_eq!(line(&m), Some("hostside_refusals_total{client=\"chatbot-a\",code=\"broker_own_refused\"} 1".into()), "{m}");
}
