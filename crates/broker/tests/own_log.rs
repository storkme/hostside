//! A client's own capabilities in the broker's log, in a test binary of its own (as `taint_log.rs`):
//! a part carried by a create, a resume, a copy, a retried create and one that waited for room
//! reaches the runner on every attempt that was made, and the broker's DEBUG log, every file
//! under its directory and every audit row hold the key, the host and the path template of
//! no definition, and the capability names in the audit rows alone.
//!
//! The test reads the log through a subscriber set for its own thread. Run alongside other
//! tests it could capture none of the lines (`taint_log.rs`), so it is alone here, and its
//! first assertions are that it captured the broker's lines at all.

mod common;
use common::fake_runner::Own;
use common::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ME: &str = "chatbot-a";
const HOST: &str = "api.ownsandbox.example";
const PATH: &str = "/items/{id}";

/// `chatbot-a` trusted with neither `profiles` nor `widen` written; one running sandbox at a
/// time, so a create can wait for room; kept ones allowed.
fn may(s: String) -> String {
    let s = s.replace("max_running = 2\n", "max_running = 1\n").replace("max_persistent = 3\n", "max_persistent = 20\n");
    let s = s.replacen("widen = \"own-profiles\"\n", "trusted = true\n", 1);
    s.replacen("profiles = [\"github\", \"deps-npm\", \"deps-rust\", \"deps-py\"]\n", "", 1)
}

fn key() -> String {
    format!("{}{}", "t_", "0wn-K9e2F6a1B4c7D8e3F5a0")
}

/// [`may`], and `git.push` as a grant of `chatbot-a`'s: a create of its may ask for it beside a part.
fn with_git_push(s: String) -> String {
    format!("{}\n[clients.{ME}.grants.\"git.push\"]\nscope = {{ repos = [\"org/repo\"] }}\n", may(s))
}

/// The last audit row of a `kind`, as its details.
fn last_audit(h: &H, kind: &str) -> Value {
    let db = h.db();
    let mut st = db.prepare("SELECT details FROM audit WHERE kind = ?1 ORDER BY id DESC LIMIT 1").unwrap();
    let d: String = st.query_row([kind], |r| r.get(0)).unwrap();
    serde_json::from_str(&d).unwrap()
}

/// Every file under the broker's directory holds none of `needles`, and neither does any audit row.
fn nothing_in_files_nor_rows(h: &H, needles: &[String]) {
    let mut files = Vec::new();
    files_under(&h.dir, &mut files);
    assert!(files.iter().any(|(p, _)| p.file_name().unwrap().to_string_lossy() == "broker.db"), "the database's files were read");
    for (path, bytes) in &files {
        for n in needles {
            assert!(!holds(bytes, n), "{} holds {n:?}", path.display());
        }
    }
    let rows = h.db().prepare("SELECT details FROM audit").unwrap().query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    for d in &rows {
        for n in needles {
            assert!(!d.contains(n.as_str()), "an audit row holds {n:?}");
        }
    }
}

fn own() -> Value {
    json!({
        "upstreams": {"search": {"kind": "http", "base": format!("https://{HOST}/v1"), "auth": {"kind": "bearer"}}},
        "capabilities": {"search.items": {"kind": "http_route", "upstream": "search", "methods": ["GET"], "path_template": PATH}},
        "keys": {"search": key()},
    })
}

/// What nothing of the broker's may hold: the key, the host and the path template. The names
/// are the audit rows' alone.
fn secrets() -> [String; 4] {
    [key(), HOST.to_string(), PATH.to_string(), "OWN-RENEW-KEY-a1".to_string()]
}

fn holds(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Log lines written on this test's thread (a `#[tokio::test]` runs the broker and the fake on
/// it too): everything the broker may emit, at DEBUG and above.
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

/// Every regular file under the broker's directory, by path and bytes (the database, its WAL,
/// the config; a socket is not a file).
fn files_under(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files_under(&entry.path(), out);
        } else if kind.is_file() {
            out.push((entry.path(), std::fs::read(entry.path()).unwrap()));
        }
    }
}

async fn wait_queued(h: &H, count: usize) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while h.app.waiting_calls() < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

fn spawn_create(h: &H, client: &str, body: Value) -> tokio::task::JoinHandle<Resp> {
    let socket = h.sock(client);
    tokio::spawn(async move {
        let io = tokio::net::UnixStream::connect(socket).await.unwrap();
        send(io, &Req::new("POST", "/v1/sandboxes").json(&body)).await.unwrap()
    })
}

#[tokio::test]
async fn the_part_reaches_the_runner_on_every_attempt_and_is_in_no_log_no_file_and_no_row() {
    let logs = Logs::default();
    let w = logs.clone();
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || w.clone())
        .finish();
    let _on_this_thread = tracing::subscriber::set_default(sub);
    let h = start_with(may).await;
    h.app.set_wait_recheck_interval(Duration::from_secs(3600));
    let part = own();

    // A create with the part, a resume with it, one without.
    let first = h.create(ME, json!({"own": part, "persistent": true})).await;
    let renewed = h.call(ME, "PUT", &format!("/v1/sandboxes/{first}/own/keys"), Some({ let mut v = own(); v["keys"] = json!({"search": "OWN-RENEW-KEY-a1"}); v })).await;
    assert_eq!(renewed.status, 204);
    h.stop(ME, &first).await;
    let r = h.call(ME, "POST", &format!("/v1/sandboxes/{first}/resume"), Some(json!({"own": part}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    h.stop(ME, &first).await;
    let r = h.call(ME, "POST", &format!("/v1/sandboxes/{first}/resume"), Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    h.stop(ME, &first).await;
    // A copy of it with a part of its own, then one without.
    let copy = h.create(ME, json!({"source": {"from": first}, "persistent": true, "own": part})).await;
    h.stop(ME, &copy).await;
    let bare = h.create(ME, json!({"source": {"from": first}, "persistent": true})).await;
    h.stop(ME, &bare).await;
    // A create the runner refuses for room once, then takes: the part goes with each attempt.
    h.fake.lock().unwrap().fail_next = Some((429, json!({"error": {"code": "limit", "message": "no slot free"}})));
    let retried = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": part, "persistent": true, "wait_ms": 5000}))).await;
    assert_eq!(retried.status, 201, "{}", String::from_utf8_lossy(&retried.body));
    let retried = retried.json()["name"].as_str().unwrap().to_string();
    h.stop(ME, &retried).await;
    // A create that waits for room (one running at a time here) until the running one stops.
    assert_eq!(h.call(ME, "POST", &format!("/v1/sandboxes/{bare}/resume"), Some(json!({}))).await.status, 200);
    let pending = spawn_create(&h, ME, json!({"own": part, "persistent": true, "wait_ms": 5000}));
    wait_queued(&h, 1).await;
    assert_eq!(h.app.waiting_calls(), 1);
    h.stop(ME, &bare).await;
    let waited = pending.await.unwrap();
    assert_eq!(waited.status, 201, "{}", String::from_utf8_lossy(&waited.body));
    let waited = waited.json()["name"].as_str().unwrap().to_string();
    assert_eq!(h.app.waiting_calls(), 0);

    // What the runner was asked: the part, as it came, on every create and start that carried it.
    let asked = |suffix: &str| h.reqs_to("POST", suffix).iter().map(|q| q.json()).collect::<Vec<_>>();
    let creates = asked("/v1/vms");
    assert_eq!(creates.len(), 6, "first, copy, bare, the retried one twice (its first ask refused for room), and the waited one");
    let with_part: Vec<&Value> = creates.iter().filter(|b| b.get("own").is_some()).collect();
    assert_eq!(with_part.len(), 5, "{creates:?}");
    assert!(with_part.iter().all(|b| b["own"] == part), "exactly the part, on each");
    let starts = asked("/start");
    assert_eq!(starts.len(), 3);
    assert_eq!(starts[0]["own"], part, "the resume with it");
    assert!(starts[1..].iter().all(|b| b.get("own").is_none()), "the two resumes without: {starts:?}");

    // The log: the broker's lines were captured, and none holds a byte of the part, nor a name.
    let log = logs.0.lock().unwrap().clone();
    let text = String::from_utf8(log.clone()).unwrap();
    assert!(text.contains("created") && text.contains("resumed") && text.contains(&first) && text.contains(&retried) && text.contains(&waited), "the capture saw the broker's lines:\n{text}");
    assert!(text.lines().filter(|l| l.contains(": created ")).count() == 5 && text.lines().filter(|l| l.contains(": resumed ")).count() == 3, "{text}");
    for n in secrets() {
        assert!(!holds(&log, &n), "the log holds {n:?}");
    }
    assert!(!text.contains("search.items"), "a capability's name is the audit row's alone:\n{text}");

    // Every file under the broker's directory.
    let mut files = Vec::new();
    files_under(&h.dir, &mut files);
    let names: Vec<String> = files.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert!(names.contains(&"broker.db".to_string()) && names.contains(&"config.toml".to_string()), "{names:?}");
    // The database's files were read as they are (a row may sit in the WAL before a checkpoint).
    let db_files: Vec<u8> = files.iter().filter(|(p, _)| p.file_name().unwrap().to_string_lossy().starts_with("broker.db")).flat_map(|(_, b)| b.iter().copied()).collect();
    assert!(holds(&db_files, first.as_str()) && holds(&db_files, "search.items"), "the database's rows, with the names, were read");
    for (path, bytes) in &files {
        for n in secrets() {
            assert!(!holds(bytes, &n), "{} holds {n:?}", path.display());
        }
    }

    // Every audit row: the names on the rows that carried the part, and the secrets nowhere.
    let db = h.db();
    let mut st = db.prepare("SELECT kind, details FROM audit ORDER BY id").unwrap();
    let rows = st
        .query_map([], |r| {
            let d: String = r.get(1)?;
            Ok((r.get::<_, String>(0)?, serde_json::from_str::<Value>(&d).unwrap()))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    drop(st);
    let named = |kind: &str| rows.iter().filter(|(k, d)| k == kind && d.get("own").is_some()).count();
    assert_eq!((named("create"), named("resume")), (4, 1), "the four creates with the part and the one resume: {rows:?}");
    assert!(rows.iter().all(|(_, d)| d.get("own").map(|o| o == &json!(["search.items"])).unwrap_or(true)), "{rows:?}");
    for (kind, d) in &rows {
        for n in secrets() {
            assert!(!d.to_string().contains(&n), "a {kind} row holds {n:?}");
        }
    }
}

/// A refused renewal: the keys of it are in no log line, no file under the broker's directory,
/// and no row. Each of the four refusals is checked as it happens: an unknown upstream and a bad
/// key, which the gateway refuses through the runner; the oversize body, which the broker
/// refuses before the runner is asked; and a runner that answers 5xx, answered `broker_upstream`
/// with the guest left running.
#[tokio::test]
async fn a_refused_renewal_leaves_its_keys_in_no_log_no_file_and_no_row() {
    let logs = Logs::default();
    let w = logs.clone();
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || w.clone())
        .finish();
    let _on_this_thread = tracing::subscriber::set_default(sub);
    let h = start_with(may).await;
    let name = h.create(ME, json!({"own": own(), "persistent": true})).await;
    let path = format!("/v1/sandboxes/{name}/own/keys");

    // The keys of the refused renewals, none of which may survive anywhere the broker keeps.
    let unknown = "OWN-RENEW-KEY-a1".to_string();
    let bad_key = format!("OWN-RENEW-KEY-b2{}", "x".repeat(4096));
    let oversize = format!("OWN-RENEW-KEY-c3{}", "y".repeat(65536));
    let five02 = "OWN-RENEW-KEY-d4".to_string();
    // The needles: a whole short key, and a window of a long one (a leak would hold it too).
    let window = |s: &str| s[..64].to_string();

    // A renewal's body is the part with fresh keys (proposal 0016, `R-112`).
    let renewal = |keys: Value| {
        let mut v = own();
        v["keys"] = keys;
        v
    };
    // A key for no upstream of the part: the broker's own rule for a part refuses it, as at a
    // create, before anything is sent.
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"unknown": unknown})))).await;
    assert_eq!((r.status, r.code()), (400, "broker_bad_request".into()));
    assert!(!text_of(&r).contains(&unknown));
    nothing_of_the_renewal(&h, &logs, &name, std::slice::from_ref(&unknown));

    // The gateway's `changed`: the definitions are not the ones held.
    h.fake.lock().unwrap().own = Own::Refused { r#where: "upstream search".into(), word: "changed".into() };
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"search": unknown})))).await;
    assert_eq!((r.status, r.code()), (422, "broker_own_refused".into()));
    assert_eq!(r.json()["error"]["word"], "changed");
    assert!(!text_of(&r).contains(&unknown));
    nothing_of_the_renewal(&h, &logs, &name, std::slice::from_ref(&unknown));

    h.fake.lock().unwrap().own = Own::Refused { r#where: "key search".into(), word: "key".into() };
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"search": bad_key})))).await;
    assert_eq!((r.status, r.code()), (422, "broker_own_refused".into()));
    assert_eq!(r.json()["error"]["word"], "key");
    nothing_of_the_renewal(&h, &logs, &name, &[unknown.clone(), window(&bad_key)]);

    // The oversize body: refused by the broker before anything is sent (a create's limit for a part).
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"search": oversize})))).await;
    assert_eq!((r.status, r.code()), (413, "broker_too_large".into()));
    assert_eq!(r.json()["error"]["message"], hostsided::rules::OWN_TOO_BIG);
    nothing_of_the_renewal(&h, &logs, &name, &[unknown.clone(), window(&bad_key), window(&oversize)]);

    // A runner that answers 5xx with the key in its message: the broker's answer and log say
    // the broker's words alone, and the guest is left running (either set of keys is one the
    // client sent).
    h.fake.lock().unwrap().own = Own::Take;
    h.fake.lock().unwrap().fail_next = Some((500, json!({"error": {"code": "internal", "message": five02}})));
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"search": five02})))).await;
    assert_eq!((r.status, r.code()), (502, "broker_upstream".into()));
    assert_eq!(h.status_of(&name), "running");
    nothing_of_the_renewal(&h, &logs, &name, &[unknown.clone(), window(&bad_key), window(&oversize), five02.clone()]);

    // An old runner (router 404 "no such call") and a missing guest (404 with the key in the
    // runner's message): neither leaks the key or the runner's words into logs, files or rows.
    let old_key = "OWN-RENEW-KEY-e5".to_string();
    h.fake.lock().unwrap().fail_next = Some((404, json!({"error": {"code": "not_found", "message": "no such call"}})));
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"search": old_key})))).await;
    assert_eq!((r.status, r.code()), (502, "broker_upstream".into()));
    assert!(!text_of(&r).contains(&old_key));
    assert_eq!(h.status_of(&name), "running");
    nothing_of_the_renewal(&h, &logs, &name, &[unknown.clone(), window(&bad_key), window(&oversize), five02.clone(), old_key.clone()]);

    let gone_key = "OWN-RENEW-KEY-f6".to_string();
    h.fake.lock().unwrap().fail_next = Some((404, json!({"error": {"code": "not_found", "message": format!("no such guest {gone_key}")}})));
    let r = h.call(ME, "PUT", &path, Some(renewal(json!({"search": gone_key})))).await;
    assert_eq!((r.status, r.code()), (404, "broker_not_found".into()));
    assert!(!text_of(&r).contains(&gone_key));
    assert_eq!(h.status_of(&name), "gone");
    nothing_of_the_renewal(&h, &logs, &name, &[unknown, window(&bad_key), window(&oversize), five02, old_key, gone_key]);
}

/// After a refused renewal: the database's files, the sandbox row, every audit row, and every
/// captured log line hold none of `needles`; the capture saw the broker's `own_keys` lines.
fn nothing_of_the_renewal(h: &H, logs: &Logs, name: &str, needles: &[String]) {
    let text = String::from_utf8_lossy(&logs.0.lock().unwrap()).to_string();
    assert!(text.contains("own_keys"), "the capture saw the broker's renewal lines:\n{text}");
    assert!(text.contains(name), "the capture saw the sandbox's lines:\n{text}");
    for n in needles {
        assert!(!holds(&logs.0.lock().unwrap(), n), "the log holds {n:?}");
    }
    let mut files = Vec::new();
    files_under(&h.dir, &mut files);
    assert!(files.iter().any(|(p, _)| p.file_name().unwrap().to_string_lossy() == "broker.db"), "the database's files were read");
    for (path, bytes) in &files {
        for n in needles {
            assert!(!holds(bytes, n), "{} holds {n:?}", path.display());
        }
    }
    let rows = h.db().prepare("SELECT details FROM audit").unwrap().query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    for d in &rows {
        for n in needles {
            assert!(!d.contains(n.as_str()), "an audit row holds {n:?}");
        }
    }
    let own_col: Option<String> = h.db().query_row("SELECT own FROM sandboxes WHERE name = ?1", [name], |r| r.get(0)).unwrap();
    assert_eq!(own_col.as_deref(), Some("[\"search.items\"]"), "the row keeps the capability names alone");
}

fn text_of(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// A runner's answer that says what it should not: the key, the host and the path template of a
/// definition, under a marker of the runner's own words. Whatever a taken or a wrong runner
/// answers to a create or a start that carried a part, the broker keeps its code and status
/// alone: the DEBUG log, the client's answer, every file under the broker's directory and every
/// audit row hold none of it, and logs contain only closed codes and status.
#[tokio::test]
async fn a_failed_call_that_carried_a_part_keeps_the_runner_s_code_alone() {
    let logs = Logs::default();
    let w = logs.clone();
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || w.clone())
        .finish();
    let _on_this_thread = tracing::subscriber::set_default(sub);
    let h = start_with(may).await;
    let part = own();
    let said = format!("PRIVATE-RUNNER-WORDS the key {} for https://{HOST}{PATH}", key());
    let needles = [key(), HOST.to_string(), PATH.to_string(), "PRIVATE-RUNNER-WORDS".to_string()];
    // (status, body): (a) `own_refused` with a `where` off the forms; (b) another code, with a
    // grant and a word the broker never asked for; (c) a body that is not JSON; (c') a 201 whose
    // JSON does not read and holds the key in a value.
    let answers = |said: &str| {
        vec![
            (400, format!(r#"{{"error":{{"code":"own_refused","message":"{said}","where":"upstream https://{HOST}/v1?key=1","word":"no_key"}}}}"#).into_bytes()),
            (500, format!(r#"{{"error":{{"code":"internal","message":"{said}","grant":"{}","word":"kind"}}}}"#, key()).into_bytes()),
            (500, said.as_bytes().to_vec()),
            (201, format!(r#"{{"id":"v-1-1","state":"running","vcpus":"{}"}}"#, key()).into_bytes()),
        ]
    };
    let nothing_of_it = |r: &Resp| {
        for n in &needles {
            assert!(!String::from_utf8_lossy(&r.body).contains(n.as_str()), "the answer holds {n:?}: {}", String::from_utf8_lossy(&r.body));
        }
    };
    // A create for each answer: 502 `broker_upstream`, the runner's status and code or none,
    // nothing made, the audit row the code alone.
    for (i, (status, body)) in answers(&said).into_iter().enumerate() {
        h.fake.lock().unwrap().fail_next_raw = Some((status, body));
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": part, "persistent": true}))).await;
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{i}: {}", String::from_utf8_lossy(&r.body));
        let e = r.json()["error"].clone();
        let message = match i {
            0 => "the runner failed a create (400, own_refused)",
            1 => "the runner failed a create (500, internal)",
            _ => "the runner did not answer a create",
        };
        assert_eq!(e["message"], message, "{i}: {e}");
        assert_eq!((e["upstream_status"].as_u64(), e["upstream_code"].as_str()), match i { 0 => (Some(400), Some("own_refused")), 1 => (Some(500), Some("internal")), _ => (None, None) }, "{i}: {e}");
        assert!(e.get("where").is_none() && e.get("word").is_none() && e.get("grant").is_none(), "{i}: {e}");
        assert_eq!(e.as_object().unwrap().len(), 4, "{i}: {e}");
        nothing_of_it(&r);
        assert!(h.fake.lock().unwrap().vms.values().all(|v| !v.running()), "{i}: nothing boots");
        assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status IN ('running', 'starting')"), 0, "{i}: nothing is live");
        let rows = h.db().prepare("SELECT details FROM audit WHERE kind = 'create' ORDER BY id").unwrap().query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(rows.last().unwrap(), r#"{"refused":"broker_upstream"}"#, "{i}: {rows:?}");
    }
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), 4, "each was sent once, and answered");
    // A start for each answer, on a sandbox of its own: the same answer, said of a resume, and
    // the sandbox left stopped.
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    for (i, (status, body)) in answers(&said).into_iter().enumerate() {
        h.fake.lock().unwrap().fail_next_raw = Some((status, body));
        let r = h.call(ME, "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({"own": part}))).await;
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{i}: {}", String::from_utf8_lossy(&r.body));
        let e = r.json()["error"].clone();
        assert_eq!(e["message"], match i { 0 => "the runner failed a resume (400, own_refused)", 1 => "the runner failed a resume (500, internal)", _ => "the runner did not answer a resume" }, "{i}: {e}");
        assert!(e.get("where").is_none() && e.get("word").is_none(), "{i}: {e}");
        nothing_of_it(&r);
        assert_eq!(h.status_of(&name), "stopped", "{i}: the sandbox is left stopped");
        assert_eq!(h.on_runner(&name).0, "stopped", "{i}: nothing boots");
        // A 5xx or an unanswered call leaves the mark of a boot that may have booted (HS-251);
        // taken back here, so the next iteration's one-shot answer is the start's, not the
        // settle's read of the guest. A 4xx's mark is gone already.
        if i > 0 {
            h.sql_exec("UPDATE sandboxes SET boot_asked_ms = NULL WHERE name = ?1", [name.as_str()]);
        }
        let rows = h.db().prepare("SELECT details FROM audit WHERE kind = 'resume' ORDER BY id").unwrap().query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(rows.last().unwrap(), r#"{"refused":"broker_upstream"}"#, "{i}: {rows:?}");
    }
    assert_eq!(h.reqs_to("POST", "/start").len(), 4);
    // The captured lines contain closed fields and none of the part or marker.
    let log = logs.0.lock().unwrap().clone();
    let text = String::from_utf8(log.clone()).unwrap();
    // (No resume succeeds here, so no `resumed` line: the one made sandbox's `created` line is
    // the proof the capture saw the broker's.)
    assert!(text.contains(": created ") && text.contains(&name), "the capture saw the broker's lines:\n{text}");
    let failed = text.lines().filter(|l| l.contains("the runner failed a call")).collect::<Vec<_>>();
    assert_eq!(failed.len(), 4, "(a) and (b), a create's and a resume's each:\n{text}");
    assert!(failed.iter().all(|l| l.contains("code=own_refused") || l.contains("code=internal")), "{failed:?}");
    assert!(failed.iter().all(|l| l.contains("word=None")), "a word off the closed list is not logged: {failed:?}");
    let unanswered = text.lines().filter(|l| l.contains("the runner did not answer")).collect::<Vec<_>>();
    assert_eq!(unanswered.len(), 4, "(c) and (c'), a create's and a resume's each:\n{text}");
    // Both unreadable and unreachable answers use the closed category.
    assert!(unanswered.iter().all(|l| l.contains("category=unreachable")), "{unanswered:?}");
    for n in &needles {
        assert!(!holds(&log, n), "the log holds {n:?}");
    }
    // Every file under the broker's directory, and every audit row.
    let mut files = Vec::new();
    files_under(&h.dir, &mut files);
    for (path, bytes) in &files {
        for n in &needles {
            assert!(!holds(bytes, n), "{} holds {n:?}", path.display());
        }
    }
    let rows = h.db().prepare("SELECT details FROM audit ORDER BY id").unwrap().query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    for d in &rows {
        for n in &needles {
            assert!(!d.contains(n.as_str()), "an audit row holds {n:?}");
        }
    }
    // Calls without a part also keep the runner's words out of the log.
    h.fake.lock().unwrap().fail_next_raw = Some((500, format!(r#"{{"error":{{"code":"internal","message":"{said}"}}}}"#).into_bytes()));
    let r = h.call(ME, "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
    let log = logs.0.lock().unwrap().clone();
    let text = String::from_utf8(log.clone()).unwrap();
    assert!(!text.contains("PRIVATE-RUNNER-WORDS"), "the runner's words must not enter the log:\n{text}");
    nothing_of_it(&r);
}

/// A `code` that is not one of the runner API's (docs/runner.md, *The API*) is not kept for a
/// call that carried a part: a taken runner could write a key in the field, and a code reaches
/// the log, a client's `upstream_code` and a `Debug` line as it is. It becomes `other` before
/// the error is formatted, logged or mapped: the key is in no DEBUG line, no answer, no audit
/// row and no file under the broker's directory, and the log and the answer say `other`.
#[tokio::test]
async fn a_code_off_the_runner_api_s_list_is_other_for_a_call_that_carried_a_part() {
    let logs = Logs::default();
    let w = logs.clone();
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || w.clone())
        .finish();
    let _on_this_thread = tracing::subscriber::set_default(sub);
    let h = start_with(may).await;
    let part = own();
    let said = |what: &str| json!({"code": "broker_upstream", "message": format!("the runner failed {what} (400, other)"), "upstream_status": 400, "upstream_code": "other"});
    // A create with the part: the plain failure, with the fallback as the runner's code.
    h.fake.lock().unwrap().fail_next = Some((400, json!({"error": {"code": key(), "message": "m"}})));
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"own": part, "persistent": true}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], said("a create"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(last_audit(&h, "create"), json!({"refused": "broker_upstream"}));
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status IN ('running', 'starting')"), 0, "nothing is live");
    assert!(h.fake.lock().unwrap().vms.values().all(|v| !v.running()), "nothing boots");
    // A start with the part: the same, said of a resume, the sandbox left stopped.
    let name = h.create(ME, json!({"persistent": true})).await;
    h.stop(ME, &name).await;
    h.fake.lock().unwrap().fail_next = Some((400, json!({"error": {"code": key(), "message": "m"}})));
    let r = h.call(ME, "POST", &format!("/v1/sandboxes/{name}/resume"), Some(json!({"own": part}))).await;
    assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], said("a resume"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(last_audit(&h, "resume"), json!({"refused": "broker_upstream"}));
    assert_eq!(h.status_of(&name), "stopped");
    assert_eq!(h.reqs_to("POST", "/v1/vms").len() + h.reqs_to("POST", "/start").len(), 3, "each call was sent once: two creates, one start");
    // The log: the capture saw the broker's lines; the two failures say `other` and the broker's
    // fixed sentence; no line holds the key, the host or the path template.
    let log = logs.0.lock().unwrap().clone();
    let text = String::from_utf8(log.clone()).unwrap();
    assert!(text.contains(": created ") && text.contains(&name), "the capture saw the broker's lines:\n{text}");
    let failed = text.lines().filter(|l| l.contains("the runner failed a call")).collect::<Vec<_>>();
    assert_eq!(failed.len(), 2, "{text}");
    assert!(failed.iter().all(|l| l.contains("code=other") && l.contains("word=None")), "{failed:?}");
    for n in secrets() {
        assert!(!holds(&log, &n), "the log holds {n:?}");
    }
    nothing_in_files_nor_rows(&h, &secrets());
}

/// A refused grant is the client's to know for a call that carried a part as it is for one that
/// carried none (HS-9): a `grant_refused` for one of the grants the call sent, with a closed
/// word, is `broker_grant_refused` (409) on a create, naming it, and on a resume the answer a
/// resume gets without a part. Anything else (a grant the call did not ask for, a word off the
/// list, the key as the grant's name) is the plain failure, and nothing of it is in the DEBUG
/// log, the answer, an audit row or a file. The grant's name is in the client's answer alone
/// (G-9), as without a part.
#[tokio::test]
async fn a_refused_grant_of_the_call_is_the_client_s_for_a_call_that_carried_a_part_and_nothing_else_is() {
    let logs = Logs::default();
    let w = logs.clone();
    let sub = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || w.clone())
        .finish();
    let _on_this_thread = tracing::subscriber::set_default(sub);
    let h = start_with(with_git_push).await;
    let part = own();
    // The key in lower case: a plain word to the runner client's raw filter, so what the closed
    // error must drop.
    let low = key().to_lowercase();
    let refused = |grant: &str, word: &str| Some((400, json!({"error": {"code": "grant_refused", "message": "capability registration failed", "grant": grant, "word": word}})));
    let create = |grants: Value| h.call(ME, "POST", "/v1/sandboxes", Some(json!({"grants": grants, "persistent": true})));

    // Without a part, the reference: a create asking for `git.push`, refused for it with a closed word.
    h.fake.lock().unwrap().fail_next = refused("git.push", "over_ceiling");
    let bare = create(json!(["git.push"])).await;
    assert_eq!((bare.status, bare.code().as_str()), (409, "broker_grant_refused"), "{}", String::from_utf8_lossy(&bare.body));
    // With the part: the same answer, field for field, naming the grant and the word.
    h.fake.lock().unwrap().fail_next = refused("git.push", "over_ceiling");
    let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"], "own": part, "persistent": true}))).await;
    assert_eq!((r.status, r.code().as_str()), (409, "broker_grant_refused"), "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], bare.json()["error"], "{}", String::from_utf8_lossy(&r.body));
    assert_eq!((r.json()["error"]["grant"].as_str(), r.json()["error"]["word"].as_str()), (Some("git.push"), Some("over_ceiling")));
    assert_eq!(r.json()["error"]["message"], "the grant \"git.push\" was refused: over_ceiling (a limit of its is over the menu's ceiling for it)");
    assert_eq!(last_audit(&h, "create"), json!({"refused": "broker_grant_refused"}), "the audit keeps the refusal by its code alone");
    // A grant the call did not ask for, a word off the list, the key as the grant's name: the
    // plain failure, with the runner's status and code and nothing passed on.
    let plain = |what: &str, status: u16, code: &str| json!({"code": "broker_upstream", "message": format!("the runner failed {what} ({status}, {code})"), "upstream_status": status, "upstream_code": code});
    for (grant, word) in [("docs.search", "over_ceiling"), ("git.push", "not_a_word"), (low.as_str(), "over_ceiling")] {
        h.fake.lock().unwrap().fail_next = refused(grant, word);
        let r = h.call(ME, "POST", "/v1/sandboxes", Some(json!({"grants": ["git.push"], "own": part, "persistent": true}))).await;
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{grant} {word}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.json()["error"], plain("a create", 400, "grant_refused"), "{grant} {word}");
        assert_eq!(last_audit(&h, "create"), json!({"refused": "broker_upstream"}), "{grant} {word}");
    }
    assert_eq!(h.sql::<i64>("SELECT count(*) FROM sandboxes WHERE status IN ('running', 'starting')"), 0, "nothing is live");
    assert!(h.fake.lock().unwrap().vms.values().all(|v| !v.running()), "nothing boots");

    // The same for a start: on a sandbox of its own, stopped, asking for `git.push` at the resume.
    let name = h.create(ME, json!({"persistent": true, "grants": ["git.push"]})).await;
    h.stop(ME, &name).await;
    let path = format!("/v1/sandboxes/{name}/resume");
    let resume = |body: Value| h.call(ME, "POST", &path, Some(body));
    // Without a part, the reference: a resume's answer to a refused grant is the runner's of
    // before HS-9, 502 `boot_failed` (`map_err`), as without a part it stays with one.
    h.fake.lock().unwrap().fail_next = refused("git.push", "over_ceiling");
    let bare = resume(json!({"grants": ["git.push"]})).await;
    assert_eq!((bare.status, bare.code().as_str()), (502, "broker_upstream"), "{}", String::from_utf8_lossy(&bare.body));
    assert_eq!(bare.json()["error"], plain("a resume", 502, "boot_failed"), "{}", String::from_utf8_lossy(&bare.body));
    h.fake.lock().unwrap().fail_next = refused("git.push", "over_ceiling");
    let r = resume(json!({"grants": ["git.push"], "own": part})).await;
    assert_eq!(r.json()["error"], bare.json()["error"], "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(last_audit(&h, "resume"), json!({"refused": "broker_upstream"}));
    for (grant, word) in [("docs.search", "over_ceiling"), ("git.push", "not_a_word"), (low.as_str(), "over_ceiling")] {
        h.fake.lock().unwrap().fail_next = refused(grant, word);
        let r = resume(json!({"grants": ["git.push"], "own": part})).await;
        assert_eq!((r.status, r.code().as_str()), (502, "broker_upstream"), "{grant} {word}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.json()["error"], plain("a resume", 502, "boot_failed"), "{grant} {word}");
        assert!(r.json()["error"].get("grant").is_none() && r.json()["error"].get("word").is_none(), "{grant} {word}");
    }
    assert_eq!(h.status_of(&name), "stopped", "the sandbox is left stopped");
    assert_eq!(h.reqs_to("POST", "/start").len(), 5, "each start was sent once, and answered");
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), 6, "the five refused creates and the one made");

    // The log: the capture saw the broker's lines; the grant's name is in no line (G-9), the
    // closed word is in the lines of the two valid refusals alone (a create's and a resume's, with
    // and without a part), and the key, the other grant's name and the word off the list are in none.
    let log = logs.0.lock().unwrap().clone();
    let text = String::from_utf8(log.clone()).unwrap();
    assert!(text.contains(": created ") && text.contains(&name), "the capture saw the broker's lines:\n{text}");
    let refused_creates = text.lines().filter(|l| l.contains("the gateway refused a grant of a create")).collect::<Vec<_>>();
    assert_eq!(refused_creates.len(), 2, "with and without the part:\n{text}");
    assert!(refused_creates.iter().all(|l| l.contains("word=over_ceiling")), "{refused_creates:?}");
    let failed = text.lines().filter(|l| l.contains("the runner failed a call")).collect::<Vec<_>>();
    // The two resumes' valid refusals (with and without the part) keep the word; the three with a
    // part that are off keep none, and the three creates' neither.
    assert_eq!(failed.len(), 8, "{text}");
    let kept = failed.iter().filter(|l| l.contains("word=Some(\"over_ceiling\")")).collect::<Vec<_>>();
    assert_eq!(kept.len(), 2, "the two valid resumes', with and without the part: {failed:?}");
    assert!(kept.iter().all(|l| l.contains("answered=\"502 boot_failed\"") && l.contains("what=\"a resume\"")), "{kept:?}");
    let dropped = failed.iter().filter(|l| l.contains("word=None")).collect::<Vec<_>>();
    assert_eq!(dropped.len(), 6, "the six with a part that are off: {failed:?}");
    for n in [low.clone(), "docs.search".to_string(), "not_a_word".to_string(), "git.push".to_string()] {
        assert!(!holds(&log, &n), "the log holds {n:?}");
    }
    for n in secrets() {
        assert!(!holds(&log, &n), "the log holds {n:?}");
    }
    let mut needles = secrets().to_vec();
    needles.extend([low, "docs.search".to_string(), "not_a_word".to_string()]);
    nothing_in_files_nor_rows(&h, &needles);
}
