//! Environments (SPEC.md, *Environments*; HS-88, Stage 1 of proposal 0011): a client's `PUT`,
//! `GET` and `DELETE` of one, a create from one, and what each leaves on the runner and in
//! the table. The sweep's part is in sweep.rs, the operator's in control.rs.

mod common;
use common::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

const IMG_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const IMG_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const RECIPE: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn ep(name: &str) -> String {
    format!("/v1/environments/{name}")
}

/// Every client may hold `n` environments.
fn envs(n: u32) -> impl FnOnce(String) -> String {
    move |s| s.replace("persistent_allowed = true\n", &format!("persistent_allowed = true\nenvironments_max = {n}\n"))
}

/// `client`'s grants: `git.push` and `git.fetch` on `org/*`, the sets `push`, `fetch` and `both`.
fn grants(client: &str) -> String {
    format!(
        "\n[clients.{client}.grants.\"git.push\"]\nscope = {{ repos = [\"org/*\"], branch_prefix = \"bot/\" }}\n\
         [clients.{client}.grants.\"git.fetch\"]\nscope = {{ repos = [\"org/*\"] }}\n\
         [clients.{client}.grant_sets]\npush = [\"git.push\"]\nfetch = [\"git.fetch\"]\nboth = [\"git.push\", \"git.fetch\"]\n"
    )
}

/// The assistant's block (the only one with `max_persistent = 2`) gains lines.
fn assistant_has(s: String, extra: &str) -> String {
    s.replacen("max_persistent = 2\n", &format!("max_persistent = 2\n{extra}\n"), 1)
}

/// chatbot-a's block gains lines (before chatbot-b's, which follows it).
fn bot_a_has(s: String, extra: &str) -> String {
    let at = s.find("[clients.chatbot-a]").unwrap();
    let (head, tail) = s.split_at(at);
    format!("{head}{}", tail.replacen("max_persistent = 3\n", &format!("max_persistent = 3\n{extra}\n"), 1))
}

fn set_image(h: &H, img: Option<&str>) {
    h.fake.lock().unwrap().image = img.map(str::to_string);
}

/// A stopped kept sandbox of `client`'s: a `PUT`'s source.
async fn kept(h: &H, client: &str, body: Value) -> String {
    let mut b = json!({"persistent": true});
    if client != "assistant" {
        b["profile"] = json!("github");
    }
    for (k, v) in body.as_object().unwrap() {
        b[k] = v.clone();
    }
    let name = h.create(client, b).await;
    h.stop(client, &name).await;
    name
}

fn from(sandbox: &str) -> Value {
    json!({"source": {"sandbox": sandbox}})
}

async fn put(h: &H, client: &str, env: &str, body: Value) -> Resp {
    h.call(client, "PUT", &ep(env), Some(body)).await
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// A `PUT` that makes (201) or replaces (200) the environment: its object.
async fn made(h: &H, client: &str, env: &str, body: Value) -> Value {
    let r = put(h, client, env, body).await;
    assert!(r.status == 201 || r.status == 200, "PUT {env}: {} {}", r.status, text(&r));
    r.json()
}

async fn get(h: &H, client: &str, env: &str) -> Resp {
    h.call(client, "GET", &ep(env), None).await
}

async fn names(h: &H, client: &str) -> Vec<String> {
    let r = h.call(client, "GET", "/v1/environments", None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    r.json()["environments"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap().to_string()).collect()
}

async fn create_from(h: &H, client: &str, env: &str, more: Value) -> Resp {
    let mut b = json!({"source": {"environment": env}});
    for (k, v) in more.as_object().unwrap() {
        b[k] = v.clone();
    }
    h.call(client, "POST", "/v1/sandboxes", Some(b)).await
}

async fn resume(h: &H, client: &str, name: &str) -> Resp {
    h.call(client, "POST", &sb(name, "/resume"), None).await
}

fn rc(r: &Resp) -> (u16, String) {
    (r.status, r.code())
}

/// The sandbox's row, every column.
fn row(h: &H, name: &str) -> Vec<String> {
    let db = h.db();
    let mut st = db.prepare("SELECT * FROM sandboxes WHERE name = ?1").unwrap();
    let n = st.column_count();
    st.query_row([name], |r| Ok((0..n).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect())).unwrap()
}

fn sealed(h: &H, name: &str) -> bool {
    let vm = h.vm_id(name);
    h.fake.lock().unwrap().vms[&vm].sealed
}

fn env_count(h: &H) -> i64 {
    h.sql("SELECT COUNT(*) FROM environments")
}

fn owed(h: &H) -> Vec<String> {
    let db = h.db();
    let mut st = db.prepare("SELECT vm_id FROM disks_to_delete ORDER BY since_ms, vm_id").unwrap();
    st.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
}

/// The last `POST /v1/vms` body's `disk`.
fn last_disk(h: &H) -> Value {
    h.reqs_to("POST", "/v1/vms").last().unwrap().json()["disk"].clone()
}

/// A second broker on the first one's database and sockets, on its config as tweaked.
async fn restart(h: &H, tweak: impl FnOnce(String) -> String) -> hostsided::Running {
    let text = tweak(std::fs::read_to_string(&h.config).unwrap());
    hostsided::start(hostsided::config::Config::parse(&text).unwrap()).await.unwrap()
}

fn not_done<T>(t: &tokio::task::JoinHandle<T>) -> bool {
    !t.is_finished()
}

// ------------------------------------------------------------------ the PUT

/// A PUT records its source's end under its turn, just as a copy does.
#[tokio::test]
async fn put_reconciles_an_ended_source_before_saving_it() {
    let h = start_with(envs(2)).await;
    let name = h.create("assistant", json!({"persistent": true})).await;
    let vm = h.vm_id(&name);
    let r = put(&h, "assistant", "env", from(&name)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()));
    assert!(text(&r).contains(&format!("{name} is running: stop it first; an environment is made from a stopped sandbox")));
    h.fake.lock().unwrap().crash(&vm);
    let hidden = h.socket.with_extension("hidden");
    std::fs::rename(&h.socket, &hidden).unwrap();
    let r = put(&h, "assistant", "env", from(&name)).await;
    std::fs::rename(&hidden, &h.socket).unwrap();
    assert_eq!(rc(&r), (403, "broker_refused".into()));
    assert!(text(&r).contains(&format!("{name} is running: stop it first")));
    assert_eq!(h.status_of(&name), "running");
    let before = h.reqs().len();
    let r = put(&h, "chatbot-a", "env", from(&name)).await;
    assert_eq!(rc(&r), (403, "broker_not_owner".into()));
    assert_eq!(h.reqs().len(), before);
    let r = put(&h, "assistant", "env", from(&name)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    h.sweep(0).await;
    assert_eq!(h.sql::<i64>(&format!("SELECT COUNT(*) FROM audit WHERE sandbox = '{name}' AND kind = 'session'")), 1);
    assert_eq!(h.sql::<String>(&format!("SELECT json_extract(details, '$.runner_reason') FROM audit WHERE sandbox = '{name}' AND kind = 'session'")), "crash");
    let stopped = kept(&h, "assistant", json!({})).await;
    let path = format!("/v1/vms/{}", h.vm_id(&stopped));
    let gets = h.reqs_to("GET", &path).len();
    let r = put(&h, "assistant", "another", from(&stopped)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(h.reqs_to("GET", &path).len(), gets);
}

#[tokio::test]
async fn put_of_a_crashed_throwaway_does_not_ask_or_change_it() {
    let h = start_with(envs(2)).await;
    let name = h.create("assistant", json!({})).await;
    h.fake.lock().unwrap().crash(&h.vm_id(&name));
    let row = || {
        let db = h.db();
        let mut stmt = db.prepare("SELECT * FROM sandboxes WHERE name = ?1").unwrap();
        let count = stmt.column_count();
        stmt.query_row([&name], |r| Ok((0..count).map(|i| format!("{:?}", r.get_ref(i).unwrap())).collect::<Vec<_>>())).unwrap()
    };
    let before = row();
    let sent = h.reqs().len();
    let r = put(&h, "assistant", "env", from(&name)).await;
    assert_eq!(rc(&r), (403, "broker_not_owner".into()));
    assert_eq!(h.reqs().len(), sent);
    assert_eq!(row(), before);
}

/// R-51: every refusal of checks 1 to 4, and the seal's `conflict`, changes nothing: no
/// environment, the sandbox's row as it was, its guest not sealed, and it resumes (the held one
/// once the operator releases it).
#[tokio::test]
async fn put_refusals_change_nothing() {
    let h = start_ctl_with(|s| {
        let s = envs(1)(s);
        format!("{s}{}", grants("assistant"))
    })
    .await;
    let s = kept(&h, "assistant", json!({})).await;
    let live = h.create("assistant", json!({"persistent": true})).await;
    let fleeting = h.create("assistant", json!({})).await;
    let ended = h.create("assistant", json!({})).await;
    h.stop("assistant", &ended).await;
    let other = kept(&h, "chatbot-a", json!({})).await;
    let other2 = kept(&h, "chatbot-a", json!({})).await;
    let held = kept(&h, "chatbot-b", json!({})).await;
    let prot = kept(&h, "chatbot-b", json!({})).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{held}/stop"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let r = h.call("chatbot-b", "PUT", &sb(&prot, "/protected"), Some(json!({"protected": true}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    let sources = [&s, &other, &other2, &held, &prot];
    let rows: Vec<Vec<String>> = sources.iter().map(|n| row(&h, n)).collect();
    let unchanged = |h: &H, what: &str| {
        for (n, before) in sources.iter().zip(&rows) {
            assert_eq!(&row(h, n), before, "{what}: {n}'s row");
            assert!(!sealed(h, n), "{what}: {n} sealed");
        }
    };
    let with = |d: Value| {
        let mut b = from(&s);
        b["sandbox"] = d;
        b
    };
    let mut cases: Vec<(&str, &str, String, Value, u16, &str)> = vec![
        // Check 1, the request alone.
        ("assistant", "name off its rule", "Bad_Name".into(), from(&s), 400, "broker_bad_request"),
        ("assistant", "not an object", "e".into(), json!([1]), 400, "broker_bad_request"),
        ("assistant", "an unknown field", "e".into(), json!({"source": {"sandbox": s}, "x": 1}), 403, "broker_refused"),
        ("assistant", "no source", "e".into(), json!({}), 403, "broker_refused"),
        ("assistant", "source 42", "e".into(), json!({"source": 42}), 403, "broker_refused"),
        ("assistant", "source a string", "e".into(), json!({"source": "x"}), 403, "broker_refused"),
        ("assistant", "source {}", "e".into(), json!({"source": {}}), 403, "broker_refused"),
        ("assistant", "source.from", "e".into(), json!({"source": {"from": s}}), 403, "broker_refused"),
        ("assistant", "source.sandbox 5", "e".into(), json!({"source": {"sandbox": 5}}), 403, "broker_refused"),
        ("assistant", "source.sandbox off its rule", "e".into(), json!({"source": {"sandbox": "a b"}}), 403, "broker_refused"),
        ("assistant", "two keys", "e".into(), json!({"source": {"sandbox": s, "from": s}}), 403, "broker_refused"),
        ("assistant", "recipe short", "e".into(), json!({"source": {"sandbox": s}, "recipe": "abc"}), 400, "broker_bad_request"),
        ("assistant", "recipe upper", "e".into(), json!({"source": {"sandbox": s}, "recipe": RECIPE.to_uppercase()}), 400, "broker_bad_request"),
        ("assistant", "recipe a number", "e".into(), json!({"source": {"sandbox": s}, "recipe": 5}), 400, "broker_bad_request"),
        ("assistant", "sandbox not an object", "e".into(), with(json!(5)), 400, "broker_bad_request"),
    ];
    for (k, v) in [
        ("disk_mib", json!(4096)),
        ("disk_mb", json!(4096)),
        ("mem_mb", json!(512)),
        ("env", json!({})),
        ("task", json!("t")),
        ("source", json!({"git": {"url": "https://github.com/org/x"}})),
        ("narrow", json!({})),
        ("other", json!(1)),
    ] {
        let mut d = serde_json::Map::new();
        d.insert(k.to_string(), v);
        cases.push(("assistant", "a key not a default's", "e".into(), with(Value::Object(d)), 403, "broker_refused"));
    }
    for d in [
        json!({"vcpus": 0}),
        json!({"vcpus": "2"}),
        json!({"timeout_ms": -1}),
        json!({"snapshot_expiry_ms": 0}),
        json!({"mem_mib": 0}),
        json!({"profile": 1}),
        json!({"profiles": "docs"}),
        json!({"profiles": []}),
        json!({"profiles": ["docs", "docs"]}),
        json!({"profile": "docs", "profiles": ["docs"]}),
        json!({"persistent": "yes"}),
        json!({"grants": "git.push"}),
        json!({"grants": [1]}),
        json!({"grant_set": 1}),
        json!({"grants": [], "grant_set": "push"}),
    ] {
        cases.push(("assistant", "a default's value malformed", "e".into(), with(d), 400, "broker_bad_request"));
    }
    cases.extend([
        // Check 2, the sandbox.
        ("assistant", "another client's", "e".into(), from(&other), 403, "broker_not_owner"),
        ("assistant", "not persistent", "e".into(), from(&fleeting), 403, "broker_not_owner"),
        ("assistant", "deleted", "e".into(), from(&ended), 403, "broker_not_owner"),
        ("assistant", "none", "e".into(), from("sw-nobody-1"), 403, "broker_not_owner"),
        ("assistant", "running", "e".into(), from(&live), 403, "broker_refused"),
        ("chatbot-b", "held", "e".into(), from(&held), 409, "broker_held"),
        ("chatbot-b", "protected", "e".into(), from(&prot), 409, "broker_protected"),
        // Check 3, the defaults.
        ("assistant", "an unknown profile", "e".into(), with(json!({"profile": "nope"})), 400, "broker_unknown_profile"),
        ("assistant", "an expiry alone", "e".into(), with(json!({"snapshot_expiry_ms": 1000})), 403, "broker_refused"),
        ("assistant", "an expiry not kept", "e".into(), with(json!({"persistent": false, "snapshot_expiry_ms": 1000})), 403, "broker_refused"),
        ("assistant", "a grant not the client's", "e".into(), with(json!({"grants": ["nope"]})), 403, "broker_widen"),
        ("assistant", "a set not the client's", "e".into(), with(json!({"grant_set": "nope"})), 403, "broker_widen"),
        ("assistant", "a wider profile", "e".into(), with(json!({"profile": "docs"})), 403, "broker_widen"),
        ("assistant", "wider grants", "e".into(), with(json!({"grants": ["git.push"]})), 403, "broker_widen"),
        ("assistant", "a wider set", "e".into(), with(json!({"grant_set": "push"})), 403, "broker_widen"),
    ]);
    let mut mem = from(&other);
    mem["sandbox"] = json!({"mem_mib": 4096});
    cases.push(("chatbot-a", "mem over the cap", "e".into(), mem, 403, "broker_quota"));
    for (client, what, env, body, status, code) in cases {
        let r = put(&h, client, &env, body).await;
        assert_eq!(rc(&r), (status, code.to_string()), "{what}: {}", text(&r));
        if code == "broker_quota" {
            assert_eq!(r.json()["error"]["cap"], "mem", "{what}");
        }
        assert_eq!(env_count(&h), 0, "{what}");
        unchanged(&h, what);
    }
    // The seal's `conflict`: the runner has the guest running, the table has it stopped.
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "running".into();
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopped".into();
    assert_eq!(env_count(&h), 0);
    unchanged(&h, "the seal's conflict");
    // Check 4, the quota: chatbot-a holds its one.
    made(&h, "chatbot-a", "full", from(&other2)).await;
    let r = put(&h, "chatbot-a", "second", from(&other)).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!((r.json()["error"]["cap"].clone(), r.json()["error"]["scope"].clone()), (json!("environments"), json!("client")));
    assert_eq!(env_count(&h), 1);
    assert_eq!(row(&h, &other), rows[1]);
    assert!(!sealed(&h, &other));
    // Each resumes: the held one once the operator releases it.
    assert_eq!(resume(&h, "assistant", &s).await.status, 200);
    assert_eq!(resume(&h, "chatbot-a", &other).await.status, 200);
    h.stop("chatbot-a", &other).await;
    assert_eq!(rc(&resume(&h, "chatbot-b", &held).await), (409, "broker_held".into()));
    h.ctl("POST", &format!("/control/v1/sandboxes/{held}/release"), None).await;
    assert_eq!(resume(&h, "chatbot-b", &held).await.status, 200);
    h.stop("chatbot-b", &held).await;
    // The protected one refuses a resume as it did; unprotected, it resumes.
    assert_eq!(rc(&resume(&h, "chatbot-b", &prot).await), (409, "broker_protected".into()));
    let r = h.call("chatbot-b", "PUT", &sb(&prot, "/protected"), Some(json!({"protected": false}))).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(resume(&h, "chatbot-b", &prot).await.status, 200);
}

/// A default of persistence for a client that may no longer keep sandboxes is refused at check
/// 3, before the quota: the sandbox was kept before the config changed.
#[tokio::test]
async fn put_persistent_default_needs_persistence() {
    let h = start_with(envs(1)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s);
    let _again = restart(&h, |t| {
        let t = t.replacen("persistent_allowed = true\nenvironments_max = 1\nmax_persistent = 2\n", "persistent_allowed = false\nmax_persistent = 0\n", 1);
        assert!(t.contains("persistent_allowed = false"), "{t}");
        t
    })
    .await;
    let mut b = from(&s);
    b["sandbox"] = json!({"persistent": true});
    let r = put(&h, "assistant", "e", b).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    // Without it, the quota (0 without persistence).
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["cap"], "environments");
    assert_eq!(row(&h, &s), before);
    assert!(!sealed(&h, &s));
    assert_eq!(env_count(&h), 0);
}

/// R-51: a seal the runner fails, any way but `conflict`, is 502 `broker_upstream` (never
/// `broker_internal`), the row as it was and not `gone`.
#[tokio::test]
async fn seal_failures_are_upstream() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s);
    for (st, code) in [(400, "bad_request"), (500, "internal"), (500, "boot_failed"), (500, "some_new_code"), (404, "not_found")] {
        h.fake.lock().unwrap().seal_error = Some((st, code));
        let r = put(&h, "assistant", "e", from(&s)).await;
        assert_eq!(rc(&r), (502, "broker_upstream".into()), "{st} {code}: {}", text(&r));
        let e = &r.json()["error"];
        assert_eq!((e["upstream_status"].clone(), e["upstream_code"].clone()), (json!(st), json!(code)));
        assert_eq!(row(&h, &s), before, "{code}");
        assert_eq!(env_count(&h), 0);
    }
    // An answer that does not read: as an unreachable runner, no status of its own.
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().fail_on = Some((format!("POST /v1/vms/{vm}/seal"), 500, json!("no")));
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["upstream_status"], Value::Null);
    assert_eq!(row(&h, &s), before);
    assert_eq!(h.status_of(&s), "stopped");
    assert_eq!(env_count(&h), 0);
    // And then it is made.
    assert_eq!(put(&h, "assistant", "e", from(&s)).await.status, 201);
}

/// R-51: a runner without the seal call answers its `not_found`: `broker_upstream`, the sandbox
/// as it was, not `gone`.
#[tokio::test]
async fn put_against_a_runner_without_seal() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s);
    h.fake.lock().unwrap().no_seal = true;
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    let e = &r.json()["error"];
    assert_eq!((e["upstream_status"].clone(), e["upstream_code"].clone()), (json!(404), json!("not_found")));
    assert_eq!(row(&h, &s), before);
    assert_eq!(h.status_of(&s), "stopped");
    assert_eq!(env_count(&h), 0);
    assert_eq!(resume(&h, "assistant", &s).await.status, 200, "not gone: it resumes");
}

/// R-51, K-97: the seal marks the guest and its answer is lost: `broker_upstream`, nothing in the
/// table changed, the resume `broker_refused`, and the `PUT` sent again makes it.
#[tokio::test]
async fn a_seal_answer_lost_after_the_mark() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s);
    h.fake.lock().unwrap().seal_fails_after_marking = true;
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert_eq!(row(&h, &s), before);
    assert_eq!(env_count(&h), 0);
    assert!(sealed(&h, &s), "the guest may be sealed");
    let r = resume(&h, "assistant", &s).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("sealed"), "{}", text(&r));
    assert_eq!(h.status_of(&s), "stopped");
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["made_from"], s.as_str());
}

/// R-51, K-97: the commit fails after a 200 seal: `broker_internal`, the guest sealed, no
/// environment, the resume `broker_refused`, the `PUT` again 201.
#[tokio::test]
async fn a_commit_failing_after_the_seal() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s);
    h.app.fail_next_environment_commit();
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
    assert!(sealed(&h, &s));
    assert_eq!(env_count(&h), 0);
    assert_eq!(row(&h, &s), before, "the transaction rolled back whole");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM disks_to_delete"), 0);
    assert_eq!(rc(&resume(&h, "assistant", &s).await), (403, "broker_refused".into()));
    assert_eq!(put(&h, "assistant", "e", from(&s)).await.status, 201);
    assert_eq!(h.status_of(&s), "deleted");
}

/// R-51: the broker stopped between the seal and the commit (the guest sealed, nothing in the
/// table): the sandbox is kept, its resume `broker_refused`, its row as after any resume the
/// runner refused, and the `PUT` sent again makes the environment.
#[tokio::test]
async fn a_seal_without_its_commit() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().sealed = true;
    let (used, sid): (i64, String) =
        h.db().query_row("SELECT last_used, session_id FROM sandboxes WHERE name = ?1", [&s], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    h.sql_exec("UPDATE sandboxes SET last_used = last_used - 100 WHERE name = ?1", [&s]);
    let r = resume(&h, "assistant", &s).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(h.status_of(&s), "stopped");
    let (used2, sid2, persistent): (i64, String, bool) = h
        .db()
        .query_row("SELECT last_used, session_id, persistent FROM sandboxes WHERE name = ?1", [&s], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert!(used2 > used - 100, "last_used touched, as any call by name: before={used}, after={used2}");
    assert_ne!(sid2, sid, "the session id the resume wrote before the start stays");
    assert!(persistent, "kept");
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{vm}")).len(), 0, "the refusal said sealed: the guest is not asked for");
    assert_eq!(put(&h, "assistant", "e", from(&s)).await.status, 201);
}

/// R-51: of two faults, the earlier check's code wins.
#[tokio::test]
async fn put_checks_in_order() {
    let h = start_with(|s| {
        let s = envs(1)(s);
        format!("{s}{}", grants("assistant"))
    })
    .await;
    let s = kept(&h, "assistant", json!({})).await;
    let theirs = kept(&h, "chatbot-a", json!({})).await;
    // An unknown default profile with another client's sandbox: check 2 first.
    let r = put(&h, "assistant", "e", json!({"source": {"sandbox": theirs}, "sandbox": {"profile": "nope"}})).await;
    assert_eq!(rc(&r), (403, "broker_not_owner".into()), "{}", text(&r));
    // A default mem over the cap with a widening default profile: the mem first.
    let r = put(&h, "assistant", "e", json!({"source": {"sandbox": s}, "sandbox": {"profile": "open", "mem_mib": 999_999}})).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["cap"], "mem");
    // A bad recipe with an unknown field: the field first.
    let r = put(&h, "assistant", "e", json!({"source": {"sandbox": s}, "recipe": "abc", "x": 1})).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    // A name off its rule with a body that is not an object: the name first.
    let r = h.call("assistant", "PUT", &ep("-x"), Some(json!([1]))).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{}", text(&r));
    // A widening default at the cap: the defaults first.
    let s2 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "full", from(&s2)).await;
    let r = put(&h, "assistant", "e", json!({"source": {"sandbox": s}, "sandbox": {"grants": ["git.push"]}})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "{}", text(&r));
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert!(!sealed(&h, &s));
}

/// R-51: a sandbox whose grants the operator revoked is refused.
#[tokio::test]
async fn put_refuses_a_revoked_sandbox() {
    let h = start_ctl_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({"profile": "docs"})).await;
    let r = h.ctl("POST", &format!("/control/v1/sandboxes/{s}/revoke"), None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(h.sql::<i64>(&format!("SELECT revoked FROM sandboxes WHERE name = '{s}'")), 1);
    let before = row(&h, &s);
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(row(&h, &s), before);
    assert!(!sealed(&h, &s));
    assert_eq!(env_count(&h), 0);
}

/// R-51: the runner has the guest running (or a resume queued behind a copy, which the seal
/// answers after that boot), the table has it stopped: the seal's `conflict` is `broker_refused`.
#[tokio::test]
async fn put_seal_conflict_is_refused() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s);
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "running".into();
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(row(&h, &s), before);
    assert!(!sealed(&h, &s));
    // The runner's own `conflict` by its code, whatever the guest says.
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().state = "stopped".into();
    h.fake.lock().unwrap().seal_error = Some((409, "conflict"));
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(row(&h, &s), before);
    assert_eq!(env_count(&h), 0);
    assert_eq!(resume(&h, "assistant", &s).await.status, 200);
}

/// R-51: a sandbox made from the environment it would replace is `broker_bad_request`; another
/// name from it is made.
#[tokio::test]
async fn put_from_a_sandbox_made_from_itself() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s)).await;
    let r = create_from(&h, "assistant", "e", json!({"persistent": true})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let child = r.json()["name"].as_str().unwrap().to_string();
    h.stop("assistant", &child).await;
    let before = row(&h, &child);
    let r = put(&h, "assistant", "e", from(&child)).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{}", text(&r));
    assert_eq!(row(&h, &child), before);
    assert!(!sealed(&h, &child));
    assert_eq!(put(&h, "assistant", "f", from(&child)).await.status, 201);
}

/// Proposal 0016, `R-106`: defaults that name no grants are not judged at the `PUT` (the
/// environment has no list); a create from it that names none gets the client's
/// `default_grant_set`, judged against the record's limit (`R-55`), and is `broker_widen` under
/// `tighten-only` from a sandbox with no grants; the create that names none (`"grants": []`)
/// is made. Defaults that write a list are judged at the `PUT` against the limit.
#[tokio::test]
async fn put_defaults_without_grants_leave_the_default_set_to_the_create() {
    let h = start_with(|s| {
        let s = assistant_has(envs(2)(s), "default_grant_set = \"fetch\"");
        format!("{s}{}", grants("assistant"))
    })
    .await;
    let s = kept(&h, "assistant", json!({"grants": []})).await;
    assert_eq!(h.sql::<String>(&format!("SELECT COALESCE(grants, '[]') FROM sandboxes WHERE name = '{s}'")), "[]");
    let mut b = from(&s);
    b["sandbox"] = json!({"grants": ["git.fetch"]});
    let r = put(&h, "assistant", "e", b).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "a written list past the limit: {}", text(&r));
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["sandbox"], json!({}));
    let r = create_from(&h, "assistant", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "the default set past the limit, at the create: {}", text(&r));
    let r = create_from(&h, "assistant", "e", json!({"grants": []})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["grants"], json!([]));
}

/// R-51: with the runner holding its answer to a create from an environment, a `PUT` over that
/// environment and a `DELETE` of it stay unanswered; once it answers, the create got the old
/// disk, was judged by the old record, and its sandbox is whole.
#[tokio::test]
async fn put_and_delete_wait_for_creates_in_flight() {
    let h = Arc::new(start_with(envs(2)).await);
    let s = kept(&h, "assistant", json!({"profile": "docs"})).await;
    let old = made(&h, "assistant", "e", from(&s)).await;
    let old_vm = h.vm_id(&s);
    let narrower = kept(&h, "assistant", json!({})).await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let release = |h: &H| {
        h.fake.lock().unwrap().hold_create = None;
        gate.notify_waiters();
    };

    // A PUT waits for the create in flight.
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    let c = tokio::spawn({
        let h = h.clone();
        // "docs" is wider than the new record's deny-all: judged by the old record, it passes.
        async move { create_from(&h, "assistant", "e", json!({"profile": "docs"})).await }
    });
    h.until("the create at the runner", |h| h.fake.lock().unwrap().creates_held == 1).await;
    let p = tokio::spawn({
        let (h, n) = (h.clone(), narrower.clone());
        async move { put(&h, "assistant", "e", from(&n)).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(not_done(&p), "the PUT waits for the create");
    assert!(h.reqs_to("POST", &format!("/v1/vms/{}/seal", h.vm_id(&narrower))).is_empty(), "nothing sealed yet");
    assert_eq!(h.status_of(&narrower), "stopped");
    release(&h);
    let r = c.await.unwrap();
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    assert_eq!(o["environment"], json!({"name": "e", "build": old["build"]}));
    assert_eq!((o["status"].as_str(), o["profile"].as_str()), (Some("running"), Some("docs")));
    assert!(o["created_at"].is_string() && o["disk_mib"].is_i64(), "{o}");
    assert_eq!(last_disk(&h), json!({"copy_of": old_vm}), "the old disk");
    let r = p.await.unwrap();
    assert_eq!(r.status, 200, "{}", text(&r));
    let new = r.json();
    assert!(new["build"].as_i64() > old["build"].as_i64());
    h.stop("assistant", o["name"].as_str().unwrap()).await;

    // A DELETE waits for the create in flight.
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    let c = tokio::spawn({
        let h = h.clone();
        async move { create_from(&h, "assistant", "e", json!({})).await }
    });
    h.until("the create at the runner", |h| h.fake.lock().unwrap().creates_held == 1).await;
    let d = tokio::spawn({
        let h = h.clone();
        async move { h.call("assistant", "DELETE", &ep("e"), None).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(not_done(&d), "the DELETE waits for the create");
    assert_eq!(env_count(&h), 1);
    release(&h);
    let r = c.await.unwrap();
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["environment"], json!({"name": "e", "build": new["build"]}));
    assert_eq!(last_disk(&h), json!({"copy_of": h.vm_id(&narrower)}), "the new disk");
    assert_eq!(d.await.unwrap().status, 204);
    assert_eq!(rc(&get(&h, "assistant", "e").await), (404, "broker_not_found".into()));
}

/// R-51: after a replacing `PUT` the next create gets the new disk, and the old disk is deleted.
#[tokio::test]
async fn replace_then_create_copies_the_new_disk() {
    let h = start_with(envs(2)).await;
    let s1 = kept(&h, "assistant", json!({})).await;
    let first = made(&h, "assistant", "e", from(&s1)).await;
    let vm1 = h.vm_id(&s1);
    let s2 = kept(&h, "assistant", json!({})).await;
    let r = put(&h, "assistant", "e", from(&s2)).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(r.json()["build"].as_i64() > first["build"].as_i64());
    assert_eq!(r.json()["made_from"], s2.as_str());
    assert_eq!(h.reqs_to("DELETE", &format!("/v1/vms/{vm1}")).len(), 1);
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm1), "the old disk is deleted");
    assert!(owed(&h).is_empty());
    let r = create_from(&h, "assistant", "e", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(last_disk(&h), json!({"copy_of": h.vm_id(&s2)}));
    assert_eq!(names(&h, "assistant").await, ["e"]);
}

/// R-51: a `DELETE` waits for a create in flight; after it the next read is `broker_not_found`.
#[tokio::test]
async fn delete_waits_then_not_found() {
    let h = Arc::new(start_with(envs(2)).await);
    let s = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s)).await;
    let vm = h.vm_id(&s);
    let gate = Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    let c = tokio::spawn({
        let h = h.clone();
        async move { create_from(&h, "assistant", "e", json!({})).await }
    });
    h.until("the create at the runner", |h| h.fake.lock().unwrap().creates_held == 1).await;
    let d = tokio::spawn({
        let h = h.clone();
        async move { h.call("assistant", "DELETE", &ep("e"), None).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(not_done(&d));
    assert!(h.reqs_to("DELETE", &format!("/v1/vms/{vm}")).is_empty(), "no delete asked yet");
    h.fake.lock().unwrap().hold_create = None;
    gate.notify_waiters();
    assert_eq!(c.await.unwrap().status, 201);
    let r = d.await.unwrap();
    assert_eq!(r.status, 204, "{}", text(&r));
    assert!(r.body.is_empty());
    assert_eq!(rc(&get(&h, "assistant", "e").await), (404, "broker_not_found".into()));
    assert_eq!(rc(&h.call("assistant", "DELETE", &ep("e"), None).await), (404, "broker_not_found".into()));
    assert_eq!(rc(&create_from(&h, "assistant", "e", json!({})).await), (404, "broker_not_found".into()));
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm));
    assert!(owed(&h).is_empty());
}

/// R-51: the runner's delete of a replaced disk fails after the commit: the environment is made,
/// the disk owed; with the sweep off the client's next `PUT`, of any name, deletes it first,
/// and is `broker_upstream` while it cannot.
#[tokio::test]
async fn owed_disk_deleted_by_the_next_put() {
    let h = start_with(envs(3)).await;
    let s1 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s1)).await;
    let vm1 = h.vm_id(&s1);
    let s2 = kept(&h, "assistant", json!({})).await;
    let fail = |h: &H| {
        h.fake.lock().unwrap().fail_on =
            Some((format!("DELETE /v1/vms/{vm1}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    };
    fail(&h);
    let r = put(&h, "assistant", "e", from(&s2)).await;
    assert_eq!(r.status, 200, "the answer does not change: {}", text(&r));
    assert_eq!(owed(&h), std::slice::from_ref(&vm1));
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm1));
    // The next PUT, of another name, cannot delete it: 502, nothing of its own done.
    let s3 = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s3);
    fail(&h);
    let r = put(&h, "assistant", "f", from(&s3)).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert_eq!((r.json()["error"]["upstream_status"].clone(), r.json()["error"]["upstream_code"].clone()), (json!(500), json!("internal")));
    assert_eq!(row(&h, &s3), before);
    assert!(!sealed(&h, &s3));
    assert!(h.reqs_to("POST", &format!("/v1/vms/{}/seal", h.vm_id(&s3))).is_empty(), "no seal asked");
    assert_eq!(owed(&h), std::slice::from_ref(&vm1));
    // Then it can: the owed disk goes first, then the PUT is made.
    let r = put(&h, "assistant", "f", from(&s3)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(owed(&h).is_empty());
    assert!(!h.fake.lock().unwrap().vms.contains_key(&vm1));
    let deletes = h.reqs_to("DELETE", &format!("/v1/vms/{vm1}"));
    let seal = h.reqs().iter().rposition(|q| q.method == "POST" && q.path.ends_with("/seal")).unwrap();
    let del = h.reqs().iter().rposition(|q| q.method == "DELETE" && q.path.ends_with(&vm1)).unwrap();
    assert!(del < seal, "the owed disk deleted before the seal");
    assert_eq!(deletes.len(), 3);
}

/// R-51: a `PUT` whose answer was lost: sent again it is `broker_not_owner`, and the
/// environment's `made_from` names its sandbox. The client hangs up while the seal's answer is
/// held (B111): the `PUT` goes on to its commit all the same.
#[tokio::test]
async fn put_sent_again_after_a_lost_answer() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let held = Hold::new(format!("POST /v1/vms/{}/seal", h.vm_id(&s)));
    h.fake.lock().unwrap().holds.push(held.clone());
    h.hang_up("assistant", "PUT", &ep("e"), Some(from(&s)), |h| !h.reqs_to("POST", "/seal").is_empty()).await;
    // Time for the broker to see the client gone, before the seal is answered.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(env_count(&h), 0, "the client gone before the commit");
    held.open.notify_one();
    h.until("the PUT's commit", |h| env_count(h) == 1).await;
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_not_owner".into()), "{}", text(&r));
    let r = get(&h, "assistant", "e").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["made_from"], s.as_str());
    assert_eq!(h.status_of(&s), "deleted");
}

/// R-51: another client's environment answers `broker_not_found` on every call, a create's
/// `source.environment` included, and a `PUT` to a name only another client holds makes the
/// caller's own.
#[tokio::test]
async fn environments_are_their_clients_own() {
    let h = start_with(envs(2)).await;
    let a = kept(&h, "chatbot-a", json!({})).await;
    let mine = made(&h, "chatbot-a", "e", from(&a)).await;
    assert_eq!(rc(&get(&h, "chatbot-b", "e").await), (404, "broker_not_found".into()));
    assert_eq!(rc(&h.call("chatbot-b", "DELETE", &ep("e"), None).await), (404, "broker_not_found".into()));
    assert_eq!(rc(&create_from(&h, "chatbot-b", "e", json!({})).await), (404, "broker_not_found".into()));
    assert!(names(&h, "chatbot-b").await.is_empty());
    let b = kept(&h, "chatbot-b", json!({})).await;
    let r = put(&h, "chatbot-b", "e", from(&b)).await;
    assert_eq!(r.status, 201, "its own, new: {}", text(&r));
    assert_eq!(r.json()["made_from"], b.as_str());
    let still = get(&h, "chatbot-a", "e").await.json();
    assert_eq!((still["build"].clone(), still["made_from"].clone()), (mine["build"].clone(), json!(a)));
    assert_eq!(env_count(&h), 2);
}

/// R-51: past `environments_max` is `broker_quota` (`environments`), nothing taken from the
/// sandbox, which is not sealed and still resumes.
#[tokio::test]
async fn put_past_the_cap() {
    let h = start_with(envs(1)).await;
    let s1 = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "one", from(&s1)).await;
    let s2 = kept(&h, "chatbot-a", json!({})).await;
    let before = row(&h, &s2);
    let r = put(&h, "chatbot-a", "two", from(&s2)).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    let e = &r.json()["error"];
    assert_eq!((e["cap"].clone(), e["scope"].clone()), (json!("environments"), json!("client")));
    assert_eq!(row(&h, &s2), before);
    assert!(!sealed(&h, &s2));
    assert_eq!(resume(&h, "chatbot-a", &s2).await.status, 200);
    h.stop("chatbot-a", &s2).await;
    // A replacement is never refused by the cap.
    assert_eq!(put(&h, "chatbot-a", "one", from(&s2)).await.status, 200);
}

/// R-51: with the cap lowered below what the client holds, each still serves creates, a new name
/// is `broker_quota`, and a replacement is made.
#[tokio::test]
async fn a_lowered_cap_frees_nothing() {
    let h = start_with(envs(2)).await;
    for e in ["one", "two"] {
        let s = kept(&h, "chatbot-a", json!({})).await;
        made(&h, "chatbot-a", e, from(&s)).await;
    }
    let s3 = kept(&h, "chatbot-a", json!({})).await;
    let _again = restart(&h, |t| t.replace("environments_max = 2", "environments_max = 1")).await;
    assert_eq!(names(&h, "chatbot-a").await, ["one", "two"]);
    for e in ["one", "two"] {
        let r = create_from(&h, "chatbot-a", e, json!({})).await;
        assert_eq!(r.status, 201, "{e}: {}", text(&r));
        h.stop("chatbot-a", r.json()["name"].as_str().unwrap()).await;
    }
    let r = put(&h, "chatbot-a", "three", from(&s3)).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(put(&h, "chatbot-a", "one", from(&s3)).await.status, 200);
    assert_eq!(names(&h, "chatbot-a").await, ["one", "two"]);
}

/// R-51: `/v1/status` counts an environment in `usage.environments`, `usage.workspaces` and
/// `usage.disk_bytes`; `caps.environments_max` is the configured value, `null` for a client
/// without persistence.
#[tokio::test]
async fn status_counts_environments() {
    let h = start_with(|s| {
        let s = envs(2)(s);
        // chatbot-b keeps nothing.
        let at = s.find("[clients.chatbot-b]").unwrap();
        let (head, tail) = s.split_at(at);
        format!(
            "{head}{}",
            tail.replacen("persistent_allowed = true\nenvironments_max = 2\nmax_persistent = 3\n", "max_persistent = 0\n", 1)
        )
    })
    .await;
    let status = |client: &'static str| {
        let h = &h;
        async move { h.call(client, "GET", "/v1/status", None).await.json() }
    };
    let st = status("chatbot-b").await;
    assert_eq!(st["caps"]["environments_max"], Value::Null, "{st}");
    let st = status("chatbot-a").await;
    assert_eq!((st["usage"]["environments"].clone(), st["caps"]["environments_max"].clone()), (json!(0), json!(2)));
    let s = kept(&h, "chatbot-a", json!({})).await;
    let env = made(&h, "chatbot-a", "e", from(&s)).await;
    let st = status("chatbot-a").await;
    assert_eq!(st["usage"]["environments"], 1, "{st}");
    assert_eq!(st["usage"]["workspaces"], 1, "no sandbox holds a disk; the environment does");
    assert_eq!(st["usage"]["disk_bytes"], env["disk_mib"].as_i64().unwrap() << 20);
    let live = h.create("chatbot-a", json!({"profile": "github"})).await;
    let st = status("chatbot-a").await;
    let live_mb = h.sql::<i64>(&format!("SELECT disk_mb FROM sandboxes WHERE name = '{live}'"));
    assert_eq!(st["usage"]["workspaces"], 2);
    assert_eq!(st["usage"]["disk_bytes"], (env["disk_mib"].as_i64().unwrap() + live_mb) << 20);
    // The workspaces_max derived adds environments_max (max_persistent 3, protected_max,
    // environments_max 2, the budget's 2 running).
    let protected_max = h.app.cfg().clients["chatbot-a"].protected_max;
    assert_eq!(st["caps"]["workspaces_max"], 3 + protected_max + 2 + 2, "{st}");
}

// -------------------------------------------------------------- the record

/// R-53: an environment saved from a sandbox made from another has a `from` naming that one and
/// its build; one with none has no `from`.
#[tokio::test]
async fn from_records_the_environment_beneath() {
    let h = start_with(envs(3)).await;
    let s = kept(&h, "chatbot-a", json!({})).await;
    let base = made(&h, "chatbot-a", "base", from(&s)).await;
    assert!(base.get("from").is_none(), "{base}");
    let r = create_from(&h, "chatbot-a", "base", json!({"persistent": true, "profile": "github"})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let child = r.json()["name"].as_str().unwrap().to_string();
    h.stop("chatbot-a", &child).await;
    let top = made(&h, "chatbot-a", "top", from(&child)).await;
    assert_eq!(top["from"], json!({"name": "base", "build": base["build"]}));
    assert_eq!(top["made_from"], child.as_str());
    // The audit row says it too.
    let d: String = h.sql("SELECT details FROM audit WHERE kind = 'environment_put' ORDER BY id DESC LIMIT 1");
    let d: Value = serde_json::from_str(&d).unwrap();
    assert_eq!(d, json!({"environment": "top", "build": top["build"], "from": {"name": "base", "build": base["build"]}}));
}

/// The environment object: every key, `sandbox` `{}` with no defaults, the recipe kept, `base`
/// and size from the seal.
#[tokio::test]
async fn the_environment_object() {
    let h = start_with(envs(2)).await;
    set_image(&h, Some(IMG_A));
    let s = kept(&h, "assistant", json!({})).await;
    let r = put(&h, "assistant", "e", json!({"source": {"sandbox": s}, "recipe": RECIPE})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    let mut keys: Vec<&str> = o.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["arch", "base", "build", "built_ms", "disk_mib", "disk_used_bytes", "made_from", "name", "recipe", "sandbox", "stale"]);
    assert_eq!(o["sandbox"], json!({}));
    assert_eq!((o["recipe"].as_str(), o["base"].as_str(), o["name"].as_str()), (Some(RECIPE), Some(IMG_A), Some("e")));
    assert!(o["built_ms"].as_i64().unwrap() > 1_700_000_000_000);
    assert_eq!(get(&h, "assistant", "e").await.json(), o);
    let list = h.call("assistant", "GET", "/v1/environments", None).await.json();
    assert_eq!(list, json!({"environments": [o]}));
    assert_eq!(rc(&get(&h, "assistant", "Nope").await), (400, "broker_bad_request".into()));
    assert_eq!(rc(&get(&h, "assistant", "nope").await), (404, "broker_not_found".into()));
    // Defaults stored clamped.
    let s2 = kept(&h, "assistant", json!({})).await;
    let mut b = from(&s2);
    b["sandbox"] = json!({"vcpus": 99, "timeout_ms": 999_999_999, "persistent": true, "snapshot_expiry_ms": 999_999_999_999u64});
    let o = made(&h, "assistant", "f", b).await;
    assert_eq!(o["sandbox"], json!({"vcpus": 2, "timeout_ms": 2_700_000, "persistent": true, "snapshot_expiry_ms": 604_800_000}));
}

// ------------------------------------------------------------------ stale

/// R-54: the `PUT`'s `base` is the seal answer's `image`, the sandbox's last boot's, not the
/// runner's health.
#[tokio::test]
async fn base_is_the_seals_image() {
    let h = start_with(envs(2)).await;
    set_image(&h, Some(IMG_A));
    let s = kept(&h, "assistant", json!({})).await;
    set_image(&h, Some(IMG_B));
    assert_eq!(resume(&h, "assistant", &s).await.status, 200);
    h.stop("assistant", &s).await;
    set_image(&h, Some("c".repeat(64).as_str()));
    h.sweep(0).await;
    let o = made(&h, "assistant", "e", from(&s)).await;
    assert_eq!(o["base"], IMG_B);
    assert_eq!(o["stale"], true, "the health now says another image");
}

/// R-54: once the sweep has read the runner's health again, with no boot between, one built
/// before shows `stale: true`, one built after `stale: false`.
#[tokio::test]
async fn stale_follows_the_healths_image() {
    let h = start_with(envs(2)).await;
    set_image(&h, Some(IMG_A));
    let s1 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "before", from(&s1)).await;
    h.sweep(0).await;
    assert_eq!(get(&h, "assistant", "before").await.json()["stale"], false);
    set_image(&h, Some(IMG_B));
    assert_eq!(get(&h, "assistant", "before").await.json()["stale"], false, "not until the sweep reads it");
    h.sweep(0).await;
    assert_eq!(get(&h, "assistant", "before").await.json()["stale"], true);
    let s2 = kept(&h, "assistant", json!({})).await;
    let after = made(&h, "assistant", "after", from(&s2)).await;
    assert_eq!((after["base"].as_str(), after["stale"].clone()), (Some(IMG_B), json!(false)));
    assert_eq!(get(&h, "assistant", "before").await.json()["stale"], true);
    // R7: a runner older than images, whose health has no `image` key at all: no reading, so
    // `null` for both.
    set_image(&h, None);
    let io = tokio::net::UnixStream::connect(&h.socket).await.unwrap();
    let health = send(io, &Req::new("GET", "/v1/health")).await.unwrap().json();
    assert!(health.get("image").is_none(), "{health}");
    h.sweep(0).await;
    for e in ["before", "after"] {
        assert_eq!(get(&h, "assistant", e).await.json()["stale"], Value::Null, "{e}");
    }
}

/// R-54: with the sweep off (no reading of the runner's image), `stale` is `null`.
#[tokio::test]
async fn stale_is_null_without_a_reading() {
    let h = start_with(envs(2)).await;
    set_image(&h, Some(IMG_A));
    let s = kept(&h, "assistant", json!({})).await;
    let o = made(&h, "assistant", "e", from(&s)).await;
    assert_eq!((o["base"].as_str(), o["stale"].clone()), (Some(IMG_A), Value::Null));
    assert_eq!(get(&h, "assistant", "e").await.json()["stale"], Value::Null);
    let list = h.call("assistant", "GET", "/v1/environments", None).await.json();
    assert_eq!(list["environments"][0]["stale"], Value::Null);
}

/// R-54: building the one underneath again makes the ones on top stale, and so does deleting it,
/// with the sweep on or off; down a chain of three.
#[tokio::test]
async fn stale_down_a_chain() {
    for sweep_on in [false, true] {
        let h = start_with(envs(6)).await;
        set_image(&h, Some(IMG_A));
        // bottom <- mid <- top, each from a sandbox made from the one beneath.
        let s = kept(&h, "chatbot-a", json!({})).await;
        made(&h, "chatbot-a", "bottom", from(&s)).await;
        for (beneath, env) in [("bottom", "mid"), ("mid", "top")] {
            let r = create_from(&h, "chatbot-a", beneath, json!({"persistent": true, "profile": "github"})).await;
            assert_eq!(r.status, 201, "{}", text(&r));
            let n = r.json()["name"].as_str().unwrap().to_string();
            h.stop("chatbot-a", &n).await;
            made(&h, "chatbot-a", env, from(&n)).await;
        }
        // A second chain, for the delete: lone <- above.
        let s = kept(&h, "chatbot-a", json!({})).await;
        made(&h, "chatbot-a", "lone", from(&s)).await;
        let r = create_from(&h, "chatbot-a", "lone", json!({"persistent": true, "profile": "github"})).await;
        let n = r.json()["name"].as_str().unwrap().to_string();
        h.stop("chatbot-a", &n).await;
        made(&h, "chatbot-a", "above", from(&n)).await;
        if sweep_on {
            h.sweep(0).await;
        }
        let stale = |e: &'static str| {
            let h = &h;
            async move { get(h, "chatbot-a", e).await.json()["stale"].clone() }
        };
        let fresh = if sweep_on { json!(false) } else { Value::Null };
        for e in ["bottom", "mid", "top", "lone", "above"] {
            assert_eq!(stale(e).await, fresh, "{e}, sweep {sweep_on}");
        }
        // The bottom built again.
        let s = kept(&h, "chatbot-a", json!({})).await;
        assert_eq!(put(&h, "chatbot-a", "bottom", from(&s)).await.status, 200);
        assert_eq!(stale("bottom").await, fresh, "sweep {sweep_on}");
        assert_eq!(stale("mid").await, true, "sweep {sweep_on}");
        assert_eq!(stale("top").await, true, "three down, sweep {sweep_on}");
        // The one beneath deleted.
        assert_eq!(h.call("chatbot-a", "DELETE", &ep("lone"), None).await.status, 204);
        assert_eq!(stale("above").await, true, "sweep {sweep_on}");
    }
}

/// R-54: an environment saved from a sandbox last booted before the runner recorded images has
/// `base: null` and `stale: null`, whatever the health now says.
#[tokio::test]
async fn base_null_from_an_image_less_boot() {
    let h = start_with(envs(2)).await;
    set_image(&h, None);
    let s = kept(&h, "assistant", json!({})).await;
    set_image(&h, Some(IMG_A));
    h.sweep(0).await;
    let o = made(&h, "assistant", "e", from(&s)).await;
    assert_eq!((o["base"].clone(), o["stale"].clone()), (Value::Null, Value::Null));
}

// ------------------------------------------------------- a create from one

/// chatbot-a's environment `e` with every default, from a sandbox of 2048 MiB.
async fn with_defaults(h: &H) -> (Value, String) {
    let s = kept(h, "chatbot-a", json!({"disk_mib": 2048})).await;
    let vm = h.vm_id(&s);
    let mut b = from(&s);
    b["sandbox"] = json!({"profile": "github", "grants": [], "vcpus": 2, "mem_mib": 1536, "persistent": true,
                          "snapshot_expiry_ms": 86_400_000, "timeout_ms": 300_000});
    (made(h, "chatbot-a", "e", b).await, vm)
}

fn col<T: rusqlite::types::FromSql>(h: &H, name: &str, c: &str) -> T {
    h.db().query_row(&format!("SELECT {c} FROM sandboxes WHERE name = ?1"), [name], |r| r.get(0)).unwrap()
}

/// R-55: a create naming only the environment gets every default and the environment's disk.
#[tokio::test]
async fn create_takes_every_default() {
    let h = start_with(envs(2)).await;
    let (env, vm) = with_defaults(&h).await;
    assert_eq!(env["disk_mib"], 2048);
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    assert_eq!(
        (o["profile"].as_str(), o["vcpus"].as_i64(), o["mem_mib"].as_i64(), o["persistent"].as_bool(), o["disk_mib"].as_i64()),
        (Some("github"), Some(2), Some(1536), Some(true), Some(2048))
    );
    let n = o["name"].as_str().unwrap();
    assert_eq!(col::<i64>(&h, n, "timeout_ms"), 300_000);
    assert_eq!(col::<i64>(&h, n, "snapshot_expiry_ms"), 86_400_000);
    let body = h.reqs_to("POST", "/v1/vms").last().unwrap().json();
    assert_eq!((body["disk"].clone(), body["vcpus"].clone(), body["mem_mib"].clone()), (json!({"copy_of": vm}), json!(2), json!(1536)));
}

/// R-55: a create stating a field gets that field and the other defaults.
#[tokio::test]
async fn create_field_overrides_its_default() {
    let h = start_with(envs(2)).await;
    with_defaults(&h).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"vcpus": 1, "profile": "deps-npm", "timeout_ms": 60_000})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let o = r.json();
    assert_eq!(
        (o["profile"].as_str(), o["vcpus"].as_i64(), o["mem_mib"].as_i64(), o["persistent"].as_bool()),
        (Some("deps-npm"), Some(1), Some(1536), Some(true))
    );
    assert_eq!(col::<i64>(&h, o["name"].as_str().unwrap(), "timeout_ms"), 60_000);
    // `mem_mb` states the memory as well as `mem_mib` does.
    h.stop("chatbot-a", o["name"].as_str().unwrap()).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"mem_mb": 512})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["mem_mib"], 512);
}

/// R-55, R-56: one stating `"persistent": false` takes neither `persistent` nor
/// `snapshot_expiry_ms`, and is not kept.
#[tokio::test]
async fn create_persistent_false_takes_no_keeping() {
    let h = start_with(envs(2)).await;
    with_defaults(&h).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"persistent": false})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let n = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(r.json()["persistent"], false);
    assert_eq!(col::<Option<i64>>(&h, &n, "snapshot_expiry_ms").unwrap_or(0), 0);
    h.stop("chatbot-a", &n).await;
    h.until("its delete", |h| h.status_of(&n) == "deleted").await;
}

/// R-55: one stating `"grants": []` has no grant over a default `grant_set`.
#[tokio::test]
async fn create_grants_empty_over_a_default_set() {
    let h = start_with(|s| format!("{}{}", envs(2)(s), grants("chatbot-a"))).await;
    let s = kept(&h, "chatbot-a", json!({})).await;
    let mut b = from(&s);
    b["sandbox"] = json!({"grant_set": "fetch"});
    made(&h, "chatbot-a", "e", b).await;
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["grants"], json!(["git.fetch"]));
    h.stop("chatbot-a", r.json()["name"].as_str().unwrap()).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"grants": []})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["grants"], json!([]));
}

/// R-55: a create from an environment is judged against its record, as a `source.from` copy
/// against its source: under `tighten-only` a wider profile, a grant not held, or a scope past
/// the narrowed one is `broker_widen`; under `own-profiles` a configured set it did not hold is
/// made.
#[tokio::test]
async fn create_from_environment_judged_as_source_from() {
    let h = start_with(|s| format!("{}{}{}", envs(2)(s), grants("assistant"), grants("chatbot-a"))).await;
    let s = kept(
        &h,
        "assistant",
        json!({"profile": "docs", "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/one"]}}}),
    )
    .await;
    let mut b = from(&s);
    b["sandbox"] = json!({"grants": ["git.push"]});
    let r = put(&h, "assistant", "e", b).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "a default's configured scope is wider: {}", text(&r));
    made(&h, "assistant", "e", from(&s)).await;
    for (what, body) in [
        ("a wider profile", json!({"profile": "open"})),
        ("a grant not held", json!({"grants": ["git.fetch"]})),
        ("a scope past the narrowed one", json!({"grants": ["git.push"]})),
    ] {
        let r = create_from(&h, "assistant", "e", body).await;
        assert_eq!(rc(&r), (403, "broker_widen".into()), "{what}: {}", text(&r));
    }
    let r = create_from(
        &h,
        "assistant",
        "e",
        json!({"profile": "deps-npm", "grants": ["git.push"], "narrow": {"git.push": {"repos": ["org/one"]}}}),
    )
    .await;
    assert_eq!(r.status, 201, "within the record: {}", text(&r));
    // own-profiles: a configured set the sandbox did not hold.
    let a = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "e", from(&a)).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"grant_set": "push"})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["grants"], json!(["git.push"]));
}

/// R-55: a profile widened in the config after the `PUT` is judged as it now is; one removed is
/// judged as `deny-all`.
#[tokio::test]
async fn create_judged_by_the_config_at_the_create() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({"profile": "docs"})).await;
    made(&h, "assistant", "e", from(&s)).await;
    let r = create_from(&h, "assistant", "e", json!({"profile": "deps-npm"})).await;
    assert_eq!(r.status, 201, "deps-npm is within docs: {}", text(&r));
    h.stop("assistant", r.json()["name"].as_str().unwrap()).await;
    let npm = "[profiles.deps-npm]\nallow = [\"registry.npmjs.org\"]";
    let _wider = restart(&h, |t| {
        assert!(t.contains(npm));
        t.replacen(npm, "[profiles.deps-npm]\nallow = [\"registry.npmjs.org\", \"elsewhere.example\"]", 1)
    })
    .await;
    let r = create_from(&h, "assistant", "e", json!({"profile": "deps-npm"})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "widened since: {}", text(&r));
    let docs = "[profiles.docs]\nallow = [\"registry.npmjs.org\", \"docs.rs\"]";
    let _removed = restart(&h, |t| {
        assert!(t.contains(docs));
        t.replacen(docs, "", 1).replace(", \"docs\"", "")
    })
    .await;
    let r = create_from(&h, "assistant", "e", json!({"profile": "deps-npm"})).await;
    assert_eq!(rc(&r), (403, "broker_widen".into()), "the record's profile removed: deny-all: {}", text(&r));
    let r = create_from(&h, "assistant", "e", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
}

/// R-55 (Stage 1's part): a create with a larger `disk_mib` asks the runner for a grown copy
/// and records that size; one at the environment's size asks for a plain copy.
#[tokio::test]
async fn grown_copy_sends_new_mib() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({"disk_mib": 2048})).await;
    let vm = h.vm_id(&s);
    made(&h, "chatbot-a", "e", from(&s)).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"disk_mib": 4096})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(last_disk(&h), json!({"copy_of": vm, "new_mib": 4096}));
    let n = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!((r.json()["disk_mib"].as_i64(), col::<i64>(&h, &n, "disk_mb")), (Some(4096), 4096));
    h.stop("chatbot-a", &n).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"disk_mib": 2048})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(last_disk(&h), json!({"copy_of": vm}));
    assert_eq!(r.json()["disk_mib"], 2048);
}

/// R-55: a stated disk below the environment's is `broker_bad_request`, and nothing is asked of
/// the runner.
#[tokio::test]
async fn create_disk_below_its_environment() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({"disk_mib": 2048})).await;
    made(&h, "chatbot-a", "e", from(&s)).await;
    let creates = h.reqs_to("POST", "/v1/vms").len();
    for body in [json!({"disk_mib": 1024}), json!({"disk_mb": 2047})] {
        let r = create_from(&h, "chatbot-a", "e", body).await;
        assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{}", text(&r));
    }
    assert_eq!(h.reqs_to("POST", "/v1/vms").len(), creates);
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM sandboxes WHERE status IN ('starting', 'running')"), 0);
}

/// R-55: the origin is in the sandbox object, the list and `/v1/status`; a plain create has none.
#[tokio::test]
async fn origin_in_object_list_and_status() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({})).await;
    let env = made(&h, "chatbot-a", "e", from(&s)).await;
    let origin = json!({"name": "e", "build": env["build"]});
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    let n = r.json()["name"].as_str().unwrap().to_string();
    assert_eq!(r.json()["environment"], origin);
    let plain = h.create("chatbot-a", json!({"profile": "github"})).await;
    assert_eq!(h.call("chatbot-a", "GET", &sb(&n, ""), None).await.json()["environment"], origin);
    let list = h.call("chatbot-a", "GET", "/v1/sandboxes", None).await.json();
    let find = |v: &Value, name: &str| v.as_array().unwrap().iter().find(|o| o["name"] == name).cloned().unwrap();
    assert_eq!(find(&list["sandboxes"], &n)["environment"], origin);
    assert!(find(&list["sandboxes"], &plain).get("environment").is_none());
    let st = h.call("chatbot-a", "GET", "/v1/status", None).await.json();
    assert_eq!(find(&st["sandboxes"], &n)["environment"], origin);
    assert!(find(&st["sandboxes"], &plain).get("environment").is_none());
    // And the create's audit row.
    let d: String = h.sql(&format!("SELECT details FROM audit WHERE kind = 'create' AND sandbox = '{n}'"));
    let d: Value = serde_json::from_str(&d).unwrap();
    assert_eq!(d["environment"], origin, "{d}");
}

/// R-56: a create from an environment whose defaults keep its sandboxes for seven days is
/// persistent, and after its stop its snapshot expires seven days after the stop.
#[tokio::test]
async fn keeping_default_sets_the_expiry() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({})).await;
    let mut b = from(&s);
    b["sandbox"] = json!({"persistent": true, "snapshot_expiry_ms": 604_800_000});
    made(&h, "chatbot-a", "e", b).await;
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(r.json()["persistent"], true);
    let n = r.json()["name"].as_str().unwrap().to_string();
    let t = hostsided::now_ms();
    let o = h.stop("chatbot-a", &n).await.json();
    assert!(o["snapshot"]["expires_at"].is_string(), "{o}");
    let expires: i64 = col(&h, &n, "snapshot_expires");
    assert!((expires - t - 604_800_000).abs() < 5_000, "seven days after the stop: {}", expires - t);
}

/// R-56: at `max_persistent`, a create that takes a keeping default is `broker_quota`
/// (`persistent`); one that states `"persistent": false` is made.
#[tokio::test]
async fn keeping_default_at_max_persistent() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let mut b = from(&s);
    b["sandbox"] = json!({"persistent": true});
    made(&h, "assistant", "e", b).await;
    kept(&h, "assistant", json!({})).await;
    kept(&h, "assistant", json!({})).await;
    let r = create_from(&h, "assistant", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["cap"], "persistent");
    let r = create_from(&h, "assistant", "e", json!({"persistent": false})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
}

/// An environment counts in `workspaces_max`: a create past it is refused because of one.
#[tokio::test]
async fn workspaces_count_environments() {
    let h = start_with(|s| assistant_has(envs(2)(s), "workspaces_max = 2")).await;
    let s = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s)).await;
    kept(&h, "assistant", json!({})).await;
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["cap"], "workspaces");
    let r = create_from(&h, "assistant", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(h.call("assistant", "DELETE", &ep("e"), None).await.status, 204);
    h.create("assistant", json!({})).await;
}

// ------------------------------------------------------------ K-97 resume

/// A resume's plain `conflict` (a guest not sealed) stays `broker_internal`, as before.
#[tokio::test]
async fn resume_conflict_without_seal_is_internal() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().fail_on =
        Some((format!("POST /v1/vms/{vm}/start"), 409, json!({"error": {"code": "conflict", "message": "busy"}})));
    let r = resume(&h, "assistant", &s).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
    assert_eq!(h.reqs_to("GET", &format!("/v1/vms/{vm}")).len(), 1, "the guest asked for");
    assert_eq!(h.status_of(&s), "stopped");
    assert_eq!(resume(&h, "assistant", &s).await.status, 200);
}

/// K-97's fallbacks, at a runner from before a `conflict`'s reason (HS-272): a sealed guest whose `GET` fails or answers `not_found` leaves the
/// conflict's mapping (`broker_internal`), the row not `gone`; once the `GET` answers, the
/// resume is `broker_refused`, at a growth as at a start.
#[tokio::test]
async fn sealed_resume_fallbacks() {
    let h = start_with(envs(2)).await;
    h.fake.lock().unwrap().conflict_reason = Some(Value::Null);
    let s = kept(&h, "chatbot-a", json!({"disk_mib": 2048})).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().sealed = true;
    for fail in [(500, "internal"), (404, "not_found")] {
        h.fake.lock().unwrap().get_fails.insert(vm.clone(), fail);
        let r = resume(&h, "chatbot-a", &s).await;
        assert_eq!(rc(&r), (500, "broker_internal".into()), "{fail:?}: {}", text(&r));
        assert_eq!(h.status_of(&s), "stopped", "{fail:?}: not gone");
        // A `conflict` whose guest could not be read keeps the boot's mark (HS-251); taken back,
        // so that the next resume comes to its own start.
        h.sql_exec("UPDATE sandboxes SET boot_asked_ms = NULL WHERE name = ?1", [&s]);
    }
    h.fake.lock().unwrap().get_fails.clear();
    h.fake.lock().unwrap().fail_on = Some((format!("GET /v1/vms/{vm}"), 200, json!("not a guest")));
    assert_eq!(rc(&resume(&h, "chatbot-a", &s).await), (500, "broker_internal".into()));
    h.sql_exec("UPDATE sandboxes SET boot_asked_ms = NULL WHERE name = ?1", [&s]);
    assert_eq!(rc(&resume(&h, "chatbot-a", &s).await), (403, "broker_refused".into()));
    let r = h.call("chatbot-a", "POST", &sb(&s, "/resume"), Some(json!({"disk_mib": 4096}))).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "at the growth: {}", text(&r));
    assert_eq!(col::<i64>(&h, &s, "disk_mb"), 2048, "nothing grown");
    assert_eq!(h.status_of(&s), "stopped");
}

/// The sessions whose ends the audit holds, under this sandbox, oldest first.
fn session_rows(h: &H, name: &str) -> Vec<String> {
    let db = h.db();
    let mut st = db
        .prepare(&format!(
            "SELECT details FROM audit WHERE kind = 'session' AND sandbox = '{name}' ORDER BY id"
        ))
        .unwrap();
    st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect()
}

/// HS-251: a `PUT` of an environment whose source holds a boot the broker asked for and never
/// heard back about settles it first, with the row's lock held: the seal and the commit would
/// take this stopped sandbox out of the sweep's reach for ever (no live row, the disk the
/// environment's), its session unrecorded with it. Not settled, nothing is committed, and the
/// refusal is the seal's own conflict.
#[tokio::test]
async fn an_environment_put_settles_a_lost_boot_first() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    // The resume's start boots the guest and its answer is lost: the row keeps the pending
    // session id and the mark, and the guest runs on the runner.
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(resume(&h, "assistant", &s).await.status, 502);
    let lost = h.sid(&s);
    assert_eq!(h.on_runner(&s).0, "running");
    // Before, the put came to the seal and was refused with the guest running; ended, the
    // seal would succeed and the session would be lost with the row. The settle comes first:
    // the guest is stopped and its session recorded, and the put goes on as today.
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert!(r.status == 201 || r.status == 200, "{}", text(&r));
    assert_eq!(h.status_of(&s), "deleted", "the row went to the environment");
    assert!(sealed(&h, &s), "the guest was sealed");
    let sessions = session_rows(&h, &s);
    assert_eq!(sessions.len(), 2, "the first stop's row and the lost boot's: {sessions:?}");
    assert!(sessions[1].contains(&format!("\"session\":\"{lost}\"")), "{sessions:?}");
    assert_eq!(h.sql::<i64>("SELECT SUM(cpu_ms) FROM usage"), 2 * 1433, "the lost session's CPU ledgered");

    // Not settled, nothing is committed: a guest the runner is still starting never settles
    // (its stop is refused `conflict`), and the put is refused as the seal's conflict.
    let s2 = kept(&h, "assistant", json!({})).await;
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(resume(&h, "assistant", &s2).await.status, 502);
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&s2)).unwrap().state = "starting".into();
    let r = put(&h, "assistant", "e2", from(&s2)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(
        r.json()["error"]["message"],
        format!("the runner has {s2}'s guest running or about to run; stop it and send the PUT again"),
        "{}",
        text(&r)
    );
    assert_eq!(h.status_of(&s2), "stopped", "nothing was committed");
    assert_eq!(get(&h, "assistant", "e2").await.status, 404, "no environment was made");

    // The broker's own write failing is its own error, not a word about the guest.
    h.fake.lock().unwrap().vms.get_mut(&h.vm_id(&s2)).unwrap().state = "running".into();
    h.sql_exec("CREATE TRIGGER fail_end BEFORE INSERT ON audit WHEN NEW.kind = 'session' BEGIN SELECT RAISE(FAIL, 'injected'); END", []);
    let r = put(&h, "assistant", "e2", from(&s2)).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
    assert!(!sealed(&h, &s2), "nothing sealed");
    h.sql_exec("DROP TRIGGER fail_end", []);
    let r = put(&h, "assistant", "e2", from(&s2)).await;
    assert!(r.status == 201 || r.status == 200, "{}", text(&r));
    assert_eq!(session_rows(&h, &s2).len(), 2, "recorded once the write went through");
}

// ------------------------------------------------- a host that cannot run the sandbox

/// A disk grown past the host's limit (outside the runner, or under a higher limit before):
/// the resume is the broker's own refusal, with both numbers and the way out. A plain
/// `conflict` stays `broker_internal` (`resume_conflict_without_seal_is_internal`).
#[tokio::test]
async fn resume_of_a_disk_over_the_hosts_limit_is_refused() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/start"),
        409,
        common::fake_runner::disk_too_big(4097, 4096),
    ));
    let r = resume(&h, "assistant", &s).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert_eq!(
        r.json()["error"]["message"],
        format!("{s}'s disk is 4097 MiB, over this host's limit of 4096 MiB a disk: it cannot be started here; delete it (hostside rm {s})")
    );
    assert_eq!(h.status_of(&s), "stopped");
    // A runner that gives no numbers (one from before the fields) keeps the code's answer.
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/start"),
        409,
        json!({"error": {"code": "disk_too_big", "message": "the disk is 4097 MiB, over disk_mib_max (4096)"}}),
    ));
    let r = resume(&h, "assistant", &s).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains("is over this host's limit of a disk"), "{}", text(&r));
}

/// A slot kept for a process of the last session that survived SIGKILL: the resume is refused
/// at its growth and at its start, in the operator's terms.
#[tokio::test]
async fn resume_of_a_survivors_slot_is_refused_at_start_and_at_growth() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({"disk_mib": 2048})).await;
    let vm = h.vm_id(&s);
    let survivor = json!({"error": {"code": "slot_kept", "message": "a process of this guest's last session survived SIGKILL: its slot and jail stay until the runner restarts"}});
    h.fake.lock().unwrap().fail_on = Some((format!("POST /v1/vms/{vm}/disk"), 409, survivor.clone()));
    let r = h.call("assistant", "POST", &sb(&s, "/resume"), Some(json!({"disk_mib": 4096}))).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains(&format!("{s}'s disk cannot be grown until the host's runner restarts")), "{}", text(&r));
    assert_eq!(col::<i64>(&h, &s, "disk_mb"), 2048, "nothing grown");
    h.fake.lock().unwrap().fail_on = Some((format!("POST /v1/vms/{vm}/start"), 409, survivor));
    let r = resume(&h, "assistant", &s).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains(&format!("{s} cannot be started until the host's runner restarts")), "{}", text(&r));
    assert_eq!(h.status_of(&s), "stopped");
}

/// A copy of a source that holds a survivor's slot is refused, naming the source when the
/// client named it; so is a create of an id the host keeps, and a plain `conflict` at the
/// create stays internal.
#[tokio::test]
async fn create_of_a_survivors_slot_is_refused() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    let survivor = json!({"error": {"code": "slot_kept", "message": "a process of the source's last session survived SIGKILL: its disk is not copied until the runner restarts"}});
    // A copy that names its source (`source.from`).
    h.fake.lock().unwrap().fail_on = Some((format!(r#""copy_of":"{vm}""#), 409, survivor.clone()));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": {"from": &s}}))).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains(&format!("a process of {s}'s last session survived the kill on the host")), "{}", text(&r));
    assert!(text(&r).contains("cannot be made from it until the host's runner restarts"), "{}", text(&r));
    // A copy from an environment's disk: the source is not the client's to name.
    let src = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&src)).await;
    let env_vm = h.vm_id(&src);
    h.fake.lock().unwrap().fail_on = Some((format!(r#""copy_of":"{env_vm}""#), 409, survivor));
    let r = create_from(&h, "assistant", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains("a process of the source's last session"), "{}", text(&r));
    // A plain `conflict` at the create is still the broker's own fault.
    h.fake.lock().unwrap().fail_on = Some((r#""id":"v-"#.to_string(), 409, json!({"error": {"code": "conflict", "message": "busy"}})));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
}

/// A survivor's slot at a delete: the guest stays on the host until the operator's restart
/// lifts the hold, and the delete can be asked again after. A plain `conflict` at the delete
/// is still the broker's own fault.
#[tokio::test]
async fn delete_of_a_survivors_slot_names_the_operators_restart() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().fail_on = Some((
        format!("DELETE /v1/vms/{vm}"),
        409,
        json!({"error": {"code": "slot_kept", "message": "a process of this guest survived SIGKILL: the guest stays until it is gone"}}),
    ));
    let r = h.call("assistant", "DELETE", &sb(&s, ""), None).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains(&format!("a process of {s}'s last session survived the kill on the host")), "{}", text(&r));
    assert!(text(&r).contains(&format!("{s} cannot be deleted until the host's runner restarts, which is the operator's to do")), "{}", text(&r));
    assert!(text(&r).contains("the delete can be asked again after it"), "{}", text(&r));
    assert_eq!(h.status_of(&s), "stopped", "nothing was deleted");
    // A plain `conflict` at the delete (an unfinished start's leftover) is still internal.
    h.fake.lock().unwrap().fail_on = Some((
        format!("DELETE /v1/vms/{vm}"),
        409,
        json!({"error": {"code": "conflict", "message": "an unfinished start's leftover is still there"}}),
    ));
    let r = h.call("assistant", "DELETE", &sb(&s, ""), None).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
}

/// A survivor's slot at an environment's seal: nothing can be saved from the sandbox until the
/// host's runner restarts (the operator's to do) -- not the running-guest instruction, which a
/// stopped guest cannot follow, and no retry can clear. A plain `conflict` keeps that one.
#[tokio::test]
async fn seal_of_a_survivors_slot_names_the_operators_restart() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/seal"),
        409,
        json!({"error": {"code": "slot_kept", "message": "a process of this guest's last session survived SIGKILL: it is not sealed until the runner restarts"}}),
    ));
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains(&format!("a process of {s}'s last session survived the kill on the host")), "{}", text(&r));
    assert!(text(&r).contains(&format!("nothing can be saved from {s} until the host's runner restarts, which is the operator's to do")), "{}", text(&r));
    assert_eq!(env_count(&h), 0, "no environment was made");
    // A plain `conflict` at the seal (the guest running or about to run) keeps its instruction.
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/seal"),
        409,
        json!({"error": {"code": "conflict", "message": "the guest is running"}}),
    ));
    let r = put(&h, "assistant", "e", from(&s)).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(text(&r).contains("stop it and send the PUT again"), "{}", text(&r));
    assert_eq!(env_count(&h), 0);
}

/// A create that ran past its deadline while its disk was made: the answer a create the broker
/// gives up on already is, and what to ask for instead. Any other `bad_request` stays internal.
#[tokio::test]
async fn create_that_ran_out_its_deadline_asks_for_a_longer_timeout() {
    let h = start_with(envs(2)).await;
    h.fake.lock().unwrap().fail_on = Some((
        r#""id":"v-"#.to_string(),
        400,
        json!({"error": {"code": "deadline_passed", "message": "the deadline passed while the disk was made"}}),
    ));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert!(text(&r).contains("the host could not make the sandbox in the time given; ask a longer --timeout"), "{}", text(&r));
    h.fake.lock().unwrap().fail_on = Some((r#""id":"v-"#.to_string(), 400, json!({"error": {"code": "bad_request", "message": "odd"}})));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({}))).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
}

/// A boot whose deadline had already run out when the runner read the call — the session's own
/// time (`timeout_ms`), spent before the guest could be made, as under load (HS-248): the
/// runner refuses the well-built call `bad_request` with reason `deadline_in_the_past`, and the
/// answer is the one `deadline_passed` gets, not `broker_internal`. A resume that boots, whose
/// deadline passed in its wait, is the same call's shape.
#[tokio::test]
async fn a_boot_whose_deadline_had_run_out_asks_for_a_longer_timeout() {
    let h = start_with(envs(2)).await;
    h.fake.lock().unwrap().fail_on = Some((
        "POST /v1/vms ".to_string(),
        400,
        json!({"error": {"code": "bad_request", "message": "the deadline is in the past", "reason": "deadline_in_the_past"}}),
    ));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"timeout_ms": 1000}))).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert!(text(&r).contains("the host could not make the sandbox in the time given; ask a longer --timeout"), "{}", text(&r));
    // A resume that boots: the same answer, from the same refusal at the start.
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/start"),
        400,
        json!({"error": {"code": "bad_request", "message": "the deadline is in the past", "reason": "deadline_in_the_past"}}),
    ));
    let r = h.call("assistant", "POST", &sb(&s, "/resume"), Some(json!({}))).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert!(text(&r).contains("the host could not make the sandbox in the time given; ask a longer --timeout"), "{}", text(&r));
}

// ------------------------------------------------------------ beyond

/// F1: every delete of an environment's disk (a replacement's, the client's `DELETE`, the
/// operator's, an owed disk's retry) keeps the build sandbox's console until its `logs_until`,
/// and none once that has passed; the deleted sandbox's console reads until then.
#[tokio::test]
async fn deletes_keep_the_build_sandboxs_console() {
    let h = start_ctl_with(envs(3)).await;
    let keep = |h: &H, vm: &str| h.reqs_to("DELETE", &format!("/v1/vms/{vm}")).last().unwrap().query.clone();
    let until = |h: &H, s: &str| col::<i64>(h, s, "logs_until");
    // A replacement.
    let s1 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s1)).await;
    let l1 = until(&h, &s1);
    assert!(l1 > hostsided::now(), "set at the PUT, to come");
    assert_eq!(h.sql::<i64>("SELECT logs_until FROM environments WHERE name = 'e'"), l1);
    assert_eq!(h.call("assistant", "GET", &sb(&s1, "/console"), None).await.status, 200, "its console reads");
    let s2 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s2)).await;
    assert_eq!(keep(&h, &h.vm_id(&s1)), format!("keep_until_ms={}", l1 * 1000));
    assert_eq!(h.call("assistant", "GET", &sb(&s1, "/console"), None).await.status, 200, "kept by the runner");
    // The client's DELETE.
    let l2 = until(&h, &s2);
    assert_eq!(h.call("assistant", "DELETE", &ep("e"), None).await.status, 204);
    assert_eq!(keep(&h, &h.vm_id(&s2)), format!("keep_until_ms={}", l2 * 1000));
    // The operator's.
    let s3 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "f", from(&s3)).await;
    let r = h.ctl("DELETE", "/control/v1/environments/assistant/f", None).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(keep(&h, &h.vm_id(&s3)), format!("keep_until_ms={}", until(&h, &s3) * 1000));
    // An owed disk's retry.
    let s4 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "g", from(&s4)).await;
    let vm4 = h.vm_id(&s4);
    let s5 = kept(&h, "assistant", json!({})).await;
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm4}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    made(&h, "assistant", "g", from(&s5)).await;
    assert_eq!(owed(&h), std::slice::from_ref(&vm4));
    let s6 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "h", from(&s6)).await;
    assert_eq!(keep(&h, &vm4), format!("keep_until_ms={}", until(&h, &s4) * 1000));
    assert!(owed(&h).is_empty());
    // None once it has passed.
    h.sql_exec("UPDATE environments SET logs_until = ?1 WHERE name = 'h'", [hostsided::now() - 1]);
    assert_eq!(h.call("assistant", "DELETE", &ep("h"), None).await.status, 204);
    assert_eq!(keep(&h, &h.vm_id(&s6)), "");
}

/// F5: the size and `base` are the seal's, never the row's: a disk grown behind the row (a
/// resume the broker gave up on) is the environment's size.
#[tokio::test]
async fn put_takes_size_and_base_from_the_seal() {
    let h = start_with(envs(2)).await;
    set_image(&h, Some(IMG_A));
    let s = kept(&h, "chatbot-a", json!({"disk_mib": 2048})).await;
    let vm = h.vm_id(&s);
    // Grown, and written to, behind the row (B112: what it holds differs from the row's too).
    let used = {
        let mut f = h.fake.lock().unwrap();
        let v = f.vms.get_mut(&vm).unwrap();
        v.disk_mib = 6144;
        v.disk_used_base += 64 << 20;
        v.disk_used_bytes()
    };
    let snapshot: Option<i64> = col(&h, &s, "snapshot_size");
    assert!(snapshot.is_some_and(|n| n != used), "{snapshot:?} {used}");
    set_image(&h, Some(IMG_B));
    let o = made(&h, "chatbot-a", "e", from(&s)).await;
    assert_eq!((o["disk_mib"].as_i64(), o["disk_used_bytes"].as_i64(), o["base"].as_str()), (Some(6144), Some(used), Some(IMG_A)));
    assert_eq!(col::<i64>(&h, &s, "disk_mb"), 2048, "the row as it was");
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(r.json()["disk_mib"], 6144);
}

/// `[runners.host2]` on a second fake, with chatbot-a (and, with `both`, chatbot-b) moved to it.
fn host2(socket: &std::path::Path, both: bool) -> impl FnOnce(String) -> String + '_ {
    move |t: String| {
        let t = t.replacen("[runners.host1]", &format!("[runners.host2]\nsocket = \"{}\"\n\n[runners.host1]", socket.display()), 1);
        if both {
            return t.replace("runner = \"host1\"", "runner = \"host2\"");
        }
        // With two runners every client names its own: the assistant stays on host1.
        let t = assistant_has(t, "runner = \"host1\"");
        let at = t.find("[clients.chatbot-a]").unwrap();
        let (head, tail) = t.split_at(at);
        format!("{head}{}", tail.replacen("runner = \"host1\"", "runner = \"host2\"", 1))
    }
}

/// F2, D2: a create from an environment whose disk is on another runner than the client's now:
/// 403 `broker_refused`, naming neither runner, and nothing asked of either.
#[tokio::test]
async fn a_create_on_another_runner_is_refused() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "e", from(&s)).await;
    let (f2, sock2) = start_fake().await;
    let _moved = restart(&h, host2(&sock2, false)).await;
    let asked = h.reqs().len();
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(!m.contains("host1") && !m.contains("host2"), "{m}");
    assert!(h.reqs()[asked..].iter().all(|q| !(q.method == "POST" && q.path == "/v1/vms")), "nothing of host1");
    assert!(f2.lock().unwrap().requests.iter().all(|q| q.path != "/v1/vms"), "nothing of host2");
}

/// F3: an environment's size over a cap lowered since: a create that states none is made at the
/// environment's size; one that states it is `broker_quota` (`disk`).
#[tokio::test]
async fn an_inherited_size_over_a_lowered_cap() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({"disk_mib": 8192})).await;
    let vm = h.vm_id(&s);
    made(&h, "chatbot-a", "e", from(&s)).await;
    let _lower = restart(&h, |t| bot_a_has(t.replacen("disk_mib_max = 8192\n", "", 1), "disk_mib_max = 4096")).await;
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!((r.json()["disk_mib"].as_i64(), last_disk(&h)), (Some(8192), json!({"copy_of": vm})));
    h.stop("chatbot-a", r.json()["name"].as_str().unwrap()).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"disk_mib": 8192})).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["cap"], "disk");
}

/// F6: a create finds the environment's disk gone: `broker_not_found`, the environment removed
/// (from the list and `usage`), one `environment_deleted` (`sweep`) for two creates at once.
#[tokio::test]
async fn a_create_finds_the_disk_gone() {
    let h = Arc::new(start_with(envs(2)).await);
    let s = kept(&h, "chatbot-a", json!({})).await;
    let env = made(&h, "chatbot-a", "e", from(&s)).await;
    let vm = h.vm_id(&s);
    h.fake.lock().unwrap().vms.remove(&vm);
    let gate = Arc::new(tokio::sync::Notify::new());
    h.fake.lock().unwrap().hold_create = Some(gate.clone());
    let both: Vec<_> = (0..2)
        .map(|_| {
            let h = h.clone();
            tokio::spawn(async move { create_from(&h, "chatbot-a", "e", json!({})).await })
        })
        .collect();
    h.until("both creates at the runner", |h| h.fake.lock().unwrap().creates_held == 2).await;
    h.fake.lock().unwrap().hold_create = None;
    gate.notify_waiters();
    for t in both {
        let r = t.await.unwrap();
        assert_eq!(rc(&r), (404, "broker_not_found".into()), "{}", text(&r));
    }
    assert!(names(&h, "chatbot-a").await.is_empty());
    let st = h.call("chatbot-a", "GET", "/v1/status", None).await.json();
    assert_eq!((st["usage"]["environments"].clone(), st["usage"]["workspaces"].clone()), (json!(0), json!(0)));
    let gone: Vec<Value> = h.notices("chatbot-a").await.into_iter().filter(|n| n["type"] == "environment_deleted").collect();
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert_eq!((gone[0]["environment"].clone(), gone[0]["build"].clone(), gone[0]["reason"].clone()), (json!("e"), env["build"].clone(), json!("sweep")));
    assert!(gone[0].get("sandbox").is_none() && gone[0].get("logs_until").is_none(), "{}", gone[0]);
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM sandboxes WHERE status = 'failed'"), 2);
    assert!(owed(&h).is_empty(), "no disk to owe");
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit WHERE kind = 'environment_delete'"), 0);
}

/// F8: the lock is held whole until a `PUT`'s delete of the replaced disk is answered: a second
/// `PUT` and a `DELETE` wait for it, and while that first delete is unanswered it is the only
/// delete of the replaced disk the runner has had (B110: a `PUT` let in early would send its own,
/// the disk being owed until the first is answered).
#[tokio::test]
async fn a_put_waits_for_the_last_ones_delete() {
    let h = Arc::new(start_with(envs(3)).await);
    let s1 = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s1)).await;
    let vm1 = h.vm_id(&s1);
    let s2 = kept(&h, "assistant", json!({})).await;
    let s3 = kept(&h, "assistant", json!({})).await;
    let held = Hold::new(format!("DELETE /v1/vms/{vm1}"));
    h.fake.lock().unwrap().holds.push(held.clone());
    let first = tokio::spawn({
        let (h, s2) = (h.clone(), s2.clone());
        async move { put(&h, "assistant", "e", from(&s2)).await }
    });
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified()).await.expect("the replaced disk's delete");
    let second = tokio::spawn({
        let (h, s3) = (h.clone(), s3.clone());
        async move { put(&h, "assistant", "f", from(&s3)).await }
    });
    let del = tokio::spawn({
        let h = h.clone();
        async move { h.call("assistant", "DELETE", &ep("e"), None).await }
    });
    // Time for either to have gone on, were it let in.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(not_done(&first) && not_done(&second) && not_done(&del));
    assert_eq!(h.reqs_to("DELETE", &format!("/v1/vms/{vm1}")).len(), 1, "one delete of the replaced disk, the first's");
    assert!(h.reqs_to("POST", &format!("/v1/vms/{}/seal", h.vm_id(&s3))).is_empty());
    held.open.notify_one();
    assert_eq!(first.await.unwrap().status, 200);
    assert_eq!(second.await.unwrap().status, 201);
    assert_eq!(del.await.unwrap().status, 204);
    assert_eq!(names(&h, "assistant").await, ["f"]);
    assert_eq!(h.reqs_to("DELETE", &format!("/v1/vms/{vm1}")).len(), 1, "and no other after it");
}

/// The create's checks in order: an unknown environment beats an unknown field; a
/// `source.environment` off its shape is `broker_refused`; another runner beats the body's faults.
#[tokio::test]
async fn create_from_environment_checks_in_order() {
    let h = start_with(envs(2)).await;
    let r = create_from(&h, "chatbot-a", "nope", json!({"x": 1})).await;
    assert_eq!(rc(&r), (404, "broker_not_found".into()), "{}", text(&r));
    for source in [json!({"environment": 42}), json!({"environment": "Bad"}), json!({"environment": "e", "from": "x"})] {
        let r = h.call("chatbot-a", "POST", "/v1/sandboxes", Some(json!({"source": source, "x": 1}))).await;
        assert_eq!(rc(&r), (403, "broker_refused".into()), "{source}: {}", text(&r));
    }
    let s = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "e", from(&s)).await;
    let r = create_from(&h, "chatbot-a", "e", json!({"x": 1})).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "plan_create's unknown field: {}", text(&r));
    let r = create_from(&h, "chatbot-a", "e", json!({"profile": "nope"})).await;
    assert_eq!(rc(&r), (400, "broker_unknown_profile".into()), "{}", text(&r));
    let (_f2, sock2) = start_fake().await;
    let _moved = restart(&h, host2(&sock2, false)).await;
    for body in [json!({"profile": "nope"}), json!({"x": 1}), json!({"disk_mib": 1})] {
        let r = create_from(&h, "chatbot-a", "e", body.clone()).await;
        assert_eq!(rc(&r), (403, "broker_refused".into()), "{body}: {}", text(&r));
        assert!(r.json()["error"]["message"].as_str().unwrap().contains("another host"), "{}", text(&r));
    }
}

fn audit_rows(h: &H, kind: &str) -> Vec<(Option<String>, Value)> {
    let db = h.db();
    let mut st = db.prepare("SELECT sandbox, details FROM audit WHERE kind = ?1 ORDER BY id").unwrap();
    st.query_map([kind], |r| Ok((r.get::<_, Option<String>>(0)?, serde_json::from_str(&r.get::<_, String>(1)?).unwrap())))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// F14: the audit rows of the two kinds, made and refused: a refused `PUT` names the sandbox only
/// when it is the caller's (in any state); a refused control delete writes none; reads write none.
#[tokio::test]
async fn refused_environment_rows() {
    let h = start_ctl_with(envs(2)).await;
    let theirs = kept(&h, "chatbot-a", json!({})).await;
    let live = h.create("assistant", json!({"persistent": true})).await;
    let ended = h.create("assistant", json!({})).await;
    h.stop("assistant", &ended).await;
    assert_eq!(put(&h, "assistant", "e", from(&theirs)).await.status, 403);
    assert_eq!(put(&h, "assistant", "e", from(&live)).await.status, 403);
    assert_eq!(put(&h, "assistant", "e", from(&ended)).await.status, 403);
    assert_eq!(put(&h, "assistant", "e", json!({"source": 42})).await.status, 403);
    assert_eq!(
        audit_rows(&h, "environment_put"),
        [
            (None, json!({"refused": "broker_not_owner"})),
            (Some(live.clone()), json!({"refused": "broker_refused"})),
            (Some(ended.clone()), json!({"refused": "broker_not_owner"})),
            (None, json!({"refused": "broker_refused"})),
        ]
    );
    assert_eq!(h.call("assistant", "DELETE", &ep("nope"), None).await.status, 404);
    assert_eq!(audit_rows(&h, "environment_delete"), [(None, json!({"refused": "broker_not_found"}))]);
    let rows: i64 = h.sql("SELECT COUNT(*) FROM audit");
    assert_eq!(h.ctl("DELETE", "/control/v1/environments/assistant/nope", None).await.status, 404);
    assert_eq!(h.ctl("DELETE", "/control/v1/environments/assistant/Bad", None).await.status, 400);
    get(&h, "assistant", "nope").await;
    h.call("assistant", "GET", "/v1/environments", None).await;
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit"), rows, "no row for a refused control call or a read");
    // Made: the PUT names its sandbox; the deletes, the client's and the operator's.
    h.stop("assistant", &live).await;
    let e = made(&h, "assistant", "e", json!({"source": {"sandbox": live}, "recipe": RECIPE})).await;
    let s = kept(&h, "assistant", json!({})).await;
    let e2 = made(&h, "assistant", "e", from(&s)).await;
    assert_eq!(
        audit_rows(&h, "environment_put")[4..],
        [
            (Some(live.clone()), json!({"environment": "e", "build": e["build"], "recipe": true})),
            (Some(s.clone()), json!({"environment": "e", "build": e2["build"], "replaced": e["build"]})),
        ]
    );
    let s = kept(&h, "assistant", json!({})).await;
    let f = made(&h, "assistant", "f", from(&s)).await;
    assert_eq!(h.call("assistant", "DELETE", &ep("e"), None).await.status, 204);
    assert_eq!(h.ctl("DELETE", "/control/v1/environments/assistant/f", None).await.status, 200);
    assert_eq!(
        audit_rows(&h, "environment_delete")[1..],
        [
            (None, json!({"environment": "e", "build": e2["build"]})),
            (None, json!({"environment": "f", "build": f["build"], "by": "control"})),
        ]
    );
}

/// D3: a `DELETE` with a bad name is refused at once while a `PUT` holds the lock; a `DELETE` of
/// the name a `PUT` in flight is making waits for it, and deletes what it made.
#[tokio::test]
async fn delete_checks_its_name_then_waits() {
    let h = Arc::new(start_with(envs(2)).await);
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    let held = Hold::new(format!("POST /v1/vms/{vm}/seal"));
    h.fake.lock().unwrap().holds.push(held.clone());
    let p = tokio::spawn({
        let (h, s) = (h.clone(), s.clone());
        async move { put(&h, "assistant", "n", from(&s)).await }
    });
    tokio::time::timeout(Duration::from_secs(10), held.reached.notified()).await.expect("the seal");
    let r = h.call("assistant", "DELETE", &ep("Bad_"), None).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()));
    assert!(not_done(&p), "refused while the PUT holds the lock");
    let d = tokio::spawn({
        let h = h.clone();
        async move { h.call("assistant", "DELETE", &ep("n"), None).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(not_done(&d));
    held.open.notify_one();
    let made = p.await.unwrap();
    assert_eq!(made.status, 201);
    assert_eq!(d.await.unwrap().status, 204, "it deletes what the PUT made");
    assert_eq!(
        audit_rows(&h, "environment_delete"),
        [(None, json!({"refused": "broker_bad_request"})), (None, json!({"environment": "n", "build": made.json()["build"]}))]
    );
    assert_eq!(rc(&get(&h, "assistant", "n").await), (404, "broker_not_found".into()));
}

/// D9: the broker restarted without the environment's runner, the client moved: a create from it
/// is `broker_refused`, its `DELETE` and the operator's `broker_upstream` with it still listed, an
/// owed disk there passed over by the next `PUT`, and the sweep leaves both.
#[tokio::test]
async fn a_runner_gone_from_the_config() {
    let h = start_ctl_with(envs(3)).await;
    let s1 = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "e", from(&s1)).await;
    let s2 = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "g", from(&s2)).await;
    let vm2 = h.vm_id(&s2);
    let s3 = kept(&h, "chatbot-a", json!({})).await;
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm2}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    made(&h, "chatbot-a", "g", from(&s3)).await;
    assert_eq!(owed(&h), std::slice::from_ref(&vm2));
    let (_f2, sock2) = start_fake().await;
    let again = restart(&h, |t| {
        let t = host2(&sock2, true)(t);
        let at = t.find("[runners.host1]").unwrap();
        let end = at + t[at..].find("\n\n").unwrap();
        format!("{}{}", &t[..at], &t[end..])
    })
    .await;
    assert!(!again.app.cfg().runners.contains_key("host1"));
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    let r = h.call("chatbot-a", "DELETE", &ep("e"), None).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    let r = h.ctl("DELETE", "/control/v1/environments/chatbot-a/e", None).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert_eq!(names(&h, "chatbot-a").await, ["e", "g"]);
    // A new sandbox on host2, made an environment: the owed disk on host1 passed over.
    let s4 = kept(&h, "chatbot-a", json!({})).await;
    let r = put(&h, "chatbot-a", "n", from(&s4)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert_eq!(owed(&h), std::slice::from_ref(&vm2));
    hostsided::sweep::run(&again.app, hostsided::now()).await;
    assert_eq!(owed(&h), [vm2]);
    assert_eq!(names(&h, "chatbot-a").await, ["e", "g", "n"]);
}

// ------------------------------------------------------------ the review's findings (B1xx)

/// B102: the operator's delete of an environment of a client the config no longer has is
/// `broker_not_found`, judged under the lock: the row and the disk stay, and no audit row.
#[tokio::test]
async fn the_operator_cannot_delete_a_removed_clients_environment() {
    let h = start_ctl_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "e", from(&s)).await;
    let vm = h.vm_id(&s);
    let _renamed = restart(&h, |t| t.replace("[clients.chatbot-a]", "[clients.chatbot-x]")).await;
    let audited: i64 = h.sql("SELECT COUNT(*) FROM audit");
    let r = h.ctl("DELETE", "/control/v1/environments/chatbot-a/e", None).await;
    assert_eq!(rc(&r), (404, "broker_not_found".into()), "{}", text(&r));
    assert_eq!(env_count(&h), 1, "the row stays");
    assert!(owed(&h).is_empty());
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm), "the disk stays");
    assert!(h.reqs_to("DELETE", &format!("/v1/vms/{vm}")).is_empty());
    assert_eq!(h.sql::<i64>("SELECT COUNT(*) FROM audit"), audited, "no control audit row");
}

/// B104: a `PUT` whose read of what it wrote fails does so inside its transaction: the answer
/// `broker_internal` is a `PUT` that changed nothing (a new name's and a replacement's), and
/// sent again it is made.
#[tokio::test]
async fn a_put_whose_read_back_fails_changes_nothing() {
    let h = start_with(envs(2)).await;
    let s1 = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s1);
    h.app.fail_next_environment_readback();
    let r = put(&h, "assistant", "e", from(&s1)).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
    assert_eq!(env_count(&h), 0, "nothing committed");
    assert_eq!(row(&h, &s1), before);
    assert!(made(&h, "assistant", "e", from(&s1)).await["build"].is_i64());
    let build: i64 = h.sql("SELECT build FROM environments WHERE name = 'e'");
    let s2 = kept(&h, "assistant", json!({})).await;
    let before = row(&h, &s2);
    h.app.fail_next_environment_readback();
    let r = put(&h, "assistant", "e", from(&s2)).await;
    assert_eq!(rc(&r), (500, "broker_internal".into()), "{}", text(&r));
    assert_eq!(h.sql::<i64>("SELECT build FROM environments WHERE name = 'e'"), build, "the old build stays");
    assert!(owed(&h).is_empty(), "nothing owed");
    assert_eq!(row(&h, &s2), before);
    assert_eq!(put(&h, "assistant", "e", from(&s2)).await.status, 200);
}

/// B105: a seal's success is a 200 whose guest says `"sealed": true`, and no other answer: a
/// 202 with the guest, a 200 whose guest is not sealed, or a 201 whose guest is, is
/// `broker_upstream` with nothing committed.
#[tokio::test]
async fn a_seal_answer_that_is_not_a_seal() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    let vm = h.vm_id(&s);
    let before = row(&h, &s);
    let guest = h.fake.lock().unwrap().vms[&vm].obj(&vm);
    let mut sealed_guest = guest.clone();
    sealed_guest["sealed"] = json!(true);
    for (status, body) in [(202, guest.clone()), (200, guest), (201, sealed_guest)] {
        h.fake.lock().unwrap().fail_on = Some((format!("POST /v1/vms/{vm}/seal"), status, body));
        let r = put(&h, "assistant", "e", from(&s)).await;
        assert_eq!(rc(&r), (502, "broker_upstream".into()), "{status}: {}", text(&r));
        assert_eq!(env_count(&h), 0, "{status}");
        assert_eq!(row(&h, &s), before, "{status}");
    }
    assert_eq!(put(&h, "assistant", "e", from(&s)).await.status, 201);
}

/// B106, C2: a disk's debt is forgotten on the runner's 204, or a 404 with the code
/// `not_found`, alone: a 404 of another code, the code on another status (a 500), or a 200
/// leaves it owed (the client's `DELETE` still 204), and a `PUT`'s step 2 is
/// `broker_upstream` on one.
#[tokio::test]
async fn only_a_204_or_not_found_settles_a_disk() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "assistant", json!({})).await;
    made(&h, "assistant", "e", from(&s)).await;
    let vm = h.vm_id(&s);
    let other = || json!({"error": {"code": "other", "message": "no"}});
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm}"), 404, other()));
    assert_eq!(h.call("assistant", "DELETE", &ep("e"), None).await.status, 204);
    assert_eq!(owed(&h), std::slice::from_ref(&vm));
    assert!(h.fake.lock().unwrap().vms.contains_key(&vm));
    let not_found = || json!({"error": {"code": "not_found", "message": "no"}});
    for (status, body) in [(200, json!({})), (404, other()), (500, not_found())] {
        h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm}"), status, body));
        h.sweep(0).await;
        assert_eq!(owed(&h), std::slice::from_ref(&vm), "{status}");
    }
    let s2 = kept(&h, "assistant", json!({})).await;
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm}"), 404, other()));
    let r = put(&h, "assistant", "f", from(&s2)).await;
    assert_eq!(rc(&r), (502, "broker_upstream".into()), "{}", text(&r));
    assert_eq!(owed(&h), std::slice::from_ref(&vm));
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm}"), 404, not_found()));
    h.sweep(0).await;
    assert!(owed(&h).is_empty(), "a 404 not_found settles it");
}

/// The `runner` step of an answer's `Server-Timing`, in ms.
fn runner_ms(r: &Resp) -> u128 {
    let st = r.headers.get("server-timing").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
    st.split(", ")
        .find_map(|p| p.strip_prefix("runner;dur="))
        .map(|d| d.parse().unwrap())
        .unwrap_or_else(|| panic!("no runner step: {st:?}"))
}

/// B107: an environment call's runner calls are its `runner` step, in `Server-Timing` and in
/// `hostside_step_seconds`: a `PUT`'s seal, its owed and replaced disks' deletes, a `DELETE`'s,
/// and K-97's `GET` of the guest at a resume (made when the runner gives no reason).
#[tokio::test]
async fn environment_calls_time_their_runner_calls() {
    let h = start_with(envs(3)).await;
    let s1 = kept(&h, "assistant", json!({})).await;
    let vm1 = h.vm_id(&s1);
    h.fake.lock().unwrap().delay = vec![(format!("POST /v1/vms/{vm1}/seal"), 300)];
    let r = put(&h, "assistant", "e", from(&s1)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(runner_ms(&r) >= 300, "the seal");
    let s2 = kept(&h, "assistant", json!({})).await;
    let vm2 = h.vm_id(&s2);
    h.fake.lock().unwrap().delay = vec![(format!("DELETE /v1/vms/{vm1}"), 300)];
    let r = put(&h, "assistant", "e", from(&s2)).await;
    assert_eq!(r.status, 200, "{}", text(&r));
    assert!(runner_ms(&r) >= 300, "the replaced disk's delete");
    // An owed disk's delete, at the next PUT.
    h.fake.lock().unwrap().fail_on = Some((format!("DELETE /v1/vms/{vm2}"), 500, json!({"error": {"code": "internal", "message": "no"}})));
    h.fake.lock().unwrap().delay = vec![];
    assert_eq!(h.call("assistant", "DELETE", &ep("e"), None).await.status, 204);
    assert_eq!(owed(&h), std::slice::from_ref(&vm2));
    let s3 = kept(&h, "assistant", json!({})).await;
    h.fake.lock().unwrap().delay = vec![(format!("DELETE /v1/vms/{vm2}"), 300)];
    let r = put(&h, "assistant", "f", from(&s3)).await;
    assert_eq!(r.status, 201, "{}", text(&r));
    assert!(runner_ms(&r) >= 300, "the owed disk's delete");
    let vm3 = h.vm_id(&s3);
    h.fake.lock().unwrap().delay = vec![(format!("DELETE /v1/vms/{vm3}"), 300)];
    let r = h.call("assistant", "DELETE", &ep("f"), None).await;
    assert_eq!(r.status, 204);
    assert!(runner_ms(&r) >= 300, "the DELETE's");
    // K-97: a sealed guest's resume at a runner that gives no reason, its GET the slow call.
    let s4 = kept(&h, "assistant", json!({})).await;
    let vm4 = h.vm_id(&s4);
    {
        let mut f = h.fake.lock().unwrap();
        f.vms.get_mut(&vm4).unwrap().sealed = true;
        f.conflict_reason = Some(Value::Null);
        f.delay = vec![(format!("GET /v1/vms/{vm4} "), 300)];
    }
    let r = resume(&h, "assistant", &s4).await;
    assert_eq!(rc(&r), (403, "broker_refused".into()), "{}", text(&r));
    assert!(runner_ms(&r) >= 300, "K-97's GET");
    let m = h.metrics().await;
    for op in ["environment_put", "environment_delete"] {
        let series = format!("hostside_step_seconds_count{{op=\"{op}\",step=\"runner\"}}");
        assert!(m.lines().any(|l| l.starts_with(&series)), "{series}\n{m}");
    }
}

/// B108: `stale` down a chain deeper than any guard: 300 environments each built on the one
/// beneath, all current, are `false` at the top; a missing one beneath the bottom makes the top
/// `true`; a loop in a table edited by hand ends, `null`.
#[tokio::test]
async fn stale_down_a_deep_chain() {
    let h = start_with(envs(2)).await;
    set_image(&h, Some(IMG_A));
    let s = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "c0", from(&s)).await;
    // The reading of the runner's image, before the rows below (whose disks no runner has).
    h.sweep(0).await;
    for i in 1..=300 {
        let n = h.sql_exec(
            "INSERT INTO environments (client, name, runner, vm_id, build, built_ms, made_from, from_name, from_build, base, recipe,
                                       disk_mb, disk_used_bytes, defaults, profile, grants, grant_scopes, tainted, logs_until)
             SELECT client, ?1, runner, ?2, (SELECT MAX(build) FROM environments) + 1, built_ms, made_from, ?3,
                    (SELECT build FROM environments WHERE name = ?3), base, recipe, disk_mb, disk_used_bytes, defaults, profile,
                    grants, grant_scopes, tainted, logs_until
             FROM environments WHERE name = 'c0'",
            rusqlite::params![format!("c{i}"), format!("v-chain-{i}"), format!("c{}", i - 1)],
        );
        assert_eq!(n, 1);
    }
    let stale = |e: &'static str| {
        let h = &h;
        async move { get(h, "chatbot-a", e).await.json()["stale"].clone() }
    };
    assert_eq!(stale("c300").await, false, "a whole current chain");
    h.sql_exec("UPDATE environments SET from_name = 'gone', from_build = 1 WHERE name = 'c0'", []);
    assert_eq!(stale("c300").await, true, "a missing one beneath the bottom");
    h.sql_exec(
        "UPDATE environments SET from_name = 'c300', from_build = (SELECT build FROM environments WHERE name = 'c300') WHERE name = 'c0'",
        [],
    );
    assert_eq!(stale("c300").await, Value::Null, "a loop ends");
}

/// B113: temporary disk room remains capacity; host maxima map to a bad request.
#[tokio::test]
async fn a_copy_without_room_is_capacity() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({})).await;
    made(&h, "chatbot-a", "e", from(&s)).await;
    let full = |h: &H| {
        let mut f = h.fake.lock().unwrap();
        f.limits.disks_max_bytes = f.vms.values().map(|v| v.disk_mib << 20).sum();
    };
    full(&h);
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "{}", text(&r));
    assert_eq!(r.json()["error"]["cap"], "capacity");
    h.fake.lock().unwrap().limits = Default::default();
    h.fake.lock().unwrap().limits.state_free_bytes = 11 << 30;
    let r = create_from(&h, "chatbot-a", "e", json!({})).await;
    assert_eq!(rc(&r), (403, "broker_quota".into()), "under the reserve: {}", text(&r));
    h.fake.lock().unwrap().limits = Default::default();
    h.fake.lock().unwrap().limits.disk_mib_max = 4096;
    let r = create_from(&h, "chatbot-a", "e", json!({"disk_mib": 6144})).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()), "a grown copy: {}", text(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("disk_mib_max"));
    h.fake.lock().unwrap().limits = Default::default();
    assert_eq!(create_from(&h, "chatbot-a", "e", json!({"disk_mib": 6144})).await.status, 201);

    let resume_guest = kept(&h, "chatbot-a", json!({})).await;
    h.fake.lock().unwrap().limits.vcpus_max = 0;
    let r = resume(&h, "chatbot-a", &resume_guest).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()), "a resume start: {}", text(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("vcpus_max"));
}

/// A request straight to the fake runner: its status and error code.
async fn to_fake(h: &H, method: &str, path: &str, body: Value) -> (u16, String) {
    let io = tokio::net::UnixStream::connect(&h.socket).await.unwrap();
    let r = send(io, &Req::new(method, path).json(&body)).await.unwrap();
    (r.status, r.code())
}

/// B113, R2, R3, R5: the fake runner judges as the runner does (docs/runner.md, `POST /v1/vms`,
/// *Sealed guests*). A create's `disk` that is not exactly one of its three shapes, or whose
/// `new_mib` is 0, is `bad_request` (before a missing source's `not_found`); a grown copy past
/// `disk_mib_max` is `too_big`. At `disk` and `start`, what is judged of the body alone comes
/// before the guest's state and its seal, and a shrink is `bad_request`. So a resume that grows a
/// sealed guest past the runner's `disk_mib_max` is `broker_bad_request`, not K-97's refusal.
#[tokio::test]
async fn the_fake_judges_disks_as_the_runner() {
    let h = start_with(envs(2)).await;
    let s = kept(&h, "chatbot-a", json!({"disk_mib": 2048})).await;
    let vm = h.vm_id(&s);
    let create = |disk: Value| {
        json!({"id": "v-shape-1", "vcpus": 1, "mem_mib": 512, "disk": disk, "names": [], "any_name": false,
               "deadline_ms": hostsided::now_ms() + 60_000})
    };
    for disk in [
        json!({}),
        json!("x"),
        json!({"new_mib": 64, "x": 1}),
        json!({"new_mib": 2048, "extra": 1}),
        json!({"copy_of": vm, "x": 1}),
        json!({"copy_of": vm, "new_mb": 4096}),
        json!({"copy_of": vm, "new_mib": 4096, "x": 1}),
        json!({"copy_of": vm, "new_mib": "b"}),
        json!({"copy_of": vm, "new_mib": "4096"}),
        json!({"copy_of": vm, "new_mib": null}),
        json!({"new_mib": 2048, "copy_of": 42}),
        json!({"copy_of": 1}),
        json!({"new_mib": -1}),
        json!({"new_mib": 0}),
        json!({"copy_of": "missing", "new_mib": 0}),
    ] {
        assert_eq!(to_fake(&h, "POST", "/v1/vms", create(disk.clone())).await, (400, "bad_request".into()), "{disk}");
    }
    {
        let mut f = h.fake.lock().unwrap();
        f.limits.vcpus_max = 0;
        f.limits.state_free_bytes = 0;
    }
    assert_eq!(to_fake(&h, "POST", "/v1/vms", create(json!({"new_mib": 64}))).await, (400, "too_big".into()), "size maxima precede disk room");
    assert!(!h.fake.lock().unwrap().vms.contains_key("v-shape-1"), "the refused create inserted nothing");
    {
        let mut f = h.fake.lock().unwrap();
        f.limits = Default::default();
        f.limits.max_lifetime_secs = 1;
    }
    let long = create(json!({"new_mib": 64}));
    assert_eq!(to_fake(&h, "POST", "/v1/vms", long).await, (400, "too_long".into()));
    assert!(!h.fake.lock().unwrap().vms.contains_key("v-shape-1"), "a refused boot leaves no phantom create");
    h.fake.lock().unwrap().limits = Default::default();
    assert_eq!(
        to_fake(&h, "POST", "/v1/vms", create(json!({"copy_of": vm, "new_mib": 999_999}))).await,
        (400, "too_big".into()),
        "a grown copy past disk_mib_max"
    );
    assert!(!h.fake.lock().unwrap().vms.contains_key("v-shape-1"));
    // A stopped guest not sealed: a shrink is bad_request.
    let other = kept(&h, "chatbot-a", json!({"disk_mib": 2048})).await;
    let disk_of = |v: &str| format!("/v1/vms/{v}/disk");
    assert_eq!(to_fake(&h, "POST", &disk_of(&h.vm_id(&other)), json!({"new_mib": 1024})).await, (400, "bad_request".into()));
    h.fake.lock().unwrap().limits.disks_max_bytes = 1024 << 20;
    assert_eq!(to_fake(&h, "POST", &disk_of(&h.vm_id(&other)), json!({"new_mib": 2048})).await, (200, "".into()), "same size is unchanged even if the total is now lower");
    h.fake.lock().unwrap().limits = Default::default();
    // A sealed guest: the body's own faults before the seal, at disk and at start.
    h.fake.lock().unwrap().vms.get_mut(&vm).unwrap().sealed = true;
    for (body, want) in [
        (json!({"new_mib": 0}), (400, "bad_request")),
        (json!({"new_mib": -1}), (400, "bad_request")),
        (json!({"new_mib": 999_999}), (400, "too_big")),
        (json!({"new_mib": 1024}), (409, "conflict")),
        (json!({"new_mib": 4096}), (409, "conflict")),
    ] {
        assert_eq!(to_fake(&h, "POST", &disk_of(&vm), body.clone()).await, (want.0, want.1.to_string()), "disk {body}");
    }
    let start = |vcpus: i64, mem: i64, deadline_ms: i64| json!({"vcpus": vcpus, "mem_mib": mem, "names": [], "any_name": false, "deadline_ms": deadline_ms});
    let later = hostsided::now_ms() + 60_000;
    for (body, want) in [
        (start(1, 512, hostsided::now_ms() - 1), (400, "bad_request")),
        (start(99, 512, later), (400, "too_big")),
        (start(1, 999_999, later), (400, "too_big")),
        (start(1, 512, later), (409, "conflict")),
    ] {
        assert_eq!(to_fake(&h, "POST", &format!("/v1/vms/{vm}/start"), body.clone()).await, (want.0, want.1.to_string()), "start {body}");
    }
    h.fake.lock().unwrap().limits.disk_mib_max = 4096;
    let r = h.call("chatbot-a", "POST", &sb(&s, "/resume"), Some(json!({"disk_mib": 6144}))).await;
    assert_eq!(rc(&r), (400, "broker_bad_request".into()), "{}", text(&r));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("disk_mib_max"));
}

/// B114: a `source` of none of its three shapes is `broker_refused`, its message naming all three.
#[tokio::test]
async fn a_malformed_source_names_its_three_shapes() {
    let h = start().await;
    for source in [json!(42), json!({}), json!({"git": "x"}), json!({"from": "a", "git": {}})] {
        let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"source": source}))).await;
        assert_eq!(rc(&r), (403, "broker_refused".into()), "{source}");
        let m = r.json()["error"]["message"].as_str().unwrap().to_string();
        for shape in ["{\"git\"", "{\"from\"", "{\"environment\""] {
            assert!(m.contains(shape), "{source}: {m}");
        }
    }
}

fn set_arch(h: &H, arch: Option<&str>) {
    h.fake.lock().unwrap().arch = arch.map(str::to_string);
}

/// HS-257: the status and an environment say the runner's architecture and image as the sweep
/// last read them. Only the two words are passed on; a runner that sends none, or another word,
/// gives null, and so does a broker with no reading yet.
#[tokio::test]
async fn arch_and_base_are_the_runners_last_reading() {
    let h = start_with(envs(2)).await;
    set_image(&h, Some(IMG_A));
    set_arch(&h, Some("x86_64"));
    let s = kept(&h, "assistant", json!({})).await;
    let o = made(&h, "assistant", "e", from(&s)).await;
    let said = async || {
        let st = h.call("assistant", "GET", "/v1/status", None).await.json();
        let env = get(&h, "assistant", "e").await.json();
        assert!(st.as_object().unwrap().contains_key("arch") && env.as_object().unwrap().contains_key("arch"), "always there");
        (st["arch"].clone(), st["base"].clone(), env["arch"].clone())
    };
    assert_eq!(o["arch"], Value::Null, "no reading yet");
    assert_eq!(said().await, (Value::Null, Value::Null, Value::Null));
    h.sweep(0).await;
    assert_eq!(said().await, (json!("x86_64"), json!(IMG_A), json!("x86_64")));
    set_arch(&h, Some("aarch64"));
    set_image(&h, Some(IMG_B));
    assert_eq!(said().await.0, json!("x86_64"), "not until the sweep reads it");
    h.sweep(0).await;
    assert_eq!(said().await, (json!("aarch64"), json!(IMG_B), json!("aarch64")));
    for other in [Some("riscv64"), Some(""), None] {
        set_arch(&h, Some("x86_64"));
        h.sweep(0).await;
        set_arch(&h, other);
        h.sweep(0).await;
        assert_eq!(said().await, (Value::Null, json!(IMG_B), Value::Null), "{other:?}");
    }
}

/// HS-257: a sandbox's `base` is the image of its last boot: set by the create, kept by a stop
/// and a restart of the broker, replaced by a resume that boots (with null when the runner names
/// none), and left alone by a boot the runner refused and by a resume of a running sandbox.
#[tokio::test]
async fn a_sandboxs_base_is_its_last_boots_image() {
    let h = start().await;
    set_image(&h, Some(IMG_A));
    let r = h.call("assistant", "POST", "/v1/sandboxes", Some(json!({"persistent": true}))).await;
    assert_eq!((r.status, r.json()["base"].clone()), (201, json!(IMG_A)));
    let name = r.json()["name"].as_str().unwrap().to_string();
    let base = async || h.call("assistant", "GET", &sb(&name, ""), None).await.json()["base"].clone();
    set_image(&h, Some(IMG_B));
    let r = resume(&h, "assistant", &name).await;
    assert_eq!((r.status, r.json()["base"].clone()), (200, json!(IMG_A)), "it was running: nothing booted");
    // A row from before the column: a resume that boots nothing does not fill it in either.
    h.sql_exec("UPDATE sandboxes SET base = NULL WHERE name = ?1", [&name]);
    assert_eq!(resume(&h, "assistant", &name).await.json()["base"], Value::Null, "it was running: nothing booted");
    h.sql_exec("UPDATE sandboxes SET base = ?1 WHERE name = ?2", [IMG_A, name.as_str()]);
    h.stop("assistant", &name).await;
    assert_eq!(base().await, IMG_A, "a stop keeps it");
    // A boot the runner refuses, for want of a slot.
    let slots = std::mem::replace(&mut h.fake.lock().unwrap().limits.slots, 0);
    let r = resume(&h, "assistant", &name).await;
    assert_eq!(rc(&r).1, "broker_quota", "{}", text(&r));
    assert_eq!(base().await, IMG_A, "nothing booted");
    h.fake.lock().unwrap().limits.slots = slots;
    let r = resume(&h, "assistant", &name).await;
    assert_eq!((r.status, r.json()["base"].clone()), (200, json!(IMG_B)));
    h.stop("assistant", &name).await;
    // From the database: another broker on it says the same, in the list too.
    let _again = restart(&h, |s| s).await;
    assert_eq!(base().await, IMG_B);
    let list = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(list["sandboxes"][0]["base"], IMG_B);
    set_image(&h, None);
    assert_eq!(resume(&h, "assistant", &name).await.status, 200);
    assert_eq!(base().await, Value::Null, "the last boot's image is not known");
}

/// HS-257, HS-251: a boot whose answer was lost ran all the same. Its image is recorded when the
/// sweep settles it.
#[tokio::test]
async fn a_lost_boots_image_is_recorded_when_it_is_settled() {
    let h = start().await;
    set_image(&h, Some(IMG_A));
    let name = kept(&h, "assistant", json!({})).await;
    set_image(&h, Some(IMG_B));
    h.fake.lock().unwrap().fail_start_after_boot = true;
    assert_eq!(resume(&h, "assistant", &name).await.status, 502);
    h.sweep(0).await;
    assert_eq!(h.call("assistant", "GET", &sb(&name, ""), None).await.json()["base"], IMG_B);
}

/// `/v1/status` says what the image was built without, as the sweep last read it: null before a
/// reading, from a runner that cannot tell, and from one older than the field.
#[tokio::test]
async fn base_without_is_the_runners_last_reading() {
    let h = start_with(envs(2)).await;
    let said = async || {
        let st = h.call("assistant", "GET", "/v1/status", None).await.json();
        assert!(st.as_object().unwrap().contains_key("base_without"), "always there: {st}");
        st["base_without"].clone()
    };
    h.fake.lock().unwrap().image_without = Some(json!(["rust"]));
    assert_eq!(said().await, Value::Null, "no reading yet");
    for (sent, want) in [
        (Some(json!(["rust"])), json!(["rust"])),
        (Some(json!([])), json!([])),
        (Some(Value::Null), Value::Null),
        (Some(json!(["rust"])), json!(["rust"])),
        (None, Value::Null),
    ] {
        h.fake.lock().unwrap().image_without = sent.clone();
        h.sweep(0).await;
        assert_eq!(said().await, want, "{sent:?}");
    }
}

#[tokio::test]
async fn numbering_is_by_client_and_base_and_skips_exact_names() {
    let h = start_with(envs(3)).await;
    for client in ["assistant", "chatbot-a"] {
        let source = kept(&h, client, json!({})).await;
        assert_eq!(source, format!("{client}-1"));
        made(&h, client, "my-project", from(&source)).await;
        for (more, expected) in [
            (json!({}), "my-project-1"),
            (json!({"name":"my-project-3"}), "my-project-3"),
            (json!({"name":"my-project-99"}), "my-project-99"),
            (json!({}), "my-project-2"),
            (json!({}), "my-project-4"),
        ] {
            let r = create_from(&h, client, "my-project", more).await;
            assert_eq!(r.json()["name"], expected, "{}", text(&r));
            h.stop(client, expected).await;
        }
        assert_eq!(h.create(client, json!({})).await, format!("{client}-2"));
    }
}
