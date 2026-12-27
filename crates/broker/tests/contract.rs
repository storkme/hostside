//! Contract fixtures: contract/broker/ is client <-> broker, recorded by
//! driving the REAL broker against the fake runner. The files are golden: a
//! run that differs fails. `UPDATE_CONTRACT=1 cargo test --test contract`
//! rewrites them.
//!
//! A request is recorded as sent, except a string in its query or JSON body
//! with a secret's shape (the refusal scenarios send a made-up token), which
//! is recorded as [`SECRET_SENT`]: a file holding a token's shape is refused in
//! an upload from a client whose `uploads_secret_check` is on, so the
//! repository could not be uploaded to such a client's sandbox (HS-32).
//! The test still sends the token, and the refusal it gets is recorded in
//! full. A client that replays a recorded request sends its own made-up value
//! there. A binary body (`body_b64`, an upload) is kept whole: base64 can
//! happen to hold a shape, and an upload's contents are not a shape's text.
//!
//! (`contract/runner/` will hold the real runner's exchanges once step 2's
//! proof records them, and the fake runner will be checked against them the
//! same way.)

mod common;
use base64::Engine;
use common::*;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

fn ctype(r: &Resp) -> String {
    let ct = r
        .headers
        .get("content-type")
        .map(|v| v.to_str().unwrap())
        .unwrap_or("");
    ct.split(';').next().unwrap().to_string()
}

fn ndjson_lines(body: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(body)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Records client <-> broker exchanges as a top-level array of `{request,
/// response}`, with the client each request came from and its listener (always
/// `unix` since the TCP listener went; the key stays so the files keep their
/// shape). There are no auth headers. Query values are recorded decoded.
struct Rec<'h> {
    h: &'h H,
    steps: Vec<Value>,
}

/// The times in a sentence (`2026-12-27T14:00:00Z`) as the pinned one.
fn pin_times(text: &str) -> String {
    static TIME: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = TIME.get_or_init(|| regex::Regex::new(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z").expect("a time's shape"));
    re.replace_all(text, "2026-11-08T12:00:00Z").into_owned()
}

/// Broker-made times are pinned so the files are stable (every date, and
/// a command's measured `duration_ms`).
fn pin(v: &mut Value) {
    match v {
        Value::Object(o) => {
            let exit_line = o.contains_key("exit_code");
            for (k, x) in o.iter_mut() {
                match (k.as_str(), x.is_string()) {
                    ("at" | "created_at" | "last_used_at" | "expires_at" | "started_at" | "ended_at" | "until", true) => {
                        *x = json!("2026-11-08T12:00:00Z")
                    }
                    // A time the broker puts in a sentence (a drain's end in a refusal's message).
                    ("message", true) => {
                        *x = json!(pin_times(x.as_str().unwrap_or("")));
                    }
                    // A day after, as the default retention has it.
                    ("logs_until", true) => *x = json!("2026-11-09T12:00:00Z"),
                    // A measured time (the broker's clock between a command's
                    // start and its exit): pinned, like the dates. A
                    // session's usage is the runner's, and stays.
                    ("duration_ms", false) if exit_line && x.is_number() => *x = json!(12),
                    _ => pin(x),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(pin),
        _ => {}
    }
}

/// The broker's own build, in a status answer, is checked and then recorded as a placeholder: the
/// version is whatever the workspace is at (a release's bump is not an edit of every file), and the
/// commit is whatever stamped the build, if anything stamped it, so a file written by one machine
/// holds for another. Both keys must be there.
fn pin_build(body: &mut Value) {
    let keys = body.as_object().expect("the status answer is an object");
    assert!(keys.contains_key("version") && keys.contains_key("commit"), "both keys are always there: {body}");
    assert!(body["version"].is_string(), "{body}");
    assert_eq!(body["version"], json!(env!("CARGO_PKG_VERSION")), "{body}");
    let commit = &body["commit"];
    assert!(
        commit.is_null() || commit.as_str().is_some_and(|c| (7..=40).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
        "{body}"
    );
    body["version"] = json!("<the broker's version>");
    body["commit"] = Value::Null;
}

/// What a request's secret-shaped string is recorded as (the module's doc).
const SECRET_SENT: &str = "<a made-up value with a secret's shape: sent, not recorded>";

/// The broker's built-in shapes, compiled once for every step.
fn shapes() -> &'static hostsided::rules::Secrets {
    static S: std::sync::OnceLock<hostsided::rules::Secrets> = std::sync::OnceLock::new();
    S.get_or_init(|| hostsided::rules::Secrets::new(&[]).unwrap())
}

fn mask(v: &mut Value) {
    match v {
        Value::String(s) if shapes().check(s.as_bytes(), "a request").is_err() => *s = SECRET_SENT.into(),
        Value::Object(m) => m.values_mut().for_each(mask),
        Value::Array(a) => a.iter_mut().for_each(mask),
        _ => {}
    }
}

fn decode(s: &str) -> String {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

impl<'h> Rec<'h> {
    fn new(h: &'h H) -> Self {
        Rec { h, steps: vec![] }
    }

    async fn step(&mut self, client: &str, req: Req<'_>) -> Resp {
        let resp = self.h.try_send(client, &req).await.unwrap();
        let (path, q) = req.path.split_once('?').unwrap_or((req.path, ""));
        let query: Map<String, Value> = q
            .split('&')
            .filter(|s| !s.is_empty())
            .map(|kv| {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                (k.to_string(), json!(decode(v)))
            })
            .collect();
        let mut rq = json!({"client": client, "listener": "unix",
                            "method": req.method, "path": path, "query": query});
        if !req.body.is_empty() {
            match req.ctype {
                "application/json" => rq["body_json"] = serde_json::from_slice(&req.body).unwrap(),
                _ => rq["body_b64"] = json!(B64.encode(&req.body)),
            }
        }
        mask(&mut rq["query"]);
        if let Some(body) = rq.get_mut("body_json") {
            mask(body);
        }
        let ct = ctype(&resp);
        let mut res = json!({"status": resp.status});
        if !resp.body.is_empty() {
            res["content_type"] = json!(ct);
            match ct.as_str() {
                "application/x-ndjson" => res["ndjson"] = json!(ndjson_lines(&resp.body)),
                "application/json" => {
                    res["body_json"] = serde_json::from_slice(&resp.body).unwrap()
                }
                _ => res["body_b64"] = json!(B64.encode(&resp.body)),
            }
        }
        pin(&mut res);
        if path == "/v1/status" {
            pin_build(&mut res["body_json"]);
        }
        self.steps.push(json!({"request": rq, "response": res}));
        resp
    }

    fn finish(self, name: &str) {
        let path = repo().join(format!("contract/broker/{name}.json"));
        let text = serde_json::to_string_pretty(&self.steps).unwrap() + "\n";
        if std::env::var_os("UPDATE_CONTRACT").is_some() || !path.exists() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            return;
        }
        let old: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        if old != Value::Array(self.steps) {
            let got = repo().join(format!("target/contract-broker-{name}.json"));
            // target/ is not there when CARGO_TARGET_DIR is elsewhere (a self-hosted runner).
            std::fs::create_dir_all(got.parent().unwrap()).unwrap();
            std::fs::write(&got, text).unwrap();
            panic!(
                "contract/broker/{name}.json no longer matches the broker (this run: {}); if the change \
                 is intended, run UPDATE_CONTRACT=1 cargo test --test contract and review the diff",
                got.display()
            );
        }
    }
}

/// The repository's root, where contract/ and target/ are: the broker is
/// crates/broker in it.
fn repo() -> PathBuf {
    let broker = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    broker.parent().and_then(|crates| crates.parent()).expect("crates/broker is two below the root").to_path_buf()
}

/// The clients' real profiles and deploy/config.toml's caps, so the fixtures
/// show what clients will meet rather than the tight test config.
fn real_config(s: String) -> String {
    let s = s
        .replace("stream_byte_cap = 4096", "stream_byte_cap = 16777216")
        .replace("upload_max_bytes = 65536", "upload_max_bytes = 33554432")
        .replace("[budgets.assistant]\nmax_running = 3", "[budgets.assistant]")
        .replace(
            "timeout_max_ms = 600000\nextend_max_ms = 60000",
            "timeout_max_ms = 1800000\nextend_max_ms = 600000",
        )
        .replace(
            "profiles = [\"deps-npm\", \"deps-e2e\", \"docs\", \"open\"]",
            "profiles = [\"deps-npm\", \"deps-e2e\"]",
        );
    // `uploads_secret_check` is off by default; it is on here so the refusals fixture keeps the
    // wire shape of an upload refused for a secret shape, which a client with it on will meet.
    upload_check_on("assistant")(s)
}

async fn real_broker() -> H {
    start_with(real_config).await
}

fn sb(name: &str, rest: &str) -> String {
    format!("/v1/sandboxes/{name}{rest}")
}

fn get(p: &str) -> Req<'_> {
    Req::new("GET", p)
}

fn post<'a>(p: &'a str, b: Value) -> Req<'a> {
    Req::new("POST", p).json(&b)
}

fn put<'a>(p: &'a str, b: Value) -> Req<'a> {
    Req::new("PUT", p).json(&b)
}

#[tokio::test]
async fn assistant_phase1() {
    let h = real_broker().await;
    let mut rec = Rec::new(&h);
    let create = json!({"task": "web", "profile": "deps-npm", "persistent": false, "vcpus": 2, "timeout_ms": 1_800_000});
    let r = rec.step("assistant", post("/v1/sandboxes", create)).await;
    let name = r.json()["name"].as_str().unwrap().to_string();
    let tree = targz(&[
        ("package.json", &b"{\"name\":\"web\"}\n"[..]),
        ("package-lock.json", &b"{}\n"[..]),
    ]);
    rec.step("assistant", Req::new("PUT", &sb(&name, "/files?cwd=%2Fvercel")).gzip(tree),
    )
    .await;
    let ci = json!({"command": "npm", "args": ["ci"], "cwd": "/vercel"});
    rec.step("assistant", post(&sb(&name, "/commands"), ci))
        .await;
    rec.step("assistant", put(&sb(&name, "/profile"), json!({"profile": "deny-all"})),
    )
    .await;
    let test = json!({"command": "npm", "args": ["test"], "cwd": "/vercel", "timeout_ms": 600_000});
    rec.step("assistant", post(&sb(&name, "/commands"), test))
        .await;
    rec.step("assistant", get(&sb(&name, "/files?path=package.json&cwd=%2Fvercel")),
    )
    .await;
    rec.step("assistant", get(&sb(&name, "/files?path=missing.txt")))
        .await;
    rec.step("assistant", get("/v1/status")).await;
    rec.step("assistant", Req::new("POST", &sb(&name, "/stop")))
        .await;
    h.until("the delete after stop", |h| h.status_of(&name) == "deleted")
        .await;
    rec.step("assistant", get(&sb(&name, ""))).await;
    rec.step("assistant", get("/v1/status")).await;
    rec.step("assistant", get("/v1/notices")).await;
    rec.finish("assistant-phase1");
}

#[tokio::test]
async fn assistant_refusals() {
    let h = real_broker().await;
    let mut rec = Rec::new(&h);
    for b in [
        json!({"networkPolicy": {"mode": "allow-all"}}),
        json!({"tags": {"owner": "chatbot-a"}}),
        json!({"task": "Web Stuff"}),
        json!({"profile": "allow-all"}),
        json!({"persistent": true, "env": {"A": "b"}}),
        json!({"source": {"tarball": {"url": "https://example.com/x.tgz"}}}),
        json!({"source": {"git": {"url": "https://token@github.com/o/r"}}}),
        json!({"vcpus": "two"}),
        json!({"vercel_api": "https://api.vercel.com"}),
    ] {
        rec.step("assistant", post("/v1/sandboxes", b)).await;
    }
    let r = rec
        .step("assistant", post("/v1/sandboxes", json!({"task": "web"})))
        .await;
    let name = r.json()["name"].as_str().unwrap().to_string();
    rec.step("assistant", put(&sb(&name, "/profile"), json!({"profile": "deps-npm"})),
    )
    .await;
    rec.step("assistant", put(&sb(&name, "/profile"), json!({"mode": "deny-all"})),
    )
    .await;
    // A secret shape in a command and in an upload.
    rec.step("assistant", post(
            &sb(&name, "/commands"),
            json!({"command": "echo", "args": [a_secret()]}),
        ),
    )
    .await;
    let tree = targz(&[("notes.txt", a_secret().as_bytes())]);
    rec.step("assistant", Req::new("PUT", &sb(&name, "/files")).gzip(tree))
        .await;
    rec.step("assistant", get(&sb(&name, "/commands/c-99")))
        .await;
    rec.step("assistant", get(&sb(&name, "/files"))).await;
    rec.step("assistant", get("/v1/sandboxes/sw-assistant-99")).await;
    rec.step("assistant", get("/v1/sandboxes/not..valid")).await;
    rec.step("assistant", get("/v1/vms")).await;
    let r = rec
        .step("assistant", post("/v1/sandboxes", json!({"task": "keep", "persistent": true})),
        )
        .await;
    let kept = r.json()["name"].as_str().unwrap().to_string();
    rec.step("assistant", Req::new("POST", &sb(&kept, "/stop")))
        .await;
    // A stopped sandbox: its commands list from the table; a command, logs
    // and files need the guest.
    rec.step("assistant", get(&sb(&kept, "/commands"))).await;
    rec.step("assistant", post(&sb(&kept, "/commands"), json!({"command": "ls"})),
    )
    .await;
    rec.step("assistant", get(&sb(&kept, "/commands/c-99/logs")))
        .await;
    rec.step("assistant", get(&sb(&kept, "/files?path=x")))
        .await;
    // Stopping a stopped sandbox: the object, with usage fields null.
    rec.step("assistant", Req::new("POST", &sb(&kept, "/stop")))
        .await;
    rec.step("assistant", Req::new("POST", &sb(&kept, "/resume")))
        .await;
    rec.step("assistant", Req::new("DELETE", &sb(&kept, "")))
        .await;
    // A guest whose workspace the agent found damaged (mounted read-only):
    // no detached command, no upload; an attached command still runs.
    h.fake.lock().unwrap().work = "ro".into();
    let r = rec
        .step("assistant", post("/v1/sandboxes", json!({"task": "damaged"})))
        .await;
    let ro = r.json()["name"].as_str().unwrap().to_string();
    rec.step("assistant", post(&sb(&ro, "/commands"), json!({"command": "npm", "args": ["test"], "detach": true})),
    )
    .await;
    rec.step("assistant", Req::new("PUT", &sb(&ro, "/files")).gzip(targz(&[("package.json", &b"{}\n"[..])])),
    )
    .await;
    rec.step("assistant", post(&sb(&ro, "/commands"), json!({"command": "ls"})))
        .await;
    rec.finish("assistant-refusals");
}

#[tokio::test]
async fn assistant_notices() {
    let h = real_broker().await;
    // What a `/v1` detached command did in the old recordings: `detached\n`, exit 0.
    h.fake.lock().unwrap().programs.insert("bash".into(), Program::detached());
    let mut rec = Rec::new(&h);
    let r = rec
        .step("assistant", post("/v1/sandboxes", json!({"task": "e2e"})))
        .await;
    let name = r.json()["name"].as_str().unwrap().to_string();
    let detached = json!({"command": "bash", "args": ["-lc", "npm run e2e"], "detach": true});
    let r = rec
        .step("assistant", post(&sb(&name, "/commands"), detached))
        .await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    rec.step("assistant", get("/v1/notices?wait=5")).await;
    rec.step("assistant", Req::new("POST", "/v1/notices/1/ack"))
        .await;
    rec.step("assistant", get(&sb(&name, &format!("/commands/{id}?wait=true"))),
    )
    .await;
    rec.step("assistant", get(&sb(&name, &format!("/commands/{id}/logs"))))
        .await;
    h.sweep(11 * 60).await; // idle: stopped, then deleted
    rec.step("assistant", get("/v1/notices?wait=5")).await;
    rec.step("assistant", Req::new("POST", "/v1/notices/2/ack"))
        .await;
    rec.step("assistant", get("/v1/notices")).await;
    rec.step("assistant", Req::new("POST", "/v1/notices/99/ack"))
        .await;
    rec.finish("assistant-notices");
}

#[tokio::test]
async fn bot_flow() {
    let h = real_broker().await;
    let mut rec = Rec::new(&h);
    let me = "chatbot-a";
    let create = json!({"task": "repo-read", "profile": "github", "persistent": true, "timeout_ms": 600_000,
                        "source": {"git": {"url": "https://github.com/example/repo", "depth": 1}}});
    let r = rec.step(me, post("/v1/sandboxes", create)).await;
    let name = r.json()["name"].as_str().unwrap().to_string();
    // What the clone brought (the fake's git writes nothing).
    {
        let mut f = h.fake.lock().unwrap();
        let vm = h.vm_id(&name);
        f.vms.get_mut(&vm).unwrap().ws.files.insert("/work/sandbox/README.md".into(), b"# repo\n".to_vec());
    }
    let log =
        json!({"command": "git", "args": ["log", "--oneline", "-5"], "env": {"GIT_PAGER": "cat"}});
    rec.step(me, post(&sb(&name, "/commands"), log)).await;
    // The work log the bot keeps in every workspace, and read back.
    let worklog = targz(&[(".bot/WORKLOG.md", &b"- cloned\n"[..])]);
    rec.step(me, Req::new("PUT", &sb(&name, "/files")).gzip(worklog)).await;
    rec.step(me, get(&sb(&name, "/files?path=.bot%2FWORKLOG.md"))).await;
    // A build outlives the tool call that started it: detached, waited on
    // for a few seconds, listed, waited on to its end, and its log's tail.
    // (It runs until this test lets it go: what is recorded of it running is not a race.)
    h.fake.lock().unwrap().programs.insert(
        "cargo".into(),
        Program::Held { stdout: b"test result: ok. 3 passed\n".to_vec(), exit: 0 },
    );
    let build = json!({"command": "cargo", "args": ["test"], "detach": true, "timeout_ms": 600_000});
    let r = rec.step(me, post(&sb(&name, "/commands"), build)).await;
    let id = r.json()["id"].as_str().unwrap().to_string();
    rec.step(me, get(&sb(&name, &format!("/commands/{id}?wait=1")))).await;
    rec.step(me, get(&sb(&name, "/commands"))).await;
    h.fake.lock().unwrap().release = true;
    rec.step(me, get(&sb(&name, &format!("/commands/{id}?wait=true")))).await;
    rec.step(me, get(&sb(&name, &format!("/commands/{id}/logs?tail_bytes=10")))).await;
    for p in ["deny-all", "deps-rust", "deny-all", "allow-all"] {
        rec.step(me, put(&sb(&name, "/profile"), json!({"profile": p})))
            .await;
    }
    rec.step(me, Req::new("POST", &sb(&name, "/stop"))).await;
    rec.step(me, get(&sb(&name, ""))).await;
    rec.step(me, post(&sb(&name, "/commands"), json!({"command": "ls"})),
    )
    .await;
    rec.step(me, post(&sb(&name, "/resume"), json!({"disk_mb": 4096})))
        .await;
    rec.step(me, post(&sb(&name, "/extend"), json!({"ms": 300_000})))
        .await;
    rec.step(me, get(&sb(&name, "/files?path=README.md")))
        .await;
    rec.step(me, get("/v1/sandboxes")).await;
    rec.step(me, Req::new("DELETE", &sb(&name, ""))).await;
    rec.step(me, get("/v1/status")).await;
    // A list of two (its network is the union of the two allow lists; the answer has `profiles`,
    // sorted, and no `profile`), narrowed to a list of one (the answer has both keys). Recorded
    // after every older step so that none of them changes.
    let two = json!({"task": "two-profiles", "profiles": ["github", "deps-rust"], "timeout_ms": 600_000});
    let r = rec.step(me, post("/v1/sandboxes", two)).await;
    let name = r.json()["name"].as_str().unwrap().to_string();
    rec.step(me, put(&sb(&name, "/profile"), json!({"profiles": ["github"]}))).await;
    rec.finish("bot-flow");
}

/// The refusal codes and the new exchanges the other scenarios don't reach.
/// Recorded with 4 KiB upload and stream caps, so `broker_too_large` and
/// `broker_stream_cap` fit in a fixture, and one long call a client
/// (2026-11-14, `long_calls_max`), so the refusal past it does. The CPU
/// budget is last: past it, nothing of the client's group runs. Every
/// `cap` word a client can meet is here (`persistent` and `cpu_month` from a
/// second broker, where the workspaces cap is not in their way).
#[tokio::test]
async fn bot_refusals() {
    let h = std::sync::Arc::new(start_with(|s| {
        s.replace("upload_max_bytes = 65536", "upload_max_bytes = 4096")
            .replace(
                "timeout_max_ms = 600000\nextend_max_ms = 60000",
                "timeout_max_ms = 1800000\nextend_max_ms = 600000\nlong_calls_max = 1\nworkspaces_max = 2",
            )
            .replace("cpu_ms_day = 1800000", "cpu_ms_day = 1000")
            // A stopped non-persistent sandbox stays stopped for the steps
            // that read it (its delete is the sweep's, not this scenario's).
            .replace("delete_delay_ms = 0", "delete_delay_ms = 600000")
    })
    .await);
    // Sessions use no CPU until the budget's own step.
    h.fake.lock().unwrap().cpu_usec = 0;
    let mut rec = Rec::new(h.as_ref());
    let me = "chatbot-a";
    let theirs = h.create("chatbot-b", json!({"persistent": true})).await;
    h.stop("chatbot-b", &theirs).await;
    let r = rec
        .step(me, post(
                "/v1/sandboxes",
                json!({"task": "one", "persistent": true, "profile": "github"}),
            ),
        )
        .await;
    let one = r.json()["name"].as_str().unwrap().to_string();
    // A source that isn't the caller's; sizes over the caps.
    rec.step(me, post("/v1/sandboxes", json!({"source": {"from": theirs}})),
    )
    .await;
    rec.step(me, post("/v1/sandboxes", json!({"mem_mb": 4097})))
        .await;
    rec.step(me, post("/v1/sandboxes", json!({"disk_mb": 99999})))
        .await;
    // A clone that fails: git's own words back to the caller, the sandbox
    // stopped and deleted.
    h.fake.lock().unwrap().programs.insert(
        "git".into(),
        Program::Instant { stderr: vec![b"fatal: repository not found\n".to_vec()], stdout: vec![], exit: 128 },
    );
    rec.step(me, post(
            "/v1/sandboxes",
            json!({"profile": "github", "source": {"git": {"url": "https://github.com/o/missing"}}}),
        ),
    )
    .await;
    h.fake.lock().unwrap().programs.remove("git");
    // The group's running cap is two.
    let r = rec
        .step(me, post("/v1/sandboxes", json!({"task": "two"})))
        .await;
    let two = r.json()["name"].as_str().unwrap().to_string();
    rec.step(me, post("/v1/sandboxes", json!({"task": "three"})))
        .await;
    // A stopped persistent sandbox keeps its workspace: with `one` kept and
    // `two` running, a third workspace is over the cap.
    rec.step(me, Req::new("POST", &sb(&one, "/stop"))).await;
    rec.step(me, post("/v1/sandboxes", json!({"task": "four"})))
        .await;
    // An upload over the cap (incompressible, so the gzip stays large).
    let mut x = 2_463_534_242u32; // xorshift32: bytes gzip can't shrink
    let noise: Vec<u8> = (0..20_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    rec.step(me, Req::new("PUT", &sb(&two, "/files")).gzip(targz(&[("big.bin", &noise[..])])),
    )
    .await;
    // A full disk.
    h.fake.lock().unwrap().disk_full = true;
    rec.step(me, Req::new("PUT", &sb(&two, "/files")).gzip(targz(&[("x", &b"x"[..])])),
    )
    .await;
    // A directory and a symlink are not files.
    {
        let mut f = h.fake.lock().unwrap();
        let vm = h.vm_id(&two);
        let ws = &mut f.vms.get_mut(&vm).unwrap().ws;
        ws.dirs.insert("/work/sandbox/dir".into());
        ws.symlinks.insert("/work/sandbox/link".into());
    }
    rec.step(me, get(&sb(&two, "/files?path=dir"))).await;
    rec.step(me, get(&sb(&two, "/files?path=link"))).await;
    // The runner refusing: no room (a quota, by its word), and a failure.
    let vm = h.vm_id(&two);
    h.fake.lock().unwrap().fail_on =
        Some((format!("PUT /v1/vms/{vm}/names"), 429, json!({"error": {"code": "limit", "message": "no slot free"}})));
    rec.step(me, put(&sb(&two, "/profile"), json!({"profile": "deny-all"})),
    )
    .await;
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm}/deadline"),
        500,
        json!({"error": {"code": "internal", "message": "a private path"}}),
    ));
    rec.step(me, post(&sb(&two, "/extend"), json!({"ms": 60_000})))
        .await;
    // Output past the stream cap (4 KiB in this scenario): a capped exit line.
    h.fake.lock().unwrap().stdout_bytes = 10_000;
    rec.step(me, post(&sb(&two, "/commands"), json!({"command": "yes"})),
    )
    .await;
    h.fake.lock().unwrap().stdout_bytes = 0;
    // Past `long_calls_max` (1 here): an attached stream of a command that
    // runs until this test lets it go holds the client's one slot, so a logs
    // stream is refused before the agent is asked.
    h.fake.lock().unwrap().programs.insert("e2e".into(), Program::Held { stdout: b"0\n".to_vec(), exit: 0 });
    let id = h.sql::<String>("SELECT id FROM commands ORDER BY rowid DESC LIMIT 1");
    let (slow, logs) = (
        sb(&two, "/commands"),
        sb(&two, &format!("/commands/{id}/logs")),
    );
    let execs = h.frames_to("exec").len();
    let (h2, slow2) = (h.clone(), slow);
    let t = tokio::spawn(async move { h2.call(me, "POST", &slow2, Some(json!({"command": "e2e"}))).await });
    h.until("the slow command at the agent", |h| h.frames_to("exec").len() > execs).await;
    rec.step(me, get(&logs)).await;
    h.fake.lock().unwrap().release = true;
    let _ = t.await;
    h.fake.lock().unwrap().programs.remove("e2e");
    // Eight detached commands run in a guest; a ninth is refused. Then they
    // are killed, so the guest takes commands again.
    h.fake.lock().unwrap().programs.insert(
        "sleep".into(),
        Program::Sleep { ms: 60_000, stdout: b"detached\n".to_vec(), exit: 0 },
    );
    let mut eight = vec![];
    for _ in 0..8 {
        let r = h
            .call(me, "POST", &sb(&two, "/commands"), Some(json!({"command": "sleep", "args": ["60"], "detach": true})))
            .await;
        assert_eq!(r.status, 200);
        eight.push(r.json()["id"].as_str().unwrap().to_string());
    }
    rec.step(me, post(
            &sb(&two, "/commands"),
            json!({"command": "sleep", "args": ["60"], "detach": true}),
        ),
    )
    .await;
    for id in &eight {
        assert_eq!(h.call(me, "POST", &sb(&two, &format!("/commands/{id}/kill")), None).await.status, 204);
        let c = h.call(me, "GET", &sb(&two, &format!("/commands/{id}?wait=true")), None).await;
        assert_eq!(c.json()["status"], "finished");
    }
    // Commands: the list, a wait for some seconds on a running one, a tail,
    // and an object of each status; a stop makes a running one lost; the
    // agent's pruning makes old logs gone.
    let running = h
        .call(me, "POST", &sb(&two, "/commands"), Some(json!({"command": "sleep", "args": ["60"], "detach": true})))
        .await;
    let running = running.json()["id"].as_str().unwrap().to_string();
    let finished = h
        .call(me, "POST", &sb(&two, "/commands"), Some(json!({"command": "git", "args": ["status"]})))
        .await;
    assert_eq!(finished.status, 200);
    let finished = h.sql::<String>("SELECT id FROM commands ORDER BY rowid DESC LIMIT 1");
    rec.step(me, get(&sb(&two, "/commands"))).await;
    rec.step(me, get(&sb(&two, &format!("/commands/{running}?wait=1"))))
        .await;
    rec.step(me, get(&sb(&two, &format!("/commands/{finished}/logs?tail_bytes=2"))))
        .await;
    rec.step(me, get(&sb(&two, &format!("/commands/{finished}"))))
        .await;
    rec.step(me, get(&sb(&two, &format!("/commands/{running}"))))
        .await;
    h.fake.lock().unwrap().keep_cmds = 1;
    h.call(me, "POST", &sb(&two, "/commands"), Some(json!({"command": "echo"}))).await;
    h.call(me, "POST", &sb(&two, "/commands"), Some(json!({"command": "echo"}))).await;
    rec.step(me, get(&sb(&two, &format!("/commands/{finished}/logs"))))
        .await;
    rec.step(me, Req::new("POST", &sb(&two, "/stop"))).await;
    rec.step(me, get(&sb(&two, &format!("/commands/{running}"))))
        .await;
    rec.step(me, get(&sb(&two, &format!("/commands/{running}/logs"))))
        .await;
    // Its workspace goes (the sweep's delete, done here).
    assert_eq!(h.call(me, "DELETE", &sb(&two, ""), None).await.status, 204);
    // A resume that grows the disk, and one that would shrink it.
    rec.step(me, post(&sb(&one, "/resume"), json!({"disk_mb": 4096})))
        .await;
    rec.step(me, Req::new("POST", &sb(&one, "/stop"))).await;
    rec.step(me, post(&sb(&one, "/resume"), json!({"disk_mb": 1024})))
        .await;
    // A lifetime: 60 s at create, then extends past the 30 minutes allowed.
    let short = h.create(me, json!({"timeout_ms": 60_000, "task": "short"})).await;
    for _ in 0..29 {
        let r = h
            .call(me, "POST", &sb(&short, "/extend"), Some(json!({"ms": 60_000})))
            .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
    rec.step(me, post(&sb(&short, "/extend"), json!({"ms": 60_000})))
        .await;
    // The CPU budget: a stopped session's usage is ledgered; with a 1000 ms
    // daily cap, the next create is refused.
    h.fake.lock().unwrap().cpu_usec = 1_433_000;
    rec.step(me, Req::new("POST", &sb(&short, "/stop"))).await;
    rec.step(me, post("/v1/sandboxes", json!({}))).await;

    // A second broker: the persistent cap, then the month's CPU.
    let h2 = start_with(|s| s.replace("cpu_ms_month = 9000000", "cpu_ms_month = 1000")).await;
    h2.fake.lock().unwrap().cpu_usec = 0;
    let mut rec2 = Rec::new(&h2);
    for task in ["p1", "p2", "p3"] {
        let n = h2.create(me, json!({"task": task, "persistent": true})).await;
        h2.stop(me, &n).await;
    }
    rec2.step(me, post("/v1/sandboxes", json!({"task": "p4", "persistent": true})))
        .await;
    h2.fake.lock().unwrap().cpu_usec = 1_433_000;
    let n = h2.create(me, json!({"task": "busy"})).await;
    h2.stop(me, &n).await;
    rec2.step(me, post("/v1/sandboxes", json!({}))).await;
    rec.steps.extend(rec2.steps);
    // The operator's drain switch is on: a create is refused with its own word and `until`, and the
    // client's status shows the switch (`start_ctl`'s control socket turns it on; it is not recorded).
    let h3 = start_ctl_with(|s| s).await;
    let r = h3.ctl("PUT", "/control/v1/drain", Some(json!({"reason": "kernel upgrade, back by 14:00", "for_secs": 3600}))).await;
    assert_eq!(r.status, 200);
    let mut rec3 = Rec::new(&h3);
    rec3.step(me, post("/v1/sandboxes", json!({}))).await;
    rec.steps.extend(rec3.steps);
    rec.finish("bot-refusals");
}

/// A create whose grant the host refused (HS-9): the client's own grant and
/// the gateway's closed word come back as `broker_grant_refused`, never a
/// name the create did not ask for. A create that names no grant is made with
/// capabilities on all the same, and a runner without them fails it as any
/// other runner failure. The word is a create's alone: a resume refused for a
/// grant is answered as it was before, `boot_failed`. The client is `chatbot-a`
/// with the grants deploy/config.toml has commented out (its runner example
/// has capabilities off), written here.
#[tokio::test]
async fn bot_grant_refused() {
    let h = start_with(|s| {
        format!(
            "{}\n\
            [clients.chatbot-a.scopes.repo]\n\
            repos = [\"example-org/example-repo\"]\n\
            [clients.chatbot-a.grants.\"git.fetch\"]\n\
            scope = \"repo\"\n\
            [clients.chatbot-a.grants.\"git.push\"]\n\
            scope = \"repo\"\n\
            limits = {{ per_minute = 5 }}\n\
            [clients.chatbot-a.grants.\"github.pr\"]\n\
            scope = \"repo\"\n",
            real_config(s)
        )
    })
    .await;
    let mut rec = Rec::new(&h);
    let create = json!({"task": "push", "grants": ["git.push"]});
    let refused = |code: &str, message: &str, grant: Option<&str>| {
        let mut error = json!({"code": code, "message": message});
        if let Some(g) = grant {
            error["grant"] = json!(g);
            error["word"] = json!("unknown_capability");
        }
        Some(("POST /v1/vms ".to_string(), 400, json!({"error": error})))
    };
    // The gateway's menu has no `git.push`: its word comes back with the grant.
    h.fake.lock().unwrap().fail_on = refused("grant_refused", "capability registration failed: the gateway refused a grant", Some("git.push"));
    rec.step("chatbot-a", post("/v1/sandboxes", create.clone())).await;
    // The runner has no capability setup: `unavailable`, with the grant.
    h.fake.lock().unwrap().fail_on = refused("no_capabilities", "capabilities are not configured on this runner", None);
    rec.step("chatbot-a", post("/v1/sandboxes", create.clone())).await;
    // The runner names a grant the create did not ask for: today's 502, nothing of the name.
    h.fake.lock().unwrap().fail_on = refused("grant_refused", "capability registration failed: the gateway refused a grant", Some("github.pr"));
    rec.step("chatbot-a", post("/v1/sandboxes", create)).await;
    // A create that names no grant still has capabilities on (the client has grants, to add while
    // it runs): the runner without them fails it, 502 with the runner's code.
    h.fake.lock().unwrap().fail_on = refused("no_capabilities", "capabilities are not configured on this runner", None);
    rec.step("chatbot-a", post("/v1/sandboxes", json!({"task": "push", "persistent": true}))).await;
    // A resume the gateway refuses a grant of: the answer is the runner's of before, `boot_failed`.
    let r = rec.step("chatbot-a", post("/v1/sandboxes", json!({"task": "push", "grants": ["git.fetch"], "persistent": true}))).await;
    let name = r.json()["name"].as_str().unwrap().to_string();
    rec.step("chatbot-a", post(&sb(&name, "/stop"), json!({}))).await;
    let vm_id = h.vm_id(&name);
    h.fake.lock().unwrap().fail_on = Some((
        format!("POST /v1/vms/{vm_id}/start "),
        400,
        json!({"error": {"code": "grant_refused", "message": "capability registration failed: the gateway refused a grant", "grant": "git.fetch", "word": "unknown_capability"}}),
    ));
    rec.step("chatbot-a", post(&sb(&name, "/resume"), json!({}))).await;
    rec.finish("bot-grant-refused");
}
