//! The order a call is judged in, and what is counted, held and written by the time it ends
//! (HS-293): for two refusals that both apply, which one answers; and after each way a call can
//! end, its place in flight, its minute, its day, the room its body took, its count and its row.
//! `gateway.rs`, `credentials.rs`, `pulls.rs` and `own.rs` have each check by itself.

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use hostside_gateway::config::Config;
use hostside_gateway::store::{self, AuditRow};
use hostside_gateway::{start, Running};
use hostside_runner::cap::{CapRegistry, Principal};

mod common;
use common::hub::Hub;
use common::{app_pem, call, parse, request, uid, until, Reply};

/// Every ceiling's `per_minute` is high: a test that needs a low one says so in its grant.
/// `t.big` and `t.patient` take a body as large as one caller's whole share of the room for
/// bodies, so a call of theirs that says no length is admitted only while its caller holds none.
const MENU: &str = r#"
[upstreams.tool]
kind = "unix"
socket = "@DIR@/tool.sock"
timeout_secs = 1

[upstreams.patient]
kind = "unix"
socket = "@DIR@/tool.sock"
timeout_secs = 60

[upstreams.hub]
kind = "github_app"
app_id = 4242
installations = { "example-org" = 11 }
private_key_file = "@DIR@/app.pem"
api_base = "http://@HUB@"
git_base = "http://@HUB@"
allow_private = true
timeout_secs = 60

[upstreams.plain]
kind = "http"
base = "http://@HUB@/static"
auth = { kind = "bearer_file", file = "@DIR@/bearer" }
allow_private = true
timeout_secs = 60

[capabilities."t.tool"]
kind = "backend"
upstream = "tool"
methods = ["GET", "POST"]
allow_prefixes = ["/echo", "/hang"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 16, response_max_bytes = 4096 }

[capabilities."t.held"]
kind = "backend"
upstream = "tool"
methods = ["GET"]
allow_prefixes = ["/"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 16, response_max_bytes = 4096 }

[capabilities."t.big"]
kind = "backend"
upstream = "tool"
methods = ["POST"]
allow_prefixes = ["/"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 16777216, response_max_bytes = 4096 }

[capabilities."t.patient"]
kind = "backend"
upstream = "patient"
methods = ["POST"]
allow_prefixes = ["/"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 16777216, response_max_bytes = 1048576 }

[capabilities."t.quick"]
kind = "backend"
upstream = "patient"
methods = ["POST"]
allow_prefixes = ["/"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 16777216, response_max_bytes = 4096, max_secs = 1 }

[capabilities."t.three"]
kind = "backend"
upstream = "patient"
methods = ["POST"]
allow_prefixes = ["/"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 16, response_max_bytes = 4096, max_secs = 3 }

[capabilities."plain.post"]
kind = "http_route"
upstream = "plain"
methods = ["POST"]
path_template = "/items/{id}"
allow_headers = ["content-type"]
body_keys = ["text"]
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, body_max_bytes = 64, response_max_bytes = 4096 }

[capabilities."git.push"]
kind = "git_push"
upstream = "hub"
permissions = { contents = "write" }
branch_prefix = "bot/"
ceiling = { per_day = 1000, per_minute = 1000, concurrent = 8, pack_max_bytes = 4096, response_max_bytes = 4096 }

[capabilities."pr.read"]
kind = "http_route"
upstream = "hub"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "read" }
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 64, response_max_bytes = 4096 }

[capabilities."pr.comment"]
kind = "http_route"
upstream = "hub"
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "write" }
allow_headers = ["content-type"]
body_keys = ["body"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 64, response_max_bytes = 4096 }
"#;

const KEY_TEXT: &str = "the-gateways-own-bearer";
const REPO: &str = "example-org/one";
const CHUNKED: (&str, &str) = ("Transfer-Encoding", "chunked");
/// A chunked body of two bytes, whole.
const HI: &[u8] = b"2\r\nhi\r\n0\r\n\r\n";

/// The paths the tool was asked for, by every test here: each looks for its own.
static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn tool_saw(path: &str) -> usize {
    SEEN.lock().unwrap().iter().filter(|p| *p == path).count()
}

async fn tool(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_string();
    let _ = req.into_body().collect().await;
    SEEN.lock().unwrap().push(path.clone());
    if path.starts_with("/hang") {
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    let size = match path.as_str() {
        "/large" => 64 << 10,
        "/hold" => 900 << 10,
        _ => 4,
    };
    Ok(Response::new(Full::new(Bytes::from(vec![b'd'; size]))))
}

fn spawn_tool(path: &Path) {
    let listener = UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(stream), service_fn(tool)).await;
            });
        }
    });
}

struct Rig {
    dir: tempfile::TempDir,
    cfg: Config,
    running: Running,
    reg: Arc<CapRegistry>,
    hub: Hub,
}

impl Rig {
    async fn new(grants: Value) -> Rig {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap().to_string();
        for (name, text) in [("app.pem", app_pem()), ("bearer", KEY_TEXT.to_string())] {
            std::fs::write(dir.path().join(name), text).unwrap();
            std::fs::set_permissions(dir.path().join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let hub = Hub::start(None, None, &[("example-org", 11)]).await;
        hub.pull(REPO, 7, "bot/fix", Some(100), 100);
        let text = format!(
            "db_path = \"{d}/audit.db\"\n[listen]\nfront_sock = \"{d}/front.sock\"\nregister_sock = \"{d}/register.sock\"\nrunner_uid = {}\n{}",
            uid(),
            MENU.replace("@HUB@", &hub.authority()).replace("@DIR@", &d),
        );
        let cfg = Config::parse(&text).unwrap_or_else(|e| panic!("{e:?}"));
        spawn_tool(&dir.path().join("tool.sock"));
        let running = start(&cfg).await.unwrap();
        running.gateway.net.minter.set_new_waits(&[]);
        let reg = CapRegistry::new(dir.path().join("register.sock"), Some(uid()));
        let rig = Rig { dir, cfg, running, reg, hub };
        rig.grant(grants).await;
        rig
    }

    async fn grant(&self, grants: Value) {
        let principal = Principal { client: "agent-a".into(), sandbox: "sw-a-1".into(), session: "s-1".into(), trusted: false };
        self.reg.set_menu(3, uid(), principal, grants).await.unwrap();
    }

    fn front(&self) -> PathBuf {
        self.dir.path().join("front.sock")
    }

    async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        call(&self.front(), &request(method, path, headers, body)).await
    }

    /// A request, or a part of one, on a connection left open.
    async fn open(&self, bytes: &[u8]) -> UnixStream {
        let mut s = UnixStream::connect(self.front()).await.unwrap();
        s.write_all(bytes).await.unwrap();
        s
    }

    fn inflight(&self) -> u64 {
        self.running.gateway.quotas.inflight()
    }

    async fn idle(&self) {
        until("every call has given its place back", || self.inflight() == 0).await;
    }

    /// What `cap` has taken of today.
    async fn day(&self, cap: &str) -> u64 {
        self.running.gateway.store.used_today("agent-a").await.get(cap).copied().unwrap_or(0)
    }

    /// The session's counts of `cap`: granted, and each refusal's word.
    async fn counts(&self, cap: &str) -> (u64, Value) {
        let all = serde_json::to_value(self.reg.counts(3).await.unwrap()).unwrap();
        (all[cap]["granted"].as_u64().unwrap_or(0), all[cap].get("refused").cloned().unwrap_or(json!({})))
    }

    /// The audit's rows, oldest first.
    async fn rows(&self) -> Vec<AuditRow> {
        self.running.gateway.store.flush().await;
        store::read(&self.cfg.db_path, &store::Query { limit: 1000, ..Default::default() }).unwrap()
    }

    /// The room for bodies is free: a call that takes its caller's whole share is admitted.
    /// (Not counted by a test: it is a call of `t.big` at a path of its own.)
    async fn room_is_free(&self, after: &str) {
        let r = self.send("POST", "/call/t.big/room", &[CHUNKED], HI).await;
        assert_eq!(r.refusal(), (200, "-"), "after {after}, the room is still held: {}", r.text());
        self.idle().await;
    }
}

/// A row as these tests compare it: capability, target, outcome, end, status, the request's bytes.
fn brief(r: &AuditRow) -> (&str, &str, &str, &str, u16, u64) {
    (r.capability.as_str(), r.target.as_str(), r.outcome.as_str(), r.end, r.status, r.req_bytes)
}

/// The whole of a refusal, as its caller is sent it: the two headers the gateway writes (and the
/// connection's own), and a body of the word and one sentence. A key or a word of an upstream's
/// has nowhere to be.
fn is_refusal(r: &Reply, status: u16, word: &str, message: &str) {
    assert_eq!((r.refusal(), r.json()), ((status, word), json!({"error": word, "message": message})), "{}", r.text());
    let mut names: Vec<&str> = r.headers.iter().map(|(n, _)| n.as_str()).filter(|n| !matches!(*n, "connection" | "content-length" | "date")).collect();
    names.sort_unstable();
    assert_eq!(names, ["capability-refusal", "content-type"], "{}", r.text());
}

const HTTP_11: &str = "HTTP/1.1 only";
const CLAIM: &str = "a Capability-* header reached the gateway from a guest's front";
const PLAIN_PATH: &str = "the path is not plain: no %, no \\, no empty, . or .. segment";
const METHOD: &str = "this capability does not take that method";
const OUTSIDE: &str = "that path is outside this capability; use a path it covers (see GET /_grants), no other path will work";
const MINUTE: &str = "this capability's calls per minute are used up";
const PLACES: &str = "too many of this capability's calls are in flight";
const DAY: &str = "this capability's calls for today are used up (the count starts again at 00:00 UTC) or could not be counted just now";
const ROOM: &str = "this caller is holding too many request bodies; try again";
const REVOKED: &str = "the grant was withdrawn while the call was in flight";
const NOT_WHOLE: &str = "the request body did not arrive whole";

fn not_held(cap: &str) -> String {
    format!("this sandbox does not hold the capability {cap} now: its grants are set by whoever made the sandbox and are listed at GET /_grants, so retrying will not help unless its grants change")
}

/// Whose a limit is, as a refusal for it says.
const MENUS: &str = "this capability's ceiling on the host's menu";
const SANDBOXS: &str = "this sandbox's own limit";

/// A refusal for a limit: its sentence ends with the limit, its unit and whose it is.
fn is_limit(r: &Reply, status: u16, word: &str, message: &str, limit: &str, whose: &str) {
    is_refusal(r, status, word, &format!("{message} ({limit}: {whose})"));
}

/// Two faults in one request: the step that comes first answers, and it alone is counted and
/// written. None of these is given a place, a minute or a unit of the day.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_faults_the_earlier_step_answers_and_nothing_is_spent() {
    let rig = Rig::new(json!({"t.tool": {"limits": {"per_minute": 1, "concurrent": 1, "per_day": 1}}})).await;
    let over = &[b'x'; 17][..];
    let claim = ("Capability-Client", "admin");
    let old = |path: &str, header: &str| format!("GET {path} HTTP/1.0\r\n{header}\r\n").into_bytes();
    let others = "(others)";
    // What is asked, what is answered, and the row's capability, target and method.
    type Case<'a> = (&'a str, Vec<u8>, (u16, &'a str, String), (&'a str, &'a str, &'a str));
    let cases: Vec<Case> = vec![
        ("version, claim", old("/call/t.tool/echo", "Capability-Client: admin\r\n"), (400, "bad_request", HTTP_11.into()), (others, "", "GET")),
        ("version, grants page", old("/_grants", ""), (400, "bad_request", HTTP_11.into()), (others, "", "GET")),
        ("claim, grants page", request("GET", "/_grants", &[claim], b""), (500, "other", CLAIM.into()), (others, "", "GET")),
        ("claim, grants page's method", request("POST", "/_grants", &[claim], b""), (500, "other", CLAIM.into()), (others, "", "POST")),
        ("claim, path", request("GET", "/call/t.tool//echo", &[claim], b""), (500, "other", CLAIM.into()), (others, "", "GET")),
        ("claim, grant", request("GET", "/call/t.held/x", &[claim], b""), (500, "other", CLAIM.into()), (others, "", "GET")),
        ("path, grant", request("GET", "/call/t.held//x", &[], b""), (400, "bad_request", PLAIN_PATH.into()), (others, "", "GET")),
        ("path, grant, no such name", request("GET", "/call/no.such//x", &[], b""), (400, "bad_request", PLAIN_PATH.into()), (others, "", "GET")),
        ("grant, method", request("DELETE", "/call/t.held/x", &[], b""), (403, "not_granted", not_held("t.held")), ("t.held", "", "DELETE")),
        ("grant, size", request("POST", "/call/t.held/x", &[], over), (403, "not_granted", not_held("t.held")), ("t.held", "", "POST")),
        ("grant, no such name", request("POST", "/call/no.such/x", &[], over), (403, "not_granted", not_held("no.such")), (others, "", "POST")),
        ("method, path outside", request("DELETE", "/call/t.tool/other", &[], b""), (405, "bad_request", METHOD.into()), ("t.tool", "/other", "DELETE")),
        ("method, size", request("DELETE", "/call/t.tool/echo", &[], over), (405, "bad_request", METHOD.into()), ("t.tool", "/echo", "DELETE")),
        ("path outside, query", request("GET", "/call/t.tool/other?q=1", &[], b""), (403, "scope", OUTSIDE.into()), ("t.tool", "/other", "GET")),
        ("path outside, size", request("POST", "/call/t.tool/other", &[], over), (403, "scope", OUTSIDE.into()), ("t.tool", "/other", "POST")),
        ("query, size", request("POST", "/call/t.tool/echo?q=1", &[], over), (400, "bad_request", "this capability does not take the query key \"q\"".into()), ("t.tool", "/echo", "POST")),
    ];
    for (what, bytes, (status, word, message), _) in &cases {
        let r = call(&rig.front(), bytes).await;
        assert_eq!((r.refusal(), r.json()["message"].as_str()), ((*status, *word), Some(message.as_str())), "{what}");
        is_refusal(&r, *status, word, message);
    }
    let rows = rig.rows().await;
    assert_eq!(rows.len(), cases.len(), "a row a refusal: {rows:?}");
    for (row, (what, _, (status, word, _), (cap, target, method))) in rows.iter().zip(&cases) {
        let supplier = (*cap != others).then_some("host");
        assert_eq!(brief(row), (*cap, *target, format!("refused:{word}").as_str(), "refused", *status, 0), "{what}");
        assert_eq!((row.method.as_str(), row.supplier.map(|s| s.word())), (*method, supplier), "{what}");
    }
    assert_eq!((rig.inflight(), rig.day("t.tool").await), (0, 0));
    // The one call of its minute, its day and its one place are all still there.
    assert_eq!(rig.send("GET", "/call/t.tool/echo", &[], b"").await.status, 200);
}

/// A slot cleared after its connection was taken and before its request was read: nobody's call
/// is refused and counted as a stranger's, and has no row, since there is nobody to name in one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_whose_slot_has_gone_is_nobodys() {
    let rig = Rig::new(json!({"t.tool": {}})).await;
    let mut s = rig.open(b"GET /call/t.tool/echo HTTP/1.0\r\n").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    rig.reg.clear(3).await;
    s.write_all(b"Capability-Client: admin\r\n\r\n").await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    is_refusal(&parse(&raw), 403, "not_granted", "no sandbox is registered for this connection");
    assert_eq!(rig.running.gateway.metrics.unknown_callers.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert!(rig.rows().await.is_empty());
}

/// The size a body says it has is judged before the minute and the place; one that says none is
/// read only after both, and has spent its minute when it turns out too large.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_said_size_comes_before_the_minute_and_an_unsaid_one_after_it() {
    let rig = Rig::new(json!({"t.tool": {"limits": {"per_minute": 2, "concurrent": 1}}})).await;
    let over = &[b'x'; 17][..];
    let unsaid = b"11\r\nxxxxxxxxxxxxxxxxx\r\n0\r\n\r\n";
    for _ in 0..3 {
        is_limit(&rig.send("POST", "/call/t.tool/echo/size", &[], over).await, 413, "too_large", "the request body is over this capability's limit", "16 bytes", MENUS);
    }
    // The first of the minute: read, found too large, and spent. Its place is free again.
    assert_eq!(rig.send("POST", "/call/t.tool/echo/size", &[CHUNKED], unsaid).await.refusal(), (413, "too_large"));
    assert_eq!(rig.inflight(), 0);

    // The second is in flight. A said size is still judged first; then the place, before the minute.
    let held = rig.open(&request("GET", "/call/t.tool/hang/size", &[], b"")).await;
    until("the tool has the call", || tool_saw("/hang/size") == 1).await;
    assert_eq!(rig.send("POST", "/call/t.tool/echo/size", &[], over).await.refusal(), (413, "too_large"));
    is_limit(&rig.send("POST", "/call/t.tool/echo/size", &[CHUNKED], unsaid).await, 429, "concurrency", PLACES, "1 at once", SANDBOXS);
    drop(held);
    rig.idle().await;

    // The minute is used up: said first, then the minute, and nothing is read for it.
    assert_eq!(rig.send("POST", "/call/t.tool/echo/size", &[], over).await.refusal(), (413, "too_large"));
    is_limit(&rig.send("POST", "/call/t.tool/echo/size", &[CHUNKED], unsaid).await, 429, "rate_limit", MINUTE, "2 a minute", SANDBOXS);
    assert_eq!((rig.inflight(), rig.day("t.tool").await), (0, 1), "the call in flight alone took a unit");
    assert_eq!(rig.counts("t.tool").await, (1, json!({"too_large": 6, "concurrency": 1, "rate_limit": 1})));
    assert_eq!(tool_saw("/echo/size"), 0);
}

/// The room for a body is asked for after the minute is spent, and a refusal for want of it
/// gives the call's place back and leaves the holder's room alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_with_no_room_has_spent_its_minute_and_holds_no_place() {
    let rig = Rig::new(json!({"t.big": {}, "t.patient": {"limits": {"per_minute": 2}}})).await;
    let head = request("POST", "/call/t.big/room-held", &[CHUNKED], b"");
    let holder = rig.open(&head).await;
    until("the holder's body is awaited", || rig.inflight() == 1).await;
    for _ in 0..2 {
        is_refusal(&rig.send("POST", "/call/t.patient/x", &[CHUNKED], HI).await, 429, "concurrency", ROOM);
        assert_eq!(rig.inflight(), 1, "the holder's place alone");
    }
    // Both of the minute's calls are spent, and that is said before the room is asked for.
    assert_eq!(rig.send("POST", "/call/t.patient/x", &[CHUNKED], HI).await.refusal(), (429, "rate_limit"));
    assert_eq!(rig.day("t.patient").await, 0);
    drop(holder);
    rig.idle().await;
    rig.room_is_free("its holder hung up").await;
}

/// Each way a body can fail to be read: the place and the room are free, the day is whole, and
/// there is one count and one row, whose bytes are none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_that_is_not_read_gives_everything_back_but_its_minute() {
    let grants = json!({"t.big": {}, "t.patient": {}, "t.quick": {"limits": {"per_minute": 900, "concurrent": 7, "response_max_bytes": 4000}}});
    let rig = Rig::new(grants.clone()).await;
    let answered = |mut s: UnixStream| async move {
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw)).await.expect("never answered").unwrap();
        parse(&raw)
    };
    let part = |cap: &str| request("POST", &format!("/call/{cap}/unread"), &[CHUNKED], b"2\r\nhi\r\n");

    // It does not come in the exchange's time.
    let s = rig.open(&part("t.quick")).await;
    is_limit(&answered(s).await, 408, "bad_request", "the request body did not arrive in time", "1 seconds", MENUS);
    assert_eq!(rig.inflight(), 0);
    rig.room_is_free("a body that came too late").await;

    // It is not a body.
    let r = rig.send("POST", "/call/t.patient/unread", &[CHUNKED], b"2\r\nhi\r\nzz\r\n").await;
    is_refusal(&r, 400, "bad_request", NOT_WHOLE);
    assert_eq!(rig.inflight(), 0);
    rig.room_is_free("a body that broke off").await;

    // Its grant goes.
    let s = rig.open(&part("t.patient")).await;
    until("its body is awaited", || rig.inflight() == 1).await;
    rig.grant(json!({"t.big": {}})).await;
    is_refusal(&answered(s).await, 403, "revoked", REVOKED);
    assert_eq!(rig.inflight(), 0);
    rig.room_is_free("a revoke").await;
    rig.grant(grants).await;

    let bad = "refused:bad_request";
    let rows = rig.rows().await;
    let of = rows.iter().filter(|r| r.target == "/unread").map(brief).collect::<Vec<_>>();
    assert_eq!(of, [("t.quick", "/unread", bad, "refused", 408, 0), ("t.patient", "/unread", bad, "refused", 400, 0), ("t.patient", "/unread", "refused:revoked", "refused", 403, 0)]);
    assert_eq!((rig.day("t.quick").await, rig.day("t.patient").await, tool_saw("/unread")), (0, 0, 0));

    // Its caller hangs up: no unit, and never the tool's.
    let s = rig.open(&part("t.patient")).await;
    until("its body is awaited", || rig.inflight() == 1).await;
    drop(s);
    rig.idle().await;
    rig.room_is_free("a caller that hung up mid-body").await;
    assert_eq!((rig.day("t.patient").await, tool_saw("/unread")), (0, 0));
    assert_eq!(rig.counts("t.patient").await.0, 0, "never counted as granted");
}

/// What a body says is judged before the day's count, which is taken before anything is asked
/// of an upstream, a token's mint among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_is_judged_then_the_day_is_counted_then_the_upstream_is_asked() {
    let day = |n: u64| json!({"scope": {"repos": [REPO]}, "limits": {"per_day": n}});
    let rig = Rig::new(json!({"plain.post": {"limits": {"per_day": 1}}, "git.push": day(1), "pr.comment": day(1), "t.big": {}})).await;
    let post = |body: &'static [u8]| rig.send("POST", "/call/plain.post/items/1", &[], body);
    let (good, bad) = (&br#"{"text":"a"}"#[..], &br#"{"other":"a"}"#[..]);
    let push_type = ("Content-Type", "application/x-git-receive-pack-request");
    // One new branch outside the prefix, and an empty pack.
    let line = format!("{} {} refs/heads/main\0report-status", "0".repeat(40), "1".repeat(40));
    let mut push = format!("{:04x}{line}0000PACK", line.len() + 4).into_bytes();
    push.extend_from_slice(&[0, 0, 0, 2, 0, 0, 0, 0]);
    push.extend_from_slice(&[0; 20]);

    // Refused for what they say: nothing of the day, and nothing asked of anyone.
    assert_eq!(post(bad).await.refusal(), (422, "content"));
    let r = rig.send("POST", &format!("/call/git.push/{REPO}/git-receive-pack"), &[push_type], &push).await;
    assert_eq!(r.refusal(), (403, "scope"), "{}", r.text());
    assert_eq!(rig.send("POST", &format!("/call/git.push/{REPO}/git-receive-pack"), &[push_type], b"nonsense").await.refusal(), (400, "bad_request"));
    assert_eq!((rig.day("plain.post").await, rig.day("git.push").await, rig.hub.seen().len()), (0, 0, 0));

    // The day's one unit is spent, and what a body says is still judged first.
    assert_eq!(post(good).await.status, 200);
    let sent = rig.hub.seen();
    assert_eq!((sent.len(), sent[0].header("authorization")), (1, Some(format!("Bearer {KEY_TEXT}").as_str())));
    assert_eq!(post(bad).await.refusal(), (422, "content"));
    is_refusal(&post(good).await, 429, "quota", DAY);
    assert_eq!(rig.hub.seen().len(), 1, "nothing was asked for a call the day has no unit for");

    // The same of a call that would mint a token and ask whose pull request it is.
    let comment = || rig.send("POST", "/call/pr.comment/repos/example-org/one/issues/7/comments", &[], br#"{"body":"a"}"#);
    assert_eq!(comment().await.status, 200);
    let before = rig.hub.seen().len();
    rig.running.gateway.net.minter.flush();
    is_refusal(&comment().await, 429, "quota", DAY);
    assert_eq!(rig.hub.seen().len(), before, "no mint, no question, no call");

    // Every row of a body that was read says its size, whichever step refused it.
    rig.idle().await;
    let rows = rig.rows().await;
    let of = |cap: &str| rows.iter().filter(|r| r.capability == cap).map(|r| (r.outcome.as_str(), r.status, r.req_bytes)).collect::<Vec<_>>();
    assert_eq!(of("plain.post"), [("refused:content", 422, 13), ("granted", 200, 12), ("refused:content", 422, 13), ("refused:quota", 429, 12)]);
    assert_eq!(of("git.push"), [("refused:scope", 403, push.len() as u64), ("refused:bad_request", 400, 8)]);
    rig.room_is_free("bodies refused for what they say, and for the day").await;
    assert_eq!(rig.counts("plain.post").await, (1, json!({"content": 2, "quota": 1})));
}

/// A call its upstream was asked about and that is refused all the same: one unit of the day,
/// one count, as refused and never as granted too, one row, and the place and the room free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_refused_after_it_was_sent_is_counted_once_and_holds_nothing() {
    // Whose each limit is differs, so that a refusal naming the wrong one's owner shows.
    let rig = Rig::new(json!({"t.big": {"limits": {"response_max_bytes": 4000}}, "t.patient": {}, "t.quick": {"limits": {"per_minute": 900, "concurrent": 7, "response_max_bytes": 4000}}})).await;
    // No head in the upstream's own time; none in the exchange's; an answer too large.
    let r = rig.send("POST", "/call/t.big/hang/late", &[CHUNKED], HI).await;
    is_refusal(&r, 504, "upstream_timeout", "the tool behind this capability did not answer in time");
    assert_eq!(rig.inflight(), 0);
    rig.room_is_free("an upstream's timeout").await;
    let r = rig.send("POST", "/call/t.quick/hang/late", &[CHUNKED], HI).await;
    is_limit(&r, 504, "upstream_timeout", "no answer within the exchange's time", "1 seconds", MENUS);
    assert_eq!(rig.inflight(), 0);
    rig.room_is_free("the exchange's timeout").await;
    let r = rig.send("POST", "/call/t.big/large", &[CHUNKED], HI).await;
    is_limit(&r, 502, "too_large", "the tool's answer is over this capability's limit", "4000 bytes", SANDBOXS);
    assert_eq!(rig.inflight(), 0);
    rig.room_is_free("an answer too large").await;
    // Its grant goes while the upstream is asked.
    let mut s = rig.open(&request("POST", "/call/t.patient/hang/gone", &[CHUNKED], HI)).await;
    until("the tool has the call", || tool_saw("/hang/gone") == 1).await;
    rig.grant(json!({"t.big": {}, "t.quick": {}})).await;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    is_refusal(&parse(&raw), 403, "revoked", REVOKED);
    assert_eq!(rig.inflight(), 0);
    rig.room_is_free("a revoke").await;

    let late = "refused:upstream_timeout";
    let rows = rig.rows().await;
    let of = rows.iter().filter(|r| r.target != "/room").map(brief).collect::<Vec<_>>();
    assert_eq!(
        of,
        [
            ("t.big", "/hang/late", late, "refused", 504, 2),
            ("t.quick", "/hang/late", late, "refused", 504, 2),
            ("t.big", "/large", "refused:too_large", "refused", 502, 2),
            ("t.patient", "/hang/gone", "refused:revoked", "refused", 403, 2),
        ]
    );
    // (t.big's four granted are the looks at the room.)
    assert_eq!(rig.counts("t.big").await, (4, json!({"upstream_timeout": 1, "too_large": 1})));
    assert_eq!(rig.counts("t.quick").await, (0, json!({"upstream_timeout": 1})));
    assert_eq!(rig.counts("t.patient").await, (0, json!({"revoked": 1})));
    assert_eq!((rig.day("t.big").await, rig.day("t.quick").await, rig.day("t.patient").await), (6, 1, 1));
}

/// A caller that hangs up while the day is counted: no unit is kept, no count, no row, nothing
/// sent, and the place and the room are free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_hangs_up_while_the_day_is_counted_leaves_nothing() {
    let rig = Rig::new(json!({"t.big": {}})).await;
    // The store cannot write while another connection holds the database's write lock.
    let lock = rusqlite::Connection::open(&rig.cfg.db_path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let s = rig.open(&request("POST", "/call/t.big/counted", &[CHUNKED], HI)).await;
    until("the call is in flight", || rig.inflight() == 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rig.inflight(), 1, "waiting for the store");
    drop(s);
    rig.idle().await;
    lock.execute_batch("COMMIT").unwrap();
    drop(lock);
    assert!(rig.rows().await.is_empty());
    assert_eq!((rig.day("t.big").await, tool_saw("/counted")), (0, 0));
    assert_eq!(rig.counts("t.big").await, (0, json!({})));
    rig.room_is_free("a caller that hung up while its day was counted").await;
}

/// A caller that hangs up while an upstream is asked, for the call itself, for a token or for
/// whose pull request it is: the call is counted as granted, its row says it broke off and how
/// many bytes were read of it, its unit is kept, and it holds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_hangs_up_while_an_upstream_is_asked_is_counted_and_holds_nothing() {
    let pulls = json!({"scope": {"repos": [REPO]}});
    let rig = Rig::new(json!({"t.big": {}, "t.patient": {}, "pr.read": pulls, "pr.comment": pulls})).await;
    let s = rig.open(&request("POST", "/call/t.patient/hang/up", &[CHUNKED], HI)).await;
    until("the tool has the call", || tool_saw("/hang/up") == 1).await;
    drop(s);
    rig.idle().await;
    rig.room_is_free("a caller that hung up on a tool").await;

    let comment = request("POST", "/call/pr.comment/repos/example-org/one/issues/7/comments", &[], br#"{"body":"a"}"#);
    let read = "/call/pr.read/repos/example-org/one/pulls/7";
    // The mint of the token is waited for.
    let gate = Arc::new(tokio::sync::Notify::new());
    rig.hub.knob(|k| k.mint_gate = Some(Arc::clone(&gate)));
    let s = rig.open(&comment).await;
    until("the mint is asked", || rig.hub.mints().len() == 1).await;
    drop(s);
    rig.idle().await;
    rig.hub.knob(|k| k.mint_gate = None);
    gate.notify_one();
    rig.room_is_free("a caller that hung up on a mint").await;

    // A read remembers whose pull request it is; a write asks again, and its caller hangs up on
    // the question. What was remembered is forgotten, so the next read asks.
    let questions = || rig.hub.calls().iter().filter(|s| s.header("accept") == Some("application/vnd.github+json")).count();
    assert_eq!(rig.send("GET", read, &[], b"").await.status, 200);
    assert_eq!(rig.send("GET", read, &[], b"").await.status, 200);
    assert_eq!(questions(), 1, "remembered");
    rig.hub.knob(|k| k.api_gate = Some(Arc::new(tokio::sync::Notify::new())));
    let s = rig.open(&comment).await;
    until("the question is asked", || questions() == 2).await;
    drop(s);
    rig.idle().await;
    rig.hub.knob(|k| k.api_gate = None);
    assert_eq!(rig.send("GET", read, &[], b"").await.status, 200);
    assert_eq!(questions(), 3, "forgotten, and asked again");
    rig.room_is_free("a caller that hung up on a question").await;

    let rows = rig.rows().await;
    let of = |cap: &str| rows.iter().filter(|r| r.capability == cap).map(brief).collect::<Vec<_>>();
    assert_eq!(of("t.patient"), [("t.patient", "/hang/up", "granted", "error", 0, 2)]);
    let broke_off = ("pr.comment", "/repos/example-org/one/issues/7/comments", "granted", "error", 0, 12);
    assert_eq!(of("pr.comment"), [broke_off, broke_off]);
    assert_eq!(rig.counts("t.patient").await, (1, json!({})));
    assert_eq!(rig.counts("pr.comment").await, (2, json!({})));
    assert_eq!((rig.day("t.patient").await, rig.day("pr.comment").await), (1, 2));
}

/// A call's place is held until its answer has ended, and its body's room only until the answer
/// has begun.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_room_is_free_once_the_answer_begins_and_the_place_once_it_ends() {
    let rig = Rig::new(json!({"t.big": {}, "t.patient": {"limits": {"concurrent": 1}}})).await;
    // A body the size of the caller's whole share, and an answer it does not read. (The answer is
    // larger than what the sockets between take, or the call would end by itself.)
    let mut s = rig.open(&request("POST", "/call/t.patient/hold", &[CHUNKED], HI)).await;
    let mut first = [0u8; 16];
    s.read_exact(&mut first).await.unwrap();
    assert!(first.starts_with(b"HTTP/1.1 200"));
    assert_eq!(rig.inflight(), 1, "its answer has not ended");
    assert_eq!(rig.send("POST", "/call/t.patient/hold", &[CHUNKED], HI).await.refusal(), (429, "concurrency"));
    assert_eq!(rig.send("POST", "/call/t.big/room", &[CHUNKED], HI).await.status, 200, "its body's room is free");
    drop(s);
    rig.idle().await;
}

/// While its upstream is asked, a call holds the room its body turned out to need: a small body
/// is still held, and the rest of what was taken for one that did not say its size is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_on_its_way_holds_the_room_it_needs_and_no_more() {
    let rig = Rig::new(json!({"t.big": {}, "t.patient": {}, "t.tool": {}})).await;
    let held = rig.open(&request("POST", "/call/t.patient/hang/room", &[CHUNKED], HI)).await;
    until("the tool has the call", || tool_saw("/hang/room") == 1).await;
    is_refusal(&rig.send("POST", "/call/t.big/x", &[CHUNKED], HI).await, 429, "concurrency", ROOM);
    assert_eq!(rig.send("POST", "/call/t.tool/echo/room", &[CHUNKED], HI).await.status, 200, "a small one has room beside it");
    drop(held);
    rig.idle().await;
    rig.room_is_free("the call that held it").await;
}

/// One deadline for the whole call: the time its body took to come is not given to its upstream again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_body_and_a_slow_upstream_share_the_calls_time() {
    let rig = Rig::new(json!({"t.three": {}})).await;
    let began = std::time::Instant::now();
    let mut s = rig.open(&request("POST", "/call/t.three/hang/three", &[CHUNKED], b"2\r\nhi\r\n")).await;
    tokio::time::sleep(Duration::from_millis(2000)).await;
    s.write_all(b"0\r\n\r\n").await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let took = began.elapsed();
    is_limit(&parse(&raw), 504, "upstream_timeout", "no answer within the exchange's time", "3 seconds", MENUS);
    assert!(took < Duration::from_millis(4500), "3 s for the call, and it took {took:?}");
    assert_eq!(tool_saw("/hang/three"), 1);
}
