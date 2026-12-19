//! Pull requests of one's own, end to end (proposal 0006, `H-20`, `H-21`,
//! `R-22`, `R-23`): a real `hostside-gateway`, the runner's own registration client,
//! a caller on `front.sock`, and behind the gateway the tests' code host
//! (`common::hub`) with pull requests a test puts there.
//!
//! As in `credentials.rs`, what is asserted is what the code host was sent.
//! "The stand-in saw the lookup and never the call" is the list of its
//! requests, and "nothing was asked" is that list unchanged.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use hostside_gateway::config::Config;
use hostside_gateway::{start, Running};
use hostside_runner::cap::{CapRegistry, Principal};

mod common;
use common::hub::{Hub, Seen};
use common::{app_pem, call, parse, request, uid, until, Reply};

const MENU: &str = r#"
[upstreams.hub]
kind = "github_app"
app_id = 4242
installations = { "example-org" = 11 }
private_key_file = "@DIR@/app.pem"
api_base = "http://@HUB@"
git_base = "http://@HUB@"
allow_private = true
timeout_secs = 10

[upstreams.hub-impatient]
kind = "github_app"
app_id = 4242
installations = { "example-org" = 11 }
private_key_file = "@DIR@/app.pem"
api_base = "http://@HUB@"
git_base = "http://@HUB@"
allow_private = true
timeout_secs = 1

[upstreams.plain]
kind = "http"
base = "http://@HUB@/static"
allow_private = true
timeout_secs = 10

[capabilities."pr.open"]
kind = "http_route"
upstream = "hub"
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/pulls"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
permissions = { pull_requests = "write", contents = "read" }
allow_headers = ["content-type", "accept"]
body_keys = ["title", "body", "head", "base", "draft"]
no_mentions = ["title", "body"]
github_pull_head_prefix = "bot/"
github_pull_head_key = "head"
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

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
allow_headers = ["accept"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."pr.reviews"]
kind = "http_route"
upstream = "hub"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}/reviews"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "read" }
allow_query_keys = ["per_page", "page"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."pr.review-comments"]
kind = "http_route"
upstream = "hub"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "read" }
allow_query_keys = ["per_page", "page"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."pr.comments"]
kind = "http_route"
upstream = "hub"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "read" }
allow_query_keys = ["per_page", "page"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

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
allow_headers = ["content-type", "accept"]
body_keys = ["body"]
no_mentions = ["body"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

[capabilities."pr.close"]
kind = "http_route"
upstream = "hub"
methods = ["PATCH"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "write" }
allow_headers = ["content-type", "accept"]
body_keys = ["state"]
body_values = { state = ["closed"] }
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

# A comment that may mention: the same route with no word on what its body says.
[capabilities."pr.comment.loud"]
kind = "http_route"
upstream = "hub"
methods = ["POST"]
path_template = "/repos/{owner}/{repo}/issues/{number}/comments"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "write" }
allow_headers = ["content-type", "accept"]
body_keys = ["body"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

# The same operation as pr.read, for another client's branches.
[capabilities."pr.read.other"]
kind = "http_route"
upstream = "hub"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "other/"
permissions = { pull_requests = "read" }
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

# And through an upstream that waits one second for an answer's head.
[capabilities."pr.read.impatient"]
kind = "http_route"
upstream = "hub-impatient"
methods = ["GET"]
path_template = "/repos/{owner}/{repo}/pulls/{number}"
github_owner_placeholder = "owner"
github_repo_placeholder = "repo"
github_pull_placeholder = "number"
github_pull_head_prefix = "bot/"
permissions = { pull_requests = "read" }
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

# Body rules on an API that is not GitHub's.
[capabilities."notes.post"]
kind = "http_route"
upstream = "plain"
methods = ["POST"]
path_template = "/items/{kind}/{id}"
allow_headers = ["content-type"]
body_keys = ["text"]
no_mentions = ["text"]
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }

# A body that must say one thing and may say it only one way.
[capabilities."notes.fork"]
kind = "http_route"
upstream = "plain"
methods = ["POST"]
path_template = "/forks"
allow_headers = ["content-type"]
body_keys = ["organization", "default_branch_only"]
body_require = ["organization"]
body_values = { organization = ["example-org"] }
ceiling = { per_day = 1000, per_minute = 600, concurrent = 8, body_max_bytes = 65536, response_max_bytes = 1048576 }
"#;

/// The repository every test's pull requests are in, and the id the code host gives it.
const REPO: &str = "example-org/one";
const REPO_ID: u64 = 100;
/// A fork of it.
const FORK_ID: u64 = 200;

struct Rig {
    dir: tempfile::TempDir,
    cfg: Config,
    running: Option<Running>,
    reg: Arc<CapRegistry>,
    hub: Hub,
}

impl Rig {
    async fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap().to_string();
        std::fs::write(dir.path().join("app.pem"), app_pem()).unwrap();
        std::fs::set_permissions(dir.path().join("app.pem"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let hub = Hub::start(None, None, &[("example-org", 11)]).await;
        let text = format!(
            "db_path = \"{d}/audit.db\"\n[listen]\nfront_sock = \"{d}/front.sock\"\nregister_sock = \"{d}/register.sock\"\nrunner_uid = {}\n{}",
            uid(),
            MENU.replace("@HUB@", &hub.authority()).replace("@DIR@", &d),
        );
        let cfg = Config::parse(&text).unwrap_or_else(|e| panic!("{e:?}"));
        let running = start(&cfg).await.unwrap();
        // Every token in these tests is new when it is used, and what they show of a 403 or
        // a 404 is what a call is once its token is not new: asked once, passed on. So this
        // gateway asks nothing again for a new token, but in the test that turns it on.
        running.gateway.net.minter.set_new_waits(&[]);
        let reg = CapRegistry::new(dir.path().join("register.sock"), Some(uid()));
        let rig = Rig { dir, cfg, running: Some(running), reg, hub };
        // The pull requests there are: one of the caller's own, and each way of not being one.
        rig.hub.pull(REPO, 7, "bot/fix", Some(REPO_ID), REPO_ID);
        rig.hub.pull(REPO, 8, "feature/x", Some(REPO_ID), REPO_ID);
        rig.hub.pull(REPO, 9, "bot/fix", Some(FORK_ID), REPO_ID);
        rig.hub.pull(REPO, 10, "bot/fix", None, REPO_ID);
        rig
    }

    fn front(&self) -> PathBuf {
        self.dir.path().join("front.sock")
    }

    /// Registers this process's uid as slot 3, as the runner would a guest's front.
    async fn grant(&self, grants: Value) {
        let principal = Principal { client: "agent-a".into(), sandbox: "sw-agent-a-7".into(), session: "s-41".into(), trusted: false };
        self.reg.set_menu(3, uid(), principal, grants).await.unwrap();
    }

    /// Every capability of the menu, for the one repository.
    async fn grant_all(&self) {
        let one = json!({"scope": {"repos": [REPO]}});
        let mut grants = serde_json::Map::new();
        for name in self.cfg.capabilities.keys() {
            grants.insert(name.clone(), if name.starts_with("notes.") { json!({}) } else { one.clone() });
        }
        self.grant(Value::Object(grants)).await;
    }

    async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        call(&self.front(), &request(method, path, headers, body)).await
    }

    async fn get(&self, path: &str) -> Reply {
        self.send("GET", path, &[], b"").await
    }

    async fn used(&self, cap: &str) -> u64 {
        self.get("/_grants").await.json()["capabilities"][cap]["used_today"].as_u64().unwrap()
    }

    fn gateway(&self) -> &hostside_gateway::serve::Gateway {
        &self.running.as_ref().unwrap().gateway
    }

    async fn audit(&self, n: usize) -> Vec<hostside_gateway::store::AuditRow> {
        let all = || hostside_gateway::store::read(&self.cfg.db_path, &hostside_gateway::store::Query { limit: 1000, ..Default::default() }).unwrap_or_default();
        until("the audit's rows are written", || all().len() >= n).await;
        self.gateway().store.flush().await;
        all()
    }

    /// What the code host was asked since `from` of its requests, mints left out: `METHOD path`.
    fn asked_since(&self, from: usize) -> Vec<String> {
        self.hub.seen()[from..].iter().filter(|s| !s.is_mint()).map(|s| format!("{} {}", s.method, s.target())).collect()
    }
}

/// The lookup the gateway makes for a pull request of `REPO`.
fn lookup(number: &str) -> String {
    format!("GET /repos/{REPO}/pulls/{number}")
}

/// Each route under the ownership rule: its capability, its method, its
/// path for a pull request's number, and a body it takes.
#[allow(clippy::type_complexity)]
fn routes() -> Vec<(&'static str, &'static str, fn(&str) -> String, &'static [u8])> {
    vec![
        ("pr.read", "GET", |n| format!("/repos/{REPO}/pulls/{n}"), b""),
        ("pr.reviews", "GET", |n| format!("/repos/{REPO}/pulls/{n}/reviews"), b""),
        ("pr.review-comments", "GET", |n| format!("/repos/{REPO}/pulls/{n}/comments"), b""),
        ("pr.comments", "GET", |n| format!("/repos/{REPO}/issues/{n}/comments"), b""),
        ("pr.comment", "POST", |n| format!("/repos/{REPO}/issues/{n}/comments"), br#"{"body":"done"}"#),
        ("pr.close", "PATCH", |n| format!("/repos/{REPO}/pulls/{n}"), br#"{"state":"closed"}"#),
    ]
}

fn chunked(body: &[u8], pieces: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for part in body.chunks(body.len().div_ceil(pieces).max(1)) {
        out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend_from_slice(part);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_route_reaches_a_pull_request_of_ones_own_and_no_other() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let mut said = std::collections::BTreeSet::new();

    for (cap, method, path, body) in routes() {
        let at = |n: &str| format!("/call/{cap}{}", path(n));

        // One made from a branch under the prefix, in the repository itself: reached.
        let before = rig.hub.seen().len();
        let r = rig.send(method, &at("7"), &[], body).await;
        assert_eq!(r.status, 200, "{cap}: {}", r.text());
        let asked = rig.asked_since(before);
        assert_eq!(asked.last().unwrap(), &format!("{method} {}", path("7")), "{cap}");
        // The answer is the call's own: for the read, the pull request itself.
        if cap == "pr.read" {
            assert_eq!((&r.json()["number"], &r.json()["head"]["ref"]), (&json!(7), &json!("bot/fix")));
        } else {
            assert_eq!(r.json()["target"], path("7"), "{cap}");
        }

        // Another branch's, a fork's with a branch of the same name, one whose fork is
        // gone, and one that does not exist: each asked about, and never called. The
        // other branch is the repository's own, so its head is a fact that is kept:
        // the first route asks, and the rest are refused on what is known.
        for n in ["8", "9", "10", "11"] {
            let before = rig.hub.seen().len();
            let r = rig.send(method, &at(n), &[], body).await;
            assert_eq!(r.refusal(), (403, "scope"), "{cap} #{n}: {}", r.text());
            // A read of #8 is refused on what is known; a call that writes always asks.
            let want = if n == "8" && method == "GET" && cap != "pr.read" { vec![] } else { vec![lookup(n)] };
            assert_eq!(rig.asked_since(before), want, "{cap} #{n}: the lookup or nothing, and never the call");
            said.insert(r.json()["message"].as_str().unwrap().to_string());
        }

        // A number that is not a number, or not in its one spelling: nothing is asked of anyone.
        let before = rig.hub.seen().len();
        for n in ["x", "07", "0", "007", "7a", "7.0", "-7", "1e3", "12345678901", "0x7", "seven"] {
            let r = rig.send(method, &at(n), &[], body).await;
            assert_eq!(r.refusal(), (403, "scope"), "{cap} {n:?}: {}", r.text());
            said.insert(r.json()["message"].as_str().unwrap().to_string());
        }
        assert_eq!(rig.hub.seen().len(), before, "{cap}: a number that is not one cost the code host nothing, not a mint");
    }
    // One message for every way of not being the caller's.
    assert_eq!(said.len(), 1, "{said:?}");

    // A pull request's head branch is asked about once for reads, and every time for a
    // write: in all of the above, four reads cost the code host one question about #7,
    // and the comment and the close one each.
    let lookups = rig.hub.calls().iter().filter(|s| s.method == "GET" && s.path == format!("/repos/{REPO}/pulls/7") && s.header("accept") == Some("application/vnd.github+json")).count();
    let reads = rig.hub.calls().iter().filter(|s| s.method == "GET" && s.path == format!("/repos/{REPO}/pulls/7")).count();
    assert_eq!((lookups, reads), (3, 4), "three lookups, and pr.read's own call");

    // The lists take their paging and no other query.
    assert_eq!(rig.get(&format!("/call/pr.reviews/repos/{REPO}/pulls/7/reviews?per_page=5&page=2")).await.status, 200);
    assert_eq!(rig.hub.calls().last().unwrap().target(), format!("/repos/{REPO}/pulls/7/reviews?per_page=5&page=2"));
    assert_eq!(rig.get(&format!("/call/pr.reviews/repos/{REPO}/pulls/7/reviews?state=all")).await.refusal(), (400, "bad_request"));
    assert_eq!(rig.get(&format!("/call/pr.read/repos/{REPO}/pulls/7?per_page=5")).await.refusal(), (400, "bad_request"));

    // A repository outside the grant is refused before its pull requests are asked about.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get("/call/pr.read/repos/example-org/two/pulls/7").await.refusal(), (403, "scope"));
    assert_eq!(rig.hub.seen().len(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lookup_is_the_gateways_own_question_and_its_answer_goes_no_further() {
    let rig = Rig::new().await;
    rig.grant_all().await;

    // A comment on one's own pull request, with headers and a body of the caller's.
    let body = br#"{"body":"looks right to me"}"#;
    let headers = [("Content-Type", "application/json"), ("Accept", "application/x-callers-own"), ("Authorization", "Bearer callers-own"), ("X-Extra", "1")];
    let r = rig.send("POST", "/call/pr.comment/repos/Example-Org/One/issues/7/comments", &headers, body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let calls = rig.hub.calls();
    let [asked, sent]: [Seen; 2] = calls.try_into().unwrap_or_else(|c| panic!("{c:?}"));

    // The question: the pull request, by the repository's name as the gateway compares
    // it, with the capability's own token and nothing of the caller's.
    assert_eq!((asked.method.as_str(), asked.target().as_str()), ("GET", "/repos/example-org/one/pulls/7"));
    assert_eq!(asked.names(), vec!["accept", "authorization", "host", "user-agent"]);
    assert_eq!(asked.header("accept"), Some("application/vnd.github+json"));
    assert_eq!(asked.header("user-agent"), Some("hostside-gateway"));
    assert!(asked.body.is_empty());
    // One token, minted for the one repository with the capability's permissions: the
    // question and the call carry the same one.
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 1);
    assert_eq!((issued[0].repo.as_str(), &issued[0].permissions), ("one", &json!({"pull_requests": "write"})));
    assert_eq!(asked.header("authorization"), Some(format!("Bearer {}", issued[0].token).as_str()));
    assert_eq!(sent.header("authorization"), asked.header("authorization"));
    // The call: as the caller wrote it.
    assert_eq!((sent.method.as_str(), sent.target().as_str(), sent.body.as_slice()), ("POST", "/repos/Example-Org/One/issues/7/comments", &body[..]));

    // A capability that reads asks with a token that reads: its own, no wider. What the
    // code host said of a pull request that is not the caller's stays behind: not in
    // the refusal, and not in the audit.
    let r = rig.get(&format!("/call/pr.read/repos/{REPO}/pulls/8")).await;
    assert_eq!(r.refusal(), (403, "scope"));
    let issued = rig.hub.issued();
    assert_eq!(issued.len(), 2);
    assert_eq!(&issued[1].permissions, &json!({"pull_requests": "read"}));
    assert_eq!(rig.hub.calls().last().unwrap().header("authorization"), Some(format!("Bearer {}", issued[1].token).as_str()));
    // Asked again, it is refused on what is known, and the code host hears nothing.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&format!("/call/pr.read/repos/{REPO}/pulls/8")).await.refusal(), (403, "scope"));
    assert_eq!(rig.hub.seen().len(), before);
    let rows = rig.audit(3).await;
    let kept = format!("{rows:?}");
    for theirs in ["somebody", "feature/x", "a title", "a body"] {
        assert!(!r.text().contains(theirs), "{theirs}: {}", r.text());
        assert!(!kept.contains(theirs), "{theirs}: {kept}");
    }
    // The question is no call of its own: a row a call, and the refused one says why.
    assert_eq!(rows.len(), 3, "{rows:?}");
    let refused: Vec<_> = rows.iter().filter(|r| r.outcome == "refused:scope").collect();
    assert_eq!(refused.len(), 2);
    assert!(refused.iter().any(|r| r.capability == "pr.read" && r.target == format!("/repos/{REPO}/pulls/8") && r.status == 403 && r.method == "GET"), "{rows:?}");
    let granted: Vec<_> = rows.iter().filter(|r| r.outcome == "granted").collect();
    assert_eq!(granted.len(), 1);
    assert_eq!((granted[0].capability.as_str(), granted[0].method.as_str(), granted[0].status), ("pr.comment", "POST", 200));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_branch_is_asked_about_once_and_what_is_nobodys_every_time() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let read = |n: u64| format!("/call/pr.read/repos/{REPO}/pulls/{n}");

    // The first call asks; the second, and one that spells the repository another
    // way, do not.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(7)).await.status, 200);
    assert_eq!(rig.asked_since(before), vec![lookup("7"), lookup("7")], "the lookup, then the call (which is the same request by another's hand)");
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(7)).await.status, 200);
    assert_eq!(rig.get("/call/pr.read/repos/Example-Org/ONE/pulls/7").await.status, 200);
    assert_eq!(rig.send("PATCH", &format!("/call/pr.close/repos/{REPO}/pulls/7"), &[], br#"{"state":"closed"}"#).await.status, 200);
    assert_eq!(rig.asked_since(before), vec![lookup("7"), "GET /repos/Example-Org/ONE/pulls/7".to_string(), lookup("7"), format!("PATCH /repos/{REPO}/pulls/7")], "a read asks nothing, and the close asks again: it is a write");

    // What is not the repository's own is not kept: a number that names nothing, a
    // fork's, one whose fork is gone are asked about every time, and the day one
    // becomes the caller's own it is.
    for n in [11, 9, 10] {
        let before = rig.hub.seen().len();
        for _ in 0..3 {
            assert_eq!(rig.get(&read(n)).await.refusal(), (403, "scope"));
        }
        assert_eq!(rig.asked_since(before), vec![lookup(&n.to_string()); 3], "#{n}");
    }
    rig.hub.pull(REPO, 11, "bot/later", Some(REPO_ID), REPO_ID);
    assert_eq!(rig.get(&read(11)).await.status, 200);

    // The reload forgets what was learned (`SIGHUP`, in `main`): the next call asks again.
    rig.gateway().pulls.forget();
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(7)).await.status, 200);
    assert_eq!(rig.asked_since(before), vec![lookup("7"); 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_always_asks_and_a_read_may_believe_the_hour() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let read = |n: u64| format!("/call/pr.read/repos/{REPO}/pulls/{n}");
    let comment = |n: u64| format!("/call/pr.comment/repos/{REPO}/issues/{n}/comments");
    let close = |n: u64| format!("/call/pr.close/repos/{REPO}/pulls/{n}");
    let say = br#"{"body":"done"}"#;
    // Lookups are the gateway's own GETs of the pull request: they, and no call, ask for GitHub's JSON.
    let lookups = |n: u64| rig.hub.calls().iter().filter(|s| s.method == "GET" && s.path == format!("/repos/{REPO}/pulls/{n}") && s.header("accept") == Some("application/vnd.github+json")).count();

    // (i) A read, then a comment: two questions. Two more reads: no more.
    rig.hub.pull(REPO, 30, "bot/fix", Some(REPO_ID), REPO_ID);
    assert_eq!(rig.get(&read(30)).await.status, 200);
    assert_eq!(lookups(30), 1);
    assert_eq!(rig.send("POST", &comment(30), &[], say).await.status, 200);
    assert_eq!(lookups(30), 2, "a write does not take the remembered head");
    assert_eq!(rig.get(&read(30)).await.status, 200);
    assert_eq!(rig.get(&read(30)).await.status, 200);
    assert_eq!(lookups(30), 2, "reads are believed for the hour");

    // (ii) The head becomes a branch outside the prefix after a read has remembered it.
    rig.hub.pull(REPO, 30, "other/fix", Some(REPO_ID), REPO_ID);
    // The stated weakness: a read within the hour is still admitted.
    assert_eq!(rig.get(&read(30)).await.status, 200);
    assert_eq!(lookups(30), 2);
    // A comment and a close ask, are refused, and nothing is sent.
    for (method, path, body) in [("POST", comment(30), &say[..]), ("PATCH", close(30), &br#"{"state":"closed"}"#[..])] {
        let before = rig.hub.seen().len();
        let r = rig.send(method, &path, &[], body).await;
        assert_eq!(r.refusal(), (403, "scope"), "{method}: {}", r.text());
        assert_eq!(rig.asked_since(before), vec![lookup("30")], "{method}: the question, and never the call");
    }
    // The answer refreshed what is remembered: a read is now refused with nobody asked.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(30)).await.refusal(), (403, "scope"));
    assert_eq!(rig.asked_since(before), Vec::<String>::new());

    // A pull request that stops being the repository's own (its head is a fork's now) is
    // forgotten by a write that finds it so: the read after asks again.
    rig.hub.pull(REPO, 31, "bot/fix", Some(REPO_ID), REPO_ID);
    assert_eq!(rig.get(&read(31)).await.status, 200);
    rig.hub.pull(REPO, 31, "bot/fix", Some(FORK_ID), REPO_ID);
    assert_eq!(rig.get(&read(31)).await.status, 200, "believed for the hour");
    assert_eq!(rig.send("POST", &comment(31), &[], say).await.refusal(), (403, "scope"));
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(31)).await.refusal(), (403, "scope"));
    assert_eq!(rig.asked_since(before), vec![lookup("31")], "forgotten, so asked");
    // A lookup that fails leaves nothing remembered: a read, a write whose lookup the code host
    // answers unreadably (502, nothing sent), and a read that asks again (and is then admitted).
    rig.hub.pull(REPO, 32, "bot/fix", Some(REPO_ID), REPO_ID);
    assert_eq!(rig.get(&read(32)).await.status, 200);
    assert_eq!(lookups(32), 1);
    rig.hub.knob(|k| k.pull_says = Some((200, "<html>maintenance</html>".to_string())));
    let before = rig.hub.seen().len();
    assert_eq!(rig.send("POST", &comment(32), &[], say).await.refusal(), (502, "upstream_error"));
    assert_eq!(rig.asked_since(before), vec![lookup("32")], "the question, and never the call");
    rig.hub.knob(|k| k.pull_says = None);
    assert_eq!(rig.get(&read(32)).await.status, 200);
    assert_eq!(lookups(32), 3, "the failed lookup, then a new one for the read: nothing was believed");

    // And one that is the caller's again is admitted by a write, which remembers it.
    rig.hub.pull(REPO, 31, "bot/fix", Some(REPO_ID), REPO_ID);
    assert_eq!(rig.send("POST", &comment(31), &[], say).await.status, 200);
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(31)).await.status, 200);
    assert_eq!(rig.asked_since(before), vec![format!("GET /repos/{REPO}/pulls/31")], "the call alone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_for_a_pull_request_that_is_not_the_callers_costs_the_same_whichever_kind_it_is() {
    let rig = Rig::new().await;
    rig.grant(json!({
        "pr.read": {"scope": {"repos": [REPO]}, "limits": {"per_day": 10}},
        "pr.comment": {"scope": {"repos": [REPO]}, "limits": {"per_day": 10}},
    }))
    .await;
    let read = format!("/call/pr.read/repos/{REPO}/pulls/8");
    let comment = format!("/call/pr.comment/repos/{REPO}/issues/8/comments");
    // #8 is the repository's own, from a branch outside the prefix. The first read asks and is counted.
    assert_eq!(rig.get(&read).await.refusal(), (403, "scope"));
    assert_eq!(rig.used("pr.read").await, 1);
    // Known now: a read is refused with nobody asked, and is counted all the same.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read).await.refusal(), (403, "scope"));
    assert_eq!((rig.hub.seen().len(), rig.used("pr.read").await), (before, 2));
    // So what a refused read costs does not say what kind of number it was: one the
    // gateway remembers (#8), a fork's (#9), one whose fork is gone (#10) and one that
    // names nothing (#11) each cost a unit the first time and a unit the second.
    for n in [8, 9, 10, 11] {
        for _ in 0..2 {
            let used = rig.used("pr.read").await;
            assert_eq!(rig.get(&format!("/call/pr.read/repos/{REPO}/pulls/{n}")).await.refusal(), (403, "scope"), "#{n}");
            assert_eq!(rig.used("pr.read").await, used + 1, "#{n}");
        }
    }
    // And with the day used up, each is told that and nothing of the pull request.
    for n in [8, 9, 10, 11] {
        assert_eq!(rig.get(&format!("/call/pr.read/repos/{REPO}/pulls/{n}")).await.refusal(), (429, "quota"), "#{n}");
    }
    // A write asks anyway, so it is counted, each time.
    for n in 1..=2 {
        let before = rig.hub.seen().len();
        assert_eq!(rig.send("POST", &comment, &[], br#"{"body":"done"}"#).await.refusal(), (403, "scope"));
        assert_eq!(rig.asked_since(before), vec![lookup("8")]);
        assert_eq!(rig.used("pr.comment").await, n);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pull_request_one_grant_was_admitted_to_is_not_thereby_anothers() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let read = |n: u64| format!("/call/pr.read/repos/{REPO}/pulls/{n}");
    let other = |n: u64| format!("/call/pr.read.other/repos/{REPO}/pulls/{n}");
    rig.hub.pull(REPO, 20, "other/fix", Some(REPO_ID), REPO_ID);
    rig.hub.pull(REPO, 21, "bot/agent-a/fix", Some(REPO_ID), REPO_ID);
    rig.hub.pull(REPO, 22, "bot/agent-b/fix", Some(REPO_ID), REPO_ID);

    // Two capabilities of two prefixes and one pull request. The first is admitted and
    // the head branch is kept; the second is judged by its own prefix against the same
    // fact, and refused, with nothing more asked of the code host.
    assert_eq!(rig.get(&read(7)).await.status, 200);
    let before = rig.hub.seen().len();
    let r = rig.get(&other(7)).await;
    assert_eq!(r.refusal(), (403, "scope"), "{}", r.text());
    assert_eq!(rig.asked_since(before), Vec::<String>::new(), "refused on what is known");
    // And the other way about: each reaches its own and not the other's.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&other(20)).await.status, 200);
    assert_eq!(rig.get(&read(20)).await.refusal(), (403, "scope"));
    assert_eq!(rig.get(&other(20)).await.status, 200);
    assert_eq!(rig.asked_since(before), vec![lookup("20"); 3], "asked and called, refused, called");
    // A write is held the same: a comment on what a read of another prefix was admitted to.
    let before = rig.hub.seen().len();
    let r = rig.send("POST", &format!("/call/pr.comment/repos/{REPO}/issues/20/comments"), &[], br#"{"body":"done"}"#).await;
    assert_eq!(r.refusal(), (403, "scope"));
    assert_eq!(rig.asked_since(before), vec![lookup("20")], "a write asks, and is refused on the answer, and nothing is sent");

    // Two grants of one capability, one narrowed. The wide one is admitted to all three
    // of the menu's prefix.
    for n in [7, 21, 22] {
        assert_eq!(rig.get(&read(n)).await.status, 200, "#{n}");
    }
    // The narrowed one, by the key a push's grant narrows by, reaches its own alone:
    // refused for the others though the gateway knows them, and has admitted them.
    let narrowed = |prefix: &str| json!({"pr.read": {"scope": {"repos": [REPO], "branch_prefix": prefix}}, "pr.open": {"scope": {"repos": [REPO], "branch_prefix": prefix}}});
    rig.grant(narrowed("bot/agent-a/")).await;
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(21)).await.status, 200);
    for n in [7, 22, 20] {
        assert_eq!(rig.get(&read(n)).await.refusal(), (403, "scope"), "#{n}");
    }
    assert_eq!(rig.asked_since(before), vec![lookup("21")], "one call sent, and no question");
    // One it has not been asked about is asked about, and judged the same way.
    rig.hub.pull(REPO, 23, "bot/agent-a/more", Some(REPO_ID), REPO_ID);
    rig.hub.pull(REPO, 24, "bot/agent-b/more", Some(REPO_ID), REPO_ID);
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(23)).await.status, 200);
    assert_eq!(rig.get(&read(24)).await.refusal(), (403, "scope"));
    assert_eq!(rig.asked_since(before), vec![lookup("23"), lookup("23"), lookup("24")]);
    // What it is told it holds is its own prefix.
    assert_eq!(rig.get("/_grants").await.json()["capabilities"]["pr.read"]["github_pull_head_prefix"], "bot/agent-a/");

    // The same prefix holds the head of a pull request it opens.
    let open = format!("/call/pr.open/repos/{REPO}/pulls");
    let before = rig.hub.seen().len();
    let r = rig.send("POST", &open, &[], br#"{"title":"t","head":"bot/agent-b/fix","base":"main"}"#).await;
    assert_eq!(r.refusal(), (403, "scope"), "{}", r.text());
    assert_eq!(rig.send("POST", &open, &[], br#"{"title":"t","head":"bot/fix","base":"main"}"#).await.refusal(), (403, "scope"));
    assert_eq!(rig.hub.seen().len(), before);
    assert_eq!(rig.send("POST", &open, &[], br#"{"title":"t","head":"bot/agent-a/fix","base":"main"}"#).await.status, 200);

    // The other client's grant is the mirror of it.
    rig.grant(narrowed("bot/agent-b/")).await;
    assert_eq!(rig.get(&read(22)).await.status, 200);
    assert_eq!(rig.get(&read(21)).await.refusal(), (403, "scope"));

    // A grant cannot widen the prefix, or name one on a capability that has none.
    for (cap, scope) in [("pr.read", json!({"repos": [REPO], "branch_prefix": "feature/"})), ("pr.read", json!({"repos": [REPO], "branch_prefix": "bo"})), ("notes.post", json!({"branch_prefix": "bot/"}))] {
        let refused = rig.reg.set_menu(3, uid(), Principal { client: "agent-a".into(), sandbox: "sw-agent-a-7".into(), session: "s-42".into(), trusted: false }, json!({ cap: { "scope": scope } })).await;
        assert!(refused.is_err(), "{cap} {scope}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_required_key_is_asked_of_every_call() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let json_type = [("Content-Type", "application/json")];
    let fork = "/call/notes.fork/forks";
    let good = br#"{"organization":"example-org","default_branch_only":true}"#;
    assert_eq!(rig.send("POST", fork, &json_type, good).await.status, 200);
    assert_eq!(rig.hub.calls().last().unwrap().body, good);
    let before = rig.hub.seen().len();
    // Missing: change what you sent. Present and wrong: as body_values says.
    for body in [&b"{}"[..], br#"{"default_branch_only":true}"#, br#"{"organization":"other-org"}"#, br#"{"organization":true}"#] {
        let r = rig.send("POST", fork, &json_type, body).await;
        assert_eq!(r.refusal(), (422, "content"), "{:?}: {}", String::from_utf8_lossy(body), r.text());
    }
    assert_eq!(rig.hub.seen().len(), before, "nothing was sent on");
    assert_eq!(rig.get("/_grants").await.json()["capabilities"]["notes.fork"]["body_require"], json!(["organization"]));
    let caps = serde_json::to_value(rig.reg.clear(3).await).unwrap();
    assert_eq!(caps["notes.fork"]["refused"], json!({"content": 4}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_is_a_counted_call_whether_it_admits_or_refuses() {
    let rig = Rig::new().await;
    rig.grant(json!({"pr.read": {"scope": {"repos": [REPO]}, "limits": {"per_day": 4}}})).await;
    let read = |n: &str| format!("/call/pr.read/repos/{REPO}/pulls/{n}");

    // Refused with nothing asked of GitHub: nothing of the day is spent.
    assert_eq!(rig.get(&read("07")).await.refusal(), (403, "scope"));
    assert_eq!(rig.get(&read("x")).await.refusal(), (403, "scope"));
    assert_eq!(rig.used("pr.read").await, 0);
    assert!(rig.hub.seen().is_empty());

    // Refused after GitHub was asked: each is a call of the day's.
    assert_eq!(rig.get(&read("8")).await.refusal(), (403, "scope"));
    assert_eq!(rig.get(&read("9")).await.refusal(), (403, "scope"));
    assert_eq!(rig.used("pr.read").await, 2);
    // Refused again on what the first answer said (#8 is the repository's own, from
    // another branch): GitHub is not asked, and it is a call of the day's all the
    // same, so that what a refusal costs does not say which kind it was.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read("8")).await.refusal(), (403, "scope"));
    assert_eq!((rig.hub.seen().len(), rig.used("pr.read").await), (before, 3));
    assert_eq!(rig.get(&read("7")).await.status, 200);
    assert_eq!(rig.used("pr.read").await, 4);

    // The day is used up: nothing more is asked, of a pull request of one's own, of
    // one nothing is known of, or of one known not to be the caller's.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read("7")).await.refusal(), (429, "quota"));
    assert_eq!(rig.get(&read("9")).await.refusal(), (429, "quota"));
    assert_eq!(rig.get(&read("8")).await.refusal(), (429, "quota"));
    assert_eq!(rig.hub.seen().len(), before);
    assert_eq!(rig.used("pr.read").await, 4);

    // A row a call, nine of them, and no row for a lookup.
    let rows = rig.audit(9).await;
    assert_eq!(rows.len(), 9, "{rows:?}");
    let count = |outcome: &str| rows.iter().filter(|r| r.outcome == outcome).count();
    assert_eq!((count("refused:scope"), count("granted"), count("refused:quota")), (5, 1, 3));
    // And the session's counters, which the broker keeps whole.
    let caps = serde_json::to_value(rig.reg.clear(3).await).unwrap();
    assert_eq!(caps, json!({"pr.read": {"granted": 1, "refused": {"scope": 5, "quota": 3}, "supplier": "host"}}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_401_to_the_lookup_forgets_the_token_and_asks_once_more_and_only_once() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let read = |n: u64| format!("/call/pr.read/repos/{REPO}/pulls/{n}");
    let tokens = |from: usize| -> Vec<usize> {
        let issued = rig.hub.issued();
        rig.hub.seen()[from..]
            .iter()
            .filter(|s| !s.is_mint())
            .map(|s| issued.iter().position(|i| s.header("authorization") == Some(format!("Bearer {}", i.token).as_str())).map_or(0, |i| i + 1))
            .collect()
    };

    // The first token is not taken: forgotten, a second minted, the lookup made again
    // and the call sent with the second.
    rig.hub.knob(|k| {
        k.reject.insert(1, 1);
    });
    assert_eq!(rig.get(&read(7)).await.status, 200);
    assert_eq!(rig.asked_since(0), vec![lookup("7"); 3], "the lookup refused, the lookup again, the call");
    assert_eq!(tokens(0), vec![1, 2, 2]);
    assert_eq!(rig.hub.mints().len(), 2);

    // Twice not taken: the upstream's failure. The call is never sent, nothing is
    // remembered, and the day has moved.
    rig.hub.pull(REPO, 12, "bot/again", Some(REPO_ID), REPO_ID);
    rig.hub.knob(|k| {
        k.reject.insert(2, 1);
        k.reject.insert(3, 1);
    });
    let before = rig.hub.seen().len();
    let used = rig.used("pr.read").await;
    let r = rig.get(&read(12)).await;
    assert_eq!(r.refusal(), (502, "upstream_error"), "{}", r.text());
    assert_eq!(rig.asked_since(before), vec![lookup("12"); 2]);
    assert_eq!(tokens(before), vec![2, 3]);
    assert_eq!(rig.used("pr.read").await, used + 1);

    // The next call mints anew and is admitted.
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&read(12)).await.status, 200);
    assert_eq!(tokens(before), vec![4, 4]);
    assert_eq!(rig.hub.mints().len(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_404_to_the_lookup_with_a_new_token_is_asked_again_before_it_means_not_ones_own() {
    let rig = Rig::new().await;
    // As a serving gateway does it, with waits a test can sit through.
    rig.gateway().net.minter.set_new_waits(&[Duration::from_millis(1), Duration::from_millis(2)]);
    rig.grant_all().await;
    let read = |n: u64| format!("/call/pr.read/repos/{REPO}/pulls/{n}");
    let token = |s: &Seen| s.header("authorization").map(str::to_string);

    // The code host does not know the token yet, and says of the caller's own pull request
    // what it says of none at all. Asked again with the same token, it knows: the call is sent.
    rig.hub.knob(|k| {
        k.unknown.insert(1, (404, 1));
    });
    let r = rig.get(&read(7)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(rig.asked_since(0), vec![lookup("7"); 3], "the lookup refused, the lookup again, the call");
    let carried: Vec<Option<String>> = rig.hub.calls().iter().map(token).collect();
    assert_eq!(carried, vec![Some(format!("Bearer {}", rig.hub.issued()[0].token)); 3]);
    assert_eq!((rig.hub.mints().len(), rig.used("pr.read").await), (1, 1), "one token, and to its caller one call");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_that_does_not_say_yes_admits_nothing() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let read = format!("/call/pr.read/repos/{REPO}/pulls/7");
    let own = json!({"number": 7, "head": {"ref": "bot/fix", "repo": {"id": REPO_ID}}, "base": {"ref": "main", "repo": {"id": REPO_ID, "full_name": REPO}}});

    let says: Vec<(u16, String, (u16, &str))> = vec![
        // No such pull request, or none this token may see.
        (404, json!({"message": "Not Found"}).to_string(), (403, "scope")),
        // A fork's pull request, and one whose repository is gone (null): not the repository's own.
        (200, json!({"number": 7, "head": {"ref": "bot/fix", "repo": {"id": REPO_ID + 1}}, "base": own["base"]}).to_string(), (403, "scope")),
        (200, json!({"number": 7, "head": {"ref": "bot/fix", "repo": null}, "base": own["base"]}).to_string(), (403, "scope")),
        (200, json!({"number": 7, "head": own["head"], "base": {"ref": "main", "repo": null}}).to_string(), (403, "scope")),
        (200, json!({"number": 7, "head": {"ref": "bot/fix", "repo": null}, "base": {"ref": "main", "repo": null}}).to_string(), (403, "scope")),
        // A 200 the gateway cannot judge: not the JSON expected, another pull request's number, a field
        // missing or of another type, an id that is not an unsigned integer. Not "not yours".
        (200, "<html>maintenance</html>".to_string(), (502, "upstream_error")),
        (200, "{}".to_string(), (502, "upstream_error")),
        (200, "[]".to_string(), (502, "upstream_error")),
        (200, String::new(), (502, "upstream_error")),
        (200, json!({"number": 8, "head": own["head"], "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": "7", "head": own["head"], "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"head": own["head"], "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": own["head"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"repo": {"id": REPO_ID}}, "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": 5, "repo": {"id": REPO_ID}}, "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "bot/fix"}, "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": own["head"], "base": {"ref": "main"}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "bot/fix", "repo": {"id": "100"}}, "base": {"ref": "main", "repo": {"id": "100"}}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "bot/fix", "repo": {"id": 100.5}}, "base": {"ref": "main", "repo": {"id": 100.5}}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "bot/fix", "repo": {"id": null}}, "base": {"ref": "main", "repo": {"id": null}}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "bot/fix", "repo": {}}, "base": {"ref": "main", "repo": {}}}).to_string(), (502, "upstream_error")),
        // The code host answered about something the gateway did not ask about: another repository's
        // name for the base, a name that is missing or not a string, a head that is no branch name.
        (200, json!({"number": 7, "head": own["head"], "base": {"ref": "main", "repo": {"id": REPO_ID, "full_name": "example-org/two"}}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": own["head"], "base": {"ref": "main", "repo": {"id": REPO_ID}}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": own["head"], "base": {"ref": "main", "repo": {"id": REPO_ID, "full_name": null}}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": own["head"], "base": {"ref": "main", "repo": {"id": REPO_ID, "full_name": 7}}}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "bot/../main", "repo": {"id": REPO_ID}}, "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "other-org:bot/fix", "repo": {"id": REPO_ID}}, "base": own["base"]}).to_string(), (502, "upstream_error")),
        (200, json!({"number": 7, "head": {"ref": "", "repo": {"id": REPO_ID}}, "base": own["base"]}).to_string(), (502, "upstream_error")),
        // The same name in another case is the same repository; whose branch that is, is the grant's to say.
        (200, json!({"number": 7, "head": {"ref": "main", "repo": {"id": REPO_ID}}, "base": {"ref": "main", "repo": {"id": REPO_ID, "full_name": REPO.to_uppercase()}}}).to_string(), (403, "scope")),
        // The repository's own, from a branch that is not the caller's.
        (200, json!({"number": 7, "head": {"ref": "main", "repo": {"id": REPO_ID}}, "base": own["base"]}).to_string(), (403, "scope")),
        // Any other status: the upstream's failure, whatever its body claims.
        (500, own.to_string(), (502, "upstream_error")),
        (403, json!({"message": "API rate limit exceeded"}).to_string(), (502, "upstream_error")),
        // A redirect, which names somewhere this code host would answer: it is not followed.
        (301, own.to_string(), (502, "upstream_error")),
        (302, own.to_string(), (502, "upstream_error")),
        (307, own.to_string(), (502, "upstream_error")),
        (308, own.to_string(), (502, "upstream_error")),
        (204, String::new(), (502, "upstream_error")),
        (201, own.to_string(), (502, "upstream_error")),
        (206, own.to_string(), (502, "upstream_error")),
        // An answer over the bound, though it says yes.
        (200, json!({"number": 7, "head": own["head"], "base": own["base"], "body": "x".repeat(hostside_gateway::pull::ANSWER_MAX)}).to_string(), (502, "upstream_error")),
    ];
    let want_rows = |word: &str| says.iter().filter(|(_, _, want)| want.1 == word).count();
    let (want_scope, want_upstream) = (want_rows("scope"), want_rows("upstream_error"));
    for (status, body, want) in says.iter().cloned() {
        let shown = body.chars().take(60).collect::<String>();
        rig.hub.knob(|k| k.pull_says = Some((status, body)));
        // Each answer is judged alone: nothing an earlier one taught is in the way.
        rig.gateway().pulls.forget();
        let before = rig.hub.seen().len();
        let r = rig.get(&read).await;
        assert_eq!(r.refusal(), want, "{status} {shown}: {}", r.text());
        assert_eq!(rig.asked_since(before), vec![lookup("7")], "{status} {shown}: the lookup, and never the call nor anywhere a redirect named");
        assert!(!r.text().contains("maintenance") && !r.text().contains("rate limit"), "the code host's words stay behind: {}", r.text());
    }

    // The audit says the same: an answer that could not be judged is the upstream's failure, never a scope refusal.
    let rows = rig.audit(says.len()).await;
    let count = |outcome: &str| rows.iter().filter(|r| r.outcome == outcome).count();
    assert_eq!((count("refused:scope"), count("refused:upstream_error")), (want_scope, want_upstream), "{rows:?}");
    assert_eq!(count("granted"), 0, "no call was sent: {rows:?}");

    // An answer just under the bound that says yes is read whole, and is a yes.
    let padded = json!({"number": 7, "head": own["head"], "base": own["base"], "body": "x".repeat(hostside_gateway::pull::ANSWER_MAX - 4096)}).to_string();
    rig.hub.knob(|k| k.pull_says = Some((200, padded)));
    rig.gateway().pulls.forget();
    assert_eq!(rig.get(&read).await.status, 200);

    // No answer in the upstream's time: a timeout, and still not the call.
    rig.hub.knob(|k| {
        k.pull_says = None;
        k.stall = Some(Duration::from_secs(3));
    });
    let before = rig.hub.seen().len();
    let r = rig.get(&format!("/call/pr.read.impatient/repos/{REPO}/pulls/7")).await;
    assert_eq!(r.refusal(), (504, "upstream_timeout"), "{}", r.text());
    assert_eq!(rig.asked_since(before), vec![lookup("7")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_ends_a_call_that_is_waiting_on_its_lookup() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    rig.hub.knob(|k| k.stall = Some(Duration::from_secs(2)));

    let mut waiting = UnixStream::connect(rig.front()).await.unwrap();
    waiting.write_all(&request("POST", &format!("/call/pr.comment/repos/{REPO}/issues/7/comments"), &[], br#"{"body":"done"}"#)).await.unwrap();
    until("the lookup is with the code host", || rig.hub.calls().len() == 1).await;
    let cut = Instant::now();
    rig.reg.clear(3).await;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), waiting.read_to_end(&mut raw)).await.expect("the call went on waiting after the revoke");
    assert!(cut.elapsed() < Duration::from_secs(1), "the cut took {:?}", cut.elapsed());
    assert_eq!(parse(&raw).refusal(), (403, "revoked"));

    // The lookup's answer comes to nobody: the comment is never posted, and the pull
    // request is not remembered as anyone's.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(rig.asked_since(0), vec![lookup("7")]);
    until("the ended call frees its place", || rig.gateway().quotas.inflight() == 0).await;
    let rows = rig.audit(1).await;
    assert_eq!(rows.iter().filter(|r| r.outcome == "refused:revoked" && r.status == 403).count(), 1, "{rows:?}");

    rig.hub.knob(|k| k.stall = None);
    rig.grant_all().await;
    let before = rig.hub.seen().len();
    assert_eq!(rig.get(&format!("/call/pr.read/repos/{REPO}/pulls/7")).await.status, 200);
    assert_eq!(rig.asked_since(before).len(), 2, "asked about again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_the_rules_refuse_never_arrives_and_one_they_pass_arrives_byte_for_byte() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let at = '@';
    let comment = format!("/call/pr.comment/repos/{REPO}/issues/7/comments");
    let json_type = [("Content-Type", "application/json")];

    // A comment with an @ in it, on a capability that takes none: refused for what it
    // says, before anyone is asked anything. Not a mint, not a lookup, not a unit of
    // the day.
    let mention = format!("{{\"body\":\"thanks {at}somebody, done\"}}");
    let r = rig.send("POST", &comment, &json_type, mention.as_bytes()).await;
    assert_eq!(r.refusal(), (422, "content"), "{}", r.text());
    assert!(!r.text().contains("somebody"), "nothing of the body comes back: {}", r.text());
    assert!(rig.hub.seen().is_empty());
    assert_eq!(rig.used("pr.comment").await, 0);

    // The same comment without the @, in bytes no serializer would write
    // (spaces, an escape, a character outside ASCII): it arrives as those bytes.
    let plain = "{ \"body\" :\t\"thanks somebody,\\u0020done \u{2713}\\n\" }\r\n".as_bytes();
    let r = rig.send("POST", &comment, &json_type, plain).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let sent = rig.hub.calls().last().cloned().unwrap();
    assert_eq!((sent.method.as_str(), sent.path.as_str()), ("POST", format!("/repos/{REPO}/issues/7/comments").as_str()));
    assert_eq!(sent.body, plain);
    assert_eq!(sent.header("content-length"), Some(plain.len().to_string().as_str()));
    // In pieces, with no length of its own, it arrives the same.
    let r = rig.send("POST", &comment, &[("Content-Type", "application/json"), ("Transfer-Encoding", "chunked")], &chunked(plain, 5)).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(rig.hub.calls().last().unwrap().body, plain);

    // The same capability's route with no such rule takes the mention, byte for byte:
    // the rule is the menu's to ask for.
    let loud = format!("/call/pr.comment.loud/repos/{REPO}/issues/7/comments");
    let r = rig.send("POST", &loud, &json_type, mention.as_bytes()).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(rig.hub.calls().last().unwrap().body, mention.as_bytes());

    // Each other way a comment is not one this capability takes.
    let before = rig.hub.seen().len();
    let refused: Vec<Vec<u8>> = vec![
        // An @ however it is written or dressed: by a character reference, by a JSON
        // escape, in code, in emphasis, in an address, alone.
        br#"{"body":"thanks &#64;somebody"}"#.to_vec(),
        br#"{"body":"thanks &#64somebody"}"#.to_vec(),
        br#"{"body":"thanks &#4294967360;somebody"}"#.to_vec(),
        br#"{"body":"thanks &commat;somebody"}"#.to_vec(),
        br#"{"body":"thanks \u0040somebody"}"#.to_vec(),
        br#"{"body":"it&#39;s done"}"#.to_vec(),
        format!("{{\"body\":\"run `{at}somebody`\"}}").into_bytes(),
        format!("{{\"body\":\"_x_{at}somebody\"}}").into_bytes(),
        format!("{{\"body\":\"{at}&#110;ame\"}}").into_bytes(),
        format!("{{\"body\":\"cc {at}example-org/reviewers\"}}").into_bytes(),
        format!("{{\"body\":\"write to someone{at}example.org\"}}").into_bytes(),
        format!("{{\"body\":\"a lone {at} too\"}}").into_bytes(),
        // A key the capability does not take, alone or beside one it does.
        br#"{"body":"fine","event":"APPROVE"}"#.to_vec(),
        br#"{"text":"fine"}"#.to_vec(),
        // A key twice: GitHub would post the second, another reader the first.
        format!("{{\"body\":\"fine\",\"body\":\"{at}somebody\"}}").into_bytes(),
        format!("{{\"body\":\"{at}somebody\",\"body\":\"fine\"}}").into_bytes(),
        br#"{"body":"fine","body":"fine"}"#.to_vec(),
        // A value that is not a string: nothing nested is read, so nothing nested is sent.
        format!("{{\"body\":[\"{at}somebody\"]}}").into_bytes(),
        format!("{{\"body\":{{\"text\":\"{at}somebody\"}}}}").into_bytes(),
        br#"{"body":null}"#.to_vec(),
        br#"{"body":7}"#.to_vec(),
        // Not an object, not JSON, not UTF-8, nothing at all.
        br#"[{"body":"fine"}]"#.to_vec(),
        br#""fine""#.to_vec(),
        br#"{"body":"fine""#.to_vec(),
        br#"{"body":"fine"} trailing"#.to_vec(),
        b"body=fine".to_vec(),
        b"{\"body\":\"\xff\"}".to_vec(),
        Vec::new(),
    ];
    let n = refused.len();
    for body in refused {
        let r = rig.send("POST", &comment, &json_type, &body).await;
        assert_eq!(r.refusal(), (422, "content"), "{:?}: {}", String::from_utf8_lossy(&body), r.text());
    }
    assert_eq!(rig.hub.seen().len(), before, "none of them cost the code host a request");
    assert_eq!(rig.used("pr.comment").await, 2);
    // What the loud route takes of them is what has no fault but its @.
    assert_eq!(rig.send("POST", &loud, &json_type, br#"{"body":"fine","event":"APPROVE"}"#).await.refusal(), (422, "content"));
    assert_eq!(rig.send("POST", &loud, &json_type, format!("{{\"body\":[\"{at}somebody\"]}}").as_bytes()).await.refusal(), (422, "content"));

    // The type a body leaves with is the one it was judged as, whatever the caller called it.
    for claimed in ["application/x-www-form-urlencoded", "text/plain", "application/json; charset=utf-8"] {
        assert_eq!(rig.send("POST", &comment, &[("Content-Type", claimed)], plain).await.status, 200);
        assert_eq!(rig.hub.calls().last().unwrap().header("content-type"), Some("application/json"), "{claimed}");
    }
    assert_eq!(rig.send("POST", &comment, &[], plain).await.status, 200);
    assert_eq!(rig.hub.calls().last().unwrap().header("content-type"), Some("application/json"), "with none of the caller's");

    // Closing: `state`, which is `closed`, and nothing else. It does not open again.
    let close = format!("/call/pr.close/repos/{REPO}/pulls/7");
    assert_eq!(rig.send("PATCH", &close, &json_type, br#"{"state":"closed"}"#).await.status, 200);
    assert_eq!((rig.hub.calls().last().unwrap().method.as_str(), rig.hub.calls().last().unwrap().body.as_slice()), ("PATCH", &br#"{"state":"closed"}"#[..]));
    let before = rig.hub.seen().len();
    let bad_closes: [&[u8]; 8] = [
        br#"{"state":"open"}"#,
        br#"{"state":"Closed"}"#,
        br#"{"state":true}"#,
        br#"{"state":["closed"]}"#,
        br#"{"state":"closed","title":"another"}"#,
        br#"{"base":"main"}"#,
        br#"{"body":"rewritten"}"#,
        br#"{"state":"closed","maintainer_can_modify":true}"#,
    ];
    for body in bad_closes {
        assert_eq!(rig.send("PATCH", &close, &json_type, body).await.refusal(), (422, "content"), "{}", String::from_utf8_lossy(body));
    }
    assert_eq!(rig.hub.seen().len(), before);

    // Opening: from one's own branches alone, with no word for anyone.
    let open = format!("/call/pr.open/repos/{REPO}/pulls");
    let good = br#"{"title":"Fix the thing","body":"What and why.","head":"bot/fix-2","base":"main","draft":true}"#;
    assert_eq!(rig.send("POST", &open, &json_type, good).await.status, 200);
    assert_eq!(rig.hub.calls().last().unwrap().body, good);
    let before = rig.hub.seen().len();
    // A head that is a branch and not one of the caller's: this is not yours.
    let outside: [&[u8]; 3] = [br#"{"title":"t","head":"main","base":"main"}"#, br#"{"title":"t","head":"feature/x","base":"main"}"#, br#"{"title":"t","head":"bot","base":"main"}"#];
    for body in outside {
        let r = rig.send("POST", &open, &json_type, body).await;
        assert_eq!(r.refusal(), (403, "scope"), "{:?}: {}", String::from_utf8_lossy(body), r.text());
    }
    // Everything else about a body: change what you sent.
    let bad_opens: Vec<Vec<u8>> = vec![
        // Another owner's branch, as the API spells one; no branch; not a string; none.
        br#"{"title":"t","head":"someone:bot/fix","base":"main"}"#.to_vec(),
        br#"{"title":"t","head":"example-org:bot/fix","base":"main"}"#.to_vec(),
        br#"{"title":"t","head":"bot/","base":"main"}"#.to_vec(),
        br#"{"title":"t","head":7,"base":"main"}"#.to_vec(),
        br#"{"title":"t","head":["bot/fix"],"base":"main"}"#.to_vec(),
        br#"{"title":"t","base":"main"}"#.to_vec(),
        br#"{"title":"t","head":"bot/fix","base":"main","head_repo":"someone/fork"}"#.to_vec(),
        br#"{"title":"t","head":"bot/fix","base":"main","maintainer_can_modify":true}"#.to_vec(),
        br#"{"title":"t","head":"bot/fix","base":"main","issue":3}"#.to_vec(),
        br#"{"title":"t","head":"bot/fix","head":"main","base":"main"}"#.to_vec(),
        br#"{"title":"t","head":"main","head":"bot/fix","base":"main"}"#.to_vec(),
        format!("{{\"title\":\"for {at}somebody\",\"head\":\"bot/fix\",\"base\":\"main\"}}").into_bytes(),
        format!("{{\"title\":\"t\",\"body\":\"cc {at}somebody\",\"head\":\"bot/fix\",\"base\":\"main\"}}").into_bytes(),
        // Two faults: the body's own is told first.
        format!("{{\"title\":\"for {at}somebody\",\"head\":\"main\",\"base\":\"main\"}}").into_bytes(),
    ];
    let opens = bad_opens.len();
    for body in bad_opens {
        let r = rig.send("POST", &open, &json_type, &body).await;
        assert_eq!(r.refusal(), (422, "content"), "{:?}: {}", String::from_utf8_lossy(&body), r.text());
    }
    assert_eq!(rig.hub.seen().len(), before);
    assert_eq!(rig.used("pr.open").await, 1, "a body's refusal, for content or for scope, spends nothing of the day");

    // On an API that is not GitHub's the rules are the same rules.
    let note = "/call/notes.post/items/note/1";
    assert_eq!(rig.send("POST", note, &[("Content-Type", "text/plain")], br#"{"text":"fine"}"#).await.status, 200);
    let sent = rig.hub.calls().last().cloned().unwrap();
    assert_eq!((sent.path.as_str(), sent.body.as_slice(), sent.header("content-type")), ("/static/items/note/1", &br#"{"text":"fine"}"#[..], Some("application/json")));
    let before = rig.hub.seen().len();
    assert_eq!(rig.send("POST", note, &json_type, format!("{{\"text\":\"{at}somebody\"}}").as_bytes()).await.refusal(), (422, "content"));
    assert_eq!(rig.send("POST", note, &json_type, br#"{"text":"fine","more":1}"#).await.refusal(), (422, "content"));
    assert_eq!(rig.hub.seen().len(), before);

    // The audit keeps the word and the size, and nothing a body said.
    let total = 1 + n + 2 + bad_closes.len() + opens + 2;
    // Those, the three heads refused for scope, and the ten calls that were sent on.
    let rows = rig.audit(total + outside.len() + 10).await;
    assert_eq!(rows.len(), total + outside.len() + 10, "{rows:?}");
    let content: Vec<_> = rows.iter().filter(|r| r.outcome == "refused:content").collect();
    assert_eq!(content.len(), total, "{rows:?}");
    assert!(content.iter().all(|r| r.status == 422 && r.resp_bytes == 0));
    assert!(content.iter().any(|r| r.capability == "pr.comment" && r.req_bytes == mention.len() as u64 && r.target == format!("/repos/{REPO}/issues/7/comments")));
    assert_eq!(rows.iter().filter(|r| r.outcome == "refused:scope" && r.capability == "pr.open" && r.status == 403).count(), outside.len());
    // The one mention the audit could hold is the one that was sent on, and it is not there.
    let kept = format!("{rows:?}");
    assert!(!kept.contains("somebody") && !kept.contains("APPROVE"), "{kept}");

    // `content` is a word the broker's audit keeps.
    let caps = serde_json::to_value(rig.reg.clear(3).await).unwrap();
    assert_eq!(caps["pr.comment"]["refused"], json!({"content": 1 + n}));
    assert_eq!(caps["pr.comment.loud"], json!({"granted": 1, "refused": {"content": 2}, "supplier": "host"}));
    assert_eq!(caps["pr.close"]["refused"], json!({"content": bad_closes.len()}));
    assert_eq!(caps["pr.open"], json!({"granted": 1, "refused": {"content": opens, "scope": outside.len()}, "supplier": "host"}));
    let (kept, _) = hostsided::audit::caps(&caps);
    assert_eq!(kept, caps, "the broker's audit drops nothing the gateway counted");
    assert!(hostside_gateway::table::WORDS.contains(&"content") && hostsided::audit::CAP_WORDS.contains(&"content"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_is_judged_before_the_pull_request_is_asked_about() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    // A comment that would be refused for what it says, on a pull request that is not
    // the caller's: refused for what it says, and GitHub is not asked whose it is.
    let at = '@';
    let r = rig.send("POST", &format!("/call/pr.comment/repos/{REPO}/issues/8/comments"), &[], format!("{{\"body\":\"{at}somebody\"}}").as_bytes()).await;
    assert_eq!(r.refusal(), (422, "content"));
    assert!(rig.hub.seen().is_empty());
    // One that says nothing wrong is then refused for whose it is.
    let r = rig.send("POST", &format!("/call/pr.comment/repos/{REPO}/issues/8/comments"), &[], br#"{"body":"fine"}"#).await;
    assert_eq!(r.refusal(), (403, "scope"));
    assert_eq!(rig.asked_since(0), vec![lookup("8")]);
    // And a number that is not one is refused before its body is read.
    let r = rig.send("POST", &format!("/call/pr.comment/repos/{REPO}/issues/08/comments"), &[], format!("{{\"body\":\"{at}somebody\"}}").as_bytes()).await;
    assert_eq!(r.refusal(), (403, "scope"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_sees_the_rules_of_what_it_holds() {
    let rig = Rig::new().await;
    rig.grant_all().await;
    let page = rig.get("/_grants").await.json();
    let caps = &page["capabilities"];

    let comment = &caps["pr.comment"];
    assert_eq!(comment["path"], "/repos/{owner}/{repo}/issues/{number}/comments");
    assert_eq!(comment["github_pull_placeholder"], "number");
    assert_eq!(comment["github_pull_head_prefix"], "bot/");
    assert_eq!(comment["body_keys"], json!(["body"]));
    assert_eq!(comment["no_mentions"], json!(["body"]));
    assert!(comment.get("github_pull_head_key").is_none() && comment.get("body_values").is_none());
    // The same route that asks for no such rule shows none.
    assert!(caps["pr.comment.loud"].get("no_mentions").is_none());
    assert_eq!(caps["pr.comment.loud"]["body_keys"], json!(["body"]));

    let open = &caps["pr.open"];
    assert_eq!(open["body_keys"], json!(["title", "body", "head", "base", "draft"]));
    assert_eq!(open["no_mentions"], json!(["title", "body"]));
    assert_eq!(open["github_pull_head_key"], "head");
    assert_eq!(open["github_pull_head_prefix"], "bot/");
    assert!(open.get("github_pull_placeholder").is_none());

    // A rule that is not set is not shown as an empty one.
    let read = caps["pr.read"].as_object().unwrap();
    assert_eq!(read["github_pull_head_prefix"], "bot/");
    assert!(!read.contains_key("body_keys") && !read.contains_key("no_mentions") && !read.contains_key("body_values") && !read.contains_key("body_require") && !read.contains_key("github_pull_head_key"));
    assert_eq!(caps["pr.read.other"]["github_pull_head_prefix"], "other/");
    assert_eq!(caps["pr.close"]["body_keys"], json!(["state"]));
    assert_eq!(caps["pr.close"]["body_values"], json!({"state": ["closed"]}));
    assert!(caps["pr.close"].get("no_mentions").is_none());
    assert!(caps["notes.post"].get("github_pull_head_prefix").is_none());
}
