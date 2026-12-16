//! The sandbox side of `hostside git push` and `git fetch` (`hostside_client::git::sandbox`'s
//! [`ApiSandbox`]) against the real broker, with its fake runner and fake guest agent
//! (crates/broker/tests/common): the calls as the broker and the agent take them, their
//! answers as the commands read them, and the two ways a call fails. What git does in the
//! sandbox is push.rs's own, over the trait's local implementation.

#[path = "../../broker/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use axum::body::Bytes;
use common::*;
use hostside_client::api::Client;
use hostside_client::git::sandbox::{ApiSandbox, Error, Sandbox};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::path::{Path, PathBuf};

fn program(h: &H, argv0: &str, p: Program) {
    h.fake.lock().unwrap().programs.insert(argv0.into(), p);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sandbox_over_the_api_runs_and_moves_files() {
    let h = start().await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let vm = h.vm_id(&name);
    let c = Client::new(&sock);
    let sb = ApiSandbox::new(c.clone(), &name);
    assert_eq!((sb.work_dir(), sb.tmp_dir()), (Path::new("/work/sandbox"), Path::new("/tmp")));
    let files = |h: &H| h.fake.lock().unwrap().vms[&vm].ws.files.clone();

    // The upload cap is the status's, not a constant.
    let status = h.call("assistant", "GET", "/v1/status", None).await.json();
    let cap = sb.upload_cap().await.unwrap();
    assert_eq!(Some(cap), status["caps"]["upload_max_bytes"].as_u64(), "{status}");
    assert!(cap > 0 && cap < hostside_client::git::sandbox::HARD_UPLOAD_CAP);

    // A command: git, in the work directory, with the environment every git run there has.
    // What the guest was asked is in the frames the fake received.
    program(&h, "git", Program::Instant { stderr: vec![], stdout: vec![b"git version 2.43.0\n".to_vec()], exit: 0 });
    let e = sb.git(&["--version"]).await.unwrap();
    assert_eq!((e.code, e.stdout.as_str(), e.stderr.as_str()), (0, "git version 2.43.0\n", ""), "{e:?}");
    let asked = |argv0: &str| {
        let frames = h.frames_to("exec");
        frames.iter().filter(|f| f.body["argv"][0] == argv0).map(|f| f.body.clone()).next_back().unwrap_or_else(|| panic!("no exec of {argv0}"))
    };
    let exec = asked("git");
    assert_eq!(exec["argv"], json!(["git", "--no-optional-locks", "-c", "core.hooksPath=/dev/null", "-C", "/work/sandbox", "--version"]));
    assert_eq!(exec["cwd"], "/");
    assert_eq!(exec["env"]["GIT_CEILING_DIRECTORIES"], "/work");
    assert_eq!(exec["env"]["GIT_CONFIG_NOSYSTEM"], "1");

    // Files under /work: a tree unpacked into the work directory, one file written, one read back.
    sb.put_tar(Path::new("/work/sandbox"), targz(&[(".git/HEAD", b"ref: refs/heads/main\n"), ("f.txt", b"hello\n")])).await.unwrap();
    assert_eq!(files(&h).get("/work/sandbox/.git/HEAD").map(Vec::as_slice), Some(&b"ref: refs/heads/main\n"[..]));
    assert_eq!(files(&h).get("/work/sandbox/f.txt").map(Vec::as_slice), Some(&b"hello\n"[..]));
    sb.put_file(&PathBuf::from("/work/sandbox/notes.txt"), b"notes\n".to_vec()).await.unwrap();
    assert_eq!(files(&h).get("/work/sandbox/notes.txt").map(Vec::as_slice), Some(&b"notes\n"[..]));
    assert_eq!(sb.get_file(&PathBuf::from("/work/sandbox/f.txt")).await.unwrap(), b"hello\n");
    // One that is not there: the broker's refusal (the agent's files are the fake's).
    let missing = sb.get_file(&PathBuf::from("/work/sandbox/missing.txt")).await;
    assert!(matches!(missing, Err(Error::Broker(_))), "{missing:?}");

    // An upload over the cap: the broker's refusal, read whole, with its code (never a call
    // gone unanswered: nothing reached the sandbox).
    let mut rnd = vec![0u8; 100 << 10];
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for b in rnd.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    let big = sb.put_file(&PathBuf::from("/work/sandbox/big.bin"), rnd).await;
    match big {
        Err(Error::Broker(e)) => assert_eq!(e.code(), Some("broker_too_large"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(!files(&h).contains_key("/work/sandbox/big.bin"));

    // A file bound for /tmp, where the agent's files do not go: staged under /work, then moved
    // into place by a command of the sandbox, with the paths as the script's arguments.
    program(&h, "sh", Program::detached());
    sb.put_file(&PathBuf::from("/tmp/hostside-push-1.bundle"), b"a bundle".to_vec()).await.unwrap();
    let mv = asked("sh");
    let argv: Vec<&str> = mv["argv"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
    // `sh -c 'script' sh "$@"`: the destination, the staging directory and the name.
    assert_eq!(argv.len(), 7, "{argv:?}");
    assert_eq!(&argv[..4], &["sh", "-c", argv[2], "sh"]);
    assert!(argv[2].contains("mv \"$2/$3\" \"$1\""), "{:?}", argv[2]);
    assert_eq!(argv[4], "/tmp/hostside-push-1.bundle");
    let stage = argv[5];
    assert!(stage.starts_with("/work/.hostside-"), "{stage}");
    assert_eq!(argv[6], "hostside-push-1.bundle");
    assert_eq!(files(&h).get(&format!("{stage}/hostside-push-1.bundle")).map(Vec::as_slice), Some(&b"a bundle"[..]));
    assert!(!files(&h).contains_key("/tmp/hostside-push-1.bundle"));

    // A sandbox that is not: the broker's refusal, as every command passes it on.
    let none = ApiSandbox::new(c.clone(), "sw-nope-9");
    let r = none.git(&["--version"]).await;
    assert!(matches!(r, Err(Error::Broker(_))), "{r:?}");

    // A call sent and hung up on: not answered, as the commands read it.
    h.fake.lock().unwrap().hang_up_on_exec = true;
    let r = sb.git(&["--version"]).await;
    assert!(matches!(r, Err(Error::Unanswered(_))), "{r:?}");
}

/// Stdout comes back whole, far past the tail a stream keeps of stderr (a fetch's rev-list,
/// say): 1.5 MiB in 64 KiB frames, every byte of it; and the broker's own cap, when a command
/// passes it, is read as it is answered: an error, never a cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_stdout_comes_back_whole_over_the_api() {
    let h = start_with(|s| s.replace("stream_byte_cap = 4096", "stream_byte_cap = 4194304")).await;
    let sock = h.sock("assistant");
    let name = h.create("assistant", json!({})).await;
    let sb = ApiSandbox::new(Client::new(&sock), &name);
    let chunk = |byte: u8| vec![byte; 64 << 10];
    let mut frames: Vec<Vec<u8>> = (b'a'..=b'x').map(chunk).collect();
    frames.push(b"the end\n".to_vec());
    program(&h, "git", Program::Instant { stderr: vec![b"a warning\n".to_vec()], stdout: frames, exit: 0 });
    let e = sb.git(&["rev-list", "HEAD"]).await.unwrap();
    assert_eq!((e.code, e.stderr.as_str()), (0, "a warning\n"), "{e:?}");
    assert_eq!(e.stdout.len(), 24 * 64 * 1024 + 8);
    assert!(e.stdout.as_bytes().starts_with(&[b'a'; 64 << 10]) && e.stdout.ends_with("the end\n"), "{} bytes", e.stdout.len());
    assert_eq!(e.stdout.as_bytes()[23 * 64 * 1024], b'x', "the last frame's byte");
    // Over the broker's cap: the command finishes, but the answer is incomplete.
    let over: Vec<Vec<u8>> = vec![vec![b'z'; 64 << 10]; 65];
    program(&h, "git", Program::Instant { stderr: vec![], stdout: over, exit: 0 });
    let r = sb.git(&["rev-list", "--all"])
        .await;
    match r {
        Err(Error::Unanswered(e)) => assert!(e.to_string().contains("output past the cap was not kept"), "{e}"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fetch_through_the_broker_lands_the_advertised_commit() {
    use hostside_client::git::{fetch, push::TempDir};
    use std::process::Command;
    let temp = TempDir::new("fetch-api-test").unwrap();
    let dir = temp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["-c", "user.name=test", "-c", "user.email=test@localhost", "commit", "--allow-empty", "-qm", "initial"]);
    let commit = git(&["rev-parse", "HEAD"]);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let sb = ApiSandbox::new(Client::new(h.sock("assistant")), &name);
    let facts = format!("asked \nversion 2.43\nformat sha1\nhead branch refs/heads/main\nsrc {commit}\ncheckedout yes\ndate 1700000000 +0000\ndirty 0\nunmerged 0\nshallow none\nobjects /work/sandbox/.git/objects\nindex /work/sandbox/.git/index\n");
    program(&h, "sh", Program::Instant { stderr: vec![], stdout: vec![facts.into_bytes()], exit: 0 });
    let req = fetch::Request { name: &name, dir, refspec: None, force: false, uncommitted: false };
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), fetch::run_with(&sb, &req, true, std::future::pending(), std::future::pending())).await.unwrap().unwrap();
    assert_eq!(result, 0);
    assert_eq!(git(&["rev-parse", &format!("refs/heads/hostside/{name}")]), commit);
    let frames = h.frames_to("exec");
    assert!(frames.iter().any(|f| f.body["argv"][0] == "sh" && f.body["env"]["GIT_CEILING_DIRECTORIES"] == "/work"));
}

/// A stand-in for the broker's `/v1/status` alone, on a socket of its own: every request is
/// answered with `answer` (its status code and its body), or nothing at all when `answer` is
/// `None` (the connection closes before an answer, as a broker that hangs up does). The socket
/// is bound before this returns, so a client can connect at once.
fn status_stand_in(sock: PathBuf, answer: Option<(&'static str, &'static str)>) {
    use hyper::service::service_fn;
    use hyper::{body::Incoming, Request, Response};
    let l = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let service = service_fn(move |_: Request<Incoming>| async move {
                match answer {
                    Some((status, body)) => {
                        Ok(Response::builder().status(status).header("content-type", "application/json").body(Full::new(Bytes::from(body))).unwrap())
                    }
                    None => Err(std::io::Error::other("hung up")),
                }
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), service).await;
            });
        }
    });
}

/// `read_cap` is `caps.stream_byte_cap` of the real broker's status, as `upload_cap` is the
/// status's: the config's own value when it is under the agent's 64 MiB, and 64 MiB when the
/// broker's cap is over it (the agent refuses a file past its own before a byte).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_cap_is_the_statuss_stream_cap_at_most_the_agents_64_mib() {
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let sb = ApiSandbox::new(Client::new(h.sock("assistant")), &name);
    let status = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(status["caps"]["stream_byte_cap"], 4096, "{status}");
    assert_eq!(sb.read_cap().await.unwrap(), Some(4096));
    let h = start_with(|s| s.replace("stream_byte_cap = 4096", "stream_byte_cap = 134217728")).await;
    let name = h.create("assistant", json!({})).await;
    let sb = ApiSandbox::new(Client::new(h.sock("assistant")), &name);
    let status = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(status["caps"]["stream_byte_cap"], 134_217_728, "{status}");
    assert_eq!(sb.read_cap().await.unwrap(), Some(64 << 20));
}

/// A status that names no usable `caps.stream_byte_cap` is `None`, so a fetch refuses rather
/// than reads; one that cannot be read is an error as every call's is: a socket nobody listens
/// on and a refusal are the broker's own, a body that is not JSON and a connection closed
/// before an answer are a call sent and not answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_cap_of_a_status_without_a_cap_is_none_and_of_an_unreadable_one_an_error() {
    use hostside_client::api::Error as ApiError;
    // Short: a socket's path is at most 108 bytes.
    let dir = std::env::temp_dir().join(format!("hs-status-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir_all(&dir).unwrap();
    let stand_in = |file: &str, answer: Option<(&'static str, &'static str)>| {
        let sock = dir.join(file);
        status_stand_in(sock.clone(), answer);
        ApiSandbox::new(Client::new(&sock), "sw-test-1")
    };
    for (i, (body, what)) in [
        (r#"{"caps": {}}"#, "no cap"),
        (r#"{"caps": {"upload_max_bytes": 65536}}"#, "another cap alone"),
        (r#"{"caps": {"stream_byte_cap": 0}}"#, "zero"),
        (r#"{"caps": {"stream_byte_cap": null}}"#, "null"),
        (r#"{"caps": {"stream_byte_cap": "4096"}}"#, "a string"),
        (r#"{"caps": {"stream_byte_cap": 4096.5}}"#, "not a whole number"),
        (r#"{"caps": {"stream_byte_cap": -1}}"#, "negative"),
        (r#"{}"#, "no caps at all"),
    ]
    .into_iter()
    .enumerate()
    {
        let sb = stand_in(&format!("none-{i}.sock"), Some(("200", body)));
        assert_eq!(sb.read_cap().await.unwrap(), None, "{what}: {body}");
    }
    // The field where it is, and the agent's 64 MiB over it.
    let sb = stand_in("big.sock", Some(("200", r#"{"client": "x", "caps": {"upload_max_bytes": 65536, "stream_byte_cap": 99999999999}}"#)));
    assert_eq!(sb.read_cap().await.unwrap(), Some(64 << 20));
    let sb = stand_in("small.sock", Some(("200", r#"{"caps": {"stream_byte_cap": 4096, "upload_max_bytes": 65536}}"#)));
    assert_eq!(sb.read_cap().await.unwrap(), Some(4096));
    // A socket nobody listens on: the broker's own answer, as every command gives it.
    let none = ApiSandbox::new(Client::new(dir.join("nobody.sock")), "sw-test-1");
    match none.read_cap().await {
        Err(Error::Broker(ApiError::Connect { .. })) => {}
        other => panic!("{other:?}"),
    }
    // A refusal: the broker's, by its code.
    let sb = stand_in("refused.sock", Some(("500", r#"{"error":{"code":"broker_internal","message":"boom"}}"#)));
    match sb.read_cap().await {
        Err(Error::Broker(e)) => assert_eq!(e.code(), Some("broker_internal"), "{e}"),
        other => panic!("{other:?}"),
    }
    // Not JSON, and no answer at all: sent and not answered.
    let sb = stand_in("text.sock", Some(("200", "not json")));
    match sb.read_cap().await {
        Err(Error::Unanswered(e)) => assert!(e.to_string().contains("not JSON"), "{e}"),
        other => panic!("{other:?}"),
    }
    let sb = stand_in("hung-up.sock", None);
    match sb.read_cap().await {
        Err(Error::Unanswered(e)) => assert!(e.to_string().contains("did not answer"), "{e}"),
        other => panic!("{other:?}"),
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A fetch's bundle is read whole, so it is held to the broker's own cap on a file read,
/// `stream_byte_cap` (4096 in the test config; 16 MiB by default): the cap is the status's, as
/// the upload cap is, and a bundle over it is refused with the line that names it, before a
/// byte is read. Before HS-139 the fetch assumed the agent's 64 MiB alone, and the broker cut
/// the body mid-transfer (SPEC.md, *Byte caps on streams*): a broken transfer, which the fetch
/// could only report as a call not answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bundle_over_the_brokers_stream_cap_is_refused_before_it_is_read() {
    use hostside_client::git::{fetch, push::TempDir};
    use std::process::Command;
    let temp = TempDir::new("fetch-cap-test").unwrap();
    let dir = temp.path();
    let git = |args: &[&str]| {
        let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["-c", "user.name=test", "-c", "user.email=test@localhost", "commit", "--allow-empty", "-qm", "initial"]);
    let h = start().await;
    let name = h.create("assistant", json!({})).await;
    let sb = ApiSandbox::new(Client::new(h.sock("assistant")), &name);
    let status = h.call("assistant", "GET", "/v1/status", None).await.json();
    assert_eq!(status["caps"]["stream_byte_cap"], 4096, "{status}");
    assert_eq!(sb.read_cap().await.unwrap(), Some(4096));
    // What the cap means on a read: a file over it is a call not answered, never a short file
    // that looks whole. The broker aborts the body: after its head, and the transfer breaks
    // off; or, when the frame that reaches the cap is the first, before any head, and the
    // connection closes with no answer.
    sb.put_file(&PathBuf::from("/work/sandbox/big.bin"), vec![7u8; 5000]).await.unwrap();
    match sb.get_file(&PathBuf::from("/work/sandbox/big.bin")).await {
        Err(Error::Unanswered(e)) => assert!(e.to_string().contains("the file's transfer broke off") || e.to_string().contains("the broker did not answer"), "{e}"),
        other => panic!("{other:?}"),
    }
    // A fetch whose bundle would be 5000 bytes: the sandbox's `main` is at a commit the local
    // repository lacks, its history is that commit alone, and the bundle's making says 5000.
    // The `sh` answers the probe and the bundle's making alike; the probe ignores the size line.
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let out = format!("asked \nversion 2.43\nformat sha1\nhead branch refs/heads/main\nsrc {commit}\ncheckedout yes\ndate 1700000000 +0000\ndirty 0\nunmerged 0\nshallow none\nobjects /work/sandbox/.git/objects\nindex /work/sandbox/.git/index\nbundle-size 5000\n");
    program(&h, "sh", Program::Instant { stderr: vec![], stdout: vec![out.into_bytes()], exit: 0 });
    program(&h, "git", Program::Instant { stderr: vec![], stdout: vec![format!("{commit}\n").into_bytes()], exit: 0 });
    let reads = h.frames_to("files_get").len();
    let execs = h.frames_to("exec").len();
    let req = fetch::Request { name: &name, dir, refspec: None, force: false, uncommitted: false };
    let mut object = Vec::new();
    let code = tokio::time::timeout(std::time::Duration::from_secs(20), fetch::run_into(&sb, &req, true, std::future::pending(), std::future::pending(), &mut |b: &[u8]| object.extend_from_slice(b))).await.unwrap();
    assert_eq!(code.unwrap(), 1);
    let object: serde_json::Value = serde_json::from_slice(&object).unwrap();
    assert_eq!(object["outcome"], "refused", "{object}");
    let line = object["lines"][0].as_str().unwrap();
    assert!(
        line.contains("what the sandbox has of `main`'s history packs to 4.9 KiB, over the 4 KiB one read from a sandbox takes on this broker (its `stream_byte_cap`, `hostside status`; 64 MiB at most): fetch into a repository that has more of this history, or ask for the cap to be raised"),
        "{line}"
    );
    // Refused once the size was known, before the bundle was asked for; no ref is left here.
    assert!(h.frames_to("exec").len() > execs && h.frames_to("exec").iter().any(|f| f.body["argv"][0] == "sh" && f.body["argv"][2].as_str().is_some_and(|s| s.contains("bundle create"))), "the bundle was made in the sandbox, so its size was known");
    assert_eq!(h.frames_to("files_get").len(), reads, "the bundle was read");
    assert!(!Command::new("git").arg("-C").arg(dir).args(["rev-parse", "--verify", "-q", &format!("refs/heads/hostside/{name}")]).output().unwrap().status.success(), "no local ref");
}
