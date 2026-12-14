//! The sandbox side of `hostside git push` and `git fetch` (`hostside_client::git::sandbox`'s
//! [`ApiSandbox`]) against the real broker, with its fake runner and fake guest agent
//! (crates/broker/tests/common): the calls as the broker and the agent take them, their
//! answers as the commands read them, and the two ways a call fails. What git does in the
//! sandbox is push.rs's own, over the trait's local implementation.

#[path = "../../broker/tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use common::*;
use hostside_client::api::Client;
use hostside_client::git::sandbox::{ApiSandbox, Error, Sandbox};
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
        frames.iter().filter(|f| f.body["argv"][0] == argv0).map(|f| f.body.clone()).last().unwrap_or_else(|| panic!("no exec of {argv0}"))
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
    // Over the broker's cap: the broker kills the command and says so on the stream; the
    // call is one sent and not answered, with the broker's words.
    let over: Vec<Vec<u8>> = vec![vec![b'z'; 64 << 10]; 65];
    program(&h, "git", Program::Instant { stderr: vec![], stdout: over, exit: 0 });
    let r = sb.git(&["rev-list", "--all"])
        .await;
    match r {
        Err(Error::Unanswered(e)) => assert!(e.to_string().contains("broker_stream_cap"), "{e}"),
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
    let sb = ApiSandbox::new(Client::new(&h.sock("assistant")), &name);
    let facts = format!("asked \nversion 2.43\nformat sha1\nhead branch refs/heads/main\nsrc {commit}\ncheckedout yes\ndate 1700000000 +0000\ndirty 0\nunmerged 0\nshallow none\nobjects /work/sandbox/.git/objects\nindex /work/sandbox/.git/index\n");
    program(&h, "sh", Program::Instant { stderr: vec![], stdout: vec![facts.into_bytes()], exit: 0 });
    let req = fetch::Request { name: &name, dir, refspec: None, force: false, uncommitted: false };
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), fetch::run_with(&sb, &req, true, std::future::pending(), std::future::pending())).await.unwrap().unwrap();
    assert_eq!(result, 0);
    assert_eq!(git(&["rev-parse", &format!("refs/heads/hostside/{name}")]), commit);
    let frames = h.frames_to("exec");
    assert!(frames.iter().any(|f| f.body["argv"][0] == "sh" && f.body["env"]["GIT_CEILING_DIRECTORIES"] == "/work"));
}
