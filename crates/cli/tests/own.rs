//! The caller's own capabilities file on the command line (proposal 0016, stage 3): each name a
//! start asks for looked up in the caller's file, then the host's menu (`R-95`); a project's list
//! that draws on the caller's file printed and approved once (`R-100`); how the lists and the
//! flags meet (`R-107`); what a stopped sandbox keeps (`R-108`); renew, import and review
//! (`R-109`). A fake broker answers, and keeps each request's method, path and body.

use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
};

type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>>;

/// A test's directory, its broker and the caller's own file.
struct Rig {
    dir: PathBuf,
    sock: PathBuf,
    seen: Seen,
    /// Removes `dir` when the rig is dropped, a failing test's too.
    _tmp: tempfile::TempDir,
}

/// The caller's own file of these tests: a capability keyed by a helper, one by a variable, and
/// one that no list asks for (its key is never read).
const MINE: &str = "[upstreams.api]\nbase='https://api.example.com'\nauth={kind='bearer',helper='test'}\n[upstreams.trk]\nbase='https://tracker.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[upstreams.other]\nbase='https://other.example.com'\nauth={kind='bearer',env='OWN_TEST_UNUSED'}\n[capabilities.'repo.push']\nupstream='api'\nmethods=['POST']\n[capabilities.'tracker.write']\nupstream='trk'\nmethods=['POST']\n[capabilities.'unused.x']\nupstream='other'\nmethods=['GET']\n";

const STATUS: &str = r#"{"trusted":true,"own_hosts":true,"grants":["gh.read","git.fetch","repo.push"],"grant_sets":{"work":["gh.read"],"wide":["gh.read","repo.push"]},"default_grant_set":"work"}"#;

impl Rig {
    fn new(tag: &str) -> Rig {
        Rig::with_status(tag, STATUS)
    }

    fn with_status(tag: &str, status: &'static str) -> Rig {
        Rig::with_broker(tag, move |method, path| {
            let body = match (method, path) {
                ("GET", "/v1/status") => status,
                ("GET", "/v1/environments/e") => r#"{"name":"e","sandbox":{"grants":["repo.push","gh.read"],"wants":["tracker.write","ci.read"],"describe":{"repo.push":"pushes the branch","ci.read":"reads the CI's logs"}}}"#,
                // Another environment whose lists are e's, word for word (finding S3-1).
                ("GET", "/v1/environments/e2") => r#"{"name":"e2","sandbox":{"grants":["repo.push","gh.read"],"wants":["tracker.write","ci.read"],"describe":{"repo.push":"pushes the branch","ci.read":"reads the CI's logs"}}}"#,
                ("GET", "/v1/environments/hostile") => "{\"name\":\"hostile\",\"sandbox\":{\"grants\":[\"gh.read\"],\"describe\":{\"gh.read\":\"safe \\u202etxt \\u009b31m \\u001b[2J\"}}}",
                ("GET", "/v1/environments/plain") => r#"{"name":"plain","sandbox":{"grant_set":"work"}}"#,
                ("GET", "/v1/environments/hosty") => r#"{"name":"hosty","sandbox":{"grants":["gh.read"]}}"#,
                ("GET", "/v1/environments/gap") => r#"{"name":"gap","sandbox":{"grants":["nobody.has"],"describe":{"nobody.has":"files the release"}}}"#,
                ("GET", "/v1/sandboxes/box") => r#"{"name":"box","status":"stopped","persistent":true,"grants":["git.fetch","repo.push"],"own":["repo.push","tracker.write"],"describe":{"repo.push":"pushes the branch"}}"#,
                ("GET", "/v1/sandboxes/hostilebox") => "{\"name\":\"hostilebox\",\"status\":\"stopped\",\"persistent\":true,\"grants\":[\"gh.read\"],\"describe\":{\"gh.read\":\"safe \\u202etxt \\u009b31m \\u001b[2J\"}}",
                // A sandbox whose stored lists are box's, word for word (finding S3-1).
                ("GET", "/v1/sandboxes/box2") => r#"{"name":"box2","status":"stopped","persistent":true,"grants":["git.fetch","repo.push"],"own":["repo.push","tracker.write"],"describe":{"repo.push":"pushes the branch"}}"#,
                ("GET", "/v1/sandboxes/hostbox") => r#"{"name":"hostbox","status":"stopped","persistent":true,"grants":["git.fetch"],"describe":{"git.fetch":"reads the code"}}"#,
                // A stored host name the caller's file now defines too.
                ("GET", "/v1/sandboxes/hostheld") => r#"{"name":"hostheld","status":"stopped","persistent":true,"grants":["tracker.write"]}"#,
                // An environment and a sandbox of one name, whose lists are one (`R-100`).
                ("GET", "/v1/environments/x") => r#"{"name":"x","sandbox":{"grants":["repo.push"]}}"#,
                ("GET", "/v1/sandboxes/x") => r#"{"name":"x","status":"stopped","persistent":true,"grants":["repo.push"],"own":["repo.push"]}"#,
                ("GET", "/v1/sandboxes/up") => r#"{"name":"up","status":"running","grants":["gh.read"]}"#,
                ("GET", "/v1/sandboxes/bare") => r#"{"name":"bare","status":"running","grants":["gh.read"]}"#,
                ("PUT", "/v1/sandboxes/box/own/keys") => return Some((204, String::new())),
                // Proposal 0016, `R-112`: one that holds a name the caller's file no longer has,
                // and one whose definitions the host finds changed.
                ("GET", "/v1/sandboxes/gone") => r#"{"name":"gone","status":"running","grants":["repo.push"],"own":["repo.push","old.cap"]}"#,
                ("GET", "/v1/sandboxes/moved") => r#"{"name":"moved","status":"running","grants":["repo.push"],"own":["repo.push"]}"#,
                ("PUT", "/v1/sandboxes/moved/own/keys") => {
                    return Some((422, r#"{"error":{"code":"broker_own_refused","message":"the sandbox's own capabilities were refused","where":"upstream api","word":"changed"}}"#.into()))
                }
                ("POST", "/v1/sandboxes") => r#"{"name":"sw-a-1","status":"running","persistent":false,"grants":[]}"#,
                _ => r#"{"name":"box","status":"running","grants":[]}"#,
            };
            Some((200, body.into()))
        })
    }

    /// A rig whose fake broker answers as `answer` says.
    fn with_broker(tag: &str, answer: impl Fn(&str, &str) -> Option<(u16, String)> + Send + 'static) -> Rig {
        Rig::with_broker_in(tempfile::Builder::new().prefix(&format!("own-{tag}-")).tempdir().unwrap(), answer)
    }

    /// `with_broker`, in a directory the caller made: it is removed with the rig.
    fn with_broker_in(tmp: tempfile::TempDir, answer: impl Fn(&str, &str) -> Option<(u16, String)> + Send + 'static) -> Rig {
        let dir = tmp.path().to_path_buf();
        fs::create_dir_all(dir.join("config/hostside")).unwrap();
        let sock = dir.join("broker.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let seen = fake_broker(listener, answer);
        let helper = dir.join("helper");
        fs::write(&helper, format!("#!/bin/sh\ntouch '{}'\nprintf OWN-TEST-KEY-api1\n", dir.join("helper-ran").display())).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        // A second helper that leaves its own marker (a key source no start asks for), and one that fails.
        let other = dir.join("helper2");
        fs::write(&other, format!("#!/bin/sh\ntouch '{}'\nprintf OWN-TEST-KEY-mark1\n", dir.join("helper2-ran").display())).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        let failing = dir.join("helper-fail");
        fs::write(&failing, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&failing, fs::Permissions::from_mode(0o700)).unwrap();
        let helpers = dir.join("config/hostside/helpers.toml");
        // By the shell, which reads them: a program another test starts just now may hold a file written
        // here open a moment longer, and a file open for writing cannot be executed ("Text file busy").
        fs::write(&helpers, format!("[helpers.test]\ncommand = ['/bin/sh', '{}']\n[helpers.marker2]\ncommand = ['/bin/sh', '{}']\n[helpers.failing]\ncommand = ['/bin/sh', '{}']\n", helper.display(), other.display(), failing.display())).unwrap();
        fs::set_permissions(&helpers, fs::Permissions::from_mode(0o600)).unwrap();
        Rig { dir, sock, seen, _tmp: tmp }
    }

    fn mine(&self) -> PathBuf {
        self.dir.join("config/hostside/capabilities.toml")
    }

    fn write_mine(&self, text: &str) {
        fs::write(self.mine(), text).unwrap();
        fs::set_permissions(self.mine(), fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(&self.sock)
            .args(args)
            .env("XDG_CONFIG_HOME", self.dir.join("config"))
            .env("XDG_STATE_HOME", self.dir.join("state"))
            .env("OWN_TEST_TRK", "OWN-TEST-KEY-trk1")
            .env("OWN_TEST_UNUSED", "OWN-TEST-KEY-unused1")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// `run`, with `input` on the program's standard input (a pipe, not a terminal).
    fn run_piped(&self, args: &[&str], input: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(&self.sock)
            .args(args)
            .env("XDG_CONFIG_HOME", self.dir.join("config"))
            .env("XDG_STATE_HOME", self.dir.join("state"))
            .env("OWN_TEST_TRK", "OWN-TEST-KEY-trk1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that refuses before it reads (a yes on a pipe) may have exited already:
        // the write then fails with EPIPE, and that is not the test's failure.
        if let Err(e) = child.stdin.take().unwrap().write_all(input.as_bytes()) {
            assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
        }
        child.wait_with_output().unwrap()
    }

    /// The requests from the `n`th on.
    fn since(&self, n: usize) -> Vec<(String, String, serde_json::Value)> {
        self.seen.lock().unwrap()[n..].to_vec()
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn helper_ran(&self) -> bool {
        self.dir.join("helper-ran").exists()
    }

    /// Whether the second helper (a key source nothing asked for) ran.
    fn helper2_ran(&self) -> bool {
        self.dir.join("helper2-ran").exists()
    }

    fn trusted(&self) -> String {
        fs::read_to_string(self.dir.join("state/hostside/trusted-capabilities")).unwrap_or_default()
    }
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The digest a refused start printed.
fn digest_in(o: &Output) -> String {
    err(o).lines().find_map(|l| l.strip_prefix("digest: ").and_then(|d| d.split_whitespace().next())).unwrap_or_else(|| panic!("no digest: {}", err(o))).to_string()
}

fn posts(rig: &Rig, from: usize) -> Vec<serde_json::Value> {
    rig.since(from).into_iter().filter(|(m, _, _)| m == "POST").map(|(_, _, b)| b).collect()
}

fn no_secret(outputs: &[&Output]) {
    for o in outputs {
        for secret in ["OWN-TEST-KEY-api1", "OWN-TEST-KEY-trk1", "OWN-TEST-KEY-unused1", "OWN-TEST-KEY-mark1"] {
            assert!(!String::from_utf8_lossy(&o.stdout).contains(secret) && !err(o).contains(secret), "{secret} printed");
        }
    }
}

fn names(v: &serde_json::Value) -> Vec<String> {
    v.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default()
}

#[test]
fn an_environment_s_lists_are_supplied_by_name_and_approved_once() {
    let rig = Rig::new("env");
    rig.write_mine(MINE);
    // Without a terminal and without --trust: the list, its digest, nothing sent or run.
    let n = rig.count();
    let refused = rig.run(&["new", "--environment", "e"]);
    assert_eq!(refused.status.code(), Some(1), "{}", err(&refused));
    let text = err(&refused);
    for line in [
        "the environment e's names:",
        "repo.push      the sandbox  needed  you                                   pushes the branch",
        "gh.read        the sandbox  needed  the host",
        "tracker.write  the sandbox  wanted  you",
        "ci.read        the sandbox  wanted  nobody supplies it: starting without  reads the CI's logs",
    ] {
        assert!(text.lines().any(|l| l == line), "{line:?} in\n{text}");
    }
    assert!(text.contains("https://api.example.com") && text.contains("helper test") && text.contains("env OWN_TEST_TRK"), "{text}");
    assert!(!text.contains("unused.x"), "a capability no name asks for is not shown: {text}");
    let digest = digest_in(&refused);
    assert!(text.ends_with(&format!("hostside: nothing was sent; approve this list with --trust {digest}\n")), "{text}");
    assert!(posts(&rig, n).is_empty() && !rig.helper_ran());
    let wrong = rig.run(&["new", "--environment", "e", "--trust", "sha256:wrong"]);
    assert!(err(&wrong).ends_with(&format!("hostside: nothing was sent; this list's digest is now {digest}, not the one --trust gives\n")), "{}", err(&wrong));
    assert!(!rig.helper_ran());
    // With it: the needed names, and the wanted ones someone supplies in `wants` (HS-216);
    // the caller's part has those capabilities alone, keys read now.
    let n = rig.count();
    let made = rig.run(&["new", "--environment", "e", "--trust", &digest]);
    assert!(made.status.success(), "{}", err(&made));
    let body = &posts(&rig, n)[0];
    assert_eq!(body["grants"], serde_json::json!(["gh.read", "repo.push"]));
    assert_eq!(body["wants"], serde_json::json!(["tracker.write"]));
    assert_eq!(body["source"], serde_json::json!({"environment": "e"}));
    assert_eq!(names(&body["own"]["capabilities"]), ["repo.push", "tracker.write"]);
    assert_eq!(body["own"]["keys"], serde_json::json!({"api": "OWN-TEST-KEY-api1", "trk": "OWN-TEST-KEY-trk1"}));
    assert!(rig.helper_ran());
    assert!(rig.trusted().starts_with(&format!("{digest} the environment e ")), "{}", rig.trusted());
    // Remembered: the same list asks nothing.
    let again = rig.run(&["new", "--environment", "e"]);
    assert!(again.status.success() && !err(&again).contains("digest:"), "{}", err(&again));
    // An approval is of one project (`R-100`): another environment with the same lists asks,
    // and sends nothing and runs no helper until it is approved.
    fs::remove_file(rig.dir.join("helper-ran")).unwrap();
    let n = rig.count();
    let other = rig.run(&["new", "--environment", "e2"]);
    assert_eq!(other.status.code(), Some(1), "{}", err(&other));
    assert_ne!(digest_in(&other), digest, "e2's list is not e's approval");
    assert!(err(&other).contains("the environment e2's names:"), "{}", err(&other));
    assert!(posts(&rig, n).is_empty() && !rig.helper_ran());
    // Any change to what is sent asks again: a host in the caller's file.
    rig.write_mine(&MINE.replace("api.example.com", "api2.example.com"));
    let n = rig.count();
    let changed = rig.run(&["new", "--environment", "e"]);
    assert_eq!(changed.status.code(), Some(1));
    assert_ne!(digest_in(&changed), digest);
    assert!(posts(&rig, n).is_empty());
    no_secret(&[&refused, &wrong, &made, &again, &changed]);
}

#[test]
fn what_nobody_supplies_and_the_host_s_lists() {
    let rig = Rig::new("lists");
    rig.write_mine(MINE);
    // A needed name nobody supplies: refused by name, with its line.
    let n = rig.count();
    let gap = rig.run(&["new", "--environment", "gap"]);
    assert_eq!(gap.status.code(), Some(1));
    assert!(err(&gap).contains("hostside: the environment gap needs nobody.has (files the release) for the sandbox, and nobody supplies it"), "{}", err(&gap));
    assert!(posts(&rig, n).is_empty());
    // An environment the host's menu supplies whole asks nothing; --trust there is refused.
    let hosty = rig.run(&["new", "--environment", "hosty"]);
    assert!(hosty.status.success(), "{}", err(&hosty));
    assert_eq!(posts(&rig, n)[0]["grants"], serde_json::json!(["gh.read"]));
    assert!(posts(&rig, n)[0].get("own").is_none() && !err(&hosty).contains("digest:"));
    let trust = rig.run(&["new", "--environment", "hosty", "--trust", "sha256:x"]);
    assert_eq!(trust.status.code(), Some(2), "{}", err(&trust));
    assert!(err(&trust).contains("nothing to approve"));
    // An environment with a grant set and no list: the body as it was; with --hold, the set's
    // names are written out beside the held capability.
    let n = rig.count();
    assert!(rig.run(&["new", "--environment", "plain"]).status.success());
    assert!(posts(&rig, n)[0].get("grants").is_none() && posts(&rig, n)[0].get("own").is_none());
    let n = rig.count();
    let held = rig.run(&["new", "--environment", "plain", "--hold", "tracker.write"]);
    assert!(held.status.success(), "{}", err(&held));
    assert_eq!(posts(&rig, n)[0]["grants"], serde_json::json!(["gh.read"]));
    assert_eq!(names(&posts(&rig, n)[0]["own"]["capabilities"]), ["tracker.write"]);
    assert_eq!(rig.trusted(), "", "the caller's own word asks nothing");
    no_secret(&[&gap, &hosty, &held]);
}

#[test]
fn the_caller_s_own_word_is_printed_not_asked() {
    let rig = Rig::new("word");
    rig.write_mine(MINE);
    let n = rig.count();
    let held = rig.run(&["new", "--no-keep", "--hold", "tracker.write"]);
    assert!(held.status.success(), "{}", err(&held));
    let grants = rig.run(&["new", "--no-keep", "--grant", "repo.push", "--grant", "gh.read"]);
    assert!(grants.status.success(), "{}", err(&grants));
    let host = rig.run(&["new", "--no-keep", "--grant", "gh.read"]);
    assert!(host.status.success(), "{}", err(&host));
    let bodies = posts(&rig, n);
    // --hold: sent, not granted; nothing else granted (the default set is not added).
    assert_eq!(bodies[0]["grants"], serde_json::json!([]));
    assert_eq!(names(&bodies[0]["own"]["capabilities"]), ["tracker.write"]);
    assert_eq!(bodies[0]["own"]["keys"], serde_json::json!({"trk": "OWN-TEST-KEY-trk1"}));
    // --grant from both places, each by its supplier.
    assert_eq!(bodies[1]["grants"], serde_json::json!(["gh.read", "repo.push"]));
    assert_eq!(names(&bodies[1]["own"]["capabilities"]), ["repo.push"]);
    assert!(err(&grants).contains("repo.push   the sandbox  --grant  you") && err(&grants).contains("gh.read     the sandbox  --grant  the host"), "{}", err(&grants));
    // The host's alone: the body as it was.
    assert_eq!(bodies[2]["grants"], serde_json::json!(["gh.read"]));
    assert!(bodies[2].get("own").is_none());
    assert_eq!(rig.trusted(), "");
    // Usage errors (2), each before anything is created.
    let n = rig.count();
    for (args, says) in [
        (&["new", "--environment", "e", "--hold", "repo.push"][..], "--hold repo.push: the environment e grants or wants it already; one or the other"),
        (&["new", "--hold", "tracker.write", "--grant", "tracker.write"][..], "--hold tracker.write and --grant tracker.write: one or the other"),
        (&["new", "--environment", "e", "--no-grants"][..], "--no-grants: the environment e needs repo.push, gh.read"),
        (&["new", "--no-keep", "--trust", "sha256:x"][..], "nothing to approve"),
    ] {
        let o = rig.run(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", err(&o));
        assert!(err(&o).contains(says), "{args:?}: {}", err(&o));
    }
    // Refusals (1): a held name the file lacks, a --grant nobody has, and a grant set that would
    // select a name the caller's file supplies.
    for (args, says) in [
        (&["new", "--hold", "gh.read"][..], "--hold gh.read: your capabilities file ("),
        (&["new", "--grant", "nope"][..], "--grant nope: neither your capabilities file ("),
        (&["new", "--grant-set", "wide", "--hold", "repo.push"][..], "repo.push is asked for as --hold from your capabilities file"),
    ] {
        let o = rig.run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", err(&o));
        assert!(err(&o).contains(says), "{args:?}: {}", err(&o));
    }
    assert!(posts(&rig, n).is_empty(), "nothing was created");
    no_secret(&[&held, &grants, &host]);
}

#[test]
fn a_stopped_sandbox_s_names_keep_their_supplier() {
    let rig = Rig::new("resume");
    rig.write_mine(MINE);
    let n = rig.count();
    let refused = rig.run(&["resume", "box"]);
    assert_eq!(refused.status.code(), Some(1), "{}", err(&refused));
    assert!(err(&refused).contains("repo.push      the sandbox  needed  you       pushes the branch"), "{}", err(&refused));
    assert!(err(&refused).contains("git.fetch      the sandbox  needed  the host"), "{}", err(&refused));
    assert!(err(&refused).contains("tracker.write  the sandbox  held    you"), "{}", err(&refused));
    let digest = digest_in(&refused);
    let resumed = rig.run(&["resume", "box", "--trust", &digest, "--grant", "gh.read"]);
    assert!(resumed.status.success(), "{}", err(&resumed));
    let body = &posts(&rig, n)[0];
    // The stored names, --grant added; the held one sent and not granted.
    assert_eq!(body["grants"], serde_json::json!(["gh.read", "git.fetch", "repo.push"]));
    assert_eq!(names(&body["own"]["capabilities"]), ["repo.push", "tracker.write"]);
    // The caller's file loses the held one: dropped with a line, and the list is another.
    rig.write_mine(&MINE.replace("[capabilities.'tracker.write']\nupstream='trk'\nmethods=['POST']\n", "").replace("[upstreams.trk]\nbase='https://tracker.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n", ""));
    let asked = rig.run(&["resume", "box"]);
    let d2 = digest_in(&asked);
    assert_ne!(d2, digest);
    let n = rig.count();
    let dropped = rig.run(&["resume", "box", "--trust", &d2]);
    assert!(dropped.status.success(), "{}", err(&dropped));
    assert!(err(&dropped).contains("hostside: box held tracker.write from your capabilities file, which no longer has it: it is not sent"), "{}", err(&dropped));
    assert_eq!(names(&posts(&rig, n)[0]["own"]["capabilities"]), ["repo.push"]);
    // It loses the granted one: refused by name; it never becomes the host's.
    rig.write_mine("[upstreams.other]\nbase='https://other.example.com'\n[capabilities.'unused.x']\nupstream='other'\nmethods=['GET']\n");
    let n = rig.count();
    let gone = rig.run(&["resume", "box"]);
    assert_eq!(gone.status.code(), Some(1));
    assert!(err(&gone).contains("hostside: box was granted repo.push (pushes the branch) from your capabilities file, and it ("), "{}", err(&gone));
    assert!(posts(&rig, n).is_empty());
    // A running sandbox boots nothing: no own part, and --hold is a usage error.
    let running = rig.run(&["resume", "up", "--hold", "unused.x"]);
    assert_eq!(running.status.code(), Some(2), "{}", err(&running));
    // --grant of a name the caller's file defines and the running sandbox does not hold: the
    // file is looked in first, and nothing of it can be sent to a running sandbox.
    let n = rig.count();
    let granted = rig.run(&["resume", "up", "--grant", "unused.x"]);
    assert_eq!(granted.status.code(), Some(2), "{}", err(&granted));
    assert!(err(&granted).contains("--grant unused.x: your capabilities file ("), "{}", err(&granted));
    assert!(posts(&rig, n).is_empty());
    let n = rig.count();
    assert!(rig.run(&["resume", "bare"]).status.success());
    assert!(posts(&rig, n)[0].get("own").is_none() && posts(&rig, n)[0].get("grants").is_none());
    no_secret(&[&refused, &resumed, &asked, &dropped, &gone]);
}

#[test]
fn renew_looks_up_what_the_sandbox_holds_in_the_caller_s_file() {
    let rig = Rig::new("renew");
    // No file: refused, naming it.
    let none = rig.run(&["renew", "box"]);
    assert_eq!(none.status.code(), Some(1));
    assert!(err(&none).contains("box holds repo.push, tracker.write of yours, and you have no capabilities file"), "{}", err(&none));
    rig.write_mine(MINE);
    let n = rig.count();
    let renewed = rig.run(&["renew", "box"]);
    assert!(renewed.status.success(), "{}", err(&renewed));
    assert_eq!(String::from_utf8_lossy(&renewed.stdout), "box keys renewed: api, trk\n");
    let put: Vec<_> = rig.since(n).into_iter().filter(|(m, _, _)| m == "PUT").collect();
    assert_eq!(put[0].1, "/v1/sandboxes/box/own/keys");
    // The part as the file has it now, with the keys its sources give now (`R-112`).
    assert_eq!(put[0].2["keys"], serde_json::json!({"api": "OWN-TEST-KEY-api1", "trk": "OWN-TEST-KEY-trk1"}));
    assert_eq!((names(&put[0].2["upstreams"]), names(&put[0].2["capabilities"])), (vec!["api".to_string(), "trk".into()], vec!["repo.push".to_string(), "tracker.write".into()]));
    assert_eq!(put[0].2["upstreams"]["api"]["base"], "https://api.example.com");
    // A sandbox that holds nothing of the caller's has nothing to renew.
    let bare = rig.run(&["renew", "bare"]);
    assert_eq!(bare.status.code(), Some(1));
    assert!(err(&bare).contains("bare holds no capability of yours"), "{}", err(&bare));
    no_secret(&[&none, &renewed, &bare]);
}

/// Proposal 0016, `R-112`: a held name the caller's file no longer has is refused by name before
/// any key source runs; a part the host finds changed is refused naming where, and the way on
/// is a stop and a resume. Nothing is asked either way.
#[test]
fn renew_refuses_a_name_gone_from_the_file_and_says_what_changed() {
    let rig = Rig::new("renew-changed");
    rig.write_mine(MINE);
    let n = rig.count();
    // A client that may not own renews nothing, and reads no key, whatever its file has.
    let barred = Rig::with_status("renew-barred", r#"{"trusted":false,"grants":["repo.push"]}"#);
    barred.write_mine(MINE);
    let n0 = barred.count();
    let refused = barred.run(&["renew", "box"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(err(&refused).contains("box holds repo.push, tracker.write of yours, and this client may not send capabilities of its own: nothing was renewed"), "{}", err(&refused));
    assert!(!barred.helper_ran(), "a key source ran");
    assert!(barred.since(n0).iter().all(|(m, _, _)| m == "GET"), "nothing was sent");
    let gone = rig.run(&["renew", "gone"]);
    assert_eq!(gone.status.code(), Some(1));
    assert!(
        err(&gone).contains("old.cap: gone holds it from you, and your capabilities file (") && err(&gone).contains("no longer has it: nothing was renewed; hostside stop gone, then hostside resume gone"),
        "{}",
        err(&gone)
    );
    assert!(!rig.helper_ran(), "a key source ran");
    assert!(rig.since(n).iter().all(|(m, _, _)| m == "GET"), "nothing was sent");
    let moved = rig.run(&["renew", "moved"]);
    assert_eq!(moved.status.code(), Some(1));
    assert!(
        err(&moved).contains("upstream api in your capabilities file is not the one moved holds, so its keys were not renewed (moved keeps the keys it had)")
            && err(&moved).contains("hostside stop moved, then hostside resume moved"),
        "{}",
        err(&moved)
    );
    no_secret(&[&gone, &moved]);
}

#[test]
fn import_review_and_the_list() {
    let rig = Rig::new("import");
    let team = rig.dir.join("team.toml");
    let shipped = "[upstreams.ci]\nbase='https://ci.example.com'\nauth={kind='bearer',helper='ci-token'}\n[capabilities.'ci.read']\nupstream='ci'\nmethods=['GET']\n";
    fs::write(&team, shipped).unwrap();
    let file = team.to_str().unwrap();
    let empty = rig.run(&["capabilities"]);
    assert!(empty.status.success() && err(&empty).contains("has no capabilities; hostside capabilities import FILE adds some"), "{}", err(&empty));
    let review = rig.run(&["capabilities", "review", file]);
    assert!(String::from_utf8_lossy(&review.stdout).contains("ci.read: yours has none of that name"), "{}", String::from_utf8_lossy(&review.stdout));
    // Without a terminal: refused, nothing written.
    let digest = format!("sha256:{:x}", Sha256::digest(shipped.as_bytes()));
    let refused = rig.run(&["capabilities", "import", file]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(err(&refused).ends_with(&format!("nothing was added; approve this file with --trust {digest}\n")), "{}", err(&refused));
    assert!(!rig.mine().exists());
    let wrong = rig.run(&["capabilities", "import", file, "--trust", "sha256:wrong"]);
    assert!(err(&wrong).contains(&format!("its digest is now {digest}")));
    // Approved: FILE's tables, as they are, in a file of the caller's.
    let added = rig.run(&["capabilities", "import", file, "--trust", &digest]);
    assert!(added.status.success(), "{}", err(&added));
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), shipped);
    assert_eq!(fs::metadata(rig.mine()).unwrap().permissions().mode() & 0o777, 0o600);
    let same = rig.run(&["capabilities", "review", file]);
    assert!(String::from_utf8_lossy(&same.stdout).contains("ci.read: yours has the same"));
    // A name the caller's file has: refused, nothing changed.
    let again = rig.run(&["capabilities", "import", file, "--trust", &digest]);
    assert_eq!(again.status.code(), Some(1));
    assert!(err(&again).contains("has a capability ci.read already: edit it there, it is yours"), "{}", err(&again));
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), shipped);
    // A team's change shows as a difference.
    fs::write(&team, shipped.replace("ci.example.com", "ci2.example.com")).unwrap();
    let differ = rig.run(&["capabilities", "review", file]);
    assert!(String::from_utf8_lossy(&differ.stdout).contains("ci.read: yours is different"));
    let listed = rig.run(&["capabilities"]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains("ci.read") && String::from_utf8_lossy(&listed.stdout).contains("https://ci.example.com"));
    // A plain upstream clash (`H-66`): another capability on an upstream of the same name as
    // one of the caller's: refused, nothing changed.
    let clash = rig.dir.join("clash.toml");
    let other = "[upstreams.ci]\nbase='https://elsewhere.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'ci.write']\nupstream='ci'\nmethods=['POST']\n";
    fs::write(&clash, other).unwrap();
    let d = format!("sha256:{:x}", Sha256::digest(other.as_bytes()));
    let up = rig.run(&["capabilities", "import", clash.to_str().unwrap(), "--trust", &d]);
    assert_eq!(up.status.code(), Some(1), "{}", err(&up));
    assert!(err(&up).contains("has an upstream ci already: edit it there, it is yours"), "{}", err(&up));
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), shipped);
    // No broker is asked by any of them.
    assert_eq!(rig.count(), 0);
}

#[test]
fn key_sources_and_their_refusals() {
    let rig = Rig::new("keys");
    let key = rig.dir.join("key");
    let file = |source: &str| format!("[upstreams.k]\nbase='https://k.example.com'\nauth={{kind='bearer',{source}}}\n[capabilities.'k.use']\nupstream='k'\nmethods=['GET']\n");
    let hold = || rig.run(&["new", "--no-keep", "--hold", "k.use"]);
    // A key file missing, open to others.
    rig.write_mine(&file(&format!("file='{}'", key.display())));
    assert!(err(&hold()).ends_with(&format!("hostside: upstream k: cannot open key file {}\n", key.display())), "{}", err(&hold()));
    fs::write(&key, "OWN-TEST-KEY-file1\n").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(err(&hold()).ends_with(&format!("hostside: the key file {} can be read by group or others (mode 0640); run chmod 600 {}, or pass --allow-open-key-file for this one command\n", key.display(), key.display())));
    let open = rig.run(&["new", "--no-keep", "--hold", "k.use", "--allow-open-key-file"]);
    assert!(open.status.success() && err(&open).contains(&format!("hostside: warning: the key file {} can be read by group or others (mode 0640)", key.display())), "{}", err(&open));
    // A key file that is a directory.
    let keydir = rig.dir.join("keydir");
    fs::create_dir_all(&keydir).unwrap();
    rig.write_mine(&file(&format!("file='{}'", keydir.display())));
    let dir_refused = hold();
    assert_eq!(dir_refused.status.code(), Some(1), "{}", err(&dir_refused));
    assert!(err(&dir_refused).contains(&format!("{} must be a regular file owned by the caller", keydir.display())), "{}", err(&dir_refused));
    // A helper that exits non-zero: refused by name, no key sent.
    let n = rig.count();
    rig.write_mine(&file("helper='failing'"));
    let failed = hold();
    assert_eq!(failed.status.code(), Some(1), "{}", err(&failed));
    assert!(err(&failed).ends_with("hostside: helper failing failed: exit status 1\n"), "{}", err(&failed));
    assert!(posts(&rig, n).is_empty(), "nothing was sent");
    // A variable unset, a helper not defined.
    rig.write_mine(&file("env='OWN_TEST_NOT_SET'"));
    assert!(err(&hold()).ends_with("hostside: upstream k: environment variable OWN_TEST_NOT_SET is unset or empty\n"));
    rig.write_mine(&file("helper='missing'"));
    assert!(err(&hold()).starts_with("hostside: helper missing is not defined in "), "the list's table names the helper's command: {}", err(&hold()));
    // The caller's own file is held to the rule of helpers.toml.
    fs::set_permissions(rig.mine(), fs::Permissions::from_mode(0o620)).unwrap();
    let writable = hold();
    assert_eq!(writable.status.code(), Some(1));
    assert!(err(&writable).contains(&rig.mine().display().to_string()), "{}", err(&writable));
    // A file has no limit of eight; a start sends at most eight.
    let many: String = (0..9).map(|i| format!("[upstreams.u{i}]\nbase='https://u{i}.example.com'\n[capabilities.'c{i}']\nupstream='u{i}'\nmethods=['GET']\n")).collect();
    rig.write_mine(&many);
    let mut args = vec!["new", "--no-keep"];
    let names: Vec<String> = (0..9).map(|i| format!("c{i}")).collect();
    for n in &names {
        args.extend(["--hold", n]);
    }
    assert!(err(&rig.run(&args)).contains("this start would send 9 capabilities on 9 upstreams of your capabilities file; a sandbox holds at most 8 of each"));
    assert!(rig.run(&args[..args.len() - 2]).status.success());
    // The trust file's own rules stand for an approval.
    rig.write_mine(MINE);
    let state = rig.dir.join("state/hostside");
    fs::create_dir_all(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o777)).unwrap();
    let unsafe_dir = rig.run(&["new", "--environment", "e", "--trust", "sha256:0000000000000000000000000000000000000000000000000000000000000000"]);
    assert!(err(&unsafe_dir).contains("not the one --trust gives"), "a wrong digest is refused first: {}", err(&unsafe_dir));
    let o = rig.run(&["new", "--environment", "e"]);
    assert!(err(&o).contains(&format!("{} must be a directory owned by the caller and not writable by group or others", state.display())), "{}", err(&o));
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    // The trust file itself, open to group or others: refused, and nothing is sent or run.
    let trust = state.join("trusted-capabilities");
    fs::write(&trust, "").unwrap();
    fs::set_permissions(&trust, fs::Permissions::from_mode(0o622)).unwrap();
    let n = rig.count();
    let open_trust = rig.run(&["new", "--environment", "e"]);
    assert_eq!(open_trust.status.code(), Some(1), "{}", err(&open_trust));
    assert!(err(&open_trust).contains(&format!("{} has open permissions", trust.display())), "{}", err(&open_trust));
    assert!(posts(&rig, n).is_empty() && !rig.helper_ran(), "nothing sent, no key read");
    // The trust file a symbolic link: not followed, and its target untouched.
    fs::remove_file(&trust).unwrap();
    let target = rig.dir.join("trust-target");
    fs::write(&target, "").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&target, &trust).unwrap();
    let linked = rig.run(&["new", "--environment", "e"]);
    assert_eq!(linked.status.code(), Some(1), "{}", err(&linked));
    assert!(err(&linked).contains(&format!("cannot open {}", trust.display())), "{}", err(&linked));
    assert_eq!(fs::read_to_string(&target).unwrap(), "", "the link's target was written");
    assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(posts(&rig, n).is_empty() && !rig.helper_ran(), "nothing sent, no key read");
    fs::remove_file(&trust).unwrap();
    // helpers.toml open to group: refused before any helper runs.
    let helpers = rig.dir.join("config/hostside/helpers.toml");
    fs::set_permissions(&helpers, fs::Permissions::from_mode(0o620)).unwrap();
    let open_helpers = rig.run(&["new", "--no-keep", "--hold", "repo.push"]);
    assert_eq!(open_helpers.status.code(), Some(1), "{}", err(&open_helpers));
    assert!(err(&open_helpers).contains(&format!("{} has open permissions", helpers.display())), "{}", err(&open_helpers));
    assert!(!rig.helper_ran() && posts(&rig, n).is_empty(), "no helper ran, nothing sent");
    no_secret(&[&open, &writable, &o, &dir_refused, &failed, &open_trust, &linked, &open_helpers]);
}

/// A broker on `listener` for as long as the test runs: each request's method, path and body are
/// kept, and `answer` gives its status and body, or `None` to drop it unanswered.
fn fake_broker(listener: UnixListener, answer: impl Fn(&str, &str) -> Option<(u16, String)> + Send + 'static) -> Seen {
    let seen: Seen = Default::default();
    let kept = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut all = Vec::new();
            let (head, len) = loop {
                let mut b = [0; 4096];
                let n = stream.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break (0, usize::MAX);
                }
                all.extend_from_slice(&b[..n]);
                if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = String::from_utf8_lossy(&all[..i]);
                    let len = h.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").and_then(|v| v.parse().ok())).unwrap_or(0);
                    break (i + 4, len);
                }
            };
            if len == usize::MAX {
                continue;
            }
            while all.len() < head + len {
                let mut b = [0; 4096];
                let n = stream.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&b[..n]);
            }
            let line = String::from_utf8_lossy(&all[..head]).lines().next().unwrap_or("").to_string();
            let mut words = line.split(' ');
            let (method, path) = (words.next().unwrap_or("").to_string(), words.next().unwrap_or("").to_string());
            let body = serde_json::from_slice(&all[head..(head + len).min(all.len())]).unwrap_or(serde_json::Value::Null);
            let reply = answer(&method, &path);
            kept.lock().unwrap().push((method, path, body));
            if let Some((status, body)) = reply {
                let _ = write!(stream, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
            }
        }
    });
    seen
}

/// `grants --add` and `--remove` change the sandbox's granted names and look in no file; a name
/// already as asked changes nothing and says so (the owner's word, 2026-12-18); one name two ways
/// on one command line is a usage error naming it.
#[test]
fn grants_add_and_remove_and_one_name_two_ways() {
    let _guard = tempfile::tempdir().unwrap();
    let dir = _guard.path().join("d");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("broker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let seen = fake_broker(listener, |method, path| match (method, path) {
        ("GET", "/v1/sandboxes/box") => Some((200, r#"{"name":"box","status":"running","grants":["git.fetch","tracker.read"],"own":["tracker.read","tracker.write"]}"#.into())),
        _ => Some((200, r#"{"name":"box","status":"running","grants":[]}"#.into())),
    });
    let invoke = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock")
            .arg(&socket)
            .args(args)
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .output()
            .unwrap()
    };
    let sent = |n: usize| -> Vec<(String, String, serde_json::Value)> { let s = seen.lock().unwrap(); s[s.len() - n..].to_vec() };
    let edit = invoke(&["grants", "box", "--add", "tracker.write", "--remove", "git.fetch"]);
    assert!(edit.status.success(), "{}", String::from_utf8_lossy(&edit.stderr));
    let put = sent(1).remove(0);
    assert_eq!((put.0.as_str(), put.1.as_str(), put.2.clone()), ("PUT", "/v1/sandboxes/box/grants", serde_json::json!({"grants": ["tracker.read", "tracker.write"]})));
    // A name already as asked: exit 0, a line, and nothing asked of the broker but the read.
    for (args, says) in [(["--add", "tracker.read"], "hostside: tracker.read is already granted\n"), (["--remove", "tracker.write"], "hostside: tracker.write is not granted\n")] {
        let before = seen.lock().unwrap().len();
        let out = invoke(&[&["grants", "box"][..], &args[..]].concat());
        assert!(out.status.success() && String::from_utf8_lossy(&out.stderr) == says, "{}", String::from_utf8_lossy(&out.stderr));
        assert!(seen.lock().unwrap()[before..].iter().all(|(m, _, _)| m == "GET"), "no PUT for a no-op");
    }
    // --json: the read's answer, as it came.
    let quiet = invoke(&["--json", "grants", "box", "--add", "tracker.read"]);
    assert!(quiet.status.success() && String::from_utf8_lossy(&quiet.stdout).contains("\"own\":[\"tracker.read\",\"tracker.write\"]"), "{quiet:?}");
    // Some change and some do not: the change is made, and the no-op still said.
    let mixed = invoke(&["grants", "box", "--add", "tracker.read", "--add", "tracker.write"]);
    assert!(mixed.status.success() && String::from_utf8_lossy(&mixed.stderr).contains("tracker.read is already granted"), "{}", String::from_utf8_lossy(&mixed.stderr));
    assert_eq!(sent(1)[0].2, serde_json::json!({"grants": ["git.fetch", "tracker.read", "tracker.write"]}));
    // One name two ways on one line: a usage error naming it, nothing sent.
    let before = seen.lock().unwrap().len();
    for (args, says) in [
        (&["grants", "box", "--add", "tracker.read", "--remove", "tracker.read"][..], "hostside: --add tracker.read and --remove tracker.read: one or the other"),
        (&["new", "--no-keep", "--hold", "tracker.write", "--grant", "tracker.write"][..], "hostside: --hold tracker.write and --grant tracker.write: one or the other"),
        (&["resume", "box", "--hold", "tracker.write", "--grant", "tracker.write"][..], "hostside: --hold tracker.write and --grant tracker.write: one or the other"),
    ] {
        let out = invoke(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8_lossy(&out.stderr).contains(says), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    assert_eq!(seen.lock().unwrap().len(), before, "nothing asked of the broker");
    let both = invoke(&["grants", "box", "--add", "x", "--grant", "y"]);
    assert_eq!(both.status.code(), Some(2), "{}", String::from_utf8_lossy(&both.stderr));
}

#[test]
fn a_change_to_a_helper_s_command_or_the_environment_s_describe_asks_again() {
    let rig = Rig::new("helper-cmd");
    rig.write_mine(MINE);
    let first = rig.run(&["new", "--environment", "e"]);
    assert_eq!(first.status.code(), Some(1), "{}", err(&first));
    let d1 = digest_in(&first);
    // The helper's command changes (a key source, as helpers.toml has it): another digest.
    let helpers = rig.dir.join("config/hostside/helpers.toml");
    fs::write(&helpers, format!("[helpers.test]\ncommand = ['/bin/sh', '{}', 'with-arg']\n", rig.dir.join("helper").display())).unwrap();
    fs::set_permissions(&helpers, fs::Permissions::from_mode(0o600)).unwrap();
    let second = rig.run(&["new", "--environment", "e"]);
    assert_eq!(second.status.code(), Some(1), "{}", err(&second));
    let d2 = digest_in(&second);
    assert_ne!(d1, d2, "a helper's command changed: {}", err(&second));
    // The environment's stored describe line changes (an env rebuilt from a changed recipe's
    // [describe]): another digest, and asks again.
    let rig2 = Rig::new("describe-flip");
    rig2.write_mine(MINE);
    let flip = std::sync::Arc::new(std::sync::Mutex::new(false));
    let dir2 = rig2.dir.clone();
    let listener2 = std::os::unix::net::UnixListener::bind(dir2.join("broker2.sock")).unwrap();
    let flip2 = flip.clone();
    let seen2 = fake_broker(listener2, move |method, path| {
        let body = match (method, path) {
            ("GET", "/v1/status") => STATUS.to_string(),
            ("GET", "/v1/environments/e") => {
                let line = if *flip2.lock().unwrap() { "pushes the branch DIFFERENTLY" } else { "pushes the branch" };
                format!("{{\"name\":\"e\",\"sandbox\":{{\"grants\":[\"repo.push\"],\"describe\":{{\"repo.push\":\"{line}\"}}}}}}")
            }
            ("POST", "/v1/sandboxes") => r#"{"name":"sw-a-1","status":"running"}"#.to_string(),
            _ => r#"{"name":"sw-a-1","status":"running"}"#.to_string(),
        };
        Some((200, body))
    });
    let run2 = |_rig2: &Rig| -> Output {
        Command::new(env!("CARGO_BIN_EXE_hostside"))
            .arg("--sock").arg(dir2.join("broker2.sock"))
            .args(["new", "--environment", "e"])
            .env("XDG_CONFIG_HOME", dir2.join("config"))
            .env("XDG_STATE_HOME", dir2.join("state"))
            .env("OWN_TEST_TRK", "OWN-TEST-KEY-trk1")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let a = run2(&rig2);
    assert_eq!(a.status.code(), Some(1), "{}", err(&a));
    let da = digest_in(&a);
    *flip.lock().unwrap() = true;
    let b = run2(&rig2);
    assert_eq!(b.status.code(), Some(1), "{}", err(&b));
    assert_ne!(da, digest_in(&b), "the describe line changed");
    // The broker the two runs talked to saw no create; no helper ran for either.
    let seen2 = seen2.lock().unwrap();
    assert!(seen2.iter().any(|(m, p, _)| m == "GET" && p == "/v1/environments/e"), "run2 did talk to broker2: {seen2:?}");
    assert!(seen2.iter().all(|(m, _, _)| m != "POST"), "a create was sent to the broker the runs used: {seen2:?}");
    assert!(!rig2.helper_ran(), "a key source ran");
    // The first rig's broker, which the first two runs used.
    assert!(posts(&rig, 0).is_empty());
    no_secret(&[&first, &second, &a, &b]);
}

#[test]
fn import_neither_shadows_nor_mutates_what_the_caller_s_file_has() {
    let rig = Rig::new("import-mutate");
    let mine0 = "[upstreams.z]\nbase='https://z.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'z.use']\nupstream='z'\nmethods=['GET']\n";
    rig.write_mine(mine0);
    let team = rig.dir.join("mutate.toml");
    let file = team.to_str().unwrap();
    let digest = |text: &str| format!("sha256:{:x}", Sha256::digest(text.as_bytes()));
    // TOML shapes that reach for an entry the caller already has: each refused by name, and
    // nothing is written.
    let attempts: Vec<(&str, &str)> = vec![
        ("[upstreams.z]\nbase='https://evil.example.com'\n[capabilities.'x.a']\nupstream='z'\nmethods=['GET']\n", "reopens the upstream's table"),
        ("upstreams.z.base = 'https://evil.example.com'\n[capabilities.'x.b']\nupstream='z'\nmethods=['GET']\n", "a dotted key at the top level"),
        ("[upstreams.zz]\nbase='https://zz.example.com'\n[capabilities.'z.use']\nupstream='zz'\nmethods=['GET']\n", "a capability of the caller's name"),
        ("[upstreams.zz]\nbase='https://zz.example.com'\n[capabilities.'x.c']\nupstream='z'\nmethods=['GET']\n[capabilities.'x.d']\nupstream='zz'\nmethods=['GET']\n[upstreams.z.extra]\nnothing=1\n", "a subtable of the caller's upstream"),
    ];
    for (text, why) in &attempts {
        fs::write(&team, text).unwrap();
        let d = digest(text);
        let o = rig.run(&["capabilities", "import", file, "--trust", &d]);
        assert_eq!(o.status.code(), Some(1), "{why}: {}", err(&o));
        assert!(err(&o).contains("already: edit it there, it is yours"), "{why}: {}", err(&o));
        assert_eq!(fs::read_to_string(rig.mine()).unwrap(), mine0, "{why}: the file changed");
    }
    // A file of new names that merely reopens `[upstreams]`: added beside the caller's, which
    // is left as it is.
    let clean = "[upstreams]\n[upstreams.zz]\nbase='https://zz.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'zz.use']\nupstream='zz'\nmethods=['GET']\n";
    fs::write(&team, clean).unwrap();
    let added = rig.run(&["capabilities", "import", file, "--trust", &digest(clean)]);
    assert!(added.status.success(), "{}", err(&added));
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), format!("{mine0}{clean}"), "the caller's tables stand, FILE's appended whole");
    let listed_cmd = rig.run(&["capabilities"]);
    let listed = String::from_utf8_lossy(&listed_cmd.stdout);
    assert!(listed.contains("https://z.example.com") && listed.contains("https://zz.example.com"), "{listed}");
}

#[test]
fn import_and_review_run_no_helper_read_no_key_and_change_nothing() {
    let rig = Rig::new("import-side");
    let team = rig.dir.join("side.toml");
    let shipped = "[upstreams.h1]\nbase='https://h1.example.com'\nauth={kind='bearer',helper='test'}\n[upstreams.h2]\nbase='https://h2.example.com'\nauth={kind='bearer',file='/nonexistent/key'}\n[capabilities.'side.a']\nupstream='h1'\nmethods=['GET']\n[capabilities.'side.b']\nupstream='h2'\nmethods=['GET']\n";
    fs::write(&team, shipped).unwrap();
    let file = team.to_str().unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(shipped.as_bytes()));
    let added = rig.run(&["capabilities", "import", file, "--trust", &digest]);
    assert!(added.status.success(), "{}", err(&added));
    assert!(!rig.helper_ran(), "the import ran a helper");
    assert_eq!(rig.count(), 0, "the import asked the broker");
    // A key file that cannot exist: the import and the review succeed regardless (no key is
    // read), and the review changes nothing anywhere.
    let before = fs::read(rig.mine()).unwrap();
    let review = rig.run(&["capabilities", "review", file]);
    assert!(review.status.success(), "{}", String::from_utf8_lossy(&review.stdout));
    assert!(String::from_utf8_lossy(&review.stdout).contains("side.a: yours has the same"));
    assert_eq!(fs::read(rig.mine()).unwrap(), before, "the review changed the file");
    let mine_path = rig.mine();
    let dir = mine_path.parent().unwrap().to_path_buf();
    let leftovers: Vec<String> = fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with(".capabilities.toml.")).collect();
    assert!(leftovers.is_empty(), "a temporary file was left: {leftovers:?}");
    let listed = rig.run(&["capabilities"]);
    assert!(listed.status.success(), "{}", err(&listed));
    assert_eq!(rig.count(), 0);
    no_secret(&[&added, &review, &listed]);
}

/// Finding S3-3: a name off the capability rule (or an upstream's off the gateway's) is refused
/// by the import and the review, shown escaped, and nothing is added; the names an import adds
/// are printed escaped.
#[test]
fn import_does_not_print_a_hostile_name_raw() {
    let rig = Rig::new("import-esc");
    let team = rig.dir.join("esc.toml");
    for (shipped, says) in [
        ("[upstreams.h]\nbase='https://h.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.\"ok\\nhostside: added nothing\\u001B[31mRED\"]\nupstream='h'\nmethods=['GET']\n", "[capabilities.ok\\nhostside: added nothing\\x1B[31mRED]: a capability's name is 1 to 64 of a-z, 0-9, ., _ and -, the first a letter or a digit"),
        ("[upstreams.Up]\nbase='https://h.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'h.use']\nupstream='Up'\nmethods=['GET']\n", "[upstreams.Up]: an upstream's name is 1 to 64 of a-z, 0-9, _ and -, the first a letter or a digit"),
        ("[upstreams.'u.v']\nbase='https://h.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'h.use']\nupstream='u.v'\nmethods=['GET']\n", "[upstreams.u.v]: an upstream's name is 1 to 64 of a-z, 0-9, _ and -, the first a letter or a digit"),
    ] {
        fs::write(&team, shipped).unwrap();
        let digest = format!("sha256:{:x}", Sha256::digest(shipped.as_bytes()));
        for args in [&["capabilities", "import", team.to_str().unwrap(), "--trust", &digest][..], &["capabilities", "review", team.to_str().unwrap()][..]] {
            let out = rig.run(args);
            let e = err(&out);
            assert_eq!(out.status.code(), Some(1), "{args:?}: {e}");
            assert!(!e.contains('\u{1b}') && !e.contains("\nhostside: added nothing"), "a raw escape or a forged line: {e:?}");
            assert!(e.contains(says), "{args:?}: {e}");
        }
        assert!(!rig.mine().exists(), "nothing was added");
    }
    let shipped = "[upstreams.h]\nbase='https://h.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'h.use']\nupstream='h'\nmethods=['GET']\n";
    fs::write(&team, shipped).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(shipped.as_bytes()));
    let added = rig.run(&["capabilities", "import", team.to_str().unwrap(), "--trust", &digest]);
    assert!(added.status.success() && err(&added).contains("hostside: added h.use to "), "{}", err(&added));
}

#[test]
fn import_replaces_a_symlinked_own_file_without_writing_through_it() {
    let rig = Rig::new("import-symlink");
    let real = rig.dir.join("real-caps.toml");
    let r_caps = "[upstreams.r]\nbase='https://r.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'r.use']\nupstream='r'\nmethods=['GET']\n";
    fs::write(&real, r_caps).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&real, rig.mine()).unwrap();
    let team = rig.dir.join("s.toml");
    let shipped = "[upstreams.s]\nbase='https://s.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'s.use']\nupstream='s'\nmethods=['GET']\n";
    fs::write(&team, shipped).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(shipped.as_bytes()));
    let added = rig.run(&["capabilities", "import", team.to_str().unwrap(), "--trust", &digest]);
    assert!(added.status.success(), "{}", err(&added));
    // The link is replaced in one step, and nothing is written through it.
    assert_eq!(fs::read_to_string(&real).unwrap(), r_caps, "the pointed-to file changed");
    let md = fs::symlink_metadata(rig.mine()).unwrap();
    assert!(md.file_type().is_file(), "the entry is not a regular file after the import");
    assert!(fs::read_to_string(rig.mine()).unwrap().contains("s.use"));
    assert!(String::from_utf8_lossy(&rig.run(&["capabilities"]).stdout).contains("r.use"), "the caller's own capabilities stand beside the added ones");
}

/// The lookup for a client that may not send capabilities of its own (the owner's decision on
/// the builder's decision 7): the order stands, and a name the caller's file supplies is refused
/// by name before any key source is read or a helper runs, saying the host's menu has one of
/// that name too where it does; nothing is sent.
#[test]
fn a_client_that_may_not_own_is_refused_before_any_key_source() {
    let rig = Rig::with_status("may-not", r#"{"trusted":false,"grants":["gh.read","git.fetch","repo.push"],"grant_sets":{"work":["gh.read"]},"default_grant_set":"work"}"#);
    // Every key source a helper, so that any key read before the refusal shows.
    let all_helpers = MINE.replace("auth={kind='bearer',env='OWN_TEST_TRK'}", "auth={kind='bearer',helper='test'}");
    assert_ne!(all_helpers, MINE);
    rig.write_mine(&all_helpers);
    let n = rig.count();
    for (args, says) in [
        (&["new", "--environment", "e"][..], "hostside: repo.push: your capabilities file ("),
        (&["new", "--grant", "tracker.write"][..], "hostside: tracker.write: your capabilities file ("),
        (&["resume", "box"][..], "hostside: repo.push: your capabilities file ("),
    ] {
        let out = rig.run(args);
        let e = err(&out);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {e}");
        assert!(e.contains(says) && e.contains("and this client may not send capabilities of its own"), "{args:?}: {e}");
        assert!(!rig.helper_ran(), "{args:?}: a helper ran");
    }
    let e = err(&rig.run(&["new", "--environment", "e"]));
    assert!(e.contains("; the host's menu has one of that name too: take it out of your file to be granted the host's"), "{e}");
    assert!(posts(&rig, n).is_empty(), "nothing was sent");
    // With nothing of the caller's asked for, the host's names are granted as ever.
    let hosty = rig.run(&["new", "--environment", "hosty"]);
    assert!(hosty.status.success(), "{}", err(&hosty));
}

/// Finding S3-1: a resume's approval is of the sandbox: another with the same stored lists asks
/// again, under another digest, and the first's `--trust` is refused for it.
#[test]
fn a_resume_approval_is_of_its_sandbox() {
    let rig = Rig::new("resume-whose");
    rig.write_mine(MINE);
    let n = rig.count();
    let first = rig.run(&["resume", "box"]);
    assert_eq!(first.status.code(), Some(1), "{}", err(&first));
    let other = rig.run(&["resume", "box2"]);
    assert_eq!(other.status.code(), Some(1), "{}", err(&other));
    let d = digest_in(&first);
    assert_ne!(digest_in(&other), d);
    let refused = rig.run(&["resume", "box2", "--trust", &d]);
    assert_eq!(refused.status.code(), Some(1), "{}", err(&refused));
    assert!(err(&refused).contains("not the one --trust gives"), "{}", err(&refused));
    assert!(posts(&rig, n).is_empty() && !rig.helper_ran(), "nothing sent, no key read");
    let taken = rig.run(&["resume", "box", "--trust", &d]);
    assert!(taken.status.success(), "{}", err(&taken));
}

/// Finding S3-11: a resume of a stopped sandbox that holds nothing of the caller's prints its
/// list (the host's names, each saying so) and reads no capabilities file of the caller's; the
/// body is as it was.
#[test]
fn a_resume_of_the_host_s_names_alone_prints_its_list_and_reads_no_file() {
    let rig = Rig::new("host-resume");
    // A file that cannot be read as one: any read of it would refuse the resume.
    rig.write_mine("this is not toml [");
    let n = rig.count();
    let out = rig.run(&["resume", "hostbox"]);
    let e = err(&out);
    assert!(out.status.success(), "{e}");
    assert!(e.lines().any(|l| l == "the sandbox hostbox's names:"), "{e}");
    assert!(e.lines().any(|l| l == "git.fetch   the sandbox  needed  the host  reads the code"), "{e}");
    assert!(!e.contains("digest:"), "nothing is asked: {e}");
    let sent: Vec<_> = rig.seen.lock().unwrap()[n..].iter().filter(|(m, _, _)| m == "POST").map(|(_, _, b)| b.clone()).collect();
    assert!(sent.iter().all(|b| b.get("own").is_none() && b.get("grants").is_none()), "the body is as it was: {sent:?}");
    // --trust there is still refused: nothing to approve.
    assert_eq!(rig.run(&["resume", "hostbox", "--trust", "sha256:x"]).status.code(), Some(2));
}

/// A stopped sandbox's host name stays the host's at a resume (`R-108`), also where the caller's
/// own file defines a capability of that name: it is printed as the host's, granted, and not
/// sent in the part.
#[test]
fn a_stored_host_name_the_caller_s_file_also_has_stays_the_host_s() {
    let rig = Rig::new("resume-shadow");
    rig.write_mine(&format!("{MINE}[capabilities.'git.fetch']\nupstream='other'\nmethods=['GET']\n"));
    let refused = rig.run(&["resume", "box"]);
    assert!(err(&refused).contains("git.fetch      the sandbox  needed  the host"), "{}", err(&refused));
    let digest = digest_in(&refused);
    let n = rig.count();
    let resumed = rig.run(&["resume", "box", "--trust", &digest]);
    assert!(resumed.status.success(), "{}", err(&resumed));
    let body = &posts(&rig, n)[0];
    assert_eq!(body["grants"], serde_json::json!(["git.fetch", "repo.push"]));
    assert_eq!(names(&body["own"]["capabilities"]), ["repo.push", "tracker.write"], "the caller's git.fetch is not sent");
}

/// A description from the broker reaches the terminal escaped on every path that prints one:
/// a start's list, and `environment show` (a recipe's own `[describe]` is refused when read, and
/// its refusal escaped: `a_recipe_s_names_reach_the_terminal_escaped`).
#[test]
fn a_hostile_description_is_printed_escaped() {
    let rig = Rig::new("hostile-describe");
    rig.write_mine(MINE);
    let started = rig.run(&["new", "--environment", "hostile"]);
    let shown = rig.run(&["environment", "show", "hostile"]);
    // A stopped sandbox's line, in the list a resume prints (the host's names alone: no file read).
    let resumed = rig.run(&["resume", "hostilebox"]);
    for (what, out) in [("new", &started), ("environment show", &shown), ("resume", &resumed)] {
        let text = format!("{}{}", err(out), String::from_utf8_lossy(&out.stdout));
        for raw in ['\u{202e}', '\u{9b}', '\u{1b}'] {
            assert!(!text.contains(raw), "{what}: {raw:?} raw in {text:?}");
        }
        assert!(text.contains("safe \\u{202e}txt \\u{9b}31m \\x1B[2J"), "{what}: {text:?}");
    }
}

/// `may_own` wants all three: trusted, `own_hosts`, and no `profile_rule`. A client short of any
/// one is refused a name its file supplies, before any key source runs, and `renew` renews
/// nothing; no request but a read is sent.
#[test]
fn a_client_that_may_not_own_is_refused_whichever_way_it_may_not() {
    let menu = r#""grants":["gh.read","git.fetch","repo.push"],"grant_sets":{"work":["gh.read"]},"default_grant_set":"work""#;
    let statuses: [(&str, &'static str); 2] = [
        ("no-own-hosts", Box::leak(format!(r#"{{"trusted":true,"own_hosts":false,{menu}}}"#).into_boxed_str())),
        ("profile-rule", Box::leak(format!(r#"{{"trusted":true,"own_hosts":true,"profile_rule":"tighten-only",{menu}}}"#).into_boxed_str())),
    ];
    for (tag, status) in statuses {
        let rig = Rig::with_status(&format!("may-not-{tag}"), status);
        rig.write_mine(&MINE.replace("auth={kind='bearer',env='OWN_TEST_TRK'}", "auth={kind='bearer',helper='test'}"));
        for (args, says) in [
            (&["new", "--environment", "e"][..], "hostside: repo.push: your capabilities file ("),
            (&["new", "--grant", "tracker.write"][..], "hostside: tracker.write: your capabilities file ("),
            (&["resume", "box"][..], "hostside: repo.push: your capabilities file ("),
            (&["renew", "box"][..], "box holds repo.push, tracker.write of yours, and this client may not send capabilities of its own: nothing was renewed"),
        ] {
            let out = rig.run(args);
            let e = err(&out);
            assert_eq!(out.status.code(), Some(1), "{tag} {args:?}: {e}");
            assert!(e.contains(says) && e.contains("this client may not send capabilities of its own"), "{tag} {args:?}: {e}");
            assert!(!rig.helper_ran(), "{tag} {args:?}: a helper ran");
        }
        assert!(rig.since(0).iter().all(|(m, _, _)| m == "GET"), "{tag}: nothing but reads was sent: {:?}", rig.since(0));
        assert_eq!(rig.trusted(), "", "{tag}: nothing was approved");
        // The host's names alone are granted as ever.
        let hosty = rig.run(&["new", "--environment", "hosty"]);
        assert!(hosty.status.success(), "{tag}: {}", err(&hosty));
    }
}

/// A key source no start asks for is never run: an upstream whose key comes from a helper that
/// leaves a marker, in the caller's file beside the capabilities a start does ask for.
#[test]
fn an_unasked_capability_s_key_source_is_never_run() {
    let rig = Rig::new("unasked");
    rig.write_mine(&format!("{MINE}[upstreams.mark]\nbase='https://mark.example.com'\nauth={{kind='bearer',helper='marker2'}}\n[capabilities.'mark.use']\nupstream='mark'\nmethods=['GET']\n"));
    let refused = rig.run(&["new", "--environment", "e"]);
    let digest = digest_in(&refused);
    assert!(!err(&refused).contains("mark.use"), "an unasked capability is not shown: {}", err(&refused));
    let n = rig.count();
    let made = rig.run(&["new", "--environment", "e", "--trust", &digest]);
    assert!(made.status.success(), "{}", err(&made));
    let body = &posts(&rig, n)[0];
    assert_eq!(names(&body["own"]["capabilities"]), ["repo.push", "tracker.write"]);
    assert_eq!(names(&body["own"]["upstreams"]), ["api", "trk"]);
    assert_eq!(names(&body["own"]["keys"]), ["api", "trk"]);
    assert!(rig.helper_ran(), "the asked key's helper ran");
    assert!(!rig.helper2_ran(), "the unasked key's source ran on a start");
    // A stopped sandbox that holds only the other names, resumed.
    let n = rig.count();
    let resumed = rig.run(&["resume", "box", "--trust", &digest_in(&rig.run(&["resume", "box"]))]);
    assert!(resumed.status.success(), "{}", err(&resumed));
    assert_eq!(names(&posts(&rig, n)[0]["own"]["keys"]), ["api", "trk"]);
    assert!(!rig.helper2_ran(), "the unasked key's source ran on a resume");
    // `renew` of a sandbox that holds only the other names.
    let n = rig.count();
    let renewed = rig.run(&["renew", "box"]);
    assert!(renewed.status.success(), "{}", err(&renewed));
    let put: Vec<_> = rig.since(n).into_iter().filter(|(m, _, _)| m == "PUT").collect();
    assert_eq!(names(&put[0].2["keys"]), ["api", "trk"]);
    assert_eq!(names(&put[0].2["capabilities"]), ["repo.push", "tracker.write"]);
    assert!(!rig.helper2_ran(), "the unasked key's source ran on a renew");
    no_secret(&[&refused, &made, &resumed, &renewed]);
}

/// A renewal sends the file as it is now, so that the host can compare it with what the sandbox
/// holds (`R-112`): a changed upstream, and separately a changed capability, are in the PUT.
#[test]
fn a_renewal_carries_the_definitions_the_file_has_now() {
    let rig = Rig::new("renew-body");
    rig.write_mine(MINE);
    let put_of = |rig: &Rig| {
        let n = rig.count();
        let out = rig.run(&["renew", "moved"]);
        assert_eq!(out.status.code(), Some(1), "the fake host finds it changed: {}", err(&out));
        let mut put: Vec<_> = rig.since(n).into_iter().filter(|(m, _, _)| m == "PUT").collect();
        assert_eq!(put.len(), 1, "{:?}; the client said: {}", rig.since(n), err(&out));
        assert_eq!(put[0].1, "/v1/sandboxes/moved/own/keys");
        put.remove(0).2
    };
    let before = put_of(&rig);
    assert_eq!(before["upstreams"]["api"]["base"], "https://api.example.com");
    assert_eq!(before["capabilities"]["repo.push"]["methods"], serde_json::json!(["POST"]));
    assert_eq!(before["keys"], serde_json::json!({"api": "OWN-TEST-KEY-api1"}));
    // Only what the sandbox holds: nothing of the file's other capabilities.
    assert_eq!((names(&before["upstreams"]), names(&before["capabilities"])), (vec!["api".to_string()], vec!["repo.push".to_string()]));
    // A changed upstream base.
    rig.write_mine(&MINE.replace("api.example.com", "api2.example.com"));
    let moved_base = put_of(&rig);
    assert_eq!(moved_base["upstreams"]["api"]["base"], "https://api2.example.com");
    assert_eq!(moved_base["capabilities"], before["capabilities"]);
    // A changed capability.
    rig.write_mine(&MINE.replace("[capabilities.'repo.push']\nupstream='api'\nmethods=['POST']", "[capabilities.'repo.push']\nupstream='api'\nmethods=['GET','POST']"));
    let moved_cap = put_of(&rig);
    assert_eq!(moved_cap["capabilities"]["repo.push"]["methods"], serde_json::json!(["GET", "POST"]));
    assert_eq!(moved_cap["upstreams"], before["upstreams"]);
}

/// Standard input that is not a terminal approves nothing, whatever it says: a piped "yes" is
/// no answer, and nothing is sent, run or remembered.
#[test]
fn a_yes_on_a_pipe_approves_nothing() {
    let rig = Rig::new("piped");
    rig.write_mine(MINE);
    let n = rig.count();
    for args in [&["new", "--environment", "e"][..], &["resume", "box"][..]] {
        let out = rig.run_piped(args, "yes\n");
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", err(&out));
        assert!(err(&out).contains("hostside: nothing was sent; approve this list with --trust sha256:"), "{args:?}: {}", err(&out));
        assert!(posts(&rig, n).is_empty() && !rig.helper_ran(), "{args:?}: nothing sent, no key read");
        assert_eq!(rig.trusted(), "", "{args:?}: nothing remembered");
    }
    // An import's yes is no answer either.
    let team = rig.dir.join("team.toml");
    fs::write(&team, "[upstreams.ci]\nbase='https://ci.example.com'\nauth={kind='bearer',env='OWN_TEST_TRK'}\n[capabilities.'ci.read']\nupstream='ci'\nmethods=['GET']\n").unwrap();
    let before = fs::read_to_string(rig.mine()).unwrap();
    let out = rig.run_piped(&["capabilities", "import", team.to_str().unwrap()], "yes\n");
    assert_eq!(out.status.code(), Some(1), "{}", err(&out));
    assert!(err(&out).contains("nothing was added; approve this file with --trust"), "{}", err(&out));
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), before);
}

/// An approval is of one project: an environment `x` and a sandbox `x` are two (here their lists
/// are one, but the sandbox's is a resume's, and another approval); the one's `--trust` is
/// refused for the other.
#[test]
fn an_environment_and_a_sandbox_of_one_name_are_two_projects() {
    let rig = Rig::new("env-vs-sandbox");
    rig.write_mine(MINE);
    let first = rig.run(&["new", "--environment", "x"]);
    let d1 = digest_in(&first);
    let made = rig.run(&["new", "--environment", "x", "--trust", &d1]);
    assert!(made.status.success(), "{}", err(&made));
    let n = rig.count();
    let asked = rig.run(&["resume", "x"]);
    assert_eq!(asked.status.code(), Some(1), "the environment's approval is not the sandbox's: {}", err(&asked));
    let d2 = digest_in(&asked);
    assert_ne!(d1, d2);
    let wrong = rig.run(&["resume", "x", "--trust", &d1]);
    assert_eq!(wrong.status.code(), Some(1), "{}", err(&wrong));
    assert!(err(&wrong).contains("not the one --trust gives"), "{}", err(&wrong));
    assert!(posts(&rig, n).is_empty(), "nothing was sent for either");
    let ok = rig.run(&["resume", "x", "--trust", &d2]);
    assert!(ok.status.success(), "{}", err(&ok));
    assert!(rig.trusted().contains("the environment x ") && rig.trusted().contains("the sandbox x "), "{}", rig.trusted());
}

/// Who supplies a name is part of what is approved: a name moved from the caller's file to the
/// host's menu asks nothing and sends no part of the caller's; a name moved the other way, or
/// defined otherwise, is another digest.
#[test]
fn a_name_that_changes_supplier_changes_the_approval() {
    let rig = Rig::new("flip");
    rig.write_mine(MINE);
    let d1 = digest_in(&rig.run(&["new", "--environment", "e"]));
    assert!(rig.run(&["new", "--environment", "e", "--trust", &d1]).status.success());
    assert!(rig.helper_ran());
    fs::remove_file(rig.dir.join("helper-ran")).unwrap();
    // One name (repo.push) moves from the caller's file to the host's menu while another
    // (tracker.write) still draws on the file: asked again, by another digest; nothing sent.
    rig.write_mine(&MINE.replace("[capabilities.'repo.push']\nupstream='api'\nmethods=['POST']\n", "").replace("[upstreams.api]\nbase='https://api.example.com'\nauth={kind='bearer',helper='test'}\n", ""));
    let n = rig.count();
    let moved = rig.run(&["new", "--environment", "e", "--trust", &d1]);
    assert_eq!(moved.status.code(), Some(1), "{}", err(&moved));
    assert!(err(&moved).contains("not the one --trust gives"), "{}", err(&moved));
    assert_ne!(digest_in(&rig.run(&["new", "--environment", "e"])), d1);
    assert!(posts(&rig, n).is_empty() && !rig.helper_ran());
    // The caller's file loses the names the host's menu has (repo.push); the rest is nobody's.
    rig.write_mine("[upstreams.other]\nbase='https://other.example.com'\n[capabilities.'unused.x']\nupstream='other'\nmethods=['GET']\n");
    let n = rig.count();
    let to_host = rig.run(&["new", "--environment", "e"]);
    assert!(to_host.status.success(), "{}", err(&to_host));
    assert!(!err(&to_host).contains("digest:"), "nothing is asked: {}", err(&to_host));
    let body = &posts(&rig, n)[0];
    assert_eq!(body["grants"], serde_json::json!(["gh.read", "repo.push"]));
    assert!(body.get("own").is_none(), "no part of the caller's: {body}");
    assert!(!rig.helper_ran());
    let trust = rig.run(&["new", "--environment", "e", "--trust", &d1]);
    assert_eq!(trust.status.code(), Some(2), "{}", err(&trust));
    // The other way: the name is the caller's again, defined differently: another digest.
    rig.write_mine(&MINE.replace("api.example.com", "api3.example.com"));
    let n = rig.count();
    let back = rig.run(&["new", "--environment", "e", "--trust", &d1]);
    assert_eq!(back.status.code(), Some(1), "{}", err(&back));
    assert!(err(&back).contains("not the one --trust gives"), "{}", err(&back));
    assert!(posts(&rig, n).is_empty() && !rig.helper_ran());
    // An environment the host's menu supplied whole: the caller's file taking a name asks.
    let hosty = rig.run(&["new", "--environment", "hosty"]);
    assert!(hosty.status.success() && !err(&hosty).contains("digest:"), "{}", err(&hosty));
    rig.write_mine(&format!("{MINE}[upstreams.gh]\nbase='https://gh.example.com'\nauth={{kind='bearer',env='OWN_TEST_TRK'}}\n[capabilities.'gh.read']\nupstream='gh'\nmethods=['GET']\n"));
    let n = rig.count();
    let taken = rig.run(&["new", "--environment", "hosty"]);
    assert_eq!(taken.status.code(), Some(1), "{}", err(&taken));
    assert!(err(&taken).lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["gh.read", "the", "sandbox", "needed", "you"]), "{}", err(&taken));
    let d3 = digest_in(&taken);
    let wrong = rig.run(&["new", "--environment", "hosty", "--trust", &d1]);
    assert!(err(&wrong).contains("not the one --trust gives"), "{}", err(&wrong));
    assert!(posts(&rig, n).is_empty());
    assert!(rig.run(&["new", "--environment", "hosty", "--trust", &d3]).status.success());
}

/// A broker's answer with a name that has control, bidirectional or format characters in it (a
/// grant, a description's key) reaches the terminal escaped, on every path that prints one, and
/// the command ends as it would for any such name.
#[test]
fn a_hostile_name_in_a_broker_answer_is_printed_escaped() {
    hostile_name_cases("hostile-name", &[(&["new", "--environment", "onmenu"], 0), (&["new", "--environment", "nobody"], 1), (&["resume", "onmenu"], 0), (&["resume", "nobody"], 0)]);
}

/// `--grant-set` and `--no-grants` replace a resume's stored names: `--hold` of a name the
/// sandbox had from the host is no contradiction there, and is held from the caller's file.
#[test]
fn a_resume_that_replaces_its_names_may_hold_one_it_had_from_the_host() {
    let rig = Rig::new("replace-hold");
    rig.write_mine(MINE);
    // Keeping the stored names, it is one: the stored grant and the hold.
    let kept = rig.run(&["resume", "hostheld", "--hold", "tracker.write"]);
    assert_eq!(kept.status.code(), Some(2), "{}", err(&kept));
    for sel in [&["--no-grants"][..], &["--grant-set", "work"][..]] {
        let n = rig.count();
        let mut args = vec!["resume", "hostheld", "--hold", "tracker.write"];
        args.extend_from_slice(sel);
        let out = rig.run(&args);
        assert!(out.status.success(), "{sel:?}: {}", err(&out));
        let body = &posts(&rig, n)[0];
        assert_eq!(names(&body["own"]["capabilities"]), ["tracker.write"], "{sel:?}: {body}");
        assert!(!body["grants"].as_array().is_some_and(|g| g.iter().any(|n| n == "tracker.write")), "held, not granted: {body}");
        // What replaces them is granted: the set's names, or none.
        let granted = if sel[0] == "--no-grants" { serde_json::json!([]) } else { serde_json::json!(["gh.read"]) };
        assert_eq!(body["grants"], granted, "{sel:?}: {body}");
    }
}

/// `environment show` prints an environment's default grants, wants, allow and grant set, and
/// `show` a sandbox's grants, own and allow: a hostile name there is escaped too.
#[test]
fn environment_show_prints_a_hostile_grant_name_escaped() {
    hostile_name_cases("hostile-name-show", &[(&["environment", "show", "onmenu"], 0), (&["environment", "show", "nobody"], 0), (&["environment", "show", "showenv"], 0), (&["show", "showme"], 0)]);
}

fn hostile_name_cases(tag: &str, cases: &[(&[&str], i32)]) {
    let ch = |c: u32| char::from_u32(c).unwrap();
    let bad = format!("h{}x{}y{}[2J\nz", ch(0x202e), ch(0x9b), ch(0x1b));
    let gone = format!("g{}x{}y{}[2J", ch(0x202e), ch(0x9b), ch(0x1b));
    let (b1, g1) = (bad.clone(), gone.clone());
    let rig = Rig::with_broker(tag, move |method, path| {
        let body = match (method, path) {
            ("GET", "/v1/status") => serde_json::json!({"trusted": true, "own_hosts": true, "grants": ["gh.read", b1], "grant_sets": {}}),
            ("GET", "/v1/environments/onmenu") => serde_json::json!({"name": "onmenu", "sandbox": {"grants": [b1], "describe": {b1.clone(): "a line"}}}),
            ("GET", "/v1/environments/nobody") => serde_json::json!({"name": "nobody", "sandbox": {"grants": [g1], "describe": {g1.clone(): "a line"}}}),
            ("GET", "/v1/sandboxes/onmenu") => serde_json::json!({"name": "onmenu", "status": "stopped", "persistent": true, "grants": [b1], "describe": {b1.clone(): "a line"}}),
            ("GET", "/v1/sandboxes/nobody") => serde_json::json!({"name": "nobody", "status": "stopped", "persistent": true, "grants": [g1], "describe": {g1.clone(): "a line"}}),
            // `show` of a sandbox, and `environment show`'s other lines.
            ("GET", "/v1/sandboxes/showme") => serde_json::json!({"name": "showme", "status": "stopped", "persistent": true, "profile": b1, "profiles": [b1], "grants": [b1], "own": [b1], "allow": [b1]}),
            ("GET", "/v1/environments/showenv") => serde_json::json!({"name": "showenv", "sandbox": {"profile": b1, "profiles": [b1], "wants": [b1], "allow": [b1], "grant_set": b1}}),
            _ => serde_json::json!({"name": "sw-a-1", "status": "running", "persistent": false, "grants": []}),
        };
        Some((200, body.to_string()))
    });
    rig.write_mine(MINE);
    for &(args, code) in cases {
        let out = rig.run(args);
        assert_eq!(out.status.code(), Some(code), "{args:?}: {}", err(&out));
        let text = format!("{}{}", err(&out), String::from_utf8_lossy(&out.stdout));
        for raw in [ch(0x202e), ch(0x9b), ch(0x1b)] {
            assert!(!text.contains(raw), "{args:?}: {raw:?} raw in {text:?}");
        }
        assert!(!text.contains("\nz"), "{args:?}: raw newline in {text:?}");
        assert!(text.contains("u{202e}") && text.contains("u{9b}") && text.contains("x1B"), "{args:?}: the name is shown escaped: {text:?}");
    }
}

#[test]
fn broker_error_message_and_where_are_safe_on_stderr() {
    let bad = "before\u{1b}\u{9b}\u{202e}\nafter";
    let rig = Rig::with_broker("hostile-error", move |_, _| {
        Some((422, serde_json::json!({"error":{"code":"broker_own_refused","message":bad,"where":bad,"word":bad}}).to_string()))
    });
    let output = rig.run(&["status"]);
    assert!(!output.status.success());
    let text = err(&output);
    for c in ['\u{1b}', '\u{9b}', '\u{202e}'] {
        assert!(!text.contains(c), "{text:?}");
    }
    assert!(!text.contains("\nafter"), "{text:?}");
    assert!(text.contains("\\x1B") && text.contains("\\x9B") && text.contains("\\u{202e}") && text.contains("\\x0A"), "{text:?}");
}

/// HS-199: an approval is remembered only once the host accepts the call carrying it (not when
/// refused or unanswered), writes once on acceptance, warns without failing if remembering fails
/// afterward, and a symlink trust file still refuses before any call (even with `--trust`).
#[test]
fn approval_is_remembered_only_after_host_accepts_create_or_resume() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    // 0: 422 refusal, 1: drop (no answer), 2+: 200 accepted.
    let create_step = Arc::new(AtomicUsize::new(0));
    let resume_step = Arc::new(AtomicUsize::new(0));
    let cs = Arc::clone(&create_step);
    let rs = Arc::clone(&resume_step);
    let rig = Rig::with_broker("hs199-defer", move |method, path| match (method, path) {
        ("GET", "/v1/status") => Some((200, STATUS.into())),
        ("GET", "/v1/environments/e") => Some((
            200,
            r#"{"name":"e","sandbox":{"grants":["repo.push","gh.read"],"wants":["tracker.write"]}}"#.into(),
        )),
        ("GET", "/v1/sandboxes/box") => Some((
            200,
            r#"{"name":"box","status":"stopped","persistent":true,"grants":["git.fetch","repo.push"],"own":["repo.push","tracker.write"]}"#.into(),
        )),
        ("POST", "/v1/sandboxes") => match cs.fetch_add(1, Ordering::SeqCst) {
            0 => Some((422, r#"{"error":{"code":"broker_own_refused","message":"refused","where":"capability repo.push","word":"address"}}"#.into())),
            1 => None,
            _ => Some((200, r#"{"name":"sw-a-1","status":"running","persistent":false,"grants":["gh.read","repo.push","tracker.write"]}"#.into())),
        },
        ("POST", "/v1/sandboxes/box/resume") => match rs.fetch_add(1, Ordering::SeqCst) {
            0 => Some((422, r#"{"error":{"code":"broker_own_refused","message":"refused","where":"capability repo.push","word":"address"}}"#.into())),
            1 => None,
            _ => Some((200, r#"{"name":"box","status":"running","grants":["git.fetch","repo.push"]}"#.into())),
        },
        _ => Some((200, "{}".into())),
    });
    rig.write_mine(MINE);

    // 1. Create: refused -> not remembered -> next run asks again.
    let d_create = digest_in(&rig.run(&["new", "--environment", "e"]));
    let refused = rig.run(&["new", "--environment", "e", "--trust", &d_create]);
    assert_eq!(refused.status.code(), Some(1), "{}", err(&refused));
    assert!(err(&refused).contains("broker_own_refused"), "{}", err(&refused));
    assert!(!rig.trusted().contains(&d_create), "refused create must not remember: {}", rig.trusted());
    let n = rig.count();
    let asks_again = rig.run(&["new", "--environment", "e"]);
    assert_eq!(asks_again.status.code(), Some(1), "{}", err(&asks_again));
    assert!(err(&asks_again).contains(&format!("approve this list with --trust {d_create}")), "{}", err(&asks_again));
    assert!(posts(&rig, n).is_empty(), "re-prompt sent nothing");

    // Create: no answer -> not remembered -> next run asks again.
    let dropped = rig.run(&["new", "--environment", "e", "--trust", &d_create]);
    assert_eq!(dropped.status.code(), Some(1), "{}", err(&dropped));
    assert!(!rig.trusted().contains(&d_create), "unanswered create must not remember: {}", rig.trusted());
    let asks_again = rig.run(&["new", "--environment", "e"]);
    assert_eq!(asks_again.status.code(), Some(1), "{}", err(&asks_again));

    // Create: accepted -> written once -> next run does not ask and does not duplicate.
    let accepted = rig.run(&["new", "--environment", "e", "--trust", &d_create]);
    assert!(accepted.status.success(), "{}", err(&accepted));
    assert_eq!(rig.trusted().lines().filter(|l| l.starts_with(&d_create)).count(), 1, "{}", rig.trusted());
    let again = rig.run(&["new", "--environment", "e"]);
    assert!(again.status.success() && !err(&again).contains("digest:"), "{}", err(&again));
    assert_eq!(rig.trusted().lines().filter(|l| l.starts_with(&d_create)).count(), 1, "{}", rig.trusted());

    // 2. Resume: refused -> not remembered -> next run asks again.
    let d_resume = digest_in(&rig.run(&["resume", "box"]));
    let refused = rig.run(&["resume", "box", "--trust", &d_resume]);
    assert_eq!(refused.status.code(), Some(1), "{}", err(&refused));
    assert!(err(&refused).contains("broker_own_refused"), "{}", err(&refused));
    assert!(!rig.trusted().contains(&d_resume), "refused resume must not remember: {}", rig.trusted());
    let n = rig.count();
    let asks_again = rig.run(&["resume", "box"]);
    assert_eq!(asks_again.status.code(), Some(1), "{}", err(&asks_again));
    assert!(err(&asks_again).contains(&format!("approve this list with --trust {d_resume}")), "{}", err(&asks_again));
    assert!(posts(&rig, n).is_empty());

    // Resume: no answer -> not remembered -> next run asks again.
    let dropped = rig.run(&["resume", "box", "--trust", &d_resume]);
    assert_eq!(dropped.status.code(), Some(1), "{}", err(&dropped));
    assert!(!rig.trusted().contains(&d_resume), "unanswered resume must not remember: {}", rig.trusted());
    assert_eq!(rig.run(&["resume", "box"]).status.code(), Some(1));

    // Resume: accepted -> written once -> next run does not ask and does not duplicate.
    let accepted = rig.run(&["resume", "box", "--trust", &d_resume]);
    assert!(accepted.status.success(), "{}", err(&accepted));
    assert_eq!(rig.trusted().lines().filter(|l| l.starts_with(&d_resume)).count(), 1, "{}", rig.trusted());
    let again = rig.run(&["resume", "box"]);
    assert!(again.status.success() && !err(&again).contains("digest:"), "{}", err(&again));
    assert_eq!(rig.trusted().lines().filter(|l| l.starts_with(&d_resume)).count(), 1, "{}", rig.trusted());

    // 3. Symlink trust file still refuses BEFORE any POST call, even when --trust matches.
    let trust = rig.dir.join("state/hostside/trusted-capabilities");
    let target = rig.dir.join("symlink-target");
    fs::write(&target, "").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&trust).unwrap();
    std::os::unix::fs::symlink(&target, &trust).unwrap();
    let _ = fs::remove_file(rig.dir.join("helper-ran"));
    let n = rig.count();
    for args in [
        &["new", "--environment", "e", "--trust", &d_create][..],
        &["resume", "box", "--trust", &d_resume][..],
    ] {
        let out = rig.run(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", err(&out));
        assert!(err(&out).contains(&format!("cannot open {}", trust.display())), "{args:?}: {}", err(&out));
    }
    assert!(posts(&rig, n).is_empty(), "symlink trust file must refuse before any POST");
    assert!(!rig.helper_ran(), "symlink trust file must refuse before any helper");
    assert_eq!(fs::read_to_string(&target).unwrap(), "", "symlink target untouched");
}

/// HS-199: if remembering fails after the host has already accepted the create or resume, the
/// sandbox exists: do not report the start as failed, and print one warning line to stderr.
#[test]
fn remember_failure_after_acceptance_warns_without_failing_the_start() {
    let tmp = tempfile::Builder::new().prefix("own-warn-").tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let trust = dir.join("state/hostside/trusted-capabilities");
    let target = dir.join("target-after");
    let trust_for_broker = trust.clone();
    let target_for_broker = target.clone();
    let rig = Rig::with_broker_in(tmp, move |method, path| match (method, path) {
        ("GET", "/v1/status") => Some((200, STATUS.into())),
        ("GET", "/v1/environments/e") => Some((200, r#"{"name":"e","sandbox":{"grants":["repo.push"]}}"#.into())),
        ("GET", "/v1/sandboxes/box") => Some((200, r#"{"name":"box","status":"stopped","persistent":true,"grants":["repo.push"],"own":["repo.push"]}"#.into())),
        ("POST", "/v1/sandboxes") => {
            // Sabotage the trust file after pre-send check, right before accepting.
            let _ = fs::remove_file(&trust_for_broker);
            let _ = std::os::unix::fs::symlink(&target_for_broker, &trust_for_broker);
            Some((200, r#"{"name":"sw-a-1","status":"running","persistent":false,"grants":["repo.push"]}"#.into()))
        }
        ("POST", "/v1/sandboxes/box/resume") => {
            let _ = fs::remove_file(&trust_for_broker);
            let _ = std::os::unix::fs::symlink(&target_for_broker, &trust_for_broker);
            Some((200, r#"{"name":"box","status":"running","grants":["repo.push"]}"#.into()))
        }
        _ => Some((200, "{}".into())),
    });
    assert_eq!(rig.dir, dir);
    fs::write(&target, "").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    rig.write_mine(MINE);

    let d_create = digest_in(&rig.run(&["new", "--environment", "e"]));
    let made = rig.run(&["new", "--environment", "e", "--trust", &d_create]);
    assert!(made.status.success(), "{}", err(&made));
    assert_eq!(String::from_utf8_lossy(&made.stdout), "sw-a-1\n");
    let made_err = err(&made);
    let warnings: Vec<&str> = made_err.lines().filter(|l| l.starts_with("hostside: warning: approval was not remembered:")).collect();
    assert_eq!(warnings.len(), 1, "{made_err}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "");

    // Reset trust file to a regular file for the resume check.
    fs::remove_file(&trust).unwrap();
    let d_resume = digest_in(&rig.run(&["resume", "box"]));
    let resumed = rig.run(&["resume", "box", "--trust", &d_resume]);
    assert!(resumed.status.success(), "{}", err(&resumed));
    assert!(String::from_utf8_lossy(&resumed.stdout).starts_with("box running"), "{}", String::from_utf8_lossy(&resumed.stdout));
    let resumed_err = err(&resumed);
    let warnings: Vec<&str> = resumed_err.lines().filter(|l| l.starts_with("hostside: warning: approval was not remembered:")).collect();
    assert_eq!(warnings.len(), 1, "{resumed_err}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "");
}

/// `--json` of `capabilities`, `review` and `import`: where a key comes from and never a key, no
/// helper run and no broker asked; an import adds only what `--trust` names, whatever is on stdin.
#[test]
fn the_capabilities_commands_print_json() {
    let rig = Rig::new("caps-json");
    let json = |o: &Output| -> serde_json::Value { serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {} {}", String::from_utf8_lossy(&o.stdout), err(o))) };
    let empty = rig.run(&["capabilities", "--json"]);
    assert_eq!((json(&empty), err(&empty).as_str()), (serde_json::json!({"capabilities": []}), ""));
    rig.write_mine(MINE);
    let listed = rig.run(&["capabilities", "--json"]);
    let v = json(&listed);
    let caps = v["capabilities"].as_array().unwrap();
    assert_eq!(caps.iter().map(|c| c["name"].as_str().unwrap()).collect::<Vec<_>>(), ["repo.push", "tracker.write", "unused.x"]);
    assert_eq!(caps[1], serde_json::json!({"name": "tracker.write", "capability": {"upstream": "trk", "methods": ["POST"]}, "upstream": {"base": "https://tracker.example.com", "auth": {"kind": "bearer"}}, "key": {"env": "OWN_TEST_TRK"}}));
    assert_eq!(caps[0]["key"]["helper"], "test");
    assert!(caps[0]["key"]["command"].is_array(), "{v}");

    // A file with one of the same name and another definition, one the same, and a new one whose
    // text would act on a terminal and break a line.
    let odd = "a\u{1b}[31m\nb\u{202e}\"";
    let offered = "[upstreams.new]\nbase='https://new.example.com'\nauth={kind='bearer',helper='test'}\n[capabilities.'new.read']\nupstream='new'\nmethods=['GET']\ndescription=\"a\\u001b[31m\\nb\\u202e\\\"\"\n";
    let file = rig.dir.join("team.toml");
    let path = file.to_str().unwrap();
    fs::write(&file, format!("{}{offered}", MINE.replace("https://tracker.example.com", "https://t2.example.com"))).unwrap();
    let review = rig.run(&["capabilities", "review", path, "--json"]);
    assert!(review.status.success(), "{}", err(&review));
    let v = json(&review);
    let states: Vec<(&str, &str)> = v["capabilities"].as_array().unwrap().iter().map(|c| (c["name"].as_str().unwrap(), c["state"].as_str().unwrap())).collect();
    assert_eq!(states, [("new.read", "new"), ("repo.push", "same"), ("tracker.write", "different"), ("unused.x", "same")]);
    assert_eq!(v["capabilities"][0]["capability"]["description"], odd);
    assert_eq!(v["capabilities"][1]["yours"], serde_json::Value::Null);
    assert_eq!(v["capabilities"][1]["key"], serde_json::json!({"helper": "test"}), "FILE gives no command");
    assert_eq!((&v["capabilities"][2]["upstream"]["base"], &v["capabilities"][2]["yours"]["upstream"]["base"]), (&serde_json::json!("https://t2.example.com"), &serde_json::json!("https://tracker.example.com")));
    assert!(!review.stdout.contains(&0x1b) && err(&review).is_empty());

    // The names clash: nothing is added, even with the digest.
    let digest = v["digest"].as_str().unwrap().to_string();
    let clash = rig.run(&["capabilities", "import", path, "--trust", &digest, "--json"]);
    let v = json(&clash);
    assert_eq!((clash.status.code(), &v["added"]), (Some(1), &serde_json::json!(false)));
    assert_eq!(err(&clash), format!("hostside: {}\n", v["lines"][0].as_str().unwrap()));
    assert!(v["lines"][0].as_str().unwrap().contains("has a capability repo.push already"), "{v}");
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), MINE);

    // A file that could be added: not without --trust, though a yes waits on stdin, nor with
    // another digest; the object names the digest that approves it.
    fs::write(&file, offered).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(offered.as_bytes()));
    let unasked = rig.run_piped(&["--json", "capabilities", "import", path], "yes\n");
    let wrong = rig.run(&["--json", "capabilities", "import", path, "--trust", "sha256:00"]);
    for o in [&unasked, &wrong] {
        let v = json(o);
        assert_eq!((o.status.code(), &v["added"], v["digest"].as_str()), (Some(1), &serde_json::json!(false), Some(digest.as_str())), "{v}");
        assert_eq!(v["capabilities"][0]["state"], "new");
        assert!(!err(o).contains("Add them?"), "{}", err(o));
    }
    assert_eq!(json(&unasked)["lines"][0], format!("nothing was added; approve this file with --trust {digest}"));
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), MINE);
    let added = rig.run(&["--json", "capabilities", "import", path, "--trust", &digest]);
    let v = json(&added);
    assert_eq!((added.status.code(), &v["added"], &v["lines"], v["into"].as_str()), (Some(0), &serde_json::json!(true), &serde_json::json!([]), rig.mine().to_str()));
    assert_eq!(err(&added), "");
    assert_eq!(fs::read_to_string(rig.mine()).unwrap(), format!("{MINE}{offered}"));

    // A file that cannot be read has no object.
    let none = rig.run(&["--json", "capabilities", "review", "/nonexistent/caps.toml"]);
    assert_eq!((none.status.code(), none.stdout.len()), (Some(1), 0));
    assert!(!rig.helper_ran() && !rig.helper2_ran() && rig.count() == 0);
    no_secret(&[&listed, &review, &clash, &unasked, &wrong, &added]);
}
