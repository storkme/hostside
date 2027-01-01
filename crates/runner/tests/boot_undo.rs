//! What a create, a start and a stop leave behind, wherever they fail: the answer, the guest in
//! the map, its slot, its registration at the gateway, its record on disk, its console and the
//! runner's log lines, and in what order the steps came. A slot is a uid, a CID and a gateway
//! registration: one given back early, or a guest's place taken while its process lives, is the
//! fault these tests look for. In a test binary of its own, so its subscriber is the process's
//! and sees every thread's lines; each test's guests have ids no other test uses.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use hostside_runner::cap::{OwnPart, Principal};
use hostside_runner::config::{Config, Limits};
use hostside_runner::launcher::{BootError, BootRequest, Booted, BoxFut, FakeLauncher, Launcher};
use hostside_runner::meta::{now_ms, Deadline, State};
use hostside_runner::proxy::Policy;
use hostside_runner::runtime::{CreateReq, DiskSpec, Runtime, StartReq};

// ---------------------------------------------------------------- the log

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        let w = logs.clone();
        tracing_subscriber::fmt().with_ansi(false).without_time().with_max_level(tracing::Level::INFO).with_writer(move || w.clone()).init();
        logs
    })
}

/// The runtime's lines that name the guest `id`, whole, but for where they come from.
fn lines_of(id: &str) -> Vec<String> {
    let text = String::from_utf8(logs().0.lock().unwrap().clone()).unwrap();
    let (plain, quoted) = (format!(" id={id} "), format!(" id=\"{id}\" "));
    text.lines()
        .filter(|l| format!("{l} ").contains(&plain) || format!("{l} ").contains(&quoted))
        .map(|l| l.trim().replacen("hostside_runner::runtime: ", "", 1))
        .collect()
}

// ---------------------------------------------------------------- the journal

/// The steps other programs see (a registration, a boot, a clear), in their order, each with
/// what the runner's record and slots said at that moment.
#[derive(Default)]
struct Journal {
    steps: Mutex<Vec<String>>,
    /// The runtime, and the guest whose record and slot the steps look at.
    watched: Mutex<Option<(std::sync::Weak<Runtime>, String)>>,
}

impl Journal {
    fn watch(&self, rt: &Arc<Runtime>, id: &str) {
        *self.watched.lock().unwrap() = Some((Arc::downgrade(rt), id.to_string()));
        self.steps.lock().unwrap().clear();
    }

    fn step(&self, what: String) {
        let look = {
            let watched = self.watched.lock().unwrap();
            let (rt, id) = watched.as_ref().expect("a test names the guest it watches");
            rt.upgrade().map(|rt| format!("record {}, slots {}", record(&rt.cfg().state_dir, id), held(&rt)))
        };
        self.steps.lock().unwrap().push(format!("{what}: {}", look.unwrap_or_default()));
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.steps.lock().unwrap())
    }
}

/// The record on disk, as `state` or `state/slot`; `none` where there is none.
fn record(state_dir: &Path, id: &str) -> String {
    let Ok(text) = std::fs::read(state_dir.join("vms").join(id).join("meta.json")) else { return "none".into() };
    let v: serde_json::Value = serde_json::from_slice(&text).unwrap();
    match v["slot"].as_u64() {
        Some(n) => format!("{}/{n}", v["state"].as_str().unwrap()),
        None => v["state"].as_str().unwrap().to_string(),
    }
}

/// Who holds each slot, `-` for a free one.
fn held(rt: &Runtime) -> String {
    rt.slots_held().iter().map(|s| s.as_deref().unwrap_or("-").to_string()).collect::<Vec<_>>().join(",")
}

// ---------------------------------------------------------------- the launcher and the gateway

/// The fake launcher, with each boot written into the journal and what it was asked kept.
struct Watching {
    fake: FakeLauncher,
    journal: Arc<Journal>,
    asked: Mutex<Vec<String>>,
}

impl Launcher for Watching {
    fn boot<'a>(&'a self, r: BootRequest<'a>) -> BoxFut<'a, Result<Booted, BootError>> {
        self.journal.step(format!("boot in {}", r.slot.n));
        self.asked.lock().unwrap().push(format!(
            "{} slot={} vcpus={} mem={} names={:?} any={} disk={} size={} entry={:?} bundle={:?} cap={} audit={} fresh={} new={}",
            r.id,
            r.slot.n,
            r.vcpus,
            r.mem_mib,
            r.policy.names,
            r.policy.any_name,
            r.disk.file_name().unwrap().to_str().unwrap(),
            r.disk_size_bytes,
            r.daemon_entrypoint,
            r.bundle,
            r.cap_enabled,
            r.audit_connections,
            r.fresh_console,
            r.new_workspace
        ));
        self.fake.boot(r)
    }
    fn clear<'a>(&'a self, id: &'a str) -> BoxFut<'a, bool> {
        self.fake.clear(id)
    }
    fn sync_disk(&self, disk: &Path) -> std::io::Result<()> {
        self.journal.step("sync".into());
        self.fake.sync_disk(disk)
    }
}

#[derive(Default)]
struct Gateway {
    /// The slots registered now, each as its `set` line said it.
    slots: Mutex<std::collections::BTreeMap<u16, serde_json::Value>>,
    /// Every `set` is answered with this error.
    refuse: Mutex<Option<String>>,
    /// Every `set`'s answer waits until this is false.
    hold: AtomicBool,
}

impl Gateway {
    fn registered(&self) -> Vec<u16> {
        self.slots.lock().unwrap().keys().copied().collect()
    }
}

fn spawn_gateway(sock: &Path, gw: Arc<Gateway>, journal: Arc<Journal>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::UnixListener::bind(sock).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (gw, journal) = (gw.clone(), journal.clone());
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut lines = BufReader::new(r).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let slot = v["slot"].as_u64().unwrap_or(0) as u16;
                    let reply = match v["op"].as_str().unwrap() {
                        "claim" => serde_json::json!({ "ok": true }),
                        "set" => {
                            journal.step(format!("set {slot}"));
                            while gw.hold.load(Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                            let refuse = gw.refuse.lock().unwrap().clone();
                            match refuse {
                                Some(e) => serde_json::json!({ "ok": false, "error": e }),
                                None => {
                                    gw.slots.lock().unwrap().insert(slot, v);
                                    serde_json::json!({ "ok": true })
                                }
                            }
                        }
                        "clear" => {
                            journal.step(format!("clear {slot}"));
                            gw.slots.lock().unwrap().remove(&slot);
                            serde_json::json!({ "ok": true, "caps": {} })
                        }
                        op => panic!("the gateway was asked {op}"),
                    };
                    if w.write_all(format!("{reply}\n").as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
}

struct Bed {
    _dir: tempfile::TempDir,
    state: PathBuf,
    rt: Arc<Runtime>,
    launcher: Arc<Watching>,
    gw: Arc<Gateway>,
    journal: Arc<Journal>,
}

/// A runtime of two slots with a gateway beside it, a bundle `b`, and the journal.
fn bed() -> Bed {
    logs();
    let dir = tempfile::Builder::new().prefix("hostside-undo-").tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let reg = dir.path().join("reg.sock");
    let limits = Limits { mem_budget_mib: 1 << 20, halt_grace_secs: 1, halt_ack_secs: 1, ..Default::default() };
    let mut cfg = Config::for_tests(state.clone(), dir.path().join("api.sock"), limits);
    cfg.bundles.insert("b".into(), PathBuf::from("/nonexistent/b.img"));
    cfg.cap_front = Some(PathBuf::from("/nonexistent/hostside-gateway-front"));
    cfg.cap_uid_base = Some(920000);
    cfg.cap_front_sock = Some(dir.path().join("front.sock"));
    cfg.cap_register_sock = Some(reg.clone());
    cfg.cap_service_uid = Some(hostside_runner::config::Uid::Number(hostside_runner::os::euid()));
    let journal = Arc::new(Journal::default());
    let gw = Arc::new(Gateway::default());
    spawn_gateway(&reg, gw.clone(), journal.clone());
    let launcher = Arc::new(Watching { fake: FakeLauncher::new(), journal: journal.clone(), asked: Mutex::default() });
    let rt = Runtime::new(Arc::new(cfg), launcher.clone() as Arc<dyn Launcher>);
    rt.reconcile();
    Bed { _dir: dir, state, rt, launcher, gw, journal }
}

impl Bed {
    fn vm(&self, id: &str) -> PathBuf {
        self.state.join("vms").join(id)
    }
    fn kept(&self, id: &str) -> PathBuf {
        self.state.join("kept").join(id).join("console.log")
    }
    /// A guest `id` that ran once and is stopped, watched by the journal, its disk's mode one
    /// that a parked disk never has.
    async fn stopped(&self, id: &str) {
        self.journal.watch(&self.rt, id);
        self.rt.create(create(id, true)).await.unwrap();
        self.rt.stop(id).await.unwrap();
        hostside_runner::os::chmod(&self.vm(id).join("work.ext4"), 0o640).unwrap();
        self.journal.take();
    }
    fn disk_mode(&self, id: &str) -> u32 {
        hostside_runner::os::stat(&self.vm(id).join("work.ext4")).unwrap().mode & 0o777
    }
}

fn principal() -> Option<Principal> {
    Some(Principal { client: "a".into(), sandbox: "s".into(), session: "1".into(), trusted: false })
}

fn create(id: &str, caps: bool) -> CreateReq {
    CreateReq {
        id: id.into(),
        vcpus: 1,
        mem_mib: 512,
        disk: DiskSpec::New(64),
        policy: Policy::default(),
        deadline_ms: Deadline::At(now_ms() + 60_000),
        daemon_entrypoint: None,
        bundle: None,
        cap_enabled: caps,
        principal: principal().filter(|_| caps),
        grants: if caps { serde_json::json!({ "git.push": {} }) } else { serde_json::Value::Null },
        own_grants: vec![],
        audit_connections: false,
        own: None,
        share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
    }
}

fn start(caps: bool) -> StartReq {
    let c = create("unused", caps);
    StartReq {
        vcpus: c.vcpus,
        mem_mib: c.mem_mib,
        policy: c.policy,
        deadline_ms: c.deadline_ms,
        daemon_entrypoint: None,
        bundle: None,
        cap_enabled: caps,
        principal: c.principal,
        grants: c.grants,
        own_grants: vec![],
        audit_connections: false,
        own: None,
        share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
    }
}

/// What the log says of a registration the gateway refused for a grant (the word, no name), and
/// of one it refused whole (one word of its reason).
const REFUSED: &str = "the gateway refused the registration: unknown_capability";
const FULL: &str = "the gateway refused the registration: full";

// ---------------------------------------------------------------- a create

/// Before a boot is tried: whatever fails, nothing of the create stays, and nothing is cleared
/// at the gateway, which holds nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_that_fails_before_its_boot_leaves_nothing() {
    let b = bed();
    let nothing_of = |id: &str| {
        assert!(b.rt.get(id).is_err(), "{id} is no guest");
        assert_eq!(held(&b.rt), "-,-", "{id}: its slot is free");
        assert!(b.gw.registered().is_empty(), "{id}");
        assert!(!b.kept(id).exists(), "{id}: no console is kept");
        assert!(b.launcher.asked.lock().unwrap().is_empty(), "{id}: nothing booted");
    };

    // Its directory is there already: not this create's, so left as it is.
    b.journal.watch(&b.rt, "cb-dir");
    std::fs::create_dir_all(b.vm("cb-dir")).unwrap();
    std::fs::write(b.vm("cb-dir").join("other"), b"x").unwrap();
    let e = b.rt.create(create("cb-dir", true)).await.unwrap_err();
    assert_eq!(e.code, "internal", "{e:?}");
    assert!(e.message.starts_with("the guest's directory: "), "{e:?}");
    assert!(b.vm("cb-dir").join("other").exists(), "not removed");
    assert_eq!(b.journal.take(), Vec::<String>::new());
    nothing_of("cb-dir");

    // A console kept under its id will not go: refused before the id is claimed. (root is
    // stopped by no mode, so not there).
    if !hostside_runner::os::is_root() {
        b.journal.watch(&b.rt, "cb-kept");
        let entry = b.kept("cb-kept").parent().unwrap().to_path_buf();
        std::fs::create_dir_all(entry.join("sub")).unwrap();
        std::fs::write(entry.join("sub/x"), b"x").unwrap();
        hostside_runner::os::chmod(&entry.join("sub"), 0o500).unwrap();
        let e = b.rt.create(create("cb-kept", true)).await.unwrap_err();
        hostside_runner::os::chmod(&entry.join("sub"), 0o700).unwrap();
        assert_eq!((e.code, e.message.as_str()), ("internal", "a console kept of an earlier guest of this id could not be removed"));
        assert_eq!(lines_of("cb-kept").len(), 1, "{:?}", lines_of("cb-kept"));
        assert!(!b.vm("cb-kept").exists());
        nothing_of("cb-kept");
    }

    // The gateway refuses a grant of its, or the registration whole.
    for (id, says, code, cause) in [("cb-grant", "grant git.push: unknown_capability", "grant_refused", REFUSED), ("cb-set", "the table is full", "boot_failed", FULL)] {
        b.journal.watch(&b.rt, id);
        *b.gw.refuse.lock().unwrap() = Some(says.into());
        let e = b.rt.create(create(id, true)).await.unwrap_err();
        *b.gw.refuse.lock().unwrap() = None;
        assert_eq!(e.code, code, "{e:?}");
        assert_eq!(b.journal.take(), [format!("set 0: record starting/0, slots {id},-")], "registered once its record and slot say so, and not cleared");
        let lines = lines_of(id);
        assert_eq!(lines, [format!("ERROR capability registration failed id={id} slot=0 error={cause}")]);
        assert!(!b.vm(id).exists());
        nothing_of(id);
    }
}

/// A disk that cannot be made (its source runs): the slot was taken and is given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_whose_disk_is_not_made_leaves_nothing() {
    let b = bed();
    b.journal.watch(&b.rt, "cd-src");
    b.rt.create(create("cd-src", false)).await.unwrap();
    b.journal.take();
    let copy = CreateReq { disk: DiskSpec::CopyOf("cd-src".into()), ..create("cd-dst", true) };
    let e = b.rt.create(copy).await.unwrap_err();
    assert_eq!((e.code, e.reason), ("conflict", Some("source_not_stopped")));
    assert!(b.rt.get("cd-dst").is_err() && !b.vm("cd-dst").exists());
    assert_eq!(held(&b.rt), "cd-src,-");
    assert_eq!(b.journal.take(), Vec::<String>::new(), "nothing registered, nothing booted");
    assert_eq!(lines_of("cd-dst"), Vec::<String>::new());
}

/// The runner's stop comes while the gateway registers: no boot, and the slot is not cleared at
/// the gateway (the runner's exit ends the connection that holds it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_and_a_start_the_runners_stop_overtakes_are_undone_without_a_clear() {
    let b = bed();
    b.stopped("so-old").await;
    let asked = b.launcher.asked.lock().unwrap().len();
    b.gw.hold.store(true, Ordering::SeqCst);
    let started = tokio::spawn({
        let rt = b.rt.clone();
        async move { rt.start("so-old", start(true)).await }
    });
    let created = tokio::spawn({
        let rt = b.rt.clone();
        async move { rt.create(create("so-new", true)).await }
    });
    let t0 = Instant::now();
    while b.rt.slots_free() != 0 || b.journal.steps.lock().unwrap().is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(10), "the two calls did not take their slots");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Its first poll, made here, marks the runner as stopping: only then does the gateway answer.
    let mut stopping = Box::pin(b.rt.stop_all(Duration::from_secs(20)));
    assert!(tokio::time::timeout(Duration::from_millis(1), &mut stopping).await.is_err(), "it waits for the start's turn");
    b.gw.hold.store(false, Ordering::SeqCst);
    for e in [started.await.unwrap().unwrap_err(), created.await.unwrap().unwrap_err()] {
        assert_eq!((e.code, e.message.as_str()), ("internal", "the runner is stopping"), "{e:?}");
    }
    assert!(stopping.await.is_empty());
    assert!(!b.journal.take().iter().any(|s| s.starts_with("clear") || s.starts_with("boot")));
    assert_eq!(b.launcher.asked.lock().unwrap().len(), asked);
    assert_eq!(b.gw.registered(), [0, 1], "the connection's end is what clears them");
    assert_eq!(held(&b.rt), "-,-");
    assert!(b.rt.get("so-new").is_err() && !b.vm("so-new").exists());
    assert_eq!((b.rt.get("so-old").unwrap().state(), record(&b.state, "so-old").as_str()), (State::Stopped, "stopped"));
    assert_eq!(b.disk_mode("so-old"), 0o640, "a disk that went into no jail is not taken back from one");
    assert_eq!(lines_of("so-new"), Vec::<String>::new());
}

/// A boot that fails: the registration goes while the slot is still held and the record still
/// says so, whether or not the process is gone; what else goes depends on that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_whose_boot_fails_clears_its_registration_before_its_slot_is_free() {
    let b = bed();
    b.launcher.fake.set(|f| {
        f.fail_boot = true;
        f.boot_console = Some(b"text".to_vec());
    });
    let says = "ready: no ready frame within 30 s (fake)";
    let steps = |id: &str| ["set", "boot in", "clear"].map(|s| format!("{s} 0: record starting/0, slots {id},-")).to_vec();

    b.journal.watch(&b.rt, "cf-gone");
    let e = b.rt.create(create("cf-gone", true)).await.unwrap_err();
    assert_eq!((e.code, e.message.as_str()), ("boot_failed", says));
    assert_eq!(b.journal.take(), steps("cf-gone"));
    assert!(b.rt.get("cf-gone").is_err() && !b.vm("cf-gone").exists());
    assert!(b.gw.registered().is_empty());
    assert_eq!(held(&b.rt), "-,-");
    let kept = b.kept("cf-gone");
    assert_eq!(std::fs::read(&kept).unwrap(), b"text");
    let lines = lines_of("cf-gone");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("INFO its console is kept id=\"cf-gone\" bytes=4"), "{lines:?}");
    assert_eq!(lines[1], format!("WARN the boot failed: the disk and the record are removed, the console is kept id=cf-gone error={says} console={}", kept.display()));

    // No capabilities: no gateway in it.
    b.launcher.fake.set(|f| f.boot_console = None);
    b.journal.watch(&b.rt, "cf-plain");
    assert_eq!(b.rt.create(create("cf-plain", false)).await.unwrap_err().code, "boot_failed");
    assert_eq!(b.journal.take(), ["boot in 0: record starting/0, slots cf-plain,-"]);
    assert_eq!(lines_of("cf-plain"), [format!("WARN the boot failed: the disk and the record are removed, no console is kept id=cf-plain error={says}")]);
    assert_eq!(held(&b.rt), "-,-");

    // Its process lives: the slot, the directory, the record and the console in it stay.
    b.launcher.fake.set(|f| {
        f.fail_boot_survives = true;
        f.boot_console = Some(b"text".to_vec());
    });
    b.journal.watch(&b.rt, "cf-lives");
    let e = b.rt.create(create("cf-lives", true)).await.unwrap_err();
    assert_eq!((e.code, e.message.as_str()), ("boot_failed", says));
    assert_eq!(b.journal.take(), steps("cf-lives"));
    assert!(b.gw.registered().is_empty(), "a guest nobody knows spends no grant");
    assert!(b.rt.get("cf-lives").is_err());
    assert_eq!((held(&b.rt).as_str(), record(&b.state, "cf-lives").as_str()), ("cf-lives,-", "starting/0"));
    assert!(b.vm("cf-lives").join("work.ext4").exists() && b.vm("cf-lives").join("console.log").exists());
    assert!(!b.kept("cf-lives").exists());
    assert_eq!(lines_of("cf-lives"), [format!("ERROR the boot failed and its process lives: the slot stays taken, the record kept id=cf-lives slot=0 error={says}")]);
    // The next guest gets the other slot.
    b.launcher.fake.set(|f| f.fail_boot = false);
    b.journal.watch(&b.rt, "cf-next");
    b.rt.create(create("cf-next", true)).await.unwrap();
    assert_eq!((held(&b.rt).as_str(), b.gw.registered()), ("cf-lives,cf-next", vec![1]));
    assert_eq!(lines_of("cf-next").pop().unwrap(), "INFO created id=cf-next slot=1");
}

// ---------------------------------------------------------------- a start

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_fails_before_its_boot_leaves_the_guest_as_it_was() {
    let b = bed();
    b.stopped("sb-g").await;
    let before = std::fs::read(b.vm("sb-g").join("meta.json")).unwrap();
    let as_it_was = |what: &str| {
        assert_eq!(b.rt.get("sb-g").unwrap().state(), State::Stopped, "{what}");
        assert_eq!(String::from_utf8_lossy(&std::fs::read(b.vm("sb-g").join("meta.json")).unwrap()), String::from_utf8_lossy(&before), "{what}");
        assert_eq!(held(&b.rt), "-,-", "{what}");
        assert!(b.gw.registered().is_empty(), "{what}");
        assert_eq!(b.disk_mode("sb-g"), 0o640, "{what}: a disk that went into no jail is not taken back from one");
        assert_eq!(b.launcher.asked.lock().unwrap().len(), 1, "{what}: the create's boot alone");
    };

    for (says, code, cause) in [("grant git.push: unknown_capability", "grant_refused", REFUSED), ("the table is full", "boot_failed", FULL)] {
        *b.gw.refuse.lock().unwrap() = Some(says.into());
        let e = b.rt.start("sb-g", start(true)).await.unwrap_err();
        *b.gw.refuse.lock().unwrap() = None;
        assert_eq!(e.code, code, "{e:?}");
        assert_eq!(b.journal.take(), ["set 0: record starting/0, slots sb-g,-"]);
        assert_eq!(lines_of("sb-g").pop().unwrap(), format!("ERROR capability registration failed id=\"sb-g\" slot=0 error={cause}"));
        as_it_was(says);
    }

    // No room for it: no slot was taken.
    let lines = lines_of("sb-g").len();
    let big = StartReq { mem_mib: b.rt.cfg().limits.mem_mib_max + 1, ..start(true) };
    assert_eq!(b.rt.start("sb-g", big).await.unwrap_err().code, "too_big");
    as_it_was("a size over the limit");
    for id in ["sb-x", "sb-y"] {
        b.rt.create(create(id, false)).await.unwrap();
    }
    assert_eq!(b.rt.start("sb-g", start(true)).await.unwrap_err().code, "limit");
    assert_eq!((held(&b.rt).as_str(), record(&b.state, "sb-g").as_str()), ("sb-x,sb-y", "stopped"));
    for id in ["sb-x", "sb-y"] {
        b.rt.delete(id).await.unwrap();
    }

    // Its disk is gone: judged before a slot is taken.
    std::fs::rename(b.vm("sb-g").join("work.ext4"), b.vm("sb-g").join("away")).unwrap();
    let e = b.rt.start("sb-g", start(true)).await.unwrap_err();
    std::fs::rename(b.vm("sb-g").join("away"), b.vm("sb-g").join("work.ext4")).unwrap();
    assert!(e.code == "internal" && e.message.starts_with("the disk: "), "{e:?}");
    assert_eq!((held(&b.rt).as_str(), record(&b.state, "sb-g").as_str()), ("-,-", "stopped"));
    assert_eq!(lines_of("sb-g").len(), lines, "none of these says anything in the log");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_whose_boot_fails_clears_its_registration_before_its_slot_is_free() {
    let b = bed();
    let says = "ready: no ready frame within 30 s (fake)";
    let steps = ["set 0", "boot in 0", "clear 0", "sync"].map(|s| format!("{s}: record starting/0, slots sf-g,-"));
    b.stopped("sf-g").await;
    b.launcher.fake.set(|f| {
        f.fail_boot = true;
        f.boot_console = Some(b"text".to_vec());
    });
    let e = b.rt.start("sf-g", start(true)).await.unwrap_err();
    assert_eq!((e.code, e.message.as_str()), ("boot_failed", says));
    assert_eq!(b.journal.take(), steps);
    assert_eq!((b.rt.get("sf-g").unwrap().state(), record(&b.state, "sf-g").as_str(), held(&b.rt).as_str()), (State::Stopped, "stopped", "-,-"));
    assert!(b.gw.registered().is_empty());
    assert_eq!(b.disk_mode("sf-g"), 0o600, "the disk is taken back from the jail");
    assert!(b.vm("sf-g").join("console.log").exists() && !b.kept("sf-g").exists(), "a guest that stays has its console still");
    assert_eq!(lines_of("sf-g").pop().unwrap(), format!("WARN the boot failed: the guest stays stopped id=\"sf-g\" error={says} survives=false"));

    // No capabilities: no gateway in it.
    assert_eq!(b.rt.start("sf-g", start(false)).await.unwrap_err().code, "boot_failed");
    assert_eq!(b.journal.take(), [steps[1].clone(), steps[3].clone()]);

    // It starts, for all that went before; then a boot whose process lives.
    b.launcher.fake.set(|f| f.fail_boot = false);
    b.rt.start("sf-g", start(true)).await.unwrap();
    assert_eq!(lines_of("sf-g").pop().unwrap(), "INFO started id=\"sf-g\" slot=0");
    b.rt.stop("sf-g").await.unwrap();
    hostside_runner::os::chmod(&b.vm("sf-g").join("work.ext4"), 0o640).unwrap();
    b.journal.take();
    b.launcher.fake.set(|f| {
        f.fail_boot = true;
        f.fail_boot_survives = true;
    });
    assert_eq!(b.rt.start("sf-g", start(true)).await.unwrap_err().code, "boot_failed");
    assert_eq!(b.journal.take(), steps);
    assert_eq!((b.rt.get("sf-g").unwrap().state(), record(&b.state, "sf-g").as_str(), held(&b.rt).as_str()), (State::Stopped, "stopped/0", "sf-g,-"));
    assert!(b.gw.registered().is_empty());
    assert_eq!(b.disk_mode("sf-g"), 0o640, "a live process's disk is left as it is");
    assert_eq!(lines_of("sf-g").pop().unwrap(), format!("WARN the boot failed: the guest stays stopped id=\"sf-g\" error={says} survives=true"));
    assert_eq!(b.rt.start("sf-g", start(true)).await.unwrap_err().code, "slot_kept");
    assert_eq!(b.journal.take(), Vec::<String>::new());
}

// ---------------------------------------------------------------- the order at the end

/// Runs `call`, and looks at the moment slot 0 is seen free again: what `look` says then. A slot
/// is free last, so nothing of the guest is ever seen beside a free slot; the look can miss a
/// wrong order now and then, never invent one. None when the slot was never seen taken (the
/// watching thread did not run while it was, on a busy machine).
async fn at_the_moment_it_is_free<T>(rt: &Arc<Runtime>, look: impl FnOnce() -> String + Send + 'static, call: impl std::future::Future<Output = T>) -> (T, Option<String>) {
    let (ready, over) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let watcher = std::thread::spawn({
        let (rt, ready, over) = (rt.clone(), ready.clone(), over.clone());
        move || {
            ready.store(true, Ordering::SeqCst);
            while rt.slots_held()[0].is_none() {
                if over.load(Ordering::SeqCst) {
                    return None;
                }
                std::hint::spin_loop();
            }
            // `over` ends this too: a call that leaves the slot taken fails the test by its look.
            while rt.slots_held()[0].is_some() && !over.load(Ordering::SeqCst) {
                std::hint::spin_loop();
            }
            Some(look())
        }
    });
    while !ready.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let out = call.await;
    over.store(true, Ordering::SeqCst);
    let seen = tokio::task::spawn_blocking(move || watcher.join().unwrap()).await.unwrap();
    (out, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slot_is_free_only_once_the_rest_is_undone() {
    let b = bed();
    // Long enough in the boot that the watcher sees the slot taken.
    b.launcher.fake.set(|f| {
        f.boot_delay = Duration::from_millis(20);
        f.halt_takes = Duration::from_millis(5);
    });
    b.stopped("of-g").await;
    let of_g = || {
        let (state, disk) = (b.state.clone(), b.vm("of-g").join("work.ext4"));
        move || format!("{} {:o}", record(&state, "of-g"), hostside_runner::os::stat(&disk).unwrap().mode & 0o777)
    };
    let mut looks = [0; 3];
    let mut right = |n: usize, seen: Option<String>, want: &str, what: &str| {
        if let Some(seen) = seen {
            assert_eq!(seen, want, "{what}");
            looks[n] += 1;
        }
    };
    for _ in 0..10 {
        b.launcher.fake.set(|f| f.fail_boot = true);
        let dir = b.vm("of-new");
        let (made, seen) = at_the_moment_it_is_free(&b.rt, move || dir.exists().to_string(), b.rt.create(create("of-new", true))).await;
        assert!(made.is_err());
        right(0, seen, "false", "a failed create's directory is gone before its slot is free");

        hostside_runner::os::chmod(&b.vm("of-g").join("work.ext4"), 0o640).unwrap();
        let (started, seen) = at_the_moment_it_is_free(&b.rt, of_g(), b.rt.start("of-g", start(true))).await;
        assert!(started.is_err());
        right(1, seen, "stopped 600", "a failed start's record and disk are back before its slot is free");

        b.launcher.fake.set(|f| f.fail_boot = false);
        let (ended, seen) = at_the_moment_it_is_free(&b.rt, of_g(), async {
            b.rt.start("of-g", start(true)).await.unwrap();
            b.rt.stop("of-g").await
        })
        .await;
        assert!(ended.is_ok());
        right(2, seen, "stopped 600", "so is an ended guest's record");
        assert_eq!(held(&b.rt), "-,-");
    }
    assert!(looks.iter().all(|n| *n > 0), "each order was looked at: {looks:?}");
}

/// A stop: the registration goes first of all, while the record says `stopping` and the slot is
/// held; the slot is free at the end, or stays where a process of the guest lives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_clears_the_registration_first_and_keeps_a_survivors_slot() {
    let b = bed();
    b.journal.watch(&b.rt, "st-g");
    b.rt.create(create("st-g", true)).await.unwrap();
    assert_eq!((record(&b.state, "st-g").as_str(), b.gw.registered()), ("running/0", vec![0]));
    b.journal.take();
    b.rt.stop("st-g").await.unwrap();
    assert_eq!(b.journal.take(), ["clear 0", "sync"].map(|s| format!("{s}: record stopping/0, slots st-g,-")));
    assert_eq!((record(&b.state, "st-g").as_str(), held(&b.rt).as_str()), ("stopped", "-,-"));
    let e = b.rt.stop("st-g").await.unwrap_err();
    assert_eq!((e.code, e.reason), ("conflict", Some("stopped")));

    b.launcher.fake.set(|f| {
        f.ignore_halt = true;
        f.ignore_kill = true;
    });
    b.rt.start("st-g", start(true)).await.unwrap();
    b.journal.take();
    b.rt.stop("st-g").await.unwrap();
    assert_eq!(b.journal.take(), ["clear 0", "sync"].map(|s| format!("{s}: record stopping/0, slots st-g,-")));
    assert_eq!((record(&b.state, "st-g").as_str(), held(&b.rt).as_str()), ("stopped/0", "st-g,-"));
    assert!(b.gw.registered().is_empty());

    // The survivor may have written after that sync: the runner that finds it gone syncs again.
    let journal = Arc::new(Journal::default());
    let launcher = Arc::new(Watching { fake: FakeLauncher::new(), journal: journal.clone(), asked: Mutex::default() });
    let next = Runtime::new(b.rt.cfg(), launcher as Arc<dyn Launcher>);
    journal.watch(&next, "st-g");
    next.reconcile();
    assert_eq!(journal.take(), ["sync: record stopped/0, slots -,-"]);
    assert_eq!(record(&b.state, "st-g"), "stopped");
}

// ---------------------------------------------------------------- the disk on the drive

/// However a session ends, its disk is synced once, after its process is gone and before the
/// record says `stopped` and the slot is free; a delete's, which is about to go, never.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_end_syncs_the_disk_before_the_record_says_stopped() {
    let b = bed();
    b.stopped("sy-g").await;
    let synced = ["sync: record stopping/0, slots sy-g,-"];
    let ended = || async {
        let until = Instant::now() + Duration::from_secs(20);
        while held(&b.rt) != "-,-" {
            assert!(Instant::now() < until, "the session did not end");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let end = b.rt.get("sy-g").unwrap().meta().last_end.unwrap().reason;
        (end, record(&b.state, "sy-g"), b.journal.take()[1..].to_vec())
    };
    let is = |reason: &str| (reason.to_string(), "stopped".to_string(), synced.map(String::from).to_vec());

    b.rt.start("sy-g", start(false)).await.unwrap();
    b.rt.stop("sy-g").await.unwrap();
    assert_eq!(ended().await, is("halt"));

    b.launcher.fake.set(|f| f.ignore_halt = true);
    b.rt.start("sy-g", start(false)).await.unwrap();
    b.rt.stop("sy-g").await.unwrap();
    assert_eq!(ended().await, is("killed"));
    b.launcher.fake.set(|f| f.ignore_halt = false);

    b.rt.start("sy-g", StartReq { deadline_ms: Deadline::At(now_ms() + 700), ..start(false) }).await.unwrap();
    assert_eq!(ended().await, is("deadline"));

    b.launcher.fake.set(|f| f.exit_after = Some(Duration::from_millis(20)));
    b.rt.start("sy-g", start(false)).await.unwrap();
    assert_eq!(ended().await, is("crash"));
    b.launcher.fake.set(|f| f.exit_after = None);

    b.rt.start("sy-g", start(false)).await.unwrap();
    b.journal.take();
    b.rt.delete("sy-g").await.unwrap();
    assert_eq!(b.journal.take(), Vec::<String>::new(), "a disk about to go is not synced");

    b.stopped("sy-g").await;
    b.rt.start("sy-g", start(false)).await.unwrap();
    assert_eq!(b.rt.stop_all(Duration::from_secs(20)).await, Vec::<String>::new());
    assert_eq!(ended().await, is("runner_restart"));
}

/// A slow drive: the stop answers only once the sync is over, with the slot held and the record
/// `stopping` until then, and the runtime's one worker does other calls meanwhile. The runner's
/// own stop leaves it at its bound, and the next runner syncs the disk before the record says
/// `stopped`.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_slow_sync_holds_its_stop_and_nothing_else() {
    let b = bed();
    b.stopped("sl-g").await;
    b.rt.start("sl-g", start(false)).await.unwrap();
    b.journal.take();
    /// The drive goes on at the end, a failed assertion's too: the runtime waits for the sync.
    struct Busy(Arc<AtomicBool>);
    impl Drop for Busy {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }
    let busy = Busy(Arc::new(AtomicBool::new(true)));
    b.launcher.fake.set(|f| f.sync_waits = Some(busy.0.clone()));
    // No CPU reading at the end: its record's write, just before the sync, gives the worker away.
    b.launcher.fake.state.cpu_unread.store(true, Ordering::SeqCst);
    let before = b.launcher.fake.state.syncs.load(Ordering::SeqCst);
    let stop = tokio::spawn({
        let rt = b.rt.clone();
        async move { rt.stop("sl-g").await }
    });
    // This function's thread is not the worker, and waits by its own clock: the runtime's stands
    // still with a worker that is held up.
    let wait_for = |what: &str, done: &dyn Fn() -> bool| {
        let until = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < until, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    wait_for("no sync was asked for", &|| b.launcher.fake.state.syncs.load(Ordering::SeqCst) > before);
    let other = tokio::spawn({
        let rt = b.rt.clone();
        async move { rt.create(create("sl-other", false)).await }
    });
    wait_for("another guest's create waits for the sync", &|| other.is_finished());
    other.await.unwrap().unwrap();
    assert!(!stop.is_finished(), "a stop is not answered before its disk is on the drive");
    assert_eq!((b.rt.get("sl-g").unwrap().state(), record(&b.state, "sl-g").as_str(), held(&b.rt).as_str()), (State::Stopping, "stopping/0", "sl-g,sl-other"));
    b.launcher.fake.set(|f| f.sync_waits = None);
    b.rt.stop("sl-other").await.unwrap();
    assert_eq!(b.rt.stop_all(Duration::from_secs(1)).await, ["sl-g"]);

    // What the next runner finds.
    let journal = Arc::new(Journal::default());
    let launcher = Arc::new(Watching { fake: FakeLauncher::new(), journal: journal.clone(), asked: Mutex::default() });
    let next = Runtime::new(b.rt.cfg(), launcher as Arc<dyn Launcher>);
    journal.watch(&next, "sl-g");
    next.reconcile();
    assert_eq!(journal.take(), ["sync: record stopping/0, slots -,-"], "and not the disk of the one stopped before");
    assert_eq!((next.get("sl-g").unwrap().state(), record(&b.state, "sl-g").as_str()), (State::Stopped, "stopped"));

    drop(busy);
    stop.await.unwrap().unwrap();
    assert_eq!((record(&b.state, "sl-g").as_str(), held(&b.rt).as_str()), ("stopped", "-,-"));
}

/// Whoever reads that a guest is stopped reads what is on the drive: the record says so first.
/// The look can miss a wrong order now and then, never invent one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_reads_stopped_only_once_its_record_does() {
    let b = bed();
    b.stopped("rs-g").await;
    b.launcher.fake.set(|f| f.halt_takes = Duration::from_millis(5));
    for _ in 0..10 {
        b.rt.start("rs-g", start(false)).await.unwrap();
        let (guest, state) = (b.rt.get("rs-g").unwrap(), b.state.clone());
        let look = std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(20);
            while guest.state() != State::Stopped && Instant::now() < until {
                std::hint::spin_loop();
            }
            record(&state, "rs-g")
        });
        b.rt.stop("rs-g").await.unwrap();
        assert_eq!(tokio::task::spawn_blocking(move || look.join().unwrap()).await.unwrap(), "stopped");
    }
}

/// A sync the drive refuses: the end is whole all the same, for the guest is gone; the log says
/// it, and so does the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_that_fails_is_an_error_in_the_log_and_the_stops_answer() {
    let b = bed();
    b.stopped("se-g").await;
    b.rt.start("se-g", start(false)).await.unwrap();
    b.launcher.fake.set(|f| f.sync_fails = true);
    let e = b.rt.stop("se-g").await.unwrap_err();
    assert_eq!((e.code, e.message.as_str()), ("internal", "the guest is stopped, but its disk could not be written to the drive"));
    assert_eq!((record(&b.state, "se-g").as_str(), held(&b.rt).as_str()), ("stopped", "-,-"));
    assert_eq!(b.rt.get("se-g").unwrap().meta().last_end.unwrap().reason, "halt");
    let lines = lines_of("se-g");
    let line = &lines[lines.len() - 2];
    assert!(line.starts_with("ERROR the disk could not be written to the drive: ") && line.contains("Input/output error"), "{lines:?}");
    // The known weakness: a guest that is stopped already is not said to be unwritten again.
    let e = b.rt.stop("se-g").await.unwrap_err();
    assert_eq!((e.code, e.reason), ("conflict", Some("stopped")));
    // A disk that is going needs no drive that works.
    b.rt.start("se-g", start(false)).await.unwrap();
    b.rt.delete("se-g").await.unwrap();
}

// ---------------------------------------------------------------- what a boot is given

/// Every field of a create's request and of a start's reaches the boot, the registration, the
/// session and the record, each in its own place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_boot_is_given_every_field_of_its_request() {
    let b = bed();
    let part = |key: &str| OwnPart::of_body(Some(serde_json::json!({ "keys": { "k": key } }))).unwrap();
    let who = |session: &str| Some(Principal { client: "c".into(), sandbox: "s".into(), session: session.into(), trusted: true });
    let (t0, deadline) = (now_ms(), now_ms() + 600_000);
    b.journal.watch(&b.rt, "bf-g");
    b.rt.create(CreateReq {
        id: "bf-g".into(),
        vcpus: 2,
        mem_mib: 300,
        disk: DiskSpec::New(64),
        policy: Policy { names: vec!["one.example.com".into()], any_name: false },
        deadline_ms: Deadline::At(deadline),
        daemon_entrypoint: Some("/opt/one".into()),
        bundle: Some("b".into()),
        cap_enabled: true,
        principal: who("1"),
        grants: serde_json::json!({ "git.push": { "a": 1 } }),
        own_grants: vec!["own.b".into(), "own.a".into()],
        audit_connections: true,
        own: part("one"),
        share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
    })
    .await
    .unwrap();
    let check = |n: usize, session: &str, vcpus: u32, mem: u32, grants: serde_json::Value, own: &str, own_grants: &[&str], audit: bool, from: i64, deadline: i64| {
        let set = b.gw.slots.lock().unwrap()[&0].clone();
        assert_eq!(set["uid"], 920000, "{set}");
        assert_eq!(set["principal"], serde_json::json!({ "client": "c", "sandbox": "s", "session": session, "trusted": true }));
        assert_eq!((&set["grants"], &set["own"], &set["own_grants"]), (&grants, &serde_json::json!({ "keys": { "k": own } }), &serde_json::json!(own_grants)));
        let g = b.rt.get("bf-g").unwrap();
        let live = g.live().unwrap();
        assert_eq!((live.slot.n, live.cap_enabled, live.session, live.audit_connections), (0, true, n as u64, audit));
        assert_eq!(live.principal, who(session));
        assert_eq!((&*live.grants.lock().unwrap(), &*live.own_grants.lock().unwrap()), (&grants, &own_grants.iter().map(|s| s.to_string()).collect::<Vec<_>>()));
        let m = g.meta();
        assert_eq!((m.vcpus, m.mem_mib, m.session, m.audit_connections, m.slot), (vcpus, mem, Some(n as u64), audit, Some(0)));
        // The wall clock can step (HS-81): a wide bound for both.
        assert!(matches!(m.deadline_ms, Some(Deadline::At(d)) if (d - deadline).abs() < 10_000), "{m:?}");
        assert!((m.session_start_ms - from).abs() < 10_000, "{m:?}");
    };
    check(1, "1", 2, 300, serde_json::json!({ "git.push": { "a": 1 } }), "one", &["own.a", "own.b"], true, t0, deadline);
    b.rt.stop("bf-g").await.unwrap();

    let (t1, later) = (now_ms(), now_ms() + 900_000);
    b.rt.start(
        "bf-g",
        StartReq {
            vcpus: 1,
            mem_mib: 400,
            policy: Policy { names: vec!["two.example.com".into()], any_name: true },
            deadline_ms: Deadline::At(later),
            daemon_entrypoint: Some("/opt/two".into()),
            bundle: None,
            cap_enabled: true,
            principal: who("2"),
            grants: serde_json::json!({ "web.fetch": {} }),
            own_grants: vec!["own.c".into()],
            audit_connections: false,
            own: part("two"),
            share_base_image: None, guest_cache_keep_mib: None, killed_first: false,
        },
    )
    .await
    .unwrap();
    check(2, "2", 1, 400, serde_json::json!({ "web.fetch": {} }), "two", &["own.c"], false, t1, later);
    assert_eq!(
        *b.launcher.asked.lock().unwrap(),
        [
            r#"bf-g slot=0 vcpus=2 mem=300 names=["one.example.com"] any=false disk=work.ext4 size=67108864 entry=Some("/opt/one") bundle=Some("/nonexistent/b.img") cap=true audit=true fresh=true new=true"#,
            r#"bf-g slot=0 vcpus=1 mem=400 names=["two.example.com"] any=true disk=work.ext4 size=67108864 entry=Some("/opt/two") bundle=None cap=true audit=false fresh=false new=false"#,
        ]
    );
}
