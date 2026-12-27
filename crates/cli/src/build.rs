//! `hostside environment build`'s steps (docs/cli.md, *environment build*): the only part of
//! the library that talks to the broker for a recipe. It makes ordinary calls (a create, an
//! upload, commands, a stop, the environment `PUT`), so any client could make the same ones.
//!
//! `build` prints nothing itself: what a person reads goes through [`Progress`], and a failure
//! is one [`Failed`], whose JSON is the `--json` object and whose exit is its `outcome`'s.

use crate::api::{self, pct, sb, Client, Error};
use crate::ndjson::{self, End, Line};
use crate::preflight::{self, Facts};
use crate::recipe::{self, Recipe};
use crate::units::{fmt_bytes, when};
use bytes::Bytes;
use hyper::Method;
use serde_json::{json, Value};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Mutex;

pub struct Request<'a> {
    pub name: &'a str,
    pub dir: &'a Path,
    pub if_changed: bool,
    pub wait_ms: Option<u64>,
    /// `--source`: where the recipe's `include` files are read from (none: the checkout that
    /// holds `dir`).
    pub source: Option<recipe::Source<'a>>,
    /// Asked when an environment `name` exists (given as the broker has it) and is not left
    /// unchanged, before anything else is asked or sent: an `Err` is the line, escaped, that
    /// refuses to replace it (HS-295; exit 2).
    pub replaces: Option<&'a Replaces<'a>>,
    /// Who supplies the names of the build's `grants` (proposal 0016, `R-105`): given the recipe
    /// and the client's status, the fields the build's create carries for them (`grants` written
    /// out, and an own part when the caller's own file supplies some), or the line that refuses
    /// the build. Asked just before the create, after every check: nothing of the caller's is
    /// sent before it answers. Without it the create names the recipe's `grants` as they are.
    pub supply: Option<&'a Supply<'a>>,
    /// Called once the build's create (`POST /v1/sandboxes`) has succeeded with a sandbox name,
    /// before the upload and setup script run (HS-199: remembering an approval once the host has
    /// accepted it). An `Err` is printed as a warning without failing the build.
    pub on_created: Option<&'a OnCreated<'a>>,
}

/// [`Request::replaces`].
pub type Replaces<'a> = dyn Fn(&Value) -> Result<(), String> + 'a;

/// [`Request::supply`].
/// Its third argument says the build was skipped as unchanged: nothing is built or sent, and
/// the hook judges what it would ask (its fields are not used).
pub type Supply<'a> = dyn Fn(&Recipe, &Value, bool) -> Result<serde_json::Map<String, Value>, String> + 'a;

/// [`Request::on_created`].
pub type OnCreated<'a> = dyn Fn() -> Result<(), String> + 'a;

/// Where a person is told what happens. Lines are without any `hostside: ` prefix: the front
/// that prints them adds its own (and does the same for [`Failed::stderr`]).
pub trait Progress {
    fn line(&mut self, s: &str);
    /// The script's output as it comes: `stream` is `stdout` or `stderr`.
    fn output(&mut self, stream: &str, data: &str);

    /// HS-221: for a front that draws the build's status while the script runs (docs/cli.md,
    /// *environment build*, *What a terminal shows*). Each is said once, at the fact, with a
    /// body that does nothing, so a front that says the lines alone need none of them.
    /// The recipe's `timeout`, the build's limit (`of 30m`), when the recipe gives one.
    fn time_limit(&mut self, ms: Option<u64>) {
        let _ = ms;
    }
    /// Whether the environment existed before this build (a first build says so).
    fn env_existed(&mut self, existed: bool) {
        let _ = existed;
    }
    /// The setup script runs from here: a front's status may start (the recipe's `setup` names
    /// it, and the front's first-build line, if any, goes before it).
    fn script_started(&mut self, label: &str) {
        let _ = label;
    }
    /// The build's step changed (`at`): a front's status names it while the script is not the
    /// step.
    fn step_changed(&mut self, step: &str) {
        let _ = step;
    }
    /// The build failed, and not by a signal: the status comes down, and what the script
    /// printed is said before the failure's lines. Said before the first of them.
    fn failed(&mut self) {}
    /// The build ended by a signal: the status comes down, and what the script printed is not
    /// said again (on a pipe it went through as it came). Said before the end's first line.
    fn interrupted(&mut self) {}
}

/// An environment as the broker sent it: its JSON, and the bytes as they came.
#[derive(Debug, Clone, PartialEq)]
pub struct Env {
    pub value: Value,
    pub raw: Bytes,
}

impl Env {
    fn of(value: Value, raw: Bytes) -> Env {
        Env { value, raw }
    }

    /// The environment with hostside's own key `recipe_hosts` added (docs/cli.md, `--json`): the
    /// bytes are then the object re-written with it, and no longer the broker's own.
    fn with_hosts(mut self, hosts: &Value) -> Env {
        if let Some(o) = self.value.as_object_mut() {
            o.insert("recipe_hosts".into(), hosts.clone());
            self.raw = Bytes::from(self.value.to_string());
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Done {
    Made(Env),
    Replaced(Env),
    Unchanged(Env),
}

impl Done {
    pub fn environment(&self) -> &Value {
        &self.env().value
    }

    /// The environment's bytes as the broker sent them.
    pub fn raw(&self) -> &[u8] {
        &self.env().raw
    }

    fn env(&self) -> &Env {
        match self {
            Done::Made(e) | Done::Replaced(e) | Done::Unchanged(e) => e,
        }
    }

    /// `rust-web  build 7  made`.
    pub fn line(&self) -> String {
        let how = match self {
            Done::Made(_) => "made",
            Done::Replaced(_) => "replaced",
            Done::Unchanged(_) => "unchanged",
        };
        let e = self.environment();
        format!("{}  build {}  {how}", hostside_frame::escape_terminal(e["name"].as_str().unwrap_or("")), e["build"].as_u64().map(|b| b.to_string()).unwrap_or_else(|| "-".into()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Recipe,
    Read,
    Checks,
    Create,
    Upload,
    Setup,
    Remove,
    Stop,
    Put,
}

impl Step {
    pub fn word(self) -> &'static str {
        match self {
            Step::Recipe => "recipe",
            Step::Read => "read",
            Step::Checks => "checks",
            Step::Create => "create",
            Step::Upload => "upload",
            Step::Setup => "setup",
            Step::Remove => "remove",
            Step::Stop => "stop",
            Step::Put => "put",
        }
    }
}

/// The exit's class, one to one with the exit: 1, 2, 3, 4 and 130.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Refused,
    Recipe,
    Failed,
    Unknown,
    Interrupted,
}

impl Outcome {
    pub fn word(self) -> &'static str {
        match self {
            Outcome::Refused => "refused",
            Outcome::Recipe => "recipe",
            Outcome::Failed => "failed",
            Outcome::Unknown => "unknown",
            Outcome::Interrupted => "interrupted",
        }
    }

    pub fn exit(self) -> u8 {
        match self {
            Outcome::Refused => 1,
            Outcome::Recipe => 2,
            Outcome::Failed => 3,
            Outcome::Unknown => 4,
            Outcome::Interrupted => 130,
        }
    }
}

/// A build that did not end in an environment: docs/cli.md's `--json` object, one shape for
/// every failure. It is also the state of the build as it goes.
#[derive(Debug, Clone, PartialEq)]
pub struct Failed {
    pub outcome: Outcome,
    pub kept: Option<String>,
    pub step: Step,
    pub recipe: Option<String>,
    pub expires_at: Option<String>,
    pub command: Option<Value>,
    pub output_tail: Option<String>,
    /// The inner `{"code", "message", ...}` of the broker's refusal.
    pub error: Option<Value>,
    /// For `recipe` and `checks`: the lines printed for them.
    pub lines: Vec<String>,
    /// Step 7's lines (or a refused or lost `PUT`'s), each without any `hostside: ` prefix.
    pub stderr: Vec<String>,
    /// The hosts the recipe lists (`recipe::hosts`); `None` until the recipe is read whole.
    pub recipe_hosts: Option<Value>,
}

impl Failed {
    pub fn start() -> Failed {
        Failed {
            outcome: Outcome::Refused,
            kept: None,
            step: Step::Recipe,
            recipe: None,
            expires_at: None,
            command: None,
            output_tail: None,
            error: None,
            lines: vec![],
            stderr: vec![],
            recipe_hosts: None,
        }
    }

    /// Every key, always: `outcome` is the class of the exit as a word.
    pub fn to_json(&self) -> Value {
        json!({
            "outcome": self.outcome.word(), "kept": self.kept, "step": self.step.word(), "recipe": self.recipe,
            "expires_at": self.expires_at, "command": self.command, "output_tail": self.output_tail,
            "error": self.error, "lines": self.lines, "recipe_hosts": self.recipe_hosts,
        })
    }

    pub fn exit(&self) -> u8 {
        self.outcome.exit()
    }
}

/// How a call went wrong: the broker refused, or it did not answer.
enum Bad {
    Refused(Error),
    /// The connection could not be made: nothing was sent.
    NotSent(Error),
    NoAnswer(#[allow(dead_code)] Error),
}

impl Bad {
    fn of(e: Error) -> Bad {
        match e {
            Error::Broker { .. } => Bad::Refused(e),
            Error::Connect { .. } => Bad::NotSent(e),
            other => Bad::NoAnswer(other),
        }
    }

    /// The broker's inner error object, when it refused.
    fn inner(&self) -> Option<Value> {
        match self {
            Bad::Refused(Error::Broker { raw, code, message, .. }) => Some(
                serde_json::from_slice::<Value>(raw)
                    .ok()
                    .and_then(|v| v.get("error").cloned())
                    .unwrap_or_else(|| json!({"code": code, "message": message})),
            ),
            _ => None,
        }
    }

    fn code(&self) -> Option<&str> {
        match self {
            Bad::Refused(e) => e.code(),
            Bad::NotSent(_) | Bad::NoAnswer(_) => None,
        }
    }

    /// The line for it: the refusal as every command prints it, or what was not answered.
    fn line(&self, unanswered: &str) -> String {
        match self {
            Bad::Refused(e) | Bad::NotSent(e) => e.one_line(),
            Bad::NoAnswer(_) => format!("the broker did not answer {unanswered}"),
        }
    }
}

type Stop<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

/// A signal came: the caller says what that means where it was.
struct Signalled;

/// What a failure after the create says, before step 7 stops the sandbox.
struct Why {
    outcome: Outcome,
    step: Step,
    /// Said first, each a line of its own.
    say: Vec<String>,
    command: Option<Value>,
    tail: Option<String>,
    error: Option<Value>,
    /// The command whose log the `its log` line names.
    log: Option<String>,
    header: Header,
}

#[derive(Clone, Copy, PartialEq)]
enum Header {
    Failed,
    Interrupted,
    /// The `PUT` was refused and left the sandbox as it was.
    NotSaved,
    /// The `PUT` answered `broker_upstream` or `broker_internal`: the disk may be sealed.
    MaySeal,
}

enum BoxState {
    Stopped(Option<String>),
    MayRun,
    Gone,
}

struct Ctx<'a> {
    c: Client,
    p: &'a mut dyn Progress,
    cell: &'a Mutex<Failed>,
    st: Failed,
    stop: Stop<'a>,
    stopped: bool,
    name: &'a str,
    recipe: Option<Recipe>,
    boxn: Option<String>,
    /// The state step 6's stop left the sandbox in, once it was stopped.
    after_stop: Option<BoxState>,
    create_sent: bool,
    put_sent: bool,
}

/// Builds `req.name` from `req.dir`. `find` gives the client once the recipe is read (the socket
/// rule); `stop` resolves on the first signal, `again` on a second (it is only polled after
/// `stop`'s has come, by the caller's own ordering: a front passes its signal count's 1 and 2).
/// Nothing is printed except through `p`; every failure is one [`Failed`], and a second signal is
/// the `Failed` of `outcome` `Interrupted` with the object as it stood.
pub async fn build(
    find: impl FnOnce() -> Result<Client, String>,
    req: &Request<'_>,
    p: &mut dyn Progress,
    stop: impl Future<Output = ()>,
    again: impl Future<Output = ()>,
) -> Result<Done, Failed> {
    let cell = Mutex::new(Failed::start());
    let mut ctx = Ctx {
        c: Client::new(""),
        p,
        cell: &cell,
        st: Failed::start(),
        stop: Box::pin(stop),
        stopped: false,
        name: req.name,
        recipe: None,
        boxn: None,
        after_stop: None,
        create_sent: false,
        put_sent: false,
    };
    ctx.sync();
    let ended = {
        let run = ctx.run(req, find);
        tokio::pin!(run);
        tokio::select! {
            biased;
            r = &mut run => Some(r),
            _ = again => None,
        }
    };
    match ended {
        Some(r) => r,
        None => {
            let mut f = cell.lock().unwrap_or_else(|e| e.into_inner()).clone();
            f.outcome = Outcome::Interrupted;
            f.expires_at = None;
            f.stderr = vec![];
            // HS-221: an end by a signal brings a front's status down before the line.
            ctx.p.interrupted();
            ctx.p.line("interrupted again; left as it is");
            Err(f)
        }
    }
}

/// Sets the flag the recipe's read looks at when dropped.
struct EndTheRead(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for EndTheRead {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl<'a> Ctx<'a> {
    fn sync(&self) {
        *self.cell.lock().unwrap_or_else(|e| e.into_inner()) = self.st.clone();
    }

    /// A line for a person: one physical line whatever the names in it (control characters
    /// escaped, a backslash doubled), as the recipe's own lines are.
    fn say(&mut self, s: &str) {
        self.p.line(&crate::display::escape_display(s));
    }

    fn at(&mut self, step: Step) {
        self.st.step = step;
        self.sync();
        self.p.step_changed(step.word());
    }

    /// `f`, unless a signal comes first (once: later calls are cleanup and run to their end).
    async fn g<T>(&mut self, f: impl Future<Output = T>) -> Result<T, Signalled> {
        if self.stopped {
            return Ok(f.await);
        }
        tokio::select! {
            biased;
            r = f => Ok(r),
            _ = &mut self.stop => { self.stopped = true; Err(Signalled) }
        }
    }

    /// As `g`, but the build's create alone can wait for room. Tokio's sleep is monotonic.
    async fn g_create<T>(&mut self, wait_ms: Option<u64>, f: impl Future<Output = T>) -> Result<T, Signalled> {
        if wait_ms.is_none() || self.stopped {
            return self.g(f).await;
        }
        tokio::pin!(f);
        tokio::select! {
            biased;
            r = &mut f => Ok(r),
            _ = &mut self.stop => { self.stopped = true; Err(Signalled) }
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                self.p.line(crate::WAITING_FOR_ROOM);
                tokio::select! {
                    biased;
                    r = &mut f => Ok(r),
                    _ = &mut self.stop => { self.stopped = true; Err(Signalled) }
                }
            }
        }
    }

    /// Whether a signal has already come (without waiting for one).
    async fn signalled_now(&mut self) -> bool {
        if self.stopped {
            return true;
        }
        if tokio::time::timeout(std::time::Duration::ZERO, &mut self.stop).await.is_ok() {
            self.stopped = true;
        }
        self.stopped
    }

    fn done(&mut self, outcome: Outcome, step: Step) -> Failed {
        // No sandbox kept, no expiry to say.
        if self.st.kept.is_none() {
            self.st.expires_at = None;
        }
        self.st.outcome = outcome;
        self.st.step = step;
        self.sync();
        self.st.clone()
    }

    /// A signal where nothing needs undoing, or where it cannot be undone.
    fn interrupted_alone(&mut self, line: &str) -> Failed {
        // HS-221: the end is decided here; the status comes down before the end's first line.
        self.p.interrupted();
        self.say(line);
        self.st.kept = None;
        self.st.expires_at = None;
        let step = self.st.step;
        self.done(Outcome::Interrupted, step)
    }

    /// A signal before the sandbox is answered for, or while the `PUT` is out.
    fn signalled_early(&mut self) -> Failed {
        if self.put_sent {
            let b = self.boxn.clone().unwrap_or_default();
            let n = self.name;
            self.interrupted_alone(&format!(
                "interrupted during the save, which runs to its end without hostside: hostside environment show {n} names {b} on its made from line if it landed"
            ))
        } else if self.create_sent && self.boxn.is_none() {
            self.interrupted_alone("interrupted; a sandbox may have been made (hostside ls)")
        } else {
            self.interrupted_alone("interrupted; nothing was made")
        }
    }

    async fn run(&mut self, req: &Request<'_>, find: impl FnOnce() -> Result<Client, String>) -> Result<Done, Failed> {
        let name = req.name;
        // 1. The recipe.
        // On a worker thread, so that a signal is heard while a large file is read; a signal
        // sets the flag the read looks at, and the build waits for the read's end (a piece).
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Whatever ends `run` (a return, or the future dropped when the second signal wins),
        // the read has been told to end: a caller that lives on is left with no thread hashing.
        let _end_the_read = EndTheRead(cancel.clone());
        let mut worker = {
            let (dir, nm, flag, source) = (req.dir.to_path_buf(), name.to_string(), cancel.clone(), req.source.map(|s| match s { recipe::Source::Given(p) => (p.to_path_buf(), true), recipe::Source::Implicit(p) => (p.to_path_buf(), false) }));
            tokio::task::spawn_blocking(move || recipe::read_cancellable(&dir, &nm, source.as_ref().map(|(p, given)| if *given { recipe::Source::Given(p) } else { recipe::Source::Implicit(p) }), &flag))
        };
        let read = match self.g(&mut worker).await {
            Err(Signalled) => {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = worker.await;
                self.st.step = Step::Recipe;
                return Err(self.interrupted_alone("interrupted; nothing was made"));
            }
            Ok(Ok(Some(r))) => r,
            // Cancelled with no signal seen cannot happen; a panic of the read is its own line.
            Ok(Ok(None)) => Err(vec!["the read of the directory was cancelled".to_string()]),
            Ok(Err(e)) => Err(vec![format!("the read of the directory failed: {e}")]),
        };
        let (r, packed_all) = match read {
            Ok(x) => x,
            Err(lines) => {
                self.st.lines = lines.clone();
                for l in &lines {
                    self.p.line(l);
                }
                return Err(self.done(Outcome::Recipe, Step::Recipe));
            }
        };
        let digest = recipe::hex(&packed_all.digest);
        let entries = packed_all.entries;
        let packed = packed_all.tar_gz;
        let included = json!(packed_all.included);
        // A signal that came while the recipe was read ends here: the recipe's own problems
        // (above) stay exit 2 whether or not one came.
        if self.signalled_now().await {
            self.st.step = Step::Recipe;
            return Err(self.interrupted_alone("interrupted; nothing was made"));
        }
        self.st.recipe = Some(digest.clone());
        self.say(&format!("recipe {}, {} entries, {} packed", &digest[..12], entries.len(), fmt_bytes(packed.len() as u64)));
        if let Some(n) = included.as_array().map(Vec::len).filter(|n| *n > 0) {
            self.say(&format!("{n} {} of the source directory under deps/ (include)", if n == 1 { "file" } else { "files" }));
        }
        self.at(Step::Read);
        self.recipe = Some(r.clone());
        self.st.recipe_hosts = Some(recipe::hosts(&r));
        self.sync();
        // The recipe's `timeout` is the build's limit (docs/recipes.md): a front's status shows it.
        self.p.time_limit(r.timeout.as_ref().map(|(_, ms)| *ms));
        // 2. The socket is looked for here, after the recipe.
        match find() {
            Ok(c) => self.c = c,
            Err(line) => {
                self.say(&line);
                return Err(self.done(Outcome::Refused, Step::Read));
            }
        }
        let c = self.c.clone();

        // 2. The environment as it is.
        let existing = match self.g(c.json(Method::GET, &env_path(name), None)).await {
            Err(Signalled) => return Err(self.signalled_early()),
            Ok(Ok((v, raw))) => Some((v, raw)),
            Ok(Err(e)) if e.code() == Some("broker_not_found") => None,
            Ok(Err(e)) => return Err(self.read_failed(Bad::of(e), "the read of the environment")),
        };
        if let (true, Some((e, raw))) = (req.if_changed, &existing) {
            if e.get("recipe").and_then(Value::as_str) == Some(digest.as_str()) && e.get("stale").and_then(Value::as_bool) == Some(false) {
                // The names are judged all the same: `up`'s sandbox comes next, and a `--trust`
                // is judged on every path.
                if let Some(supply) = req.supply {
                    let status = match self.g(c.json(Method::GET, "/v1/status", None)).await {
                        Err(Signalled) => return Err(self.signalled_early()),
                        Ok(Ok((v, _))) => v,
                        Ok(Err(e)) => return Err(self.read_failed(Bad::of(e), "the read of the status")),
                    };
                    if let Err(line) = supply(&r, &status, true) {
                        self.at(Step::Checks);
                        self.say(&line);
                        self.st.lines = vec![crate::display::escape_display(&line)];
                        return Err(self.done(Outcome::Refused, Step::Checks));
                    }
                }
                return Ok(Done::Unchanged(Env::of(e.clone(), raw.clone()).with_hosts(&recipe::hosts(&r))));
            }
        }
        let existing = existing.map(|(v, _)| v);
        if let (Some(replaces), Some(e)) = (req.replaces, &existing) {
            if let Err(line) = replaces(e) {
                self.p.line(&line);
                self.st.lines = vec![line];
                return Err(self.done(Outcome::Recipe, Step::Read));
            }
        }
        // A first build says so (HS-221), once the build goes past this read.
        self.p.env_existed(existing.is_some());

        // 3. Before a guest boots.
        let status = match self.g(c.json(Method::GET, "/v1/status", None)).await {
            Err(Signalled) => return Err(self.signalled_early()),
            Ok(Ok((v, _))) => v,
            Ok(Err(e)) => return Err(self.read_failed(Bad::of(e), "the read of the status")),
        };
        if let Some(line) = preflight::too_old(&status) {
            self.at(Step::Checks);
            self.say(&line);
            self.st.lines = vec![line];
            return Err(self.done(Outcome::Refused, Step::Checks));
        }
        let from_env = match &r.from {
            None => None,
            Some(f) => match self.g(c.json(Method::GET, &env_path(f), None)).await {
                Err(Signalled) => return Err(self.signalled_early()),
                Ok(Ok((v, _))) => Some(v),
                Ok(Err(e)) if e.code() == Some("broker_not_found") => None,
                Ok(Err(e)) => return Err(self.read_failed(Bad::of(e), "the read of the environment it is built on")),
            },
        };
        self.at(Step::Checks);
        let verdict = preflight::check(&r, name, &Facts { status: &status, existing: existing.as_ref(), from: from_env.as_ref(), packed_bytes: packed.len() as u64 });
        // A note is said only when every check passed, and is never in `lines`.
        if verdict.problems.is_empty() {
            for n in &verdict.notes {
                self.say(n);
            }
        }
        if !verdict.problems.is_empty() {
            self.st.lines = verdict.problems.iter().map(|l| crate::display::escape_display(l)).collect();
            for l in self.st.lines.clone() {
                self.p.line(&l);
            }
            return Err(self.done(Outcome::Refused, Step::Checks));
        }

        // The hosts the recipe opens, said before anything is made; a level that lists none says
        // `none`. Only when the recipe lists some.
        if !r.allow.is_empty() || r.sandbox.allow.as_ref().is_some_and(|a| !a.is_empty()) {
            let said = |h: &[String]| if h.is_empty() { "none".to_string() } else { h.join(", ") };
            self.say(&format!("the build opens these hosts beside its profiles: {}", said(&r.allow)));
            self.say(&format!("sandboxes made from it open these hosts beside their profiles: {}", said(r.sandbox.allow.as_deref().unwrap_or_default())));
        }
        // A signal that came during the checks ends here: nothing was made.
        if self.signalled_now().await {
            return Err(self.interrupted_alone("interrupted; nothing was made"));
        }
        // 4. The sandbox. Its names supplied first (`R-105`): a refusal here makes nothing.
        let mut body = recipe::create_body(&r);
        if let Some(supply) = req.supply {
            match supply(&r, &status, false) {
                Ok(fields) => body.as_object_mut().expect("a create's body is an object").extend(fields),
                Err(line) => {
                    self.say(&line);
                    self.st.lines = vec![crate::display::escape_display(&line)];
                    return Err(self.done(Outcome::Refused, Step::Checks));
                }
            }
        }
        self.at(Step::Create);
        self.create_sent = true;
        if let Some(ms) = req.wait_ms {
            body["wait_ms"] = json!(ms);
        }
        let created = match self.g_create(req.wait_ms, c.json(Method::POST, "/v1/sandboxes", Some(&body))).await {
            Err(Signalled) => return Err(self.signalled_early()),
            Ok(Ok((v, _))) => v,
            Ok(Err(e)) => {
                let bad = Bad::of(e);
                self.st.error = bad.inner();
                return Err(match bad {
                    Bad::Refused(_) | Bad::NotSent(_) => {
                        self.say(&bad.line(""));
                        self.done(Outcome::Refused, Step::Create)
                    }
                    Bad::NoAnswer(_) => {
                        self.p.line("the create was sent and not answered: a sandbox may have been made (hostside ls; none is used by the build, and it goes at its expiry once it stops); building again is the remedy");
                        self.done(Outcome::Unknown, Step::Create)
                    }
                });
            }
        };
        let Some(b) = created.get("name").and_then(Value::as_str).map(String::from) else {
            self.p.line("the broker's answer to the create has no sandbox name");
            return Err(self.done(Outcome::Unknown, Step::Create));
        };
        if let Some(on_created) = req.on_created {
            if let Err(warning) = on_created() {
                self.p.line(&format!("warning: {warning}"));
            }
        }
        self.boxn = Some(b.clone());
        self.st.kept = Some(b.clone());
        self.sync();
        match (&r.from, created.pointer("/environment/build").and_then(Value::as_u64)) {
            (Some(f), Some(n)) => self.say(&format!("building {name} in {b}, on {f}@{n}")),
            _ => self.say(&format!("building {name} in {b}")),
        }

        // 5. The script.
        if r.from.is_some() {
            self.at(Step::Upload);
            if let Some(f) = self.command(&b, "rm", &["-rf", "--", "/work/.recipe"], "removing /work/.recipe", "the removal of /work/.recipe", Step::Upload, None).await? {
                return Err(f);
            }
        }
        self.at(Step::Upload);
        let sent = self.g(upload(&c, &b, packed)).await;
        match sent {
            Err(Signalled) => return Err(self.interrupted_kept(None, None).await),
            Ok(Err(e)) => {
                let bad = Bad::of(e);
                let why = Why {
                    outcome: Outcome::Refused,
                    step: Step::Upload,
                    say: vec![bad.line("the upload")],
                    command: None,
                    tail: None,
                    error: bad.inner(),
                    log: None,
                    header: Header::Failed,
                };
                return Err(self.finish(why, true).await);
            }
            Ok(Ok(())) => {}
        }
        self.at(Step::Setup);
        let setup = format!("/work/.recipe/{}", r.setup);
        let Some(out) = self.script(&b, &setup, &r.setup).await? else {
            // It ran, and it succeeded.
            return self.save(req, &r, &digest, &b, existing.is_some()).await;
        };
        Err(out)
    }

    fn read_failed(&mut self, bad: Bad, what: &str) -> Failed {
        self.say(&bad.line(what));
        self.st.error = bad.inner();
        self.done(Outcome::Refused, Step::Read)
    }

    /// A signal after the create was answered: what step 7 does for one.
    async fn interrupted_kept(&mut self, running: Option<(String, String)>, log: Option<String>) -> Failed {
        if let Some((b, id)) = running {
            // `setup` is sent SIGTERM, and waited for a little (3 s), as `run` does.
            let ten = std::time::Duration::from_secs(10);
            let _ = tokio::time::timeout(ten, self.c.call(Method::POST, &sb(&b, &format!("/commands/{}/kill", pct(&id, false))), Some(&json!({"signal": 15})))).await;
            let _ = tokio::time::timeout(ten, self.c.json(Method::GET, &sb(&b, &format!("/commands/{}?wait=3", pct(&id, false))), None)).await;
        }
        let why = Why { outcome: Outcome::Interrupted, step: self.st.step, say: vec![], command: None, tail: None, error: None, log, header: Header::Interrupted };
        self.finish(why, true).await
    }

    /// One command of the build: started detached, then read until it has ended. `Ok(None)` is a
    /// success. A failure is already finished, the sandbox stopped and said.
    #[allow(clippy::too_many_arguments)]
    async fn command(&mut self, b: &str, cmd: &str, args: &[&str], label: &str, unanswered: &str, step: Step, tail: Option<Option<String>>) -> Result<Option<Failed>, Failed> {
        let _ = tail;
        let c = self.c.clone();
        let body = json!({"command": cmd, "args": args, "cwd": "/work", "sudo": true, "detach": true});
        let started = match self.g(c.json(Method::POST, &sb(b, "/commands"), Some(&body))).await {
            Err(Signalled) => return Err(self.interrupted_kept(None, None).await),
            Ok(Ok((v, _))) => v,
            Ok(Err(e)) => {
                let bad = Bad::of(e);
                let why = Why { outcome: Outcome::Refused, step, say: vec![bad.line(&format!("the start of {unanswered}"))], command: None, tail: None, error: bad.inner(), log: None, header: Header::Failed };
                return Err(self.finish(why, true).await);
            }
        };
        let id = started.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        match self.wait(b, &id, label, unanswered, step, None, None).await? {
            None => Ok(None),
            Some(f) => Ok(Some(f)),
        }
    }

    /// Reads a command until its status is not `running`: success is `None`; any other end is
    /// the failure, finished.
    #[allow(clippy::too_many_arguments)]
    async fn wait(&mut self, b: &str, id: &str, label: &str, unanswered: &str, step: Step, tail: Option<String>, log: Option<String>) -> Result<Option<Failed>, Failed> {
        let c = self.c.clone();
        let path = sb(b, &format!("/commands/{}?wait=20", pct(id, false)));
        let obj = loop {
            match self.g(c.json(Method::GET, &path, None)).await {
                Err(Signalled) => {
                    // Only the script is sent a signal, and named by the log line.
                    let script = (step == Step::Setup).then(|| (b.to_string(), id.to_string()));
                    let log = script.as_ref().map(|_| id.to_string());
                    return Err(self.interrupted_kept(script, log).await);
                }
                Ok(Ok((v, _))) if v.get("status").and_then(Value::as_str) == Some("running") => continue,
                Ok(Ok((v, _))) => break v,
                Ok(Err(e)) => {
                    let bad = Bad::of(e);
                    let why = Why { outcome: Outcome::Refused, step, say: vec![bad.line(&format!("the wait on {unanswered}"))], command: None, tail: None, error: bad.inner(), log: None, header: Header::Failed };
                    return Err(self.finish(why, true).await);
                }
            }
        };
        match verdict(&obj, label, b, step == Step::Setup) {
            None => Ok(None),
            Some(say) => {
                let why = Why { outcome: Outcome::Failed, step, say: vec![say], command: Some(obj), tail, error: None, log: log.or_else(|| Some(id.to_string())), header: Header::Failed };
                Ok(Some(self.finish(why, true).await))
            }
        }
    }

    /// `setup`: started, followed from its first byte, then read as any command is.
    async fn script(&mut self, b: &str, path: &str, label: &str) -> Result<Option<Failed>, Failed> {
        let c = self.c.clone();
        let body = json!({"command": path, "args": [], "cwd": "/work", "sudo": true, "detach": true});
        let started = match self.g(c.json(Method::POST, &sb(b, "/commands"), Some(&body))).await {
            Err(Signalled) => return Err(self.interrupted_kept(None, None).await),
            Ok(Ok((v, _))) => v,
            Ok(Err(e)) => {
                let bad = Bad::of(e);
                let why = Why { outcome: Outcome::Refused, step: Step::Setup, say: vec![bad.line(&format!("the start of {label}"))], command: None, tail: None, error: bad.inner(), log: None, header: Header::Failed };
                return Err(self.finish(why, true).await);
            }
        };
        let id = started.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        self.say(&format!("running {label} as root in /work ({id})"));
        // The script runs from here: a front's status may start (HS-221).
        self.p.script_started(label);
        // The log, from the first byte; its end decides nothing.
        let mut tail = String::new();
        let mut complete = false;
        match self.g(c.open(Method::GET, &sb(b, &format!("/commands/{}/logs", pct(&id, false))), None)).await {
            Err(Signalled) => return Err(self.interrupted_kept(Some((b.to_string(), id.clone())), Some(id.clone())).await),
            Ok(Err(e)) => self.say(&format!("the log is no longer followed ({}); waiting for {label} to end", short(&e))),
            Ok(Ok(resp)) => {
                let end = {
                    let p = &mut *self.p;
                    let follow = ndjson::follow(resp.into_body(), |l, _| {
                        if let Line::Out { stderr, data } = l {
                            p.output(if *stderr { "stderr" } else { "stdout" }, data);
                            tail.push_str(data);
                            keep_tail(&mut tail);
                        }
                    });
                    match self.stopped {
                        true => Ok(follow.await),
                        false => tokio::select! {
                            biased;
                            e = follow => Ok(e),
                            _ = &mut self.stop => { self.stopped = true; Err(Signalled) }
                        },
                    }
                };
                match end {
                    Err(Signalled) => return Err(self.interrupted_kept(Some((b.to_string(), id.clone())), Some(id.clone())).await),
                    Ok(End::Exit { capped, .. }) => {
                        complete = !capped;
                        if capped { self.say("the command's log reached its cap; output past the cap was not kept"); }
                    },
                    Ok(End::Error { code, .. }) if code == "broker_stream_cap" => {
                        self.say(&format!("the log is no longer followed (the output cap); waiting for {label} to end"))
                    }
                    Ok(End::Error { code, message }) => self.say(&format!("the log is no longer followed ({code}: {message}); waiting for {label} to end")),
                    Ok(End::Broke(why)) => self.say(&format!("the log is no longer followed ({why}); waiting for {label} to end")),
                    // A run's stream has neither a console's last line nor a snapshot's.
                    Ok(End::Cut(_) | End::Running) => self.say(&format!("the log is no longer followed; waiting for {label} to end")),
                }
            }
        }
        let cut = complete.then(|| tail_of(&tail));
        match self.wait(b, &id, label, label, Step::Setup, cut, Some(id.clone())).await? {
            Some(f) => Ok(Some(f)),
            None => {
                self.say(&format!("{label} exited 0"));
                Ok(None)
            }
        }
    }

    /// 6. Success: the removal, the stop, the `PUT`.
    async fn save(&mut self, req: &Request<'_>, r: &Recipe, digest: &str, b: &str, existed: bool) -> Result<Done, Failed> {
        let c = self.c.clone();
        self.at(Step::Remove);
        if let Some(f) = self.command(b, "rm", &["-rf", "--", "/work/.recipe"], "removing /work/.recipe", "the removal of /work/.recipe", Step::Remove, None).await? {
            return Err(f);
        }
        self.at(Step::Stop);
        // A signal during the stop does not cancel it: the stop is let finish, and then the build
        // ends as step 7 does for a signal (the `PUT` is not sent).
        let (state, error, line) = {
            let stopcall = stop_call(self.c.clone(), b);
            tokio::pin!(stopcall);
            if self.stopped {
                stopcall.await
            } else {
                tokio::select! {
                    biased;
                    r = &mut stopcall => r,
                    _ = &mut self.stop => { self.stopped = true; stopcall.await }
                }
            }
        };
        match state {
            BoxState::Stopped(expires) => {
                // HS-221: a signal that came while the stop was in flight ends the build as an
                // interrupt; the status comes down before this, its first line.
                if self.signalled_now().await {
                    self.p.interrupted();
                }
                self.say(&format!("stopped {b}"));
                self.st.expires_at = expires.clone();
                self.after_stop = Some(BoxState::Stopped(expires));
                self.sync();
            }
            BoxState::Gone if !self.stopped => {
                // HS-221: the end is decided here; the status comes down, and the script's
                // tail is said, before this end's first line.
                self.p.failed();
                self.say(&format!("{b} is gone; nothing is kept"));
                self.st.kept = None;
                self.st.error = error;
                return Err(self.done(Outcome::Refused, Step::Stop));
            }
            BoxState::Gone => {
                self.after_stop = Some(BoxState::Gone);
            }
            BoxState::MayRun if !self.stopped => {
                self.after_stop = Some(BoxState::MayRun);
                let why = Why { outcome: Outcome::Refused, step: Step::Stop, say: vec![line], command: None, tail: None, error, log: None, header: Header::Failed };
                return Err(self.finish(why, false).await);
            }
            BoxState::MayRun => {
                self.after_stop = Some(BoxState::MayRun);
            }
        }
        if self.signalled_now().await {
            let say = if matches!(self.after_stop, Some(BoxState::MayRun)) { vec![line] } else { vec![] };
            let why = Why { outcome: Outcome::Interrupted, step: Step::Stop, say, command: None, tail: None, error: None, log: None, header: Header::Interrupted };
            return Err(self.finish(why, false).await);
        }
        // The save.
        self.at(Step::Put);
        let body = recipe::put_body(r, b, digest);
        let name = req.name;
        self.put_sent = true;
        let mut tries = Tries { first: true, any_sent: false };
        loop {
            let attempt = self.g(put(c.clone(), name, digest, &body)).await;
            let answer = match attempt {
                Err(Signalled) => return Err(self.signalled_early()),
                Ok(a) => a,
            };
            let bad = match answer {
                Ok((status, env, raw)) => {
                    self.put_sent = false;
                    let env = Env::of(env, raw).with_hosts(&recipe::hosts(r));
                    return Ok(if status == 201 { Done::Made(env) } else { Done::Replaced(env) });
                }
                Err(bad) => bad,
            };
            match tries.after(&bad) {
                Next::Again => continue,
                // The first may have landed, which deletes the sandbox: read the environment.
                Next::ReadMadeFrom => match self.g(c.json(Method::GET, &env_path(name), None)).await {
                    Err(Signalled) => return Err(self.signalled_early()),
                    Ok(Ok((e, raw))) if e.get("made_from").and_then(Value::as_str) == Some(b) => {
                        self.put_sent = false;
                        let e = Env::of(e, raw).with_hosts(&recipe::hosts(r));
                        return Ok(if existed { Done::Replaced(e) } else { Done::Made(e) });
                    }
                    Ok(Ok(_)) => {
                        // HS-221: the end is decided here; see the stop's `Gone` above.
                        self.p.failed();
                        self.say(&format!("the save may have landed, and the environment changed since: hostside environment show {name}"));
                        self.st.kept = None;
                        self.st.error = bad.inner();
                        return Err(self.done(Outcome::Unknown, Step::Put));
                    }
                    Ok(Err(e)) if e.code() == Some("broker_not_found") => {
                        // HS-221: the end is decided here; see the stop's `Gone` above.
                        self.p.failed();
                        self.say(&format!("the save may have landed, and the environment changed since: hostside environment show {name}"));
                        self.st.kept = None;
                        self.st.error = bad.inner();
                        return Err(self.done(Outcome::Unknown, Step::Put));
                    }
                    Ok(Err(_)) => {
                        // HS-221: the end is decided here; see the stop's `Gone` above.
                        self.p.failed();
                        self.say(&format!("the save may have landed (could not confirm it: hostside environment show {name})"));
                        self.st.kept = None;
                        self.st.error = bad.inner();
                        return Err(self.done(Outcome::Unknown, Step::Put));
                    }
                },
                Next::NotYours => {
                    // HS-221: the end is decided here; see the stop's `Gone` above.
                    self.p.failed();
                    self.say(&format!("the environment was not saved, and {b} is no longer yours to keep (hostside ls)"));
                    self.st.kept = None;
                    self.st.error = bad.inner();
                    return Err(self.done(Outcome::Refused, Step::Put));
                }
                Next::MaySeal => {
                    let why = Why { outcome: Outcome::Unknown, step: Step::Put, say: vec![bad.line("")], command: None, tail: None, error: bad.inner(), log: None, header: Header::MaySeal };
                    return Err(self.finish(why, false).await);
                }
                Next::Refused => {
                    let why = Why { outcome: Outcome::Refused, step: Step::Put, say: vec![bad.line("")], command: None, tail: None, error: bad.inner(), log: None, header: Header::NotSaved };
                    return Err(self.finish(why, false).await);
                }
                // Neither try was sent: nothing was saved.
                Next::NeverSent => {
                    let why = Why { outcome: Outcome::Refused, step: Step::Put, say: vec![bad.line("")], command: None, tail: None, error: None, log: None, header: Header::NotSaved };
                    return Err(self.finish(why, false).await);
                }
                Next::GaveUp => {
                    // HS-221: the end is decided here; see the stop's `Gone` above.
                    self.p.failed();
                    self.say(&format!(
                        "the broker did not answer the save twice; it may have landed: hostside environment show {name} names {b} on its made from line if it did"
                    ));
                    let save = recipe::save_line(name, b, &r.sandbox);
                    self.say(&format!("if it did not, finish it: {save}"));
                    if let Some(note) = recipe::save_note(r) {
                        self.say(note);
                    }
                    self.st.kept = None;
                    self.st.error = None;
                    return Err(self.done(Outcome::Unknown, Step::Put));
                }
            }
        }
    }

    /// Step 7: what is said and kept after a failure. The sandbox is stopped first, unless step
    /// 6's stop (or the `PUT`'s own refusal) already left it so.
    async fn finish(&mut self, why: Why, stop: bool) -> Failed {
        let b = self.boxn.clone().unwrap_or_default();
        let r = self.recipe.clone().expect("a recipe before a sandbox");
        if why.header == Header::Interrupted {
            // HS-221: an end by a signal brings a front's status down before the end's first
            // line, and says no tail of the script (on a pipe it went through as it came).
            self.p.interrupted();
        } else {
            // HS-221: any other end that is not a success is a failure — the script's verdict,
            // a refusal of the upload, a save that did not land: a front's status comes down,
            // and what the script printed is said, before the failure's own lines.
            self.p.failed();
        }
        for l in &why.say {
            self.say(l);
        }
        // What a second signal prints from here on: the failure's own keys.
        self.st.command = why.command.clone();
        self.st.output_tail = why.tail.clone();
        self.st.error = why.error.clone();
        self.sync();
        let state = if stop {
            // A signal once the stop of a failure is under way ends the build at once.
            let raced = if self.stopped {
                Some(stop_call(self.c.clone(), &b).await)
            } else {
                tokio::select! {
                    biased;
                    r = stop_call(self.c.clone(), &b) => Some(r),
                    _ = &mut self.stop => { self.stopped = true; None }
                }
            };
            let Some((s, _, line)) = raced else {
                self.p.line("interrupted; left as it is");
                self.st.kept = Some(b.clone());
                self.st.expires_at = None;
                self.st.command = why.command;
                self.st.output_tail = why.tail;
                self.st.error = why.error;
                let step = self.st.step;
                return self.done(Outcome::Interrupted, step);
            };
            if let BoxState::MayRun = s {
                if !line.is_empty() {
                    self.say(&line);
                }
            }
            s
        } else {
            match &self.after_stop {
                Some(BoxState::Stopped(e)) => BoxState::Stopped(e.clone()),
                Some(BoxState::Gone) => BoxState::Gone,
                _ => BoxState::MayRun,
            }
        };
        let who = match why.header {
            Header::Interrupted => "interrupted",
            _ => "the build failed",
        };
        let mut out: Vec<String> = Vec::new();
        let (kept, expires) = match &state {
            BoxState::Stopped(e) => (true, e.clone()),
            BoxState::MayRun => (true, None),
            BoxState::Gone => (false, None),
        };
        match (&state, why.header) {
            (BoxState::Gone, Header::Interrupted) => out.push(format!("interrupted, and {b} is gone; nothing is kept")),
            (BoxState::Gone, _) => out.push(format!("the build failed, and {b} is gone; nothing is kept")),
            (BoxState::MayRun, Header::MaySeal) => out.push(format!("the environment may not be saved; {b} is kept, and its disk may be sealed")),
            (BoxState::Stopped(_), Header::MaySeal) => out.push(format!("the environment may not be saved; {b} is kept, and its disk may be sealed")),
            (BoxState::MayRun, h) => {
                let first = if h == Header::NotSaved { "the environment was not saved".to_string() } else { who.to_string() };
                out.push(format!("{first}; {b} is kept, and may still run: hostside stop {b}"));
            }
            (BoxState::Stopped(e), h) => {
                let first = if h == Header::NotSaved { "the environment was not saved".to_string() } else { who.to_string() };
                let exp = match e {
                    Some(t) => format!("expires {}", when(t)),
                    None => "no expiry".to_string(),
                };
                out.push(format!("{first}; {b} is kept, stopped ({exp})"));
            }
        }
        if kept {
            if why.header != Header::MaySeal {
                out.push(format!("look at it:     hostside resume {b}"));
                if let Some(id) = &why.log {
                    out.push(format!("its log:        hostside resume {b} && hostside logs {b} {id}"));
                }
            }
            out.push(format!("finish it:      {}", recipe::save_line(self.name, &b, &r.sandbox)));
            if let Some(note) = recipe::save_note(&r) {
                out.push(format!("                ({note})"));
            }
            out.push(format!("or delete it:   hostside rm {b}"));
        }
        self.st.kept = kept.then(|| b.clone());
        self.st.expires_at = expires;
        self.st.command = why.command;
        self.st.output_tail = why.tail;
        self.st.error = why.error;
        self.st.stderr = out.iter().map(|l| crate::display::escape_display(l)).collect();
        self.done(why.outcome, why.step)
    }
}

/// What the save's tries have seen: the environment `PUT` is sent at most twice, the second
/// only when the first got no answer, and what a refusal means depends on whether the first
/// reached the broker.
struct Tries {
    first: bool,
    any_sent: bool,
}

/// What to do after a try that failed.
#[derive(Debug, PartialEq)]
enum Next {
    /// Send the same `PUT` once more.
    Again,
    /// A `broker_not_owner` after a first try that was sent: the first may have landed.
    ReadMadeFrom,
    /// A `broker_not_owner` otherwise: an ordinary refusal.
    NotYours,
    /// `broker_upstream` or `broker_internal`: the disk may be sealed.
    MaySeal,
    Refused,
    /// Two tries, neither connected: nothing was sent.
    NeverSent,
    /// Two tries, one of them sent and not answered.
    GaveUp,
}

impl Tries {
    fn after(&mut self, bad: &Bad) -> Next {
        match bad.code() {
            Some("broker_not_owner") if recovers_by_read(self.first, self.any_sent) => Next::ReadMadeFrom,
            Some("broker_not_owner") => Next::NotYours,
            Some("broker_upstream") | Some("broker_internal") => Next::MaySeal,
            Some(_) => Next::Refused,
            None => {
                // No answer, or no connection: sent once more with the same body.
                self.any_sent |= matches!(bad, Bad::NoAnswer(_));
                if self.first {
                    self.first = false;
                    Next::Again
                } else if !self.any_sent {
                    Next::NeverSent
                } else {
                    Next::GaveUp
                }
            }
        }
    }
}

/// The read of `made_from` after a `broker_not_owner` is for a second try whose first was sent:
/// the first may have landed. If the first never connected, it is an ordinary refusal.
pub fn recovers_by_read(first_try: bool, first_was_sent: bool) -> bool {
    !first_try && first_was_sent
}

/// `rust-web`'s path.
fn env_path(name: &str) -> String {
    format!("/v1/environments/{}", pct(name, false))
}

/// A refusal or a break, short, for a line that says the log is not followed.
fn short(e: &Error) -> String {
    match e {
        Error::Broker { code, message, .. } => format!("{code}: {message}"),
        other => other.one_line(),
    }
}

/// The upload: `PUT …/files?cwd=/work`, one tar.gz.
async fn upload(c: &Client, b: &str, tgz: Vec<u8>) -> Result<(), Error> {
    let resp = c.send(Method::PUT, &format!("{}?cwd=/work", sb(b, "/files")), Some((Bytes::from(tgz), "application/gzip"))).await?;
    let status = resp.status();
    let bytes = api::read_all(resp.into_body()).await?;
    if status.is_success() {
        Ok(())
    } else {
        Err(api::refusal(status.as_u16(), bytes))
    }
}

/// The environment `PUT`: its status (201 made, 200 replaced) and the environment, or why not.
async fn put(c: Client, name: &str, digest: &str, body: &Value) -> Result<(u16, Value, Bytes), Bad> {
    let resp = c.send(Method::PUT, &env_path(name), Some((Bytes::from(body.to_string()), "application/json"))).await.map_err(Bad::of)?;
    let status = resp.status();
    let bytes = api::read_all(resp.into_body()).await.map_err(Bad::of)?;
    if !status.is_success() {
        return Err(Bad::of(api::refusal(status.as_u16(), bytes)));
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| Bad::NoAnswer(Error::other(format!("the broker's answer is not JSON: {e}"))))?;
    // Only a 200 or 201 that is this environment is an answer; anything else is none.
    let is_it = matches!(status.as_u16(), 200 | 201) && v.get("name").and_then(Value::as_str) == Some(name) && v.get("recipe").and_then(Value::as_str) == Some(digest);
    if !is_it {
        return Err(Bad::NoAnswer(Error::other("the broker's answer is not the environment")));
    }
    Ok((status.as_u16(), v, bytes))
}

/// Drops the front of `s` once it is well past what `tail_of` keeps.
fn keep_tail(s: &mut String) {
    const MAX: usize = 2048;
    if s.len() > 4 * MAX {
        let mut at = s.len() - 2 * MAX;
        while !s.is_char_boundary(at) {
            at += 1;
        }
        s.drain(..at);
    }
}

/// The last 2 KiB of what the script printed, from a character's start.
pub fn tail_of(s: &str) -> String {
    const MAX: usize = 2048;
    if s.len() <= MAX {
        return s.to_string();
    }
    let mut at = s.len() - MAX;
    while !s.is_char_boundary(at) {
        at += 1;
    }
    s[at..].to_string()
}

/// A command object's verdict: `None` for a success (`finished`, exit 0, not
/// timed out); else the line for the first of these that holds.
pub fn verdict(o: &Value, label: &str, sandbox: &str, is_setup: bool) -> Option<String> {
    let flag = |k: &str| o.get(k).and_then(Value::as_bool).unwrap_or(false);
    let status = o.get("status").and_then(Value::as_str).unwrap_or("");
    let code = o.get("exit_code").and_then(Value::as_i64);
    if status == "finished" && code == Some(0) && !flag("timed_out") {
        return None;
    }
    let mut line = if status == "lost" {
        format!("{label} was lost: the session ended under it (its timeout, a stop, a crash, or the host out of memory: hostside console {sandbox})")
    } else if flag("timed_out") {
        format!("{label} reached its timeout")
    } else if let Some(sig) = o.get("signal").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        format!("{label} was ended by {sig}")
    } else {
        match code {
            None => format!("{label} could not be started (the agent could not fork it or open its pipes)"),
            Some(127) if is_setup => format!("{label} exited 127 (it, or a program it ran, could not be run: is its #! line one the image can run?)"),
            Some(n) => format!("{label} exited {n}"),
        }
    };
    if flag("oom") {
        line.push_str(" (the guest ran out of memory)");
    }
    if flag("log_full") {
        line.push_str(" (the workspace had no room for its log)");
    }
    Some(line)
}

/// `POST …/stop`, read as the build reads it: stopped (with its expiry), gone, or may still run.
async fn stop_call(c: Client, b: &str) -> (BoxState, Option<Value>, String) {
    match c.json(Method::POST, &sb(b, "/stop"), None).await {
        Ok((v, _)) => match v.get("status").and_then(Value::as_str) {
            Some("stopped") => (BoxState::Stopped(v.pointer("/snapshot/expires_at").and_then(Value::as_str).map(String::from)), None, String::new()),
            Some("gone") => (BoxState::Gone, None, String::new()),
            other => (BoxState::MayRun, None, format!("{b} did not stop (its status is {})", other.unwrap_or("not given"))),
        },
        // No such sandbox of yours any more: as `gone`, nothing is kept.
        Err(e @ Error::Broker { .. }) if e.code() == Some("broker_not_found") => {
            let inner = Bad::of(e).inner();
            (BoxState::Gone, inner, String::new())
        }
        Err(e) => {
            let bad = Bad::of(e);
            let line = bad.line("the stop");
            (BoxState::MayRun, bad.inner(), line)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The build says each thing on one line: a dead forward's error, which has two, is joined.
    #[test]
    fn a_dead_forward_is_said_on_one_line() {
        let e = || Error::Connect { sock: "/s".into(), err: std::io::ErrorKind::ConnectionRefused.into(), stale: true };
        for l in [Bad::of(e()).line("x"), short(&e())] {
            assert!(!l.contains('\n') && l.contains("HOSTSIDE_SOCK); nothing is listening on this socket"), "{l}");
        }
    }

    #[test]
    fn done_line_escapes_the_brokers_name() {
        let done = Done::Made(Env::of(json!({"name":"x\u{1b}\u{9b}\u{202e}\ny","build":7}), Bytes::new()));
        assert_eq!(done.line(), "x\\x1B\\x9B\\u{202e}\\x0Ay  build 7  made");
    }

    #[test]
    fn a_command_object_decides() {
        let v = |o: Value| verdict(&o, "setup.sh", "sw-dev-14", true);
        assert_eq!(v(json!({"status": "finished", "exit_code": 0})), None);
        assert_eq!(v(json!({"status": "finished", "exit_code": 0, "timed_out": false, "capped": false})), None);
        assert_eq!(v(json!({"status": "finished", "exit_code": 3})).unwrap(), "setup.sh exited 3");
        assert!(v(json!({"status": "finished", "exit_code": 127})).unwrap().starts_with("setup.sh exited 127 ("));
        assert_eq!(verdict(&json!({"status": "finished", "exit_code": 127}), "removing /work/.recipe", "b", false).unwrap(), "removing /work/.recipe exited 127");
        assert_eq!(v(json!({"status": "finished", "exit_code": 0, "timed_out": true})).unwrap(), "setup.sh reached its timeout");
        assert_eq!(v(json!({"status": "finished", "exit_code": 0, "capped": true})), None);
        assert_eq!(v(json!({"status": "finished", "exit_code": 137, "signal": "SIGKILL"})).unwrap(), "setup.sh was ended by SIGKILL");
        assert!(v(json!({"status": "lost"})).unwrap().starts_with("setup.sh was lost: the session ended under it"));
        assert_eq!(v(json!({"status": "finished", "exit_code": null})).unwrap(), "setup.sh could not be started (the agent could not fork it or open its pipes)");
        assert!(v(json!({"status": "finished", "exit_code": 137, "oom": true})).unwrap().ends_with("(the guest ran out of memory)"));
        assert!(v(json!({"status": "finished", "exit_code": 1, "log_full": true})).unwrap().ends_with("(the workspace had no room for its log)"));
        // A timeout outranks the exit code it carries, and a lost session outranks both.
        assert_eq!(v(json!({"status": "lost", "timed_out": true})).unwrap().split(':').next().unwrap(), "setup.sh was lost");
    }

    #[test]
    fn failure_exits_and_objects() {
        for (o, word, code) in [
            (Outcome::Refused, "refused", 1),
            (Outcome::Recipe, "recipe", 2),
            (Outcome::Failed, "failed", 3),
            (Outcome::Unknown, "unknown", 4),
            (Outcome::Interrupted, "interrupted", 130),
        ] {
            assert_eq!((o.word(), o.exit()), (word, code));
        }
        let mut f = Failed::start();
        assert_eq!(
            f.to_json(),
            json!({"outcome": "refused", "kept": null, "step": "recipe", "recipe": null, "expires_at": null,
                   "command": null, "output_tail": null, "error": null, "lines": [], "recipe_hosts": null})
        );
        f.outcome = Outcome::Failed;
        f.step = Step::Setup;
        f.kept = Some("sw-dev-14".into());
        f.recipe = Some("ab".repeat(32));
        f.output_tail = Some("boom\n".into());
        f.lines = vec!["x".into()];
        let j = f.to_json();
        assert_eq!((j["outcome"].as_str(), j["step"].as_str(), j["kept"].as_str()), (Some("failed"), Some("setup"), Some("sw-dev-14")));
        assert_eq!(f.exit(), 3);
        assert_eq!(j.as_object().unwrap().len(), 10);
        f.recipe_hosts = Some(json!({"build": ["a.example.com"], "sandbox": []}));
        assert_eq!(f.to_json()["recipe_hosts"], json!({"build": ["a.example.com"], "sandbox": []}));
        assert_eq!(Step::Put.word(), "put");
    }

    #[test]
    fn output_tail_cut() {
        assert_eq!(tail_of("short"), "short");
        let long = format!("{}end", "a".repeat(5000));
        let t = tail_of(&long);
        assert_eq!(t.len(), 2048);
        assert!(t.ends_with("aend"));
        // The cut falls inside a multi-byte character: it starts at the next one.
        let s = format!("{}{}", "\u{e9}".repeat(1500), "z");
        let t = tail_of(&s);
        assert!(t.len() <= 2048 && t.len() >= 2046, "{}", t.len());
        assert!(t.starts_with('\u{e9}') && t.ends_with('z'));
        assert_eq!(tail_of(&"b".repeat(2048)).len(), 2048);
    }

    #[test]
    fn the_read_of_made_from_is_for_a_first_try_that_was_sent() {
        assert!(!recovers_by_read(true, false), "the first try is just a refusal");
        assert!(!recovers_by_read(true, true));
        assert!(recovers_by_read(false, true), "second try, first sent");
        assert!(!recovers_by_read(false, false), "second try, first never connected: an ordinary refusal");
    }

    fn refused(code: &str) -> Bad {
        Bad::of(api::refusal(403, Bytes::from(format!(r#"{{"error":{{"code":"{code}","message":"m"}}}}"#))))
    }
    fn no_connection() -> Bad {
        Bad::of(Error::Connect { sock: "/x".into(), err: std::io::Error::other("no"), stale: false })
    }
    fn no_answer() -> Bad {
        Bad::of(Error::other("closed"))
    }

    /// N9: the two tries as the save makes them, with each kind of failure in turn.
    #[test]
    fn the_saves_tries_decide_from_what_was_sent() {
        let run = |a: Bad, b: Bad| {
            let mut t = Tries { first: true, any_sent: false };
            let first = t.after(&a);
            (first, t.after(&b))
        };
        // The first never connected, the second is refused as not the client's: an ordinary
        // refusal, and no read to confirm anything.
        assert_eq!(run(no_connection(), refused("broker_not_owner")), (Next::Again, Next::NotYours));
        // The first was sent and lost: the second's `broker_not_owner` is read.
        assert_eq!(run(no_answer(), refused("broker_not_owner")), (Next::Again, Next::ReadMadeFrom));
        // On the first try it is a refusal.
        assert_eq!(Tries { first: true, any_sent: false }.after(&refused("broker_not_owner")), Next::NotYours);
        assert_eq!(run(no_connection(), no_connection()), (Next::Again, Next::NeverSent));
        assert_eq!(run(no_answer(), no_connection()), (Next::Again, Next::GaveUp));
        assert_eq!(run(no_connection(), no_answer()), (Next::Again, Next::GaveUp));
        assert_eq!(run(no_answer(), no_answer()), (Next::Again, Next::GaveUp));
        // Other refusals end it at once, whenever they come.
        assert_eq!(run(refused("broker_quota"), refused("broker_quota")), (Next::Refused, Next::Refused));
        assert_eq!(run(refused("broker_upstream"), no_answer()).0, Next::MaySeal);
        assert_eq!(run(refused("broker_internal"), no_answer()).0, Next::MaySeal);
    }

    #[test]
    fn done_lines() {
        let e = Env::of(json!({"name": "rust-web", "build": 7}), Bytes::from_static(b"{}"));
        assert_eq!(Done::Made(e.clone()).line(), "rust-web  build 7  made");
        assert_eq!(Done::Replaced(e.clone()).line(), "rust-web  build 7  replaced");
        assert_eq!(Done::Unchanged(e).line(), "rust-web  build 7  unchanged");
        // HS-158: the success object carries `recipe_hosts`, in the value and in the bytes.
        let hosts = json!({"build": ["a.example.com"], "sandbox": []});
        let d = Done::Made(Env::of(json!({"name": "rust-web", "build": 7}), Bytes::from_static(b"{}")).with_hosts(&hosts));
        assert_eq!(d.environment()["recipe_hosts"], hosts);
        assert_eq!(serde_json::from_slice::<Value>(d.raw()).unwrap()["recipe_hosts"], hosts);
        assert_eq!(d.line(), "rust-web  build 7  made");
    }
}
