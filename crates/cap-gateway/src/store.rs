//! The gateway's own database: the day's counts and the private audit
//! (proposal 0005, `R-20`; ADR-0009's shape, in a store of the gateway's own).
//!
//! One thread owns the connection, so a day's count is read and raised in
//! one step with no other writer between: thirty-two calls racing for the
//! last unit of a quota get it once.
//!
//! The file is `0600` and this user's alone. What it keeps of a call: who,
//! which capability, the method, the path (never a query, never a byte of a
//! body), the outcome in closed words, the sizes and the time. Rows go after
//! `retention_days`. Nothing of it is logged (`G-9`).

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use tokio::sync::{mpsc, oneshot};

/// The most refusal rows one caller may add in a minute, of refusals made
/// before a unit of the day was taken. Calls that took one are bounded by
/// their quotas; those refusals are not, and a caller that hammers at a
/// limit would otherwise write a row a time. The counters still count
/// every one.
pub const REFUSAL_ROWS_PER_MINUTE: u32 = 120;
/// The shortest time between two lines in the log that say rows (or a
/// day's unit) were lost: a store that fails for an hour is a line every
/// ten seconds, not a line a row.
const LOST_LINE_EVERY: Duration = Duration::from_secs(10);
/// The longest `target` kept.
pub const TARGET_MAX: usize = 256;
/// Every other text column: a name, a word, a method (each already bounded
/// where it is made; this is the store's own bound).
pub const SHORT_MAX: usize = 160;

// HS-86: the Rust side says `client`, but every `agent` column below keeps its name, with no
// migration: a renamed column would make a rollback to the previous release fail on this database.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS daily_usage(
  day INTEGER NOT NULL, agent TEXT NOT NULL, capability TEXT NOT NULL, count INTEGER NOT NULL,
  PRIMARY KEY(day, agent, capability)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS cap_audit(
  id INTEGER PRIMARY KEY, ts_ms INTEGER NOT NULL, caller TEXT NOT NULL, agent TEXT NOT NULL,
  sandbox TEXT NOT NULL, session TEXT NOT NULL, capability TEXT NOT NULL, method TEXT NOT NULL,
  target TEXT NOT NULL, outcome TEXT NOT NULL, end TEXT NOT NULL, status INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
  req_bytes INTEGER NOT NULL, resp_bytes INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS cap_audit_ts ON cap_audit(ts_ms);
";

/// One call, as the audit keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub ts_ms: i64,
    /// `vm` or `host`.
    pub caller: &'static str,
    pub client: String,
    pub sandbox: String,
    pub session: String,
    /// A capability's name, or `(others)`.
    pub capability: String,
    /// Who supplied the capability (proposal 0016, `R-104`): none for `(others)`, and for a
    /// row kept before the column was.
    pub supplier: Option<crate::own::Supplier>,
    pub method: String,
    /// The path asked for under the capability, for a call that got as far
    /// as its grant; empty for one that did not.
    pub target: String,
    /// `granted`, or `refused:<word>`: what the gateway decided.
    pub outcome: String,
    /// How a granted call's answer ended: `ok`; cut as `revoked`, `timeout`
    /// or `too_large`; or `error` (the tool or the caller went away). A
    /// refusal's is `refused`.
    pub end: &'static str,
    /// The status the caller was sent.
    pub status: u16,
    pub duration_ms: u64,
    pub req_bytes: u64,
    pub resp_bytes: u64,
}

enum Cmd {
    Take { day: i64, client: String, cap: String, limit: u64, reply: oneshot::Sender<bool> },
    /// A unit taken for a caller that left before it heard so.
    GiveBack { day: i64, client: String, cap: String },
    Used { day: i64, client: String, reply: oneshot::Sender<BTreeMap<String, u64>> },
    Audit(Box<AuditRow>),
    Prune { before_ms: i64, before_day: i64 },
    Flush(oneshot::Sender<()>),
}

/// The minute being counted, and the refusal rows each caller (client,
/// sandbox) has sent in it.
type RefusalRows = (i64, HashMap<(String, String), u32>);

/// The most commands waiting for the store's thread. Past it, a row is
/// dropped and a quota is refused: nothing queues without bound.
const QUEUE: usize = 8192;

/// Something the store was to keep and did not: counted, and said in the
/// log as an error, by a closed word and counts alone (`G-9`), at most once
/// every [`LOST_LINE_EVERY`].
struct Lost {
    what: &'static str,
    reason: &'static str,
    total: AtomicU64,
    /// How many since the last line, and when that line was written.
    unsaid: Mutex<(u64, Option<Instant>)>,
}

impl Lost {
    fn new(what: &'static str, reason: &'static str) -> Arc<Lost> {
        Arc::new(Lost { what, reason, total: AtomicU64::new(0), unsaid: Mutex::new((0, None)) })
    }

    /// Whether a line is due is decided under the lock; the line is written
    /// once the lock is let go. Every row and every unit given back may come
    /// through here, and a log that is slow to take a line must hold up the
    /// one call that writes it and no other.
    fn one(&self) {
        if let Some((lost, total)) = self.count() {
            tracing::error!(reason = self.reason, lost, total, "{}", self.what);
        }
    }

    /// [`Lost::one`], with whose call it was on the line. Both are names
    /// from the operator's own config, never a guest's words. A line is due
    /// at most once every [`LOST_LINE_EVERY`], so it names the call that
    /// made it due; the others since the last line are in `lost` alone.
    fn one_for(&self, client: &str, capability: &str) {
        if let Some((lost, total)) = self.count() {
            tracing::error!(reason = self.reason, client, capability, lost, total, "{}", self.what);
        }
    }

    /// Counts one, and says whether a line is due: how many since the last
    /// line, and how many since the start.
    fn count(&self) -> Option<(u64, u64)> {
        let total = self.total.fetch_add(1, Ordering::Relaxed) + 1;
        let mut unsaid = self.unsaid.lock().unwrap_or_else(|e| e.into_inner());
        unsaid.0 += 1;
        if unsaid.1.is_none_or(|at| at.elapsed() >= LOST_LINE_EVERY) {
            let lost = unsaid.0;
            *unsaid = (0, Some(Instant::now()));
            Some((lost, total))
        } else {
            None
        }
    }

    /// Says what the last line left out, if anything: at the store's end.
    fn say_the_rest(&self) {
        let lost = std::mem::take(&mut self.unsaid.lock().unwrap_or_else(|e| e.into_inner()).0);
        if lost > 0 {
            tracing::error!(reason = self.reason, lost, total = self.total.load(Ordering::Relaxed), "{}", self.what);
        }
    }
}

/// Which of [`Store::lost_takes`] a failed take is counted in.
const TAKE_QUEUE: usize = 0;
const TAKE_WRITE: usize = 1;
const TAKE_GONE: usize = 2;

const ROWS_LOST: &str = "audit rows were not kept";
const UNIT_LOST: &str = "a unit of a day's count, taken for a caller that left before the call was sent, was not given back";
/// The caller is told `quota`, the word it is told when its day is used up:
/// the count fails closed. This line is how an operator tells the two apart.
const TAKE_LOST: &str = "a day's count could not be taken, and the call was refused as if its day were used up";

#[derive(Clone)]
pub struct Store {
    /// Tokio's and not std's, whose receiver parks its thread: on a Mac that ends the process (`walls`).
    tx: mpsc::Sender<Cmd>,
    retention_days: u32,
    refusals: Arc<Mutex<RefusalRows>>,
    /// Rows the queue had no room for.
    lost_queue: Arc<Lost>,
    /// Rows the database did not take.
    lost_write: Arc<Lost>,
    /// Units that could not be given back.
    lost_units: Arc<Lost>,
    /// Calls refused because their day's unit could not be taken, though the
    /// day was not known to be used up: the queue was full, the database did
    /// not take the write, or the store's thread was gone.
    lost_takes: [Arc<Lost>; 3],
}

/// A day's unit asked for and not yet heard of. Dropped unheard (its caller
/// hung up while the store was asked), it makes sure the unit is not kept:
/// nothing was sent on it and no row will say it was taken.
struct Taking<'a> {
    store: &'a Store,
    rx: oneshot::Receiver<bool>,
    day: i64,
    client: &'a str,
    cap: &'a str,
    heard: bool,
}

impl Drop for Taking<'_> {
    fn drop(&mut self) {
        if self.heard {
            return;
        }
        // After this the store's thread cannot answer: if it has not yet, it
        // finds nobody to tell and gives the unit back itself. If it already
        // has, the answer is here, and giving the unit back is this side's.
        self.rx.close();
        if let Ok(true) = self.rx.try_recv() {
            let back = Cmd::GiveBack { day: self.day, client: self.client.into(), cap: self.cap.into() };
            if self.store.tx.try_send(back).is_err() {
                self.store.lost_units.one();
            }
        }
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// The UTC day, as days since 1970-01-01.
pub fn today() -> i64 {
    now_ms().div_euclid(86_400_000)
}

/// Opens (or makes) the database file as this user's alone, and refuses one
/// that anyone else could read.
fn open_private(path: &Path) -> io::Result<Connection> {
    std::fs::OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    let md = std::fs::metadata(path)?;
    if md.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{}: readable or writable by others (mode {:o}); it must be 0600", path.display(), md.mode() & 0o7777),
        ));
    }
    let conn = Connection::open(path).map_err(io::Error::other)?;
    conn.pragma_update(None, "journal_mode", "WAL").map_err(io::Error::other)?;
    conn.pragma_update(None, "synchronous", "NORMAL").map_err(io::Error::other)?;
    conn.execute_batch(SCHEMA).map_err(io::Error::other)?;
    add_supplier_column(&conn).map_err(io::Error::other)?;
    Ok(conn)
}

/// The audit's `supplier` column (proposal 0016, `R-104`), added to a database made before it:
/// `host`, `client`, or NULL. A release from before it names its columns when it writes, so a
/// rollback still writes rows here (with NULL in it).
fn add_supplier_column(conn: &Connection) -> rusqlite::Result<()> {
    let has = conn.prepare("SELECT 1 FROM pragma_table_info('cap_audit') WHERE name = 'supplier'")?.exists([])?;
    if !has {
        conn.execute_batch("ALTER TABLE cap_audit ADD COLUMN supplier TEXT")?;
    }
    Ok(())
}

impl Store {
    pub fn open(path: &Path, retention_days: u32) -> io::Result<Store> {
        let conn = open_private(path)?;
        let (tx, rx) = mpsc::channel::<Cmd>(QUEUE);
        let (lost_queue, lost_write, lost_units) = (Lost::new(ROWS_LOST, "queue_full"), Lost::new(ROWS_LOST, "write_failed"), Lost::new(UNIT_LOST, "store_failed"));
        let lost_takes = [Lost::new(TAKE_LOST, "queue_full"), Lost::new(TAKE_LOST, "write_failed"), Lost::new(TAKE_LOST, "store_gone")];
        let (write, units, take_write) = (Arc::clone(&lost_write), Arc::clone(&lost_units), Arc::clone(&lost_takes[TAKE_WRITE]));
        std::thread::Builder::new().name("hostside-gateway-store".into()).spawn(move || run(conn, rx, &write, &units, &take_write))?;
        let store = Store { tx, retention_days, refusals: Default::default(), lost_queue, lost_write, lost_units, lost_takes };
        store.prune();
        Ok(store)
    }

    /// Takes one unit of `client`'s day for `cap` if fewer than `limit` are
    /// taken. A store that cannot answer refuses: the quota fails closed, and
    /// an error line says the refusal was the store's fault and not the
    /// day's limit ([`TAKE_LOST`]).
    ///
    /// `true` is a unit taken and heard of. A caller that drops this future
    /// before it answers has taken nothing: a unit the store had already
    /// counted for it is given back (`Taking`), so no unit is spent that no
    /// call and no row accounts for.
    pub async fn take(&self, client: &str, cap: &str, limit: u64) -> bool {
        if limit == 0 {
            return false;
        }
        let day = today();
        let (reply, rx) = oneshot::channel();
        if let Err(e) = self.tx.try_send(Cmd::Take { day, client: client.into(), cap: cap.into(), limit, reply }) {
            let why = if matches!(e, mpsc::error::TrySendError::Full(_)) { TAKE_QUEUE } else { TAKE_GONE };
            self.lost_takes[why].one_for(client, cap);
            return false;
        }
        let mut asked = Taking { store: self, rx, day, client, cap, heard: false };
        // No answer at all is the store's thread gone with the question in
        // its queue. An answer of `false` is the limit, or a write the
        // thread has already said failed.
        let took = match (&mut asked.rx).await {
            Ok(took) => took,
            Err(_) => {
                self.lost_takes[TAKE_GONE].one_for(client, cap);
                false
            }
        };
        asked.heard = true;
        took
    }

    /// What `client` has taken today, by capability.
    pub async fn used_today(&self, client: &str) -> BTreeMap<String, u64> {
        let (reply, rx) = oneshot::channel();
        if self.tx.try_send(Cmd::Used { day: today(), client: client.into(), reply }).is_err() {
            return BTreeMap::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Keeps one call's row. A refusal's is kept only while its caller is
    /// under [`REFUSAL_ROWS_PER_MINUTE`], judged here, before anything is
    /// queued: a caller hammering at a limit costs a counter, not memory.
    /// For a call that took no unit of its day; one that did is
    /// [`Store::audit_counted`]'s.
    pub fn audit(&self, row: AuditRow) {
        if row.outcome != "granted" {
            let mut seen = self.refusals.lock().unwrap();
            let minute = row.ts_ms.div_euclid(60_000);
            if seen.0 != minute {
                *seen = (minute, HashMap::new());
            }
            let n = seen.1.entry((row.client.clone(), row.sandbox.clone())).or_default();
            *n += 1;
            if *n > REFUSAL_ROWS_PER_MINUTE {
                return;
            }
        }
        self.keep(row);
    }

    /// Keeps the row of a call that took a unit of its day, whatever its
    /// outcome. The minute's limit on refusal rows is not asked: such a call
    /// may have been carried out by its upstream though the caller was
    /// refused an answer (a timeout, a revoke, an answer too large), and
    /// there are no more of them in a day than `per_day`.
    pub fn audit_counted(&self, row: AuditRow) {
        self.keep(row);
    }

    fn keep(&self, row: AuditRow) {
        if self.tx.try_send(Cmd::Audit(Box::new(row))).is_err() {
            self.lost_queue.one();
        }
    }

    /// How many rows were to be kept and were not, since the start: the
    /// queue was full, or the database did not take them. Each is in the
    /// log as an error. (Not the refusal rows past the minute's limit:
    /// those are dropped by design, and the counters have them.)
    pub fn rows_lost(&self) -> u64 {
        self.lost_queue.total.load(Ordering::Relaxed) + self.lost_write.total.load(Ordering::Relaxed)
    }

    pub fn prune(&self) {
        let days = self.retention_days as i64;
        let _ = self.tx.try_send(Cmd::Prune { before_ms: now_ms() - days * 86_400_000, before_day: today() - days });
    }

    /// Waits until everything sent so far is written.
    pub async fn flush(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Cmd::Flush(reply)).await.is_ok() {
            let _ = rx.await;
        }
    }

    /// The process's last step (`main`): the runtime is ended, and every
    /// call in flight with it, each leaving its row in the queue as it is
    /// dropped; then the queue is waited for, by the calling thread, which
    /// is no runtime's.
    ///
    /// The runtime's end is waited for no longer than `wait`. Dropping a
    /// runtime waits for its blocking threads without bound, and one of
    /// those can be a lookup the system's resolver never answers
    /// (`outbound::lookup`: such a call cannot be interrupted). The calls
    /// themselves are dropped at once either way, so a resolver that hangs
    /// costs the end `wait` and no row.
    pub fn flush_after(&self, rt: tokio::runtime::Runtime, wait: Duration) {
        rt.shutdown_timeout(wait);
        self.flush_blocking();
    }

    /// [`Store::flush`], from a thread that is no runtime's.
    pub fn flush_blocking(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.blocking_send(Cmd::Flush(reply)).is_ok() {
            let _ = rx.blocking_recv();
        }
        for lost in [&self.lost_queue, &self.lost_write, &self.lost_units].into_iter().chain(&self.lost_takes) {
            lost.say_the_rest();
        }
    }
}

fn give_back(conn: &Connection, day: i64, client: &str, cap: &str, lost: &Lost) {
    let back = conn.execute("UPDATE daily_usage SET count = count - 1 WHERE day = ?1 AND agent = ?2 AND capability = ?3 AND count > 0", params![day, client, cap]);
    if back.is_err() {
        lost.one();
    }
}

fn run(conn: Connection, mut rx: mpsc::Receiver<Cmd>, lost_write: &Lost, lost_units: &Lost, lost_take: &Lost) {
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            Cmd::Take { day, client, cap, limit, reply } => {
                let took = conn
                    .execute(
                        "INSERT INTO daily_usage(day, agent, capability, count) VALUES(?1, ?2, ?3, 1)
                         ON CONFLICT(day, agent, capability) DO UPDATE SET count = count + 1 WHERE count < ?4",
                        params![day, client, cap, limit.min(i64::MAX as u64) as i64],
                    )
                    .map(|n| n == 1)
                    .unwrap_or_else(|_| {
                        lost_take.one_for(&client, &cap);
                        false
                    });
                // Nobody to tell: the caller hung up while this was asked, so the
                // call was never sent and nothing will say the unit was taken.
                if reply.send(took).is_err() && took {
                    give_back(&conn, day, &client, &cap, lost_units);
                }
            }
            Cmd::GiveBack { day, client, cap } => give_back(&conn, day, &client, &cap, lost_units),
            Cmd::Used { day, client, reply } => {
                let mut out = BTreeMap::new();
                if let Ok(mut st) = conn.prepare_cached("SELECT capability, count FROM daily_usage WHERE day = ?1 AND agent = ?2") {
                    if let Ok(rows) = st.query_map(params![day, client], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                        for (cap, n) in rows.flatten() {
                            out.insert(cap, n.max(0) as u64);
                        }
                    }
                }
                let _ = reply.send(out);
            }
            Cmd::Audit(row) => {
                // Every column bounded here too, whatever a caller of `audit` did:
                // a row is never a caller's to fill (an earlier review found this).
                let target: String = row.target.chars().take(TARGET_MAX).collect();
                let short = |s: &str| -> String { s.chars().take(SHORT_MAX).collect() };
                let (client, sandbox, session, capability, method, outcome) =
                    (short(&row.client), short(&row.sandbox), short(&row.session), short(&row.capability), short(&row.method), short(&row.outcome));
                let kept = conn.execute(
                    "INSERT INTO cap_audit(ts_ms, caller, agent, sandbox, session, capability, method, target, outcome, end, status, duration_ms, req_bytes, resp_bytes, supplier)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                    params![
                        row.ts_ms,
                        row.caller,
                        client,
                        sandbox,
                        session,
                        capability,
                        method,
                        target,
                        outcome,
                        row.end,
                        row.status,
                        row.duration_ms.min(i64::MAX as u64) as i64,
                        row.req_bytes.min(i64::MAX as u64) as i64,
                        row.resp_bytes.min(i64::MAX as u64) as i64,
                        row.supplier.map(crate::own::Supplier::word)
                    ],
                );
                if kept.is_err() {
                    lost_write.one();
                }
            }
            Cmd::Prune { before_ms, before_day } => {
                let _ = conn.execute("DELETE FROM cap_audit WHERE ts_ms < ?1", params![before_ms]);
                let _ = conn.execute("DELETE FROM daily_usage WHERE day < ?1", params![before_day]);
            }
            Cmd::Flush(reply) => {
                let _ = reply.send(());
            }
        }
    }
}

fn end_word(s: &str) -> &'static str {
    ["ok", "refused", "revoked", "timeout", "too_large"].into_iter().find(|w| *w == s).unwrap_or("error")
}

/// What `hostside-gateway audit` asks for.
#[derive(Debug, Default)]
pub struct Query {
    pub client: Option<String>,
    pub sandbox: Option<String>,
    pub since_ms: i64,
    pub limit: u32,
}

/// The audit's rows, newest last, read through a connection of the reader's own.
pub fn read(path: &Path, q: &Query) -> io::Result<Vec<AuditRow>> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(io::Error::other)?;
    // A database the gateway has not opened since the column came (it adds it at its start) has
    // none: read so, every row's supplier none. The reader opens it read-only and adds nothing.
    let has_supplier: bool = conn
        .query_row("SELECT count(*) FROM pragma_table_info('cap_audit') WHERE name = 'supplier'", [], |r| r.get::<_, i64>(0))
        .map_err(io::Error::other)?
        > 0;
    let sql = format!(
        "SELECT ts_ms, caller, agent, sandbox, session, capability, method, target, outcome, end, status, duration_ms, req_bytes, resp_bytes, {}
         FROM cap_audit WHERE ts_ms >= ?1 AND (?2 IS NULL OR agent = ?2) AND (?3 IS NULL OR sandbox = ?3)
         ORDER BY id DESC LIMIT ?4",
        if has_supplier { "supplier" } else { "NULL" }
    );
    let mut st = conn.prepare(&sql).map_err(io::Error::other)?;
    let rows = st
        .query_map(params![q.since_ms, q.client, q.sandbox, q.limit], |r| {
            Ok(AuditRow {
                ts_ms: r.get(0)?,
                caller: if r.get::<_, String>(1)? == "host" { "host" } else { "vm" },
                client: r.get(2)?,
                sandbox: r.get(3)?,
                session: r.get(4)?,
                capability: r.get(5)?,
                method: r.get(6)?,
                target: r.get(7)?,
                outcome: r.get(8)?,
                end: end_word(&r.get::<_, String>(9)?),
                status: r.get(10)?,
                duration_ms: r.get::<_, i64>(11)?.max(0) as u64,
                req_bytes: r.get::<_, i64>(12)?.max(0) as u64,
                resp_bytes: r.get::<_, i64>(13)?.max(0) as u64,
                supplier: match r.get::<_, Option<String>>(14)?.as_deref() {
                    Some("host") => Some(crate::own::Supplier::Host),
                    Some("client") => Some(crate::own::Supplier::Client),
                    _ => None,
                },
            })
        })
        .map_err(io::Error::other)?;
    let mut out: Vec<AuditRow> = rows.flatten().collect();
    out.reverse();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn row(outcome: &str, sandbox: &str) -> AuditRow {
        AuditRow {
            ts_ms: now_ms(),
            caller: "vm",
            client: "agent-a".into(),
            sandbox: sandbox.into(),
            session: "s-1".into(),
            capability: "a.read".into(),
            supplier: Some(crate::own::Supplier::Host),
            method: "GET".into(),
            target: "/read".into(),
            outcome: outcome.into(),
            end: if outcome == "granted" { "ok" } else { "refused" },
            status: 200,
            duration_ms: 3,
            req_bytes: 0,
            resp_bytes: 10,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_days_last_unit_is_taken_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("audit.db"), 30).unwrap();
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let s = store.clone();
            tasks.push(tokio::spawn(async move { s.take("agent-a", "a.read", 5).await }));
        }
        let mut took = 0;
        for t in tasks {
            if t.await.unwrap() {
                took += 1;
            }
        }
        assert_eq!(took, 5);
        assert!(!store.take("agent-a", "a.read", 5).await);
        assert!(store.take("agent-a", "a.write", 5).await, "another capability's day");
        assert!(store.take("agent-b", "a.read", 5).await, "another client's day");
        assert!(!store.take("agent-a", "zero", 0).await);
        assert_eq!(store.used_today("agent-a").await, BTreeMap::from([("a.read".to_string(), 5), ("a.write".to_string(), 1)]));
    }

    #[tokio::test]
    async fn the_file_is_private_and_a_wider_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let store = Store::open(&path, 30).unwrap();
        store.flush().await;
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        drop(store);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Store::open(&path, 30).is_err());
    }

    #[tokio::test]
    async fn rows_are_kept_bounded_and_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let store = Store::open(&path, 30).unwrap();
        store.audit(row("granted", "sw-1"));
        let mut long = row("granted", "sw-1");
        long.target = "/x".repeat(1000);
        store.audit(long);
        let mut old = row("granted", "sw-1");
        old.ts_ms = now_ms() - 31 * 86_400_000;
        store.audit(old);
        for _ in 0..(REFUSAL_ROWS_PER_MINUTE + 50) {
            store.audit(row("refused:rate_limit", "sw-flood"));
        }
        store.audit(row("refused:scope", "sw-quiet"));
        store.flush().await;
        let all = read(&path, &Query { limit: 10_000, ..Default::default() }).unwrap();
        // The flood may straddle a minute's edge, which starts its count again.
        let flood = all.iter().filter(|r| r.sandbox == "sw-flood").count() as u32;
        assert!((REFUSAL_ROWS_PER_MINUTE..REFUSAL_ROWS_PER_MINUTE + 50).contains(&flood), "{flood}");
        assert_eq!(all.iter().filter(|r| r.sandbox == "sw-quiet").count(), 1, "one caller's flood is not another's silence");
        assert_eq!(all.iter().filter(|r| r.sandbox == "sw-1").count(), 3);
        assert!(all.iter().all(|r| r.target.len() <= TARGET_MAX));

        store.prune();
        store.flush().await;
        let kept = read(&path, &Query { sandbox: Some("sw-1".into()), limit: 100, ..Default::default() }).unwrap();
        assert_eq!(kept.len(), 2, "the row past its 30 days is gone");
        let none = read(&path, &Query { client: Some("agent-z".into()), limit: 100, ..Default::default() }).unwrap();
        assert!(none.is_empty());
    }

    /// A second connection that holds the database's write lock until it is
    /// dropped: the store's thread waits at its next statement meanwhile.
    struct Held(Connection);

    fn hold(path: &Path) -> Held {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        Held(conn)
    }

    impl Drop for Held {
        fn drop(&mut self) {
            let _ = self.0.execute_batch("COMMIT");
        }
    }

    /// The row of a call that took a unit of its day is kept however many
    /// refusals its caller has made in the minute: the call may have been
    /// carried out though its caller was refused an answer.
    #[tokio::test]
    async fn a_counted_calls_row_is_kept_past_the_minutes_limit_on_refusals() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let store = Store::open(&path, 30).unwrap();
        for _ in 0..(2 * REFUSAL_ROWS_PER_MINUTE) {
            store.audit(row("refused:not_granted", "sw-flood"));
        }
        for outcome in ["refused:upstream_timeout", "refused:too_large", "refused:revoked"] {
            store.audit_counted(row(outcome, "sw-flood"));
        }
        // And one that took no unit is still the limit's to drop.
        store.audit(row("refused:scope", "sw-flood"));
        store.flush().await;
        let all = read(&path, &Query { limit: 10_000, ..Default::default() }).unwrap();
        let kept = |outcome: &str| all.iter().filter(|r| r.outcome == outcome).count();
        assert_eq!((kept("refused:upstream_timeout"), kept("refused:too_large"), kept("refused:revoked")), (1, 1, 1));
        // (A minute's edge inside the flood starts the count again, and then the last one is kept.)
        assert!(kept("refused:scope") == 0 || kept("refused:not_granted") > REFUSAL_ROWS_PER_MINUTE as usize);
        assert_eq!(store.rows_lost(), 0, "dropped by the limit is not lost");
    }

    /// A caller that hangs up while its day's unit is being taken has taken
    /// nothing, whether the store answers after it left or had answered
    /// already and was not heard.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_unit_whose_caller_left_before_it_heard_is_given_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let store = Store::open(&path, 30).unwrap();
        store.flush().await;

        // The store answers after the caller has left.
        let held = hold(&path);
        {
            let take = store.take("agent-a", "a.read", 5);
            tokio::pin!(take);
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut take).await.is_err(), "the store is waiting for the lock");
        }
        drop(held);
        store.flush().await;
        assert_eq!(read_count(&path), 0, "taken and given back");

        // The store has answered, and the caller leaves without hearing it.
        let held = hold(&path);
        {
            let take = store.take("agent-a", "a.read", 5);
            tokio::pin!(take);
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), &mut take).await.is_err());
            drop(held);
            store.flush().await;
            assert_eq!(read_count(&path), 1, "the unit is taken, and its answer waits unread");
        }
        store.flush().await;
        assert_eq!(read_count(&path), 0, "given back by the caller's side");

        // One that is heard is kept, and the limit still holds with units given back.
        assert!(store.take("agent-a", "a.read", 1).await);
        assert!(!store.take("agent-a", "a.read", 1).await);
        assert_eq!(store.used_today("agent-a").await, BTreeMap::from([("a.read".to_string(), 1)]));
    }

    /// A writer for the log's lines that notes, each time it is written to,
    /// whether a `Lost`'s lock was free.
    #[derive(Clone)]
    struct Sink(Arc<Lost>, Arc<Mutex<Vec<bool>>>);

    impl io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let free = self.0.unsaid.try_lock().is_ok();
            self.1.lock().unwrap().push(free);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_line_for_what_was_lost_is_written_with_its_lock_let_go() {
        let lost = Lost::new(ROWS_LOST, "queue_full");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Sink(Arc::clone(&lost), Arc::clone(&seen));
        let log = tracing_subscriber::fmt().with_writer(move || sink.clone()).finish();
        tracing::subscriber::with_default(log, || {
            lost.one(); // The first is a line.
            lost.one(); // The next, within the ten seconds, is not,
            lost.say_the_rest(); // and is said at the end.
        });
        let seen = seen.lock().unwrap();
        assert!(seen.len() >= 2 && seen.iter().all(|free| *free), "{seen:?}");
        assert_eq!(lost.total.load(Ordering::Relaxed), 2);
    }

    /// A day's count the database does not take refuses the call as a
    /// used-up day does, and is counted as the store's fault. A day that is
    /// used up is not.
    #[tokio::test]
    async fn a_count_the_database_did_not_take_is_counted_as_the_stores_fault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let store = Store::open(&path, 30).unwrap();
        let faults = |s: &Store| s.lost_takes.iter().map(|l| l.total.load(Ordering::Relaxed)).collect::<Vec<_>>();
        assert!(store.take("agent-a", "a.read", 1).await);
        assert!(!store.take("agent-a", "a.read", 1).await, "the day is used up");
        assert!(!store.take("agent-a", "zero", 0).await, "a limit of none");
        assert_eq!(faults(&store), [0, 0, 0], "a used-up day is no fault of the store");

        Connection::open(&path).unwrap().execute_batch("DROP TABLE daily_usage").unwrap();
        assert!(!store.take("agent-b", "a.read", 5).await, "the count fails closed");
        assert_eq!(faults(&store)[TAKE_WRITE], 1);
        assert_eq!(faults(&store), [0, 1, 0]);
    }

    #[test]
    fn the_line_for_a_count_not_taken_names_the_client_and_the_capability() {
        #[derive(Clone, Default)]
        struct Lines(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Lines {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (lines, lost) = (Lines::default(), Lost::new(TAKE_LOST, "write_failed"));
        let out = lines.clone();
        let log = tracing_subscriber::fmt().with_ansi(false).with_writer(move || out.clone()).finish();
        tracing::subscriber::with_default(log, || {
            lost.one_for("agent-a", "model.messages"); // The first is a line.
            lost.one_for("agent-b", "a.read"); // The next, within the ten seconds, is counted only,
            lost.say_the_rest(); // and is said at the end, by its count.
        });
        let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
        let said: Vec<&str> = text.lines().collect();
        assert_eq!(said.len(), 2, "{text}");
        for want in ["ERROR", TAKE_LOST, "reason=\"write_failed\"", "client=\"agent-a\"", "capability=\"model.messages\"", "lost=1", "total=1"] {
            assert!(said[0].contains(want), "{want}: {text}");
        }
        assert!(said[1].contains("lost=1") && said[1].contains("total=2") && !said[1].contains("agent-b"), "{text}");
    }

    /// A blocking task that does not return (a lookup the resolver never
    /// answers is one) must not keep the rows of the calls in flight from
    /// being written at the end.
    #[test]
    fn the_end_writes_its_rows_though_a_blocking_task_never_returns() {
        struct InFlight(Store);
        impl Drop for InFlight {
            fn drop(&mut self) {
                self.0.audit_counted(row("granted", "sw-a-1"));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let store = Store::open(&path, 30).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (started, is_started) = std::sync::mpsc::channel::<()>();
        rt.spawn_blocking(move || {
            started.send(()).unwrap();
            let _ = held.recv();
        });
        let call = InFlight(store.clone());
        let (waiting, is_waiting) = std::sync::mpsc::channel::<()>();
        rt.spawn(async move {
            let _call = call;
            waiting.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        is_started.recv_timeout(Duration::from_secs(10)).unwrap();
        is_waiting.recv_timeout(Duration::from_secs(10)).unwrap();

        let (done, is_done) = std::sync::mpsc::channel::<()>();
        let ending = store.clone();
        std::thread::spawn(move || {
            ending.flush_after(rt, Duration::from_millis(300));
            let _ = done.send(());
        });
        let ended = is_done.recv_timeout(Duration::from_secs(10));
        let rows = read(&path, &Query { limit: 10, ..Default::default() }).unwrap();
        drop(release); // The blocking task returns now, whatever was found.
        assert!(ended.is_ok(), "the end waited for a blocking task that does not return");
        assert_eq!(rows.len(), 1, "{rows:?}");
    }

    fn read_count(path: &Path) -> i64 {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        conn.query_row("SELECT COALESCE(SUM(count), 0) FROM daily_usage", [], |r| r.get(0)).unwrap()
    }

    /// A row that does not reach the database is counted (and said in the
    /// log): the queue with no room, and a write the database refuses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_row_that_is_not_kept_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        let store = Store::open(&path, 30).unwrap();
        store.flush().await;
        assert_eq!(store.rows_lost(), 0);

        // The store's thread waits for the lock, and the queue fills behind it.
        let held = hold(&path);
        let sent = QUEUE + 64;
        for _ in 0..sent {
            store.audit(row("granted", "sw-1"));
        }
        let lost = store.rows_lost();
        assert!((62..=64).contains(&lost), "{lost}: all but what the queue holds, and the one or two in the thread's hand");
        drop(held);
        store.flush().await;
        let kept = read(&path, &Query { limit: 100_000, ..Default::default() }).unwrap().len();
        assert_eq!(kept as u64 + lost, sent as u64, "every row is kept or counted as lost");

        // The database refuses the write.
        Connection::open(&path).unwrap().execute_batch("DROP TABLE cap_audit").unwrap();
        store.audit(row("granted", "sw-1"));
        store.flush().await;
        assert_eq!(store.rows_lost(), lost + 1);
    }
}
