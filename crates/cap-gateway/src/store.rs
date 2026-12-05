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
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use tokio::sync::oneshot;

/// The most refusal rows one caller may add in a minute. Granted calls are
/// bounded by their quotas; refusals are not, and a caller that hammers at
/// a limit would otherwise write a row a time. The counters still count
/// every one.
pub const REFUSAL_ROWS_PER_MINUTE: u32 = 120;
/// The longest `target` kept.
pub const TARGET_MAX: usize = 256;
/// Every other text column: a name, a word, a method (each already bounded
/// where it is made; this is the store's own bound).
pub const SHORT_MAX: usize = 160;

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
    pub agent: String,
    pub sandbox: String,
    pub session: String,
    /// A menu name, or `(others)`.
    pub capability: String,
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
    Take { day: i64, agent: String, cap: String, limit: u64, reply: oneshot::Sender<bool> },
    Used { day: i64, agent: String, reply: oneshot::Sender<BTreeMap<String, u64>> },
    Audit(Box<AuditRow>),
    Prune { before_ms: i64, before_day: i64 },
    Flush(oneshot::Sender<()>),
}

/// The minute being counted, and the refusal rows each caller (agent,
/// sandbox) has sent in it.
type RefusalRows = (i64, HashMap<(String, String), u32>);

/// The most commands waiting for the store's thread. Past it, a row is
/// dropped and a quota is refused: nothing queues without bound.
const QUEUE: usize = 8192;

#[derive(Clone)]
pub struct Store {
    tx: mpsc::SyncSender<Cmd>,
    retention_days: u32,
    refusals: std::sync::Arc<std::sync::Mutex<RefusalRows>>,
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
    Ok(conn)
}

impl Store {
    pub fn open(path: &Path, retention_days: u32) -> io::Result<Store> {
        let conn = open_private(path)?;
        let (tx, rx) = mpsc::sync_channel::<Cmd>(QUEUE);
        std::thread::Builder::new().name("sb-cap-store".into()).spawn(move || run(conn, rx))?;
        let store = Store { tx, retention_days, refusals: Default::default() };
        store.prune();
        Ok(store)
    }

    /// Takes one unit of `agent`'s day for `cap` if fewer than `limit` are
    /// taken. A store that cannot answer refuses: the quota fails closed.
    pub async fn take(&self, agent: &str, cap: &str, limit: u64) -> bool {
        if limit == 0 {
            return false;
        }
        let (reply, rx) = oneshot::channel();
        if self.tx.try_send(Cmd::Take { day: today(), agent: agent.into(), cap: cap.into(), limit, reply }).is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// What `agent` has taken today, by capability.
    pub async fn used_today(&self, agent: &str) -> BTreeMap<String, u64> {
        let (reply, rx) = oneshot::channel();
        if self.tx.try_send(Cmd::Used { day: today(), agent: agent.into(), reply }).is_err() {
            return BTreeMap::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Keeps one call's row. A refusal's is kept only while its caller is
    /// under [`REFUSAL_ROWS_PER_MINUTE`], judged here, before anything is
    /// queued: a caller hammering at a limit costs a counter, not memory.
    pub fn audit(&self, row: AuditRow) {
        if row.outcome != "granted" {
            let mut seen = self.refusals.lock().unwrap();
            let minute = row.ts_ms.div_euclid(60_000);
            if seen.0 != minute {
                *seen = (minute, HashMap::new());
            }
            let n = seen.1.entry((row.agent.clone(), row.sandbox.clone())).or_default();
            *n += 1;
            if *n > REFUSAL_ROWS_PER_MINUTE {
                return;
            }
        }
        let _ = self.tx.try_send(Cmd::Audit(Box::new(row)));
    }

    pub fn prune(&self) {
        let days = self.retention_days as i64;
        let _ = self.tx.try_send(Cmd::Prune { before_ms: now_ms() - days * 86_400_000, before_day: today() - days });
    }

    /// Waits until everything sent so far is written.
    pub async fn flush(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Cmd::Flush(reply)).is_ok() {
            let _ = rx.await;
        }
    }
}

fn run(conn: Connection, rx: mpsc::Receiver<Cmd>) {
    for cmd in rx {
        match cmd {
            Cmd::Take { day, agent, cap, limit, reply } => {
                let took = conn
                    .execute(
                        "INSERT INTO daily_usage(day, agent, capability, count) VALUES(?1, ?2, ?3, 1)
                         ON CONFLICT(day, agent, capability) DO UPDATE SET count = count + 1 WHERE count < ?4",
                        params![day, agent, cap, limit.min(i64::MAX as u64) as i64],
                    )
                    .map(|n| n == 1)
                    .unwrap_or(false);
                let _ = reply.send(took);
            }
            Cmd::Used { day, agent, reply } => {
                let mut out = BTreeMap::new();
                if let Ok(mut st) = conn.prepare_cached("SELECT capability, count FROM daily_usage WHERE day = ?1 AND agent = ?2") {
                    if let Ok(rows) = st.query_map(params![day, agent], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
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
                let (agent, sandbox, session, capability, method, outcome) =
                    (short(&row.agent), short(&row.sandbox), short(&row.session), short(&row.capability), short(&row.method), short(&row.outcome));
                let _ = conn.execute(
                    "INSERT INTO cap_audit(ts_ms, caller, agent, sandbox, session, capability, method, target, outcome, end, status, duration_ms, req_bytes, resp_bytes)
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
                        row.ts_ms,
                        row.caller,
                        agent,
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
                        row.resp_bytes.min(i64::MAX as u64) as i64
                    ],
                );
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

/// What `sb-cap audit` asks for.
#[derive(Debug, Default)]
pub struct Query {
    pub agent: Option<String>,
    pub sandbox: Option<String>,
    pub since_ms: i64,
    pub limit: u32,
}

/// The audit's rows, newest last, read through a connection of the reader's own.
pub fn read(path: &Path, q: &Query) -> io::Result<Vec<AuditRow>> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(io::Error::other)?;
    let mut st = conn
        .prepare(
            "SELECT ts_ms, caller, agent, sandbox, session, capability, method, target, outcome, end, status, duration_ms, req_bytes, resp_bytes
             FROM cap_audit WHERE ts_ms >= ?1 AND (?2 IS NULL OR agent = ?2) AND (?3 IS NULL OR sandbox = ?3)
             ORDER BY id DESC LIMIT ?4",
        )
        .map_err(io::Error::other)?;
    let rows = st
        .query_map(params![q.since_ms, q.agent, q.sandbox, q.limit], |r| {
            Ok(AuditRow {
                ts_ms: r.get(0)?,
                caller: if r.get::<_, String>(1)? == "host" { "host" } else { "vm" },
                agent: r.get(2)?,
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
            agent: "agent-a".into(),
            sandbox: sandbox.into(),
            session: "s-1".into(),
            capability: "a.read".into(),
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
        assert!(store.take("agent-b", "a.read", 5).await, "another agent's day");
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
        let none = read(&path, &Query { agent: Some("agent-z".into()), limit: 100, ..Default::default() }).unwrap();
        assert!(none.is_empty());
    }
}
