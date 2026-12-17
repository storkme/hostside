//! A session's connection records as the runner keeps them (HS-111; SPEC.md,
//! *The audit*; ADR-0011): the proxy's pages merged into one bounded copy at
//! the session's end, written to a private file beside the guest's record
//! (`vms/<id>/connections.json`, mode 0600) for the broker's own route alone
//! (`GET /v1/vms/{id}/connections`, docs/runner.md, *Connection records*).
//! Never the log, never `meta.json`, never a guest object (G-9: a record
//! holds a hostname).
//!
//! Every row is read as untyped values and judged again here: the proxy's
//! hostname rule (`crates/proxy/src/name.rs`, as `id::name_fault` has it),
//! the closed outcome words, whole nonnegative counts. An invalid row is
//! dropped without a word in the log, and the set is marked lost: an
//! incomplete set is never a complete empty one.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

/// The most individual records one session keeps.
pub const ROWS_MAX: usize = 4096;
/// The file's name, beside `meta.json`.
pub const FILE: &str = "connections.json";
/// The broker's bound on one runner answer (`crates/broker/src/runner.rs`, `JSON_CAP`): the
/// route's one answer is under it with every place taken by a longest record (a test builds
/// that answer: about 1.8 MiB).
pub const ANSWER_MAX: usize = 16 << 20;

/// How a granted tunnel ended, and the ways an attempt ended with no word of the proxy's
/// refusals: the proxy's closed words, beside its refusal words.
pub const END_WORDS: [&str; 10] = [
    "both_fin",
    "guest_rst",
    "outside_rst",
    "guest_closed",
    "outside_failed",
    "shutdown",
    "fault",
    "closed",
    "bad_frame",
    "policy_changed",
];

/// Whether `outcome` is one of the proxy's closed words.
pub fn valid_outcome(word: &str) -> bool {
    END_WORDS.contains(&word) || PROXY_REFUSAL_WORDS.contains(&word)
}

/// The proxy's refusal words, as its binary counts them (`crates/proxy/src/refusal.rs`).
pub const PROXY_REFUSAL_WORDS: [&str; 19] = [
    "greeting",
    "command",
    "address_type",
    "bad_name",
    "not_allowed",
    "port",
    "no_answer",
    "lookup_timeout",
    "address_rule",
    "refused",
    "unreachable",
    "handshake_timeout",
    "policy_changed",
    "bad_frame",
    "cap",
    "tls_name",
    "tls_no_name",
    "tls_ech",
    "not_tls",
];

/// A hostname as the proxy normalises one (lower-case, no trailing dot, labels of ASCII
/// letters, digits and hyphens, at least one dot, a last label not beginning with a digit):
/// the rule of `crates/proxy/src/name.rs`, reapplied to every non-null host. An address
/// literal, a wildcard, a raw invalid name: never kept.
pub fn valid_host(host: &str) -> bool {
    !host.contains('*') && crate::id::name_fault(host).is_none()
}

/// One connection attempt, as the broker's audit keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub at_ms: u64,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub outcome: String,
    pub egress_bytes: u64,
    pub ingress_bytes: u64,
    pub duration_ms: u64,
}

impl Record {
    fn json(&self) -> Value {
        json!({
            "at_ms": self.at_ms,
            "host": self.host,
            "port": self.port,
            "outcome": self.outcome,
            "egress_bytes": self.egress_bytes,
            "ingress_bytes": self.ingress_bytes,
            "duration_ms": self.duration_ms,
        })
    }
}

/// The sums over the attempts without a record of their own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Total {
    pub at_ms: u64,
    pub count: u64,
    pub egress_bytes: u64,
    pub ingress_bytes: u64,
    pub duration_ms: u64,
}

impl Total {
    fn json(&self) -> Value {
        json!({"at_ms": self.at_ms, "count": self.count, "egress_bytes": self.egress_bytes, "ingress_bytes": self.ingress_bytes, "duration_ms": self.duration_ms})
    }

    /// Nothing omitted: the proxy's total once final says so with a count of 0 (and no start,
    /// `at_ms` null, on its wire), and the route answers `null` for it, as for no total at all.
    fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// The runner's copy of one session's records: bounded, whole or lost.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    /// The setting the session ran with (the actual one, as the proxy was asked).
    pub on: bool,
    records: BTreeMap<u64, Record>,
    total: Option<Total>,
    /// A page came, whole.
    came: bool,
    /// Some of what the proxy kept did not reach here whole and valid, or no page did: none
    /// of it is a complete record of the session.
    broken: bool,
}

impl Collected {
    /// A session that ran with the recording off: nothing kept, nothing lost.
    pub fn off() -> Collected {
        Collected::default()
    }

    /// A session that ran with the recording on, before any page came: lost until they do.
    pub fn on() -> Collected {
        Collected { on: true, ..Collected::default() }
    }

    /// The records are not a complete record of the session: an on session whose pages never
    /// came whole and valid. A session that ran off is never lost.
    pub fn lost(&self) -> bool {
        self.on && (!self.came || self.broken)
    }

    /// How many records are kept.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn rows(&self) -> Vec<Record> {
        self.records.values().cloned().collect()
    }

    pub fn total(&self) -> Option<&Total> {
        self.total.as_ref()
    }

    /// One page of the proxy's, merged: its records by `seq` (a later version of one replaces
    /// the earlier), its `dropped` removed, its `total` kept. A row that is not the proxy's
    /// shape is dropped and the set marked lost; so is a page that is not one.
    pub fn merge(&mut self, page: &Value) {
        if self.on {
            let whole = self.merge_page(page);
            self.came = true;
            self.broken |= !whole;
        }
    }

    /// A page is judged whole first, then merged in its order: its `dropped` applied before
    /// its rows are admitted. A page that displaces a refused record for a granted tunnel
    /// carries the replacement and the `dropped` list together (SPEC.md, *Connection audit*),
    /// and a copy with every place taken must not refuse the replacement for want of a place,
    /// then remove the old row: the proxy kept a record the copy would lack, and say lost.
    fn merge_page(&mut self, page: &Value) -> bool {
        let Some((rows, dropped, total)) = parts(page) else { return false };
        for seq in dropped {
            self.records.remove(&seq);
        }
        let mut whole = true;
        for row in rows {
            whole &= self.merge_row(row);
            if self.records.len() > ROWS_MAX {
                whole = false;
            }
        }
        if let Some(t) = total {
            self.total = Some(t);
        }
        whole
    }

    fn merge_row(&mut self, row: &Value) -> bool {
        let Ok(r) = record_of(row, true) else { return false };
        if self.records.len() >= ROWS_MAX && !self.records.contains_key(&r.0) {
            return false;
        }
        self.records.insert(r.0, r.1);
        true
    }

    /// A page did not come, or the proxy gave something else: lost.
    pub fn fail(&mut self) {
        self.broken = true;
    }

    /// The pages ended: a record still open says the set is not whole.
    pub fn finish(&mut self) {
        if self.records.values().any(|r| r.outcome.is_empty()) {
            self.broken = true;
        }
    }

    /// The file's content.
    pub fn to_json(&self, session: u64) -> Value {
        json!({
            "session": session,
            "on": self.on,
            "lost": self.lost(),
            "records": self.records.values().map(Record::json).collect::<Vec<_>>(),
            "total": self.total.as_ref().map(Total::json),
        })
    }

    fn from_json(v: &Value) -> Option<Collected> {
        let on = v["on"].as_bool()?;
        let broken = v["lost"].as_bool()?;
        let mut records = BTreeMap::new();
        for (i, row) in v["records"].as_array()?.iter().enumerate() {
            // The file is the runner's own, written whole at the end, its rows in order and
            // without their `seq`: read back by position.
            let Ok((_, r)) = record_of(row, false) else { return None };
            records.insert(i as u64 + 1, r);
        }
        let total = match &v["total"] {
            Value::Null => None,
            t => Some(total_of(t)?),
        };
        Some(Collected { on, records, total, came: true, broken })
    }
}

/// A page's parts, when it is the proxy's shape (SPEC.md, *Connection audit*; docs/runner.md,
/// *The proxy's process*): its rows, the `seq`s of the records an earlier page answered that
/// it displaced, and its total once it has one (a page that is not one is `None`, and lost).
fn parts(page: &Value) -> Option<(&[Value], Vec<u64>, Option<Total>)> {
    let o = page.as_object()?;
    let rows = o.get("connections")?.as_array()?;
    if !matches!(o.get("more"), Some(Value::Bool(_))) {
        return None;
    }
    let dropped = match o.get("dropped") {
        None => Vec::new(),
        Some(Value::Array(seqs)) => seqs.iter().map(|s| s.as_u64()).collect::<Option<_>>()?,
        _ => return None,
    };
    let total = match o.get("total") {
        None | Some(Value::Null) => None,
        Some(v) => Some(total_of(v)?),
    };
    Some((rows, dropped, total))
}

/// One row: `(seq, record)` when it is the proxy's, with `seq` when the page carries one (the
/// file's rows are in order, without one). An open record (no outcome) is a record with an
/// empty outcome, to be replaced by its final version.
fn record_of(row: &Value, with_seq: bool) -> Result<(u64, Record), ()> {
    let o = row.as_object().ok_or(())?;
    let seq = match o.get("seq") {
        Some(s) => s.as_u64().ok_or(())?,
        None if !with_seq => 0,
        None => return Err(()),
    };
    let at_ms = o.get("at_ms").and_then(Value::as_u64).ok_or(())?;
    let host = match o.get("host") {
        Some(Value::Null) | None => None,
        Some(Value::String(h)) if valid_host(h) => Some(h.clone()),
        _ => return Err(()),
    };
    let port = match o.get("port") {
        Some(Value::Null) | None => None,
        Some(p) => Some(p.as_u64().filter(|p| *p <= u16::MAX as u64).ok_or(())? as u16),
    };
    let outcome = match o.get("outcome") {
        Some(Value::Null) | None => String::new(),
        Some(Value::String(w)) if valid_outcome(w) => w.clone(),
        // A word that is not one of the closed ones is not the proxy's: the row is not kept.
        _ => return Err(()),
    };
    let num = |k: &str| o.get(k).and_then(Value::as_u64).ok_or(());
    Ok((seq, Record { at_ms, host, port, outcome, egress_bytes: num("egress_bytes")?, ingress_bytes: num("ingress_bytes")?, duration_ms: num("duration_ms")? }))
}

/// The total as the proxy's page or the file has it: whole nonnegative counts. The proxy's
/// total is on every page once final, a count of 0 when nothing was omitted, and then no
/// start among attempts that are none (`at_ms` null): read as 0, a whole page, never a lost
/// set for an uncapped session. A count past 0 with no start is not the proxy's.
fn total_of(v: &Value) -> Option<Total> {
    let o = v.as_object()?;
    let num = |k: &str| o.get(k).and_then(Value::as_u64);
    let count = num("count")?;
    let at_ms = match o.get("at_ms") {
        Some(Value::Null) if count == 0 => 0,
        _ => num("at_ms")?,
    };
    Some(Total { at_ms, count, egress_bytes: num("egress_bytes")?, ingress_bytes: num("ingress_bytes")?, duration_ms: num("duration_ms")? })
}

/// The file's path in the guest's directory (`vms/<id>/connections.json`).
pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// Removes the file of the guest's last session, if any: at the next session's start. A file
/// that will not go is left (the next write replaces it).
pub fn remove(dir: &Path) {
    let _ = std::fs::remove_file(path(dir));
}

/// Writes the session's records, atomically and mode 0600 from the file's first instant. A
/// file of the same session already there (an end taken up after a first attempt that had
/// written it) is kept as it is.
pub fn write(dir: &Path, session: u64, collected: &Collected) -> io::Result<()> {
    let path = path(dir);
    if read(dir).is_some_and(|(s, _)| s == session) {
        return Ok(());
    }
    let tmp = dir.join(format!(".{FILE}.new"));
    let bytes = collected.to_json(session).to_string();
    write_private(&tmp, bytes.as_bytes())?;
    std::fs::rename(&tmp, &path)
}

/// The file's bytes written with mode 0600 from its first instant (the mode is set as the
/// file is made, not changed after), and synced.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Reads the file: the session it is of, and its records. `None` when there is none or it is
/// not the runner's shape (read as lost, then: never as an empty record of a session).
pub fn read(dir: &Path) -> Option<(u64, Collected)> {
    let bytes = std::fs::read(path(dir)).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    let session = v["session"].as_u64()?;
    Some((session, Collected::from_json(&v)?))
}

/// The route's answer for a stopped guest: its last session's records, the total, and whether
/// they are lost (an on session whose file is not there, or not whole). A session that ran
/// off answers empty and not lost. One answer, under the broker's bound ([`ANSWER_MAX`]).
pub fn answer(dir: &Path, session: u64, on: bool) -> Value {
    // A total that counts nothing (nothing was omitted) is `null`, as no total is.
    let total_json = |t: Option<&Total>| t.filter(|t| !t.is_empty()).map(Total::json).unwrap_or(Value::Null);
    let (records, total, lost) = match (on, read(dir)) {
        (false, _) => (Vec::new(), Value::Null, false),
        (true, Some((s, c))) if s == session => (c.rows().iter().map(Record::json).collect(), total_json(c.total.as_ref()), c.lost()),
        (true, _) => (Vec::new(), Value::Null, true),
    };
    json!({"session": session, "connections": records, "total": total, "lost": lost})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(rows: Vec<Value>, more: bool) -> Value {
        json!({"connections": rows, "more": more})
    }

    fn row(seq: u64, host: Value, outcome: Value) -> Value {
        json!({"seq": seq, "at_ms": 1765000000000u64, "host": host, "port": 443, "outcome": outcome, "egress_bytes": 10, "ingress_bytes": 20, "duration_ms": 30})
    }

    #[test]
    fn a_page_is_merged_by_seq_and_its_dropped_removed() {
        let mut c = Collected::on();
        assert!(c.lost(), "lost until the pages come");
        c.merge(&page(vec![row(1, json!("example.com"), json!("not_allowed")), row(2, json!("example.com"), Value::Null), row(3, json!("other.com"), json!("both_fin"))], true));
        assert!(!c.lost());
        assert_eq!(c.len(), 3);
        c.merge(&page(vec![row(2, json!("example.com"), json!("shutdown"))], false).merged_dropped(vec![1]));
        c.finish();
        assert!(!c.lost(), "every record final at the end");
        assert_eq!(c.len(), 2);
        assert_eq!(c.rows()[0], Record { at_ms: 1765000000000, host: Some("example.com".into()), port: Some(443), outcome: "shutdown".into(), egress_bytes: 10, ingress_bytes: 20, duration_ms: 30 });
        assert_eq!(c.rows()[1].outcome, "both_fin");
    }

    trait Merged {
        fn merged_dropped(self, seqs: Vec<u64>) -> Value;
    }

    impl Merged for Value {
        fn merged_dropped(mut self, seqs: Vec<u64>) -> Value {
            self["dropped"] = json!(seqs);
            self
        }
    }

    #[test]
    fn an_open_record_at_the_end_is_lost() {
        let mut c = Collected::on();
        c.merge(&page(vec![row(1, json!("example.com"), Value::Null)], false));
        assert!(!c.lost());
        c.finish();
        assert!(c.lost(), "a record never finalized: the set is not whole");
    }

    #[test]
    fn invalid_rows_are_dropped_and_the_set_lost() {
        for host in ["192.0.2.1", "127.0.0.1", "0x7f.0x0.0x0.0x1", "example.com.", "Example.com", "*.example.com", "example", "[::1]", "github.com:443", "", "a..b"] {
            let mut c = Collected::on();
            c.merge(&page(vec![row(1, json!("example.com"), json!("both_fin")), row(2, json!(host), json!("both_fin"))], false));
            c.finish();
            assert_eq!(c.len(), 1, "{host}: dropped, not kept");
            assert!(c.lost(), "{host}: and the set is lost");
        }
        for bad in [json!({"seq": 1, "at_ms": 1765000000000u64, "host": "example.com", "port": 443, "outcome": "made_up", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}),
                    json!({"seq": 1, "at_ms": 1765000000000u64, "host": "example.com", "port": 443, "outcome": "both_fin", "egress_bytes": -1, "ingress_bytes": 0, "duration_ms": 0}),
                    json!({"seq": 1, "at_ms": 1765000000000u64, "host": "example.com", "port": 70000, "outcome": "both_fin", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}),
                    json!({"seq": "1", "at_ms": 1765000000000u64, "host": "example.com", "port": 443, "outcome": "both_fin", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}),
                    json!({"at_ms": 1765000000000u64, "host": "example.com", "port": 443, "outcome": "both_fin", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}),
                    json!("a string"), json!(7)] {
            let mut c = Collected::on();
            c.merge(&page(vec![bad.clone()], false));
            assert!(c.lost(), "{bad}: lost");
            assert!(c.is_empty(), "{bad}: nothing kept");
        }
        // A page that is not one, or a total that is not.
        for bad in [json!({"connections": {}}), json!({"connections": []}), json!({"more": false}), json!({"connections": [], "more": false, "dropped": ["1"]}), json!({"connections": [], "more": false, "total": {"count": -1}})] {
            let mut c = Collected::on();
            c.merge(&bad);
            assert!(c.lost(), "{bad}");
        }
    }

    #[test]
    fn off_keeps_nothing_whatever_comes() {
        let mut c = Collected::off();
        c.merge(&page(vec![row(1, json!("example.com"), json!("both_fin"))], false));
        c.finish();
        assert!(!c.lost() && c.is_empty());
    }

    #[test]
    fn the_copy_is_bounded() {
        let mut c = Collected::on();
        for i in 0..(ROWS_MAX as u64 + 10) {
            c.merge(&page(vec![row(i + 1, json!("example.com"), json!("both_fin"))], false));
        }
        assert_eq!(c.len(), ROWS_MAX);
        assert!(c.lost(), "what had no place says so");
    }

    /// A page that displaces a refused record for a granted tunnel carries the replacement and
    /// the `dropped` list together: with every place taken, the old row goes first and the
    /// replacement takes its place, as the proxy's selection has it; a copy that admitted the
    /// rows first would refuse the replacement for want of a place, then drop the old row, and
    /// lack a record the proxy kept (lost).
    #[test]
    fn a_displacements_dropped_is_applied_before_its_replacement_is_admitted() {
        let mut c = Collected::on();
        for i in 0..ROWS_MAX {
            c.merge(&page(vec![row(i as u64 + 1, json!("example.com"), json!("both_fin"))], false));
        }
        assert_eq!(c.len(), ROWS_MAX, "every place taken");
        assert!(!c.lost());
        let late = ROWS_MAX as u64 + 600;
        c.merge(&page(vec![row(late, json!("late.example.net"), Value::Null)], false).merged_dropped(vec![1]));
        c.merge(&page(vec![row(late, json!("late.example.net"), json!("both_fin"))], false));
        c.finish();
        assert!(!c.lost(), "the displacement and its replacement, whole: {c:?}");
        assert_eq!(c.len(), ROWS_MAX, "the old row's place is the replacement's");
        assert!(c.records.contains_key(&late) && !c.records.contains_key(&1), "the replacement is there, the displaced one is not");
        // A `dropped` that is not the proxy's: the page is lost, and nothing of it is merged.
        let mut c = Collected::on();
        c.merge(&json!({"connections": [row(1, json!("example.com"), json!("both_fin"))], "more": false, "dropped": ["1"]}));
        c.finish();
        assert!(c.lost() && c.is_empty());
    }

    /// The proxy's total once final is on every page, a count of 0 when nothing was omitted,
    /// and then no start among attempts that are none (`at_ms` null): a whole page, so an
    /// uncapped session is not lost; the route answers `null` for it, as for no total. A count
    /// past 0 with no start is not the proxy's.
    #[test]
    fn a_final_total_of_nothing_omitted_is_whole_and_answered_as_no_total() {
        let dir = std::env::temp_dir().join(format!("hostside-runner-records-zero-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Collected::on();
        c.merge(&page(vec![row(1, json!("example.com"), json!("both_fin"))], true));
        assert!(!c.lost(), "a page came whole");
        c.merge(&json!({"connections": [], "more": false, "total": {"count": 0, "at_ms": null, "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}}));
        c.finish();
        assert!(!c.lost(), "nothing omitted: the set is whole, not lost");
        assert_eq!(c.total(), Some(&Total::default()));
        write(&dir, 3, &c).unwrap();
        let (_, back) = read(&dir).unwrap();
        assert_eq!(back, c, "round trip through the file");
        assert_eq!(answer(&dir, 3, true), json!({"session": 3, "connections": [{"at_ms": 1765000000000u64, "host": "example.com", "port": 443, "outcome": "both_fin", "egress_bytes": 10, "ingress_bytes": 20, "duration_ms": 30}], "total": null, "lost": false}), "a total of nothing is no total");
        // A session with no connection at all, as the proxy says so: whole and empty.
        let mut c = Collected::on();
        c.merge(&json!({"connections": [], "more": false, "total": {"count": 0, "at_ms": null, "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}}));
        c.finish();
        assert!(!c.lost() && c.is_empty());
        // A count with no start: not the proxy's.
        let mut c = Collected::on();
        c.merge(&json!({"connections": [], "more": false, "total": {"count": 2, "at_ms": null, "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}}));
        assert!(c.lost(), "{c:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The route's one answer with every place taken by a longest record (a 253-byte host, the
    /// longest outcome word, every count at its largest) is under the broker's bound on an
    /// answer (`ANSWER_MAX`, 16 MiB): about 1.8 MiB, over the 1 MiB once documented for it.
    #[test]
    fn the_answer_of_4096_longest_records_is_under_the_brokers_bound() {
        let dir = std::env::temp_dir().join(format!("hostside-runner-records-size-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let longest = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!(longest.len(), 253);
        let mut c = Collected::on();
        for i in 0..ROWS_MAX {
            c.merge(&page(vec![json!({"seq": i + 1, "at_ms": u64::MAX, "host": longest, "port": u16::MAX, "outcome": "handshake_timeout", "egress_bytes": u64::MAX, "ingress_bytes": u64::MAX, "duration_ms": u64::MAX})], false));
        }
        c.finish();
        assert_eq!(c.len(), ROWS_MAX);
        assert!(!c.lost(), "every record the proxy's");
        write(&dir, 1, &c).unwrap();
        let answer = answer(&dir, 1, true);
        assert_eq!(answer["connections"].as_array().unwrap().len(), ROWS_MAX);
        let bytes = answer.to_string().len();
        assert!(bytes < ANSWER_MAX, "{bytes} bytes: under the broker's bound");
        assert!((1 << 20) < bytes && bytes < (2 << 20), "{bytes} bytes: over 1 MiB, under 2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_file_is_private_whole_and_read_back() {
        let dir = std::env::temp_dir().join(format!("hostside-runner-records-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Collected::on();
        c.merge(&page(vec![row(1, json!("example.com"), json!("both_fin"))], false).merged_dropped(vec![]));
        c.merge(&json!({"connections": [], "more": false, "total": {"count": 2, "at_ms": 1, "egress_bytes": 3, "ingress_bytes": 4, "duration_ms": 5}}));
        c.finish();
        assert_eq!(c.total(), Some(&Total { at_ms: 1, count: 2, egress_bytes: 3, ingress_bytes: 4, duration_ms: 5 }));
        assert!(!c.lost());
        write(&dir, 7, &c).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(path(&dir)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        let (session, back) = read(&dir).unwrap();
        assert_eq!(session, 7);
        assert_eq!(back, c);
        // The same session again: kept as it is (an end taken up).
        let mut later = Collected::on();
        later.finish();
        write(&dir, 7, &later).unwrap();
        assert_eq!(read(&dir).unwrap().1, c);
        // Another session: replaced.
        write(&dir, 8, &later).unwrap();
        assert_eq!(read(&dir).unwrap().0, 8);
        // The answer.
        let a = answer(&dir, 8, true);
        assert_eq!(a, json!({"session": 8, "connections": [], "total": null, "lost": true}));
        remove(&dir);
        assert!(read(&dir).is_none());
        assert_eq!(answer(&dir, 8, true)["lost"], true, "on, and nothing survived");
        assert_eq!(answer(&dir, 8, false), json!({"session": 8, "connections": [], "total": null, "lost": false}), "off: empty and not lost");
        // A file of another session is not this one's.
        write(&dir, 9, &c).unwrap();
        assert_eq!(answer(&dir, 10, true)["lost"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
