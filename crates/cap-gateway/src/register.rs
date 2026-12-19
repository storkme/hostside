//! `register.sock`: the runner's side of the slot table (proposal 0004,
//! §7.4; proposal 0005, `H-16`).
//!
//! One peer may speak here: the runner, by its uid, checked from the kernel
//! before a byte is read. It sends JSON lines and gets one line back for
//! each:
//!
//! - `{"op":"claim","instance":n,"slots":[[slot,generation],…]}` → `{"ok":true}` or
//!   `{"ok":false,"error":"claim: another runner holds the registration"}`:
//!   the table keeps the slots named, each as it is, and no other; the
//!   connection becomes the one whose words count. `instance` is the runner
//!   process's own number, and a slot is kept only when the record was set
//!   under it (docs/cap.md, *`register.sock`*). One that is not a list of
//!   such pairs, names a slot twice, or comes without an unsigned `instance`,
//!   is refused whole and changes nothing. So is one under another
//!   `instance` while a connection that has claimed and not ended stands:
//!   one runner process holds the registration at a time (`table.rs`), and
//!   that connection's end lets the next one's claim in
//! - `{"op":"set","slot":…,"uid":…,"generation":…,"principal":{…},"grants":{…},"own_grants":[…],"own":{…}|null}`
//!   → `{"ok":true}` or `{"ok":false,"error":"…"}`. The `own` part is a trusted
//!   client's own capabilities (proposal 0013, `crate::own`): judged whole
//!   before anything is touched, refused whole in closed words
//!   (`own: <where>: <word>`), absent is refused and `null`
//!   removes it. A granted name says its supplier by its field (HS-206):
//!   `grants` is the menu's alone, and `own_grants` (required, `[]` when
//!   none) names the part's capabilities granted, each one the part on the
//!   same line has, or the set is refused whole
//! - `{"op":"clear","slot":…}` → `{"ok":true,"caps":{…}}`
//! - `{"op":"counts","slot":…}` → `{"ok":true,"caps":{…}}`: the counters so far, as `clear`
//!   would answer them, the slot left held (HS-59: a running session's, for its own client)
//!
//! A line is at most [`LINE_MAX`]; on a longer one the connection ends, with
//! no answer. The runner bounds what it writes, and after a `claim` sends one
//! `set` a slot: a line a sandbox, never the whole table in one (docs/cap.md).
//!
//! The connection's end is the runner's end, as far as this side can know:
//! every slot it owns, the ones it wrote and the ones a `claim` handed to
//! it, is removed and every call under them ends, and its claim is forgotten:
//! that is what lets the next runner process's claim in.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use crate::serve::Gateway;
use crate::table::RawSlot;

/// The longest line taken, as the runner bounds its own.
pub const LINE_MAX: usize = 256 << 10;

pub async fn serve(gw: Arc<Gateway>, listener: UnixListener, runner_uid: u32) {
    let mut next_conn = 1u64;
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                tracing::warn!(error = %e.kind(), "register.sock: accept failed");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == runner_uid => {}
            Ok(cred) => {
                tracing::warn!(uid = cred.uid(), "register.sock: a peer that is not the runner, closed unread");
                continue;
            }
            Err(_) => continue,
        }
        let conn = next_conn;
        next_conn += 1;
        tokio::spawn(one(Arc::clone(&gw), stream, conn));
    }
}

async fn one(gw: Arc<Gateway>, stream: UnixStream, conn: u64) {
    gw.metrics.register_connections.fetch_add(1, Ordering::Relaxed);
    tracing::info!(conn, "the runner connected to register.sock");
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    let mut stop = gw.stop.subscribe();
    loop {
        line.clear();
        let read = tokio::select! {
            r = read_line(&mut reader, &mut line) => r,
            _ = crate::table::cancelled(&mut stop) => break,
        };
        match read {
            Ok(true) => {}
            Ok(false) => break,
            Err(()) => {
                tracing::warn!(conn, "register.sock: a line over 256 KiB or unreadable; closing");
                break;
            }
        }
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let mut reply = serde_json::to_vec(&answer(&gw, conn, &line)).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        reply.push(b'\n');
        if writer.write_all(&reply).await.is_err() {
            break;
        }
    }
    let gone = gw.table.drop_conn(conn);
    gw.metrics.register_connections.fetch_sub(1, Ordering::Relaxed);
    tracing::info!(conn, slots = gone, "a registration connection ended: the slots it held are cleared");
}

/// Reads one line into `line`, without its newline. `Ok(false)` at a clean
/// end; `Err` for a line over [`LINE_MAX`], an end mid-line, or a read error.
async fn read_line(reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>, line: &mut Vec<u8>) -> Result<bool, ()> {
    loop {
        let buf = reader.fill_buf().await.map_err(|_| ())?;
        if buf.is_empty() {
            return if line.is_empty() { Ok(false) } else { Err(()) };
        }
        match buf.iter().position(|b| *b == b'\n') {
            Some(i) => {
                if line.len() + i > LINE_MAX {
                    return Err(());
                }
                line.extend_from_slice(&buf[..i]);
                reader.consume(i + 1);
                return Ok(true);
            }
            None => {
                let n = buf.len();
                if line.len() + n > LINE_MAX {
                    return Err(());
                }
                line.extend_from_slice(buf);
                reader.consume(n);
            }
        }
    }
}

fn no(error: &str) -> Value {
    json!({ "ok": false, "error": error })
}

/// The `claim` op as the runner sends it: every slot it holds, each with the
/// generation it last set it with. `instance` is read apart, before this, so
/// that its refusal is named as its own ([`answer`]). Read before anything is
/// touched, so a list that is not `[slot, generation]` pairs is refused whole
/// (`deny_unknown_fields` and the tuple together: a pair of another length, a
/// float, a negative number, a slot over `u16` or a key beside `slots`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    slots: Vec<(u16, u64)>,
}

impl Claim {
    /// Each slot once: a list naming one twice is refused whole too.
    fn once_each(&self) -> bool {
        let mut seen = HashSet::with_capacity(self.slots.len());
        self.slots.iter().all(|(slot, _)| seen.insert(*slot))
    }
}

fn answer(gw: &Gateway, conn: u64, line: &[u8]) -> Value {
    let Ok(Value::Object(mut msg)) = serde_json::from_slice::<Value>(line) else {
        return no("not a JSON object");
    };
    let op = msg.remove("op");
    match op.as_ref().and_then(Value::as_str) {
        Some("claim") => {
            // `instance` apart, and first: a claim without it, or with one that is not an unsigned
            // integer (a string, a negative number, a float), is refused whole, as a malformed
            // list is, and nothing is touched.
            let Some(instance) = msg.remove("instance").and_then(|v| v.as_u64()) else {
                return no("claim: instance: not an unsigned integer");
            };
            let claim: Claim = match serde_json::from_value(Value::Object(msg)) {
                Ok(claim) => claim,
                Err(_) => return no("claim: slots: not [slot, generation] pairs"),
            };
            if !claim.once_each() {
                return no("claim: a slot twice");
            }
            let asked = claim.slots.len();
            let removed = match gw.table.claim(conn, instance, &claim.slots) {
                Ok(removed) => removed,
                Err(reason) => {
                    // Another runner process holds the registration: nothing changed (`table.rs`). The
                    // reason is the gateway's closed phrase, and no instance with it.
                    tracing::warn!(conn, asked, reason, "claim refused");
                    return no(&format!("claim: {reason}"));
                }
            };
            tracing::info!(conn, asked, removed, held = gw.table.len(), "claim");
            json!({ "ok": true })
        }
        Some("set") => {
            let raw: RawSlot = match serde_json::from_value(Value::Object(msg)) {
                Ok(raw) => raw,
                Err(_) => return no("set: not a slot"),
            };
            let (slot, grants) = (raw.slot, raw.grants.len());
            match gw.table.set(conn, raw, &gw.menu) {
                Ok(()) => {
                    tracing::info!(conn, slot, grants, "set");
                    json!({ "ok": true })
                }
                Err(e) => {
                    // The reason's last word alone: closed, and no name with it.
                    tracing::warn!(conn, slot, reason = e.rsplit(' ').next().unwrap_or(""), "set refused");
                    no(&e)
                }
            }
        }
        Some("clear") => {
            let Some(slot) = msg.get("slot").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()) else {
                return no("clear: no slot");
            };
            match gw.table.clear(conn, slot) {
                Ok(caps) => {
                    tracing::info!(conn, slot, "clear");
                    json!({ "ok": true, "caps": caps })
                }
                Err(e) => no(&e),
            }
        }
        Some("counts") => {
            let Some(slot) = msg.get("slot").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok()) else {
                return no("counts: no slot");
            };
            // Asked at every read of a running sandbox's counts: not logged, as a read.
            match gw.table.counts(conn, slot) {
                Ok(caps) => json!({ "ok": true, "caps": caps }),
                Err(e) => no(&e),
            }
        }
        _ => no("unknown op"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serve::Gateway;
    use crate::table::Lookup;
    use std::collections::BTreeMap;

    /// A gateway with an empty menu: enough to answer `register.sock`'s lines, as `set` with no
    /// grant asks nothing of the menu.
    fn gateway() -> (tempfile::TempDir, Arc<Gateway>) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(&dir.path().join("audit.db"), 30).unwrap();
        let net = crate::net::Net::build(&BTreeMap::new()).unwrap();
        (dir, Gateway::new(crate::table::Menu::new(), BTreeMap::new(), net, store))
    }

    fn line(v: Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    /// Every claim names its runner process (`instance`: docs/cap.md, *`register.sock`*): the
    /// runner process of the tests here.
    const RUNNER: u64 = 1;

    #[test]
    fn a_malformed_claim_is_refused_and_changes_nothing_and_sync_is_unknown() {
        let (_dir, gw) = gateway();
        let set = json!({"op":"set","slot":7,"uid":920007,"generation":1,"principal":{"client":"a","sandbox":"s","session":"1"},"grants":{},"own_grants":[],"own":null});
        // As the runner does: a claim, then its sets.
        assert_eq!(answer(&gw, 1, &line(json!({"op":"claim","instance":RUNNER,"slots":[]}))), json!({ "ok": true }));
        assert_eq!(answer(&gw, 1, &line(set.clone())), json!({ "ok": true }));
        let held = || matches!(gw.table.lookup(920007, "a.read"), Lookup::NotGranted(_)) && gw.table.generation(7) == Some(1);
        assert!(held());
        for bad in [
            json!({"op":"claim"}),
            json!({"op":"claim","instance":RUNNER,"slots":{}}),
            json!({"op":"claim","instance":RUNNER,"slots":[7]}),
            json!({"op":"claim","instance":RUNNER,"slots":[[7]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[[7,1,1]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[["7",1]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[[7,-1]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[[7,1.5]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[[65536,1]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[[7,1],[7,1]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[[7,1],[7,2]]}),
            json!({"op":"claim","instance":RUNNER,"slots":[],"extra":1}),
            // No `instance`, or one that is not an unsigned integer: refused whole, as a malformed
            // list is, naming the field.
            json!({"op":"claim","slots":[[7,1]]}),
            json!({"op":"claim","instance":null,"slots":[]}),
            json!({"op":"claim","instance":"1","slots":[]}),
            json!({"op":"claim","instance":-1,"slots":[]}),
            json!({"op":"claim","instance":1.0,"slots":[]}),
            json!({"op":"claim","instance":true,"slots":[]}),
            json!({"op":"claim","instance":[1],"slots":[]}),
        ] {
            let reply = answer(&gw, 2, &line(bad.clone()));
            assert_eq!(reply["ok"], json!(false), "{bad}: {reply}");
            assert!(reply["error"].as_str().is_some_and(|e| e.starts_with("claim: ")), "{bad}: {reply}");
            if bad.get("instance").is_none_or(|v| !v.is_u64()) {
                assert_eq!(reply["error"], "claim: instance: not an unsigned integer", "{bad}");
            }
            assert!(held() && gw.table.len() == 1, "{bad}: the table is unchanged");
            // Connection 2 did not become the one whose words count.
            assert_eq!(answer(&gw, 2, &line(json!({"op":"clear","slot":7}))), json!({ "ok": false, "error": "stale connection" }), "{bad}");
        }
        // `sync` is gone: an old runner's line is an unknown op, and registers nothing.
        assert_eq!(answer(&gw, 2, &line(json!({"op":"sync","slots":[set]}))), json!({ "ok": false, "error": "unknown op" }));
        assert!(held());
    }

    /// One runner process at a time (docs/cap.md, *`register.sock`*; `table.rs`). While
    /// connection 1, which has claimed, has not ended, a claim from connection 2 under another
    /// `instance` is refused whole, in the decided words, and nothing changes: connection 1's
    /// slot stands, connection 1 still has the say and connection 2 has none. Connection 1's
    /// end lets connection 2's claim in, and from there the list judges the table as ever.
    #[test]
    fn a_claim_under_another_instance_is_refused_until_the_holder_connection_has_ended() {
        let (_dir, gw) = gateway();
        let set = json!({"op":"set","slot":7,"uid":920007,"generation":1,"principal":{"client":"a","sandbox":"s","session":"1"},"grants":{},"own_grants":[],"own":null});
        let held = || matches!(gw.table.lookup(920007, "a.read"), Lookup::NotGranted(_)) && gw.table.generation(7) == Some(1);
        let stale = json!({ "ok": false, "error": "stale connection" });
        let other = |slots: Value| json!({"op":"claim","instance":RUNNER + 1,"slots":slots});
        let refused = json!({ "ok": false, "error": "claim: another runner holds the registration" });

        // Runner A: connection 1, a claim, then its set.
        assert_eq!(answer(&gw, 1, &line(json!({"op":"claim","instance":RUNNER,"slots":[]}))), json!({ "ok": true }));
        assert_eq!(answer(&gw, 1, &line(set.clone())), json!({ "ok": true }));
        assert!(held());

        // Runner B: connection 2, while connection 1 has not ended. Refused whole, and nothing changes.
        assert_eq!(answer(&gw, 2, &line(other(json!([[7,1]])))), refused);
        assert_eq!(answer(&gw, 2, &line(other(json!([])))), refused, "an empty list would clear A's table");
        assert!(held() && gw.table.len() == 1, "nothing changed");
        // A still has the say, and B none: B's set and clear are a stale connection's.
        assert_eq!(answer(&gw, 1, &line(set.clone())), json!({ "ok": true }));
        assert_eq!(answer(&gw, 2, &line(json!({"op":"set","slot":8,"uid":920008,"generation":1,"principal":{"client":"b","sandbox":"t","session":"2"},"grants":{},"own_grants":[],"own":null}))), stale);
        assert_eq!(answer(&gw, 2, &line(json!({"op":"clear","slot":7}))), stale);
        assert!(held() && gw.table.len() == 1, "and B's words registered nothing");

        // Connection 1's end: its slot and its claim with it. B's claim is taken, and keeps
        // nothing of A's slot, which went with A's connection; B's own set under the uid A had
        // registered is what stands from here.
        assert_eq!(gw.table.drop_conn(1), 1);
        assert!(!held());
        assert_eq!(answer(&gw, 2, &line(other(json!([[7,1]])))), json!({ "ok": true }));
        assert!(!held());
        assert_eq!(answer(&gw, 2, &line(set.clone())), json!({ "ok": true }));
        assert!(held());

        // The same process on its next connection keeps what it set, at the generation it set it;
        // at another generation the slot goes.
        assert_eq!(answer(&gw, 3, &line(other(json!([[7,1]])))), json!({ "ok": true }));
        assert!(held(), "kept as it was");
        assert_eq!(answer(&gw, 3, &line(other(json!([[7,2]])))), json!({ "ok": true }));
        assert!(matches!(gw.table.lookup(920007, "a.read"), Lookup::Nobody));
        // And an empty one clears it.
        assert_eq!(answer(&gw, 3, &line(set)), json!({ "ok": true }));
        assert_eq!(answer(&gw, 4, &line(other(json!([])))), json!({ "ok": true }));
        assert!(gw.table.is_empty());
    }
}
