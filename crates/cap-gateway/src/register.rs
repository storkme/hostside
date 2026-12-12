//! `register.sock`: the runner's side of the slot table (proposal 0004,
//! §7.4; proposal 0005, `H-16`).
//!
//! One peer may speak here: the runner, by its uid, checked from the kernel
//! before a byte is read. It sends JSON lines and gets one line back for
//! each:
//!
//! - `{"op":"sync","slots":[…]}` → `{"ok":true}`
//! - `{"op":"set","slot":…,"uid":…,"generation":…,"principal":{…},"grants":{…}}`
//!   → `{"ok":true}` or `{"ok":false,"error":"…"}`
//! - `{"op":"clear","slot":…}` → `{"ok":true,"caps":{…}}`
//! - `{"op":"counts","slot":…}` → `{"ok":true,"caps":{…}}`: the counters so far, as `clear`
//!   would answer them, the slot left held (HS-59: a running session's, for its own client)
//!
//! The connection's end is the runner's end, as far as this side can know:
//! every slot it wrote is removed and every call under them ends.

use std::sync::atomic::Ordering;
use std::sync::Arc;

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

fn answer(gw: &Gateway, conn: u64, line: &[u8]) -> Value {
    let Ok(Value::Object(mut msg)) = serde_json::from_slice::<Value>(line) else {
        return no("not a JSON object");
    };
    let op = msg.remove("op");
    match op.as_ref().and_then(Value::as_str) {
        Some("sync") => {
            let slots = match msg.remove("slots") {
                Some(Value::Array(slots)) => slots,
                None => Vec::new(),
                Some(_) => return no("slots: not a list"),
            };
            let asked = slots.len();
            let rejected = gw.table.sync(conn, slots, &gw.menu);
            if rejected > 0 {
                gw.metrics.sync_rejected.fetch_add(rejected, Ordering::Relaxed);
                tracing::error!(conn, rejected, "sync: slots or grants the menu does not allow were left out");
            }
            tracing::info!(conn, asked, held = gw.table.len(), "sync");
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
