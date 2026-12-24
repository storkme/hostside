//! What a delete keeps: a deleted guest's console, for the time the broker asked
//! (`DELETE /v1/vms/{id}?keep_until_ms=…`); and that of a create whose boot failed, for a day
//! ([`FAILED_BOOT_KEPT_MS`]). In `<state_dir>/kept/<id>/`: its `console.log`
//! and `console.cut` as the guest's directory had them, and `kept.json`, the runner's own
//! record of when it was kept and until when. Root's, 0700 and 0600, never logged.
//!
//! The pool is bounded by `limits.consoles_kept_max_bytes`: the sum of the kept consoles'
//! sizes, each entry counted [`ENTRY_BYTES`] more for what it holds besides (so entries of
//! empty consoles are bounded in number too). Past it failed boots' go first, whatever their
//! age, then the oldest kept: a deleted guest's console was promised to its client until its
//! time, and a failed boot's to nobody, so failing creates never push a promised one out. An entry past
//! its time goes at the next trim (every keep, the runner's start, once a minute) or the next
//! read of it. The caller holds the runtime's pool lock around every function here, so a
//! keep, a trim and a read never cross.
//!
//! A keep is built aside, in `kept/.<id>.new`, and renamed into place: its record first, then
//! the mark, then the console. A runner that dies in a keep leaves either a `.new` that holds
//! the console with its record, which the next trim (the start's) finishes as the keep would
//! have, or one without the console, which goes: the console is then still in the guest's
//! directory, as the delete that failed with the runner left it, and the mark, if it had
//! moved, is put back beside it first. A keep that fails puts back what it moved the same
//! way. A create of an id removes its entry and any `.new` of it, so nothing of an earlier
//! guest of the id is finished into an entry later.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::console;
use crate::id::valid_id;

/// The pool's directory: `<state_dir>/kept`.
pub fn root(state_dir: &Path) -> PathBuf {
    state_dir.join("kept")
}

/// One kept guest's directory: `<state_dir>/kept/<id>`.
pub fn dir(state_dir: &Path, id: &str) -> PathBuf {
    root(state_dir).join(id)
}

const RECORD: &str = "kept.json";

/// What an entry costs the pool besides its console's bytes: its directory, its record and
/// its mark, a block each at most, rounded up.
pub const ENTRY_BYTES: u64 = 4096;

/// How long the console of a create whose boot failed is kept, in ms: a day. The runner's own
/// constant, since no delete of such a guest ever comes to say until when.
pub const FAILED_BOOT_KEPT_MS: i64 = 24 * 60 * 60 * 1000;

/// `kept.json`: the wall clock, in ms since the epoch.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// When it was kept, by the wall clock, or the newest kept's if the clock had
    /// stepped back since: the pool's order, oldest first out.
    pub at_ms: i64,
    /// Until when: past it the entry goes.
    pub until_ms: i64,
    /// A create's whose boot failed: the first to go past the pool's cap. Written only when so.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed_boot: bool,
}

/// An entry of the pool, as a trim sees it.
#[derive(Clone, Debug)]
struct Entry {
    id: String,
    record: Record,
    bytes: u64,
}

/// Moves the console of the guest whose directory is `from` into the pool as `id`'s, until
/// `until_ms`. Nothing is moved when there is no console there (an earlier keep of the same
/// delete took it): an entry already kept stays. An entry of the id that is there is replaced.
/// The caller holds the guest's console lock as well. Whether a console was kept, and its size.
pub fn keep(state_dir: &Path, id: &str, from: &Path, at_ms: i64, until_ms: i64) -> io::Result<Option<u64>> {
    keep_as(state_dir, id, from, Record { at_ms, until_ms, failed_boot: false })
}

/// [`keep`] for a create whose boot failed, for [`FAILED_BOOT_KEPT_MS`].
pub fn keep_failed_boot(state_dir: &Path, id: &str, from: &Path, at_ms: i64) -> io::Result<Option<u64>> {
    keep_as(state_dir, id, from, Record { at_ms, until_ms: at_ms.saturating_add(FAILED_BOOT_KEPT_MS), failed_boot: true })
}

fn keep_as(state_dir: &Path, id: &str, from: &Path, record: Record) -> io::Result<Option<u64>> {
    if !valid_id(id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "an id is ^[a-z0-9][a-z0-9-]{0,39}$"));
    }
    let log = from.join(console::LOG);
    let bytes = match std::fs::symlink_metadata(&log) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => return Err(io::Error::other("the console is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let root = root(state_dir);
    make_private_dir(&root)?;
    // Built aside and renamed into place, so an entry is whole or not there. The console
    // moves last: a `.new` that has it has its record and its mark (the module's doc).
    let tmp = root.join(format!(".{id}.new"));
    remove_any(&tmp)?;
    make_private_dir(&tmp)?;
    // The pool's order is the order of the keeps, strictly: a wall clock that stepped back
    // since the newest entry was kept (a time sync does), or two keeps in one millisecond, do
    // not put this one before it or beside it (a tie would fall to the ids).
    let at_ms = newest_at_ms(&root, id).map_or(record.at_ms, |newest| record.at_ms.max(newest.saturating_add(1)));
    let record = Record { at_ms, ..record };
    let built = (|| -> io::Result<()> {
        write_private(&tmp.join(RECORD), &serde_json::to_vec(&record).expect("a record serializes"))?;
        match std::fs::rename(from.join(console::CUT), tmp.join(console::CUT)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        std::fs::rename(&log, tmp.join(console::LOG))?;
        finish(state_dir, id, &tmp)
    })();
    if let Err(e) = built {
        let _ = put_back(&tmp, from);
        let _ = remove_any(&tmp);
        return Err(e);
    }
    Ok(Some(bytes))
}

/// The latest `at_ms` of the whole entries of the pool other than `id`'s, a keep a runner died
/// in included (a trim may yet finish it).
fn newest_at_ms(root: &Path, id: &str) -> Option<i64> {
    std::fs::read_dir(root)
        .ok()?
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            let other = |n: &str| n != id;
            name.to_str().is_some_and(|n| valid_id(n) && other(n)) || unfinished(&name).is_some_and(other)
        })
        .filter_map(|e| whole(&e.path()).map(|(r, _)| r.at_ms))
        .max()
}

/// The kept console of `id`, if the pool has it and its time has not passed (one past it goes
/// now). `keep` and `tail` as [`console::read`].
pub fn read(state_dir: &Path, id: &str, now_ms: i64, keep: u64, tail: Option<u64>) -> io::Result<Option<console::Snapshot>> {
    if !valid_id(id) {
        return Ok(None);
    }
    let at = dir(state_dir, id);
    let Some(record) = record_of(&at) else {
        return Ok(None);
    };
    if record.until_ms <= now_ms {
        remove_any(&at)?;
        return Ok(None);
    }
    console::read(&at, keep, tail)
}

/// Removes `id`'s entry, and a `.new` of it a keep left, if there are any (a create of the id:
/// a new guest starts with none, and no trim finishes an earlier guest's keep as its).
pub fn remove(state_dir: &Path, id: &str) -> io::Result<()> {
    if !valid_id(id) {
        return Ok(());
    }
    remove_any(&root(state_dir).join(format!(".{id}.new")))?;
    remove_any(&dir(state_dir, id))
}

/// What a keep that did not finish had moved out of the guest's directory `to` into its
/// `.new`, put back if `to` is still there: the console when `to` has none, then the mark
/// beside that console, when it went back or never left and `to` has no mark (a console whose
/// start was dropped stays marked). A console `to` has that is not the one in the `.new` (a
/// boot's since) is not this mark's: it is left alone, and the mark goes with the `.new`.
fn put_back(tmp: &Path, to: &Path) -> io::Result<()> {
    if !std::fs::symlink_metadata(to).is_ok_and(|m| m.is_dir()) {
        return Ok(());
    }
    let there = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    if there(&tmp.join(console::LOG)) && !there(&to.join(console::LOG)) {
        std::fs::rename(tmp.join(console::LOG), to.join(console::LOG))?;
    }
    if there(&tmp.join(console::CUT)) && !there(&tmp.join(console::LOG)) && there(&to.join(console::LOG)) && !there(&to.join(console::CUT)) {
        std::fs::rename(tmp.join(console::CUT), to.join(console::CUT))?;
    }
    Ok(())
}

/// The directory of the guest of `id`, where its console is while it is not kept.
fn guest_dir(state_dir: &Path, id: &str) -> PathBuf {
    let log = crate::jail::Jail::console_path(state_dir, id);
    log.parent().map(Path::to_path_buf).unwrap_or(log)
}

/// A keep's `.new`, renamed into place as `id`'s entry (one that is there is replaced).
fn finish(state_dir: &Path, id: &str, tmp: &Path) -> io::Result<()> {
    let at = dir(state_dir, id);
    remove_any(&at)?;
    std::fs::rename(tmp, &at)
}

/// What a trim did: keeps a runner died in that it finished, entries gone past their time,
/// entries gone for the pool's cap, what was not a whole entry (a keep a runner died in
/// before its console moved), what could not be removed or finished (each logged; the pass
/// went on past it), and the bytes left, [`ENTRY_BYTES`] an entry included.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Trimmed {
    pub finished: usize,
    pub expired: usize,
    pub over_cap: usize,
    pub broken: usize,
    pub failed: usize,
    pub bytes: u64,
}

/// A directory that is a whole entry: its record, and its console as a regular file (its
/// size).
fn whole(at: &Path) -> Option<(Record, u64)> {
    let record = record_of(at)?;
    let m = std::fs::symlink_metadata(at.join(console::LOG)).ok().filter(|m| m.is_file())?;
    Some((record, m.len()))
}

/// A keep's `.new`, by its name: the id it was for.
fn unfinished(name: &std::ffi::OsStr) -> Option<&str> {
    name.to_str()?.strip_prefix('.')?.strip_suffix(".new").filter(|id| valid_id(id))
}

/// A keep a runner died in is finished, if its console had moved and its time is to come;
/// one that is not has what it moved put back in the guest's directory, if that is still
/// there ([`put_back`]: a failure leaves it to go with the `.new`, the mark lost); then every
/// entry past its time goes, and whatever is not an entry; then, while the pool
/// holds more than `max_bytes` (each entry its console and [`ENTRY_BYTES`]), the oldest kept
/// goes, every failed boot's before any other. One entry that cannot be removed or finished is logged and counted in `failed`, and the
/// pass goes on with the rest: it never stops the expiry of the entries after it. A keep that
/// cannot be finished stays as it is, its console with it, for the next pass; what will not go
/// is still on the disk, so what is left of it counts towards the cap and in `bytes`. Under the
/// pool's lock a keep never runs beside a trim, so a `.new` a trim finds is a dead keep's.
pub fn trim(state_dir: &Path, now_ms: i64, max_bytes: u64) -> io::Result<Trimmed> {
    let root = root(state_dir);
    let mut out = Trimmed::default();
    let names: Vec<std::ffi::OsString> = match std::fs::read_dir(&root) {
        Ok(e) => e.flatten().map(|e| e.file_name()).collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    // Bytes on the disk that this pass could not take away.
    let mut stuck: u64 = 0;
    // Keeps that could not be finished: left as they are, not taken for broken below.
    let mut not_finished: Vec<&std::ffi::OsString> = Vec::new();
    for name in &names {
        let Some(id) = unfinished(name) else { continue };
        let tmp = root.join(name);
        match whole(&tmp) {
            Some((r, bytes)) if r.until_ms > now_ms => match finish(state_dir, id, &tmp) {
                Ok(()) => out.finished += 1,
                Err(e) => {
                    tracing::warn!(id, error = %e, "a keep a runner died in was not finished");
                    out.failed += 1;
                    stuck = stuck.saturating_add(bytes.saturating_add(ENTRY_BYTES));
                    not_finished.push(name);
                }
            },
            _ => {
                let _ = put_back(&tmp, &guest_dir(state_dir, id));
            }
        }
    }
    let mut live: Vec<Entry> = Vec::new();
    // What goes, or is logged and counted when it will not (the entry stays for the next pass).
    let remove = |path: &Path, out: &mut Trimmed, count: fn(&mut Trimmed)| match remove_any(path) {
        Ok(()) => {
            count(out);
            true
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "a kept entry was not removed");
            out.failed += 1;
            false
        }
    };
    for entry in std::fs::read_dir(&root)?.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if not_finished.contains(&&name) {
            continue;
        }
        let id = name.to_str().filter(|n| valid_id(n));
        let whole = id.and_then(|id| {
            let (record, bytes) = whole(&path)?;
            Some(Entry { id: id.to_string(), record, bytes: bytes.saturating_add(ENTRY_BYTES) })
        });
        match whole {
            Some(e) if e.record.until_ms > now_ms => live.push(e),
            Some(_) => {
                if !remove(&path, &mut out, |o| o.expired += 1) {
                    stuck = stuck.saturating_add(left(&path));
                }
            }
            // Not whole (a keep's leftovers, or what a removal that stopped half-way left):
            // what will not go still counts, as much of it as is there.
            None => {
                if !remove(&path, &mut out, |o| o.broken += 1) {
                    stuck = stuck.saturating_add(left(&path));
                }
            }
        }
    }
    live.sort_by(|a, b| (!a.record.failed_boot, a.record.at_ms, &a.id).cmp(&(!b.record.failed_boot, b.record.at_ms, &b.id)));
    let mut total: u64 = live.iter().map(|e| e.bytes).sum::<u64>().saturating_add(stuck);
    for e in &live {
        if total <= max_bytes {
            break;
        }
        match remove_any(&dir(state_dir, &e.id)) {
            Ok(()) => {
                total -= e.bytes;
                out.over_cap += 1;
            }
            Err(err) => {
                tracing::warn!(id = %e.id, error = %err, "a kept entry was not removed");
                out.failed += 1;
                // A removal can stop half-way: what is left is what counts.
                total = total.saturating_sub(e.bytes).saturating_add(left(&dir(state_dir, &e.id)));
            }
        }
    }
    out.bytes = total;
    Ok(out)
}

/// What a removal that stopped half-way left at `at`, as the pool counts it: its console if
/// that is still there (with or without its record) and [`ENTRY_BYTES`] while the directory
/// is; 0 when nothing is.
fn left(at: &Path) -> u64 {
    if !std::fs::symlink_metadata(at).is_ok_and(|m| m.is_dir()) {
        return 0;
    }
    let console = std::fs::symlink_metadata(at.join(console::LOG)).ok().filter(|m| m.is_file()).map_or(0, |m| m.len());
    console.saturating_add(ENTRY_BYTES)
}

fn record_of(at: &Path) -> Option<Record> {
    let m = std::fs::symlink_metadata(at).ok()?;
    if !m.is_dir() {
        return None;
    }
    let bytes = std::fs::read(at.join(RECORD)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Whatever holds the name goes: a directory with what is in it (nothing in it followed), or
/// a file or a link as one.
fn remove_any(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
    }
}

fn make_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let m = std::fs::symlink_metadata(path)?;
            if !m.is_dir() {
                return Err(io::Error::other(format!("{} is not a directory", path.display())));
            }
            Ok(())
        }
        r => r,
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guest_with_console(state: &Path, id: &str, bytes: &[u8], cut: bool) -> PathBuf {
        let d = state.join("vms").join(id);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(console::LOG), bytes).unwrap();
        if cut {
            std::fs::write(d.join(console::CUT), b"").unwrap();
        }
        d
    }

    #[test]
    fn a_kept_console_is_read_until_its_time() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        let g = guest_with_console(state, "v-1", b"kernel panic", true);
        assert_eq!(keep(state, "v-1", &g, 1_000, 5_000).unwrap(), Some(12));
        assert!(!g.join(console::LOG).exists() && !g.join(console::CUT).exists(), "moved, not copied");
        let r = read(state, "v-1", 4_999, 1 << 20, None).unwrap().unwrap();
        assert_eq!(r.bytes, b"kernel panic");
        assert!(r.cut, "the mark came with it");
        assert_eq!(read(state, "v-1", 4_999, 1 << 20, Some(5)).unwrap().unwrap().bytes, b"panic");
        assert_eq!(read(state, "v-2", 4_999, 1 << 20, None).unwrap(), None);
        // A second keep of the same delete finds nothing to move: the entry stays.
        assert_eq!(keep(state, "v-1", &g, 2_000, 9_000).unwrap(), None);
        assert!(read(state, "v-1", 4_999, 1 << 20, None).unwrap().is_some());
        // Past its time it is gone, and the read takes it away.
        assert_eq!(read(state, "v-1", 5_000, 1 << 20, None).unwrap(), None);
        assert!(!dir(state, "v-1").exists());
        use std::os::unix::fs::PermissionsExt;
        let g = guest_with_console(state, "v-3", b"x", false);
        keep(state, "v-3", &g, 1, 10).unwrap();
        assert_eq!(std::fs::metadata(root(state)).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(dir(state, "v-3")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(dir(state, "v-3").join(RECORD)).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!read(state, "v-3", 2, 16, None).unwrap().unwrap().cut);
    }

    #[test]
    fn a_failed_boots_console_goes_before_any_a_delete_kept() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        let one = ENTRY_BYTES + 10;
        let there = || {
            let mut ids: Vec<String> = std::fs::read_dir(root(state)).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            ids.sort();
            ids
        };
        // Two promised ones, the oldest in the pool, and room for three in all.
        for (id, at) in [("d-1", 1_000), ("d-2", 2_000)] {
            keep(state, id, &guest_with_console(state, id, &[b'd'; 10], false), at, 100_000).unwrap();
        }
        // However many boots fail after them, the promised stay; of the failed, the newest does.
        for n in 1..=5 {
            let id = format!("f-{n}");
            keep_failed_boot(state, &id, &guest_with_console(state, &id, &[b'f'; 10], false), 3_000 + n).unwrap();
            trim(state, 4_000, 3 * one).unwrap();
            assert_eq!(there(), ["d-1", "d-2", id.as_str()]);
        }
        // A promised one takes the failed one's room, though it is the newer of the two kept last.
        keep(state, "d-3", &guest_with_console(state, "d-3", &[b'd'; 10], false), 5_000, 100_000).unwrap();
        trim(state, 5_000, 3 * one).unwrap();
        assert_eq!(there(), ["d-1", "d-2", "d-3"]);
        // A pool full of promised ones has no room for a failed boot's, one full console or not.
        keep_failed_boot(state, "f-6", &guest_with_console(state, "f-6", &[b'f'; 9_000], false), 6_000).unwrap();
        let r = trim(state, 6_000, 3 * one).unwrap();
        assert_eq!((r.over_cap, r.bytes), (1, 3 * one));
        assert_eq!(there(), ["d-1", "d-2", "d-3"]);
        // A promised console's record is as it was before there were failed boots' beside them.
        let record = std::fs::read_to_string(dir(state, "d-1").join(RECORD)).unwrap();
        assert_eq!(record, r#"{"at_ms":1000,"until_ms":100000}"#);
    }

    #[test]
    fn a_clock_that_stepped_back_does_not_reorder_the_pool() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        // v-2 is kept first, then v-1 after the clock stepped back: the ids sort the other way.
        for (id, at) in [("v-2", 5_000), ("v-1", 3_900)] {
            let g = guest_with_console(state, id, &[b'x'; 10], false);
            keep(state, id, &g, at, 100_000).unwrap();
        }
        assert_eq!(record_of(&dir(state, "v-1")).unwrap().at_ms, 5_001, "kept after v-2, whatever the clock said, and not beside it");
        // Over the cap by one entry: v-2, the earlier keep, goes.
        let r = trim(state, 0, 4096 + 10 + 1).unwrap();
        assert_eq!(r.over_cap, 1);
        assert!(!dir(state, "v-2").exists() && dir(state, "v-1").exists());
    }

    #[test]
    fn a_trim_goes_on_past_an_entry_it_cannot_remove() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        for n in 1..=6 {
            let id = format!("v-{n}");
            let g = guest_with_console(state, &id, b"x", false);
            keep(state, &id, &g, 1, 50).unwrap();
        }
        // v-3 cannot be emptied: its directory is read-only.
        let bad = dir(state, "v-3");
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o555)).unwrap();
        let can_still_write = std::fs::write(bad.join("probe"), b"").is_ok(); // root ignores the mode
        let r = trim(state, 100, 1 << 20).unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        if can_still_write {
            return;
        }
        // What would not go is still on the disk: its bytes are counted.
        assert_eq!(r, Trimmed { expired: 5, failed: 1, bytes: 1 + ENTRY_BYTES, ..Trimmed::default() });
        for n in [1, 2, 4, 5, 6] {
            assert!(!dir(state, &format!("v-{n}")).exists(), "v-{n}, past its time, went");
        }
        assert!(bad.exists(), "the one that would not go stays for the next pass");
        // The next pass takes it once it can.
        assert_eq!(trim(state, 100, 1 << 20).unwrap(), Trimmed { expired: 1, ..Trimmed::default() });
    }

    #[test]
    fn a_broken_entry_that_will_not_go_is_counted() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        // What a removal that stopped half-way left: a console without its record, and a
        // directory that cannot be emptied.
        let at = dir(state, "v-4");
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join(console::LOG), [b'x'; 10]).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o555)).unwrap();
        let can_still_write = std::fs::write(at.join("probe"), b"").is_ok(); // root ignores the mode
        let r = trim(state, 100, 1 << 20).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        if can_still_write {
            return;
        }
        assert_eq!(r, Trimmed { failed: 1, bytes: 10 + ENTRY_BYTES, ..Trimmed::default() });
    }

    #[test]
    fn what_a_removal_left_is_counted_record_or_not() {
        let t = tempfile::tempdir().unwrap();
        let at = t.path().join("v-9");
        assert_eq!(left(&at), 0, "nothing there");
        std::fs::create_dir_all(&at).unwrap();
        assert_eq!(left(&at), ENTRY_BYTES, "an empty directory");
        // Its record went, its console did not.
        std::fs::write(at.join(console::LOG), [b'x'; 10]).unwrap();
        assert_eq!(left(&at), 10 + ENTRY_BYTES);
        std::fs::write(at.join(RECORD), serde_json::to_vec(&Record { at_ms: 1, until_ms: 2, failed_boot: false }).unwrap()).unwrap();
        assert_eq!(left(&at), 10 + ENTRY_BYTES, "whole");
    }

    #[test]
    fn a_keep_is_ordered_after_a_keep_a_runner_died_in() {
        // A dead keep's `.new` (a trim may finish it later) is newer than the clock now says:
        // the next keep still goes after it.
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        let tmp = root(state).join(".v-8.new");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join(RECORD), serde_json::to_vec(&Record { at_ms: 10_000, until_ms: 100_000, failed_boot: false }).unwrap()).unwrap();
        std::fs::write(tmp.join(console::LOG), b"x").unwrap();
        let g = guest_with_console(state, "v-1", b"x", false);
        keep(state, "v-1", &g, 3_900, 100_000).unwrap();
        assert_eq!(record_of(&dir(state, "v-1")).unwrap().at_ms, 10_001);
    }

    #[test]
    fn a_keep_that_cannot_be_finished_stays_with_its_console() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        // An older entry of v-7 that cannot be removed (read-only, with a file in it), so the
        // finish of the dead keep's `.new` fails.
        let g = guest_with_console(state, "v-7", b"older", false);
        keep(state, "v-7", &g, 1, 10_000).unwrap();
        let tmp = root(state).join(".v-7.new");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join(RECORD), serde_json::to_vec(&Record { at_ms: 2, until_ms: 10_000, failed_boot: false }).unwrap()).unwrap();
        std::fs::write(tmp.join(console::LOG), b"its last words").unwrap();
        let old = dir(state, "v-7");
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o555)).unwrap();
        let can_still_write = std::fs::write(old.join("probe"), b"").is_ok(); // root ignores the mode
        let r = trim(state, 100, 1 << 20).unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755)).unwrap();
        if can_still_write {
            return;
        }
        assert_eq!(r.failed, 1, "{r:?}");
        assert_eq!(r.broken, 0, "the keep it could not finish was taken for broken: {r:?}");
        assert_eq!(std::fs::read(tmp.join(console::LOG)).unwrap(), b"its last words", "the console went");
        // The next pass, once it can, finishes it.
        let r = trim(state, 100, 1 << 20).unwrap();
        assert_eq!((r.finished, r.failed), (1, 0), "{r:?}");
        assert_eq!(std::fs::read(old.join(console::LOG)).unwrap(), b"its last words");
    }

    #[test]
    fn the_pool_drops_the_oldest_first_and_what_is_past_its_time() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        for (n, at) in [(2, 100), (3, 200), (1, 300)] {
            let id = format!("v-{n}");
            let g = guest_with_console(state, &id, &[b'x'; 10], false);
            keep(state, &id, &g, at, 10_000).unwrap();
        }
        // Three entries of 10 bytes, each counted with ENTRY_BYTES: a cap of 10 000 drops the
        // oldest kept (v-2, at 100) alone.
        let one = 10 + ENTRY_BYTES;
        assert_eq!(trim(state, 0, 3 * one).unwrap(), Trimmed { bytes: 3 * one, ..Trimmed::default() }, "at the cap: nothing goes");
        let r = trim(state, 0, 10_000).unwrap();
        assert_eq!(r, Trimmed { over_cap: 1, bytes: 2 * one, ..Trimmed::default() });
        assert!(!dir(state, "v-2").exists() && dir(state, "v-3").exists() && dir(state, "v-1").exists());
        // A cap of 0 keeps none.
        assert_eq!(trim(state, 0, 0).unwrap().over_cap, 2);
        // Past their time, and what is not a whole entry (a keep a runner died in).
        for (n, until) in [(4, 50), (5, 5_000)] {
            let id = format!("v-{n}");
            let g = guest_with_console(state, &id, b"y", false);
            keep(state, &id, &g, 1, until).unwrap();
        }
        std::fs::create_dir_all(root(state).join(".v-6.new")).unwrap();
        std::fs::create_dir_all(root(state).join("v-7")).unwrap();
        std::fs::write(root(state).join("NOT-AN-ID"), b"").unwrap();
        let r = trim(state, 100, 1 << 20).unwrap();
        assert_eq!(r, Trimmed { expired: 1, broken: 3, bytes: 1 + ENTRY_BYTES, ..Trimmed::default() });
        assert_eq!(std::fs::read_dir(root(state)).unwrap().count(), 1, "v-5 alone");
        remove(state, "v-5").unwrap();
        assert_eq!(std::fs::read_dir(root(state)).unwrap().count(), 0);
        assert_eq!(trim(&state.join("none"), 0, 0).unwrap(), Trimmed::default(), "no pool yet: nothing to do");
        // Entries of empty consoles count too: a cap is a bound on their number.
        for n in 1..=4 {
            let id = format!("e-{n}");
            let g = guest_with_console(state, &id, b"", false);
            keep(state, &id, &g, n, 10_000).unwrap();
        }
        assert_eq!(trim(state, 0, 2 * ENTRY_BYTES).unwrap().over_cap, 2);
    }

    /// A keep a runner died in: one whose console had moved (its record and mark moved first)
    /// is finished by the next trim; one whose had not goes, the console still the guest's.
    #[test]
    fn a_keep_a_runner_died_in_is_finished_or_gone() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        let half = |id: &str, until: i64, with_console: bool| {
            let tmp = root(state).join(format!(".{id}.new"));
            std::fs::create_dir_all(&tmp).unwrap();
            std::fs::write(tmp.join(RECORD), serde_json::to_vec(&Record { at_ms: 1, until_ms: until, failed_boot: false }).unwrap()).unwrap();
            std::fs::write(tmp.join(console::CUT), b"").unwrap();
            if with_console {
                std::fs::write(tmp.join(console::LOG), b"its last words").unwrap();
            }
        };
        // An entry of v-1 from before: replaced, as the keep would have. (A keep clears a
        // `.new` of its id that is there, so this one comes first.)
        let g = guest_with_console(state, "v-1", b"older", false);
        keep(state, "v-1", &g, 1, 10_000).unwrap();
        half("v-1", 10_000, true);
        half("v-2", 10_000, false);
        half("v-3", 50, true);
        // v-2's keep died after its mark moved, before its console: the console is still in
        // the guest's directory, and the mark goes back beside it.
        let g2 = guest_with_console(state, "v-2", b"dropped start", false);
        // v-9's keep is an earlier guest's: a create of v-9 removes it with any entry.
        half("v-9", 10_000, true);
        remove(state, "v-9").unwrap();
        assert!(!root(state).join(".v-9.new").exists());
        let r = trim(state, 100, 1 << 20).unwrap();
        assert_eq!(r, Trimmed { finished: 1, broken: 2, bytes: 14 + ENTRY_BYTES, ..Trimmed::default() });
        let read = read(state, "v-1", 100, 1 << 20, None).unwrap().unwrap();
        assert_eq!((read.bytes.as_slice(), read.cut), (&b"its last words"[..], true));
        assert_eq!(std::fs::read_dir(root(state)).unwrap().count(), 1, "the unfinished and the expired went");
        assert!(g2.join(console::CUT).exists() && g2.join(console::LOG).exists(), "the mark is back beside its console");
        assert!(!state.join("vms/v-3").exists(), "no guest's directory is made to put anything back in");

        // A whole .new past its time, beside a guest's directory that has a console of a boot
        // since: the old console and its mark go with the .new, and the new console is not
        // marked by them.
        half("v-5", 50, true);
        let g5 = guest_with_console(state, "v-5", b"a later boot's", false);
        let r = trim(state, 100, 1 << 20).unwrap();
        assert_eq!((r.finished, r.broken), (0, 1));
        assert!(!root(state).join(".v-5.new").exists());
        assert_eq!(std::fs::read(g5.join(console::LOG)).unwrap(), b"a later boot's");
        assert!(!g5.join(console::CUT).exists(), "the old mark is not the new console's");

        // A keep that fails puts back what it moved: here at its last step, an entry of v-4
        // that will not go (a directory in it that a user who is not root cannot empty).
        let g = guest_with_console(state, "v-4", b"still the guest's", true);
        let stuck = dir(state, "v-4").join("held");
        std::fs::create_dir_all(&stuck).unwrap();
        std::fs::write(stuck.join("f"), b"").unwrap();
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::metadata(&stuck).unwrap().uid() != 0 {
            assert!(keep(state, "v-4", &g, 1, 10_000).is_err());
            assert_eq!(std::fs::read(g.join(console::LOG)).unwrap(), b"still the guest's");
            assert!(g.join(console::CUT).exists(), "and its mark");
            assert!(!root(state).join(".v-4.new").exists());
        }
        std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn a_keep_takes_only_an_id() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path();
        let g = guest_with_console(state, "v-1", b"x", false);
        for id in ["../v-1", ".v-1", "v-1/..", "", "V-1"] {
            let e = keep(state, id, &g, 1, 10_000).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{id:?}");
        }
        assert!(!root(state).exists(), "nothing made");
        assert!(g.join(console::LOG).exists(), "nothing moved");
    }
}
