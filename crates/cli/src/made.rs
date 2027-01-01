//! The sandboxes `up` made, by checkout and host, so that the next `up` there can say one
//! exists already (HS-284). Best effort throughout: a record that is missing, unreadable,
//! corrupt or unwritable says nothing, and never fails or changes `up`.
//!
//! One line each in `sandboxes-made` of hostside's state: digests of the checkout's top and of
//! the host, the sandbox's name, and its `created_at`, which tells it from a later sandbox of
//! the same name (a host begun again counts from 1). Nothing else is kept.

use crate::own;
use hostside_client::api::Client;
use hyper::Method;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The most lines kept (the newest), and the most bytes read.
const MOST: usize = 500;
const MOST_BYTES: u64 = 256 * 1024;
/// The longest `up` waits for another's write, and for the list.
const LOCK_WAIT: Duration = Duration::from_secs(1);
const LIST_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, PartialEq, Eq, Debug)]
struct Entry {
    host: String,
    top: String,
    name: String,
    created_at: String,
}

/// A line of a record of this kind: a JSON array, and `None` for one that is not.
pub trait Line: Sized {
    fn parse(line: &[u8]) -> Option<Self>;
    /// With its line feed.
    fn written(&self) -> String;
}

/// A path as a record names it when only its sameness matters.
pub fn digest(p: &Path) -> String {
    hostside_client::recipe::hex(&Sha256::digest(p.as_os_str().as_encoded_bytes()).into())
}

impl Line for Entry {
    /// The four, in the struct's order.
    fn parse(line: &[u8]) -> Option<Entry> {
        let [host, top, name, created_at] = serde_json::from_slice::<[String; 4]>(line).ok()?;
        Some(Entry { host, top, name, created_at })
    }

    fn written(&self) -> String {
        serde_json::json!([self.host, self.top, self.name, self.created_at]).to_string() + "\n"
    }
}

/// Whose entries: one checkout on one host.
pub struct Key {
    record: Option<PathBuf>,
    host: String,
    top: String,
}

impl Key {
    /// `top` with links resolved, and `host` as the trusted-capabilities digest takes it.
    pub fn new(top: &Path, host: &Path) -> Key {
        Key { record: own::state_file("sandboxes-made").ok(), host: digest(host), top: digest(top) }
    }

    /// Records that `up` made `name` here.
    pub fn record(&self, name: &str, created_at: &str) {
        if name.is_empty() || created_at.is_empty() {
            return;
        }
        let new = Entry { host: self.host.clone(), top: self.top.clone(), name: name.into(), created_at: created_at.into() };
        if let Some(path) = &self.record {
            let _ = change::<Entry>(path, |all| all.push(new));
        }
    }

    /// What to say of the sandboxes made here before `new`, or nothing. `run` begins the
    /// printed commands (`hostside`, with a `--sock` when one was given).
    pub async fn note(&self, c: &Client, new: &str, run: &str) -> Option<String> {
        // Read before the list: a line another `up` writes meanwhile is not judged by it.
        let path = self.record.as_deref()?;
        let before = read::<Entry>(path)?;
        if !before.iter().any(|e| e.host == self.host) {
            return None;
        }
        let (list, _) = tokio::time::timeout(LIST_WAIT, c.json(Method::GET, "/v1/sandboxes", None)).await.ok()?.ok()?;
        let list = list.get("sandboxes")?.as_array()?;
        let listed = |e: &Entry| list.iter().any(|b| is(b, e));
        // Lines of this host that its list no longer has are dropped.
        let gone: Vec<&Entry> = before.iter().filter(|e| e.host == self.host && !listed(e)).collect();
        if !gone.is_empty() {
            let _ = change::<Entry>(path, |all| all.retain(|e| !gone.contains(&e)));
        }
        let mine: Vec<&Entry> = before.iter().filter(|e| e.host == self.host && e.top == self.top && e.name != new).collect();
        // The record is in the order they were made (the list's `created_at` is to the second).
        let back: Vec<(&str, bool)> = mine.iter().rev().filter_map(|e| Some((e.name.as_str(), stopped(list.iter().find(|b| is(b, e))?)?))).collect();
        line(&back, run)
    }
}

/// Whether the sandbox object `b` is the one `e` recorded.
fn is(b: &Value, e: &Entry) -> bool {
    b.get("name").and_then(Value::as_str) == Some(&e.name) && b.get("created_at").and_then(Value::as_str) == Some(&e.created_at)
}

/// `Some(false)` for a running sandbox, `Some(true)` for a stopped one that a resume boots,
/// `None` for one no command goes back to: not kept, held, protected, or in another state.
fn stopped(b: &Value) -> Option<bool> {
    let flag = |k: &str| b.get(k).and_then(Value::as_bool) == Some(true);
    match b.get("status").and_then(Value::as_str)? {
        "running" => Some(false),
        "stopped" if b.get("snapshot").is_some_and(|s| !s.is_null()) && !flag("held") && !flag("protected") => Some(true),
        _ => None,
    }
}

/// The line, of the newest first: each a name and whether it is stopped.
fn line(back: &[(&str, bool)], run: &str) -> Option<String> {
    let &(name, stopped) = back.first()?;
    let name = hostside_client::display::escape_display(name);
    let others = match back.len() - 1 {
        0 => String::new(),
        1 => " and 1 other".into(),
        n => format!(" and {n} others"),
    };
    let (state, command) = if stopped {
        ("stopped", format!("{run} resume {name} && {run} shell {name}"))
    } else {
        ("running", format!("{run} shell {name}"))
    };
    Some(format!("this checkout already has {name} ({state}){others}: {command}"))
}

/// The record's lines, a bad one left out; `None` when it cannot be read as the caller's own.
pub fn read<T: Line>(path: &Path) -> Option<Vec<T>> {
    let mut text = Vec::new();
    own::trust_file(path).ok()?.take(MOST_BYTES).read_to_end(&mut text).ok()?;
    Some(text.split(|b| *b == b'\n').filter_map(T::parse).collect())
}

/// Reads, changes and replaces the record, under a lock of its own (the record is renamed
/// over, so a lock on it would not hold the next writer).
pub fn change<T: Line>(path: &Path, f: impl FnOnce(&mut Vec<T>)) -> Option<()> {
    let lock = own::trust_file(&path.with_extension("lock")).ok()?;
    let until = std::time::Instant::now() + LOCK_WAIT;
    while lock.try_lock().is_err() {
        if std::time::Instant::now() >= until {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut all = read(path)?;
    f(&mut all);
    all.drain(..all.len().saturating_sub(MOST));
    let mut lines: Vec<String> = all.iter().map(Line::written).collect();
    // No more than the next read takes: the oldest go.
    while lines.iter().map(String::len).sum::<usize>() as u64 > MOST_BYTES {
        lines.remove(0);
    }
    let text = lines.concat();
    own::write_whole(path, text.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    /// A directory of a test's own, removed when it is dropped.
    fn dir(tag: &str) -> tempfile::TempDir {
        tempfile::Builder::new().prefix(&format!("made-{tag}-")).tempdir().unwrap()
    }

    fn entry(name: &str) -> Entry {
        Entry { host: "h".into(), top: "t".into(), name: name.into(), created_at: "2026-12-24T10:00:00Z".into() }
    }

    #[test]
    fn the_line_names_the_newest_and_counts_the_others() {
        assert_eq!(line(&[], "hostside"), None);
        assert_eq!(line(&[("sw-dev-3", false)], "hostside").unwrap(), "this checkout already has sw-dev-3 (running): hostside shell sw-dev-3");
        assert_eq!(line(&[("sw-dev-3", true)], "hostside").unwrap(), "this checkout already has sw-dev-3 (stopped): hostside resume sw-dev-3 && hostside shell sw-dev-3");
        assert_eq!(line(&[("sw-dev-7", false), ("sw-dev-3", true)], "hostside").unwrap(), "this checkout already has sw-dev-7 (running) and 1 other: hostside shell sw-dev-7");
        assert_eq!(line(&[("sw-dev-7", false), ("sw-dev-3", true), ("sw-dev-1", true)], "hostside").unwrap(), "this checkout already has sw-dev-7 (running) and 2 others: hostside shell sw-dev-7");
    }

    #[test]
    fn only_what_a_command_goes_back_to_is_said() {
        let kept = json!({"size_bytes": 1});
        for (b, want) in [
            (json!({"status": "running"}), Some(false)),
            (json!({"status": "stopped", "snapshot": kept}), Some(true)),
            (json!({"status": "stopped", "snapshot": null}), None),
            (json!({"status": "stopped", "snapshot": kept, "held": true}), None),
            (json!({"status": "stopped", "snapshot": kept, "protected": true}), None),
            (json!({"status": "starting"}), None),
            (json!({"status": "gone"}), None),
        ] {
            assert_eq!(stopped(&b), want, "{b}");
        }
        // The same name made at another time is another sandbox.
        assert!(is(&json!({"name": "a", "created_at": "2026-12-24T10:00:00Z"}), &entry("a")));
        assert!(!is(&json!({"name": "a", "created_at": "2026-12-24T11:00:00Z"}), &entry("a")));
    }

    #[test]
    fn writers_at_once_lose_no_line_and_the_record_is_bounded() {
        let tmp = dir("many");
        let path = tmp.path().join("sandboxes-made");
        std::thread::scope(|s| {
            for i in 0..16 {
                let path = &path;
                s.spawn(move || {
                    // A writer gives up when the others hold the lock for LOCK_WAIT, as they can
                    // on a slow disk. It wrote nothing then, so it asks again.
                    let until = std::time::Instant::now() + Duration::from_secs(60);
                    while change::<Entry>(path, |all| all.push(entry(&format!("sw-{i}")))).is_none() {
                        assert!(std::time::Instant::now() < until, "sw-{i} was never written");
                    }
                });
            }
        });
        assert_eq!(read::<Entry>(&path).unwrap().len(), 16);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        change::<Entry>(&path, |all| all.extend((0..MOST + 3).map(|i| entry(&format!("n-{i}"))))).unwrap();
        let all = read::<Entry>(&path).unwrap();
        assert_eq!((all.len(), all.last().unwrap().name.as_str()), (MOST, format!("n-{}", MOST + 2).as_str()));
        // Long lines: fewer are kept, the newest whole.
        let long = "x".repeat(4000);
        change::<Entry>(&path, |all| all.extend((0..100).map(|i| entry(&format!("{long}-{i}"))))).unwrap();
        let all = read::<Entry>(&path).unwrap();
        assert!(all.len() > 50 && all.len() < 100, "{}", all.len());
        assert_eq!(all.last().unwrap().name, format!("{long}-99"));
    }

    #[test]
    fn a_bad_record_says_nothing_and_a_held_lock_is_not_waited_for_long() {
        let d = dir("bad");
        let path = d.path().join("sandboxes-made");
        change::<Entry>(&path, |all| all.push(entry("a"))).unwrap();
        std::fs::write(&path, b"\xff not json\n{\"host\": 1}\n").unwrap();
        assert_eq!(read::<Entry>(&path).unwrap(), []);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(read::<Entry>(&path), None);
        assert_eq!(change::<Entry>(&path, |all| all.push(entry("b"))), None);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let held = own::trust_file(&path.with_extension("lock")).unwrap();
        held.lock().unwrap();
        let t = std::time::Instant::now();
        assert_eq!(change::<Entry>(&path, |all| all.push(entry("c"))), None);
        assert!(t.elapsed() < LOCK_WAIT * 3);
    }
}
