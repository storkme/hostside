//! `hostside-fake-proxy`: the fake proxy the runner's tests and proof start where
//! the real one is not built yet. It speaks the control protocol of
//! docs/runner.md (*The proxy's process*) on stdin and stdout, holds fd 3
//! and grants nothing: every connection Firecracker brings is counted and
//! closed before its greeting is read. The `--own` arguments are taken and
//! ignored.
//!
//! Its counters carry `names` (ADR-0009) from its policies, as a real proxy's would from its
//! guest: each name of a policy line counts one grant, and each name a later line drops one
//! `policy_changed`, as the real one counts a live tunnel a swap closes.
//!
//! stdin's end is a shutdown; a line that does not parse ends it with exit 2.
//!
//! Started under a name ending in `-flood` (a symlink the tests make), it is a compromised
//! proxy: after `ready` it writes answers nobody asked for, without end, and the runner must
//! kill it rather than queue them.
//!
//! Started under a name ending in `-slow`, it answers its first `counters` 6 s late (past the
//! runner's 5 s): the runner must drop that answer when it comes, never take it for the next
//! question's.
//!
//! Started under a name ending in `-babble`, it answers each `counters` with eight lines that
//! are none of its answers: the runner must kill it, and answer the question waiting `Gone` at
//! once, not at its time's end.
//!
//! Started under a name ending in `-mute`, it reads every line after `ready` and answers none:
//! the runner must not keep a place for each question it asks for ever.
//!
//! Started under a name ending in `-sluggish`, it answers each `counters` 250 ms after it reads
//! it: slow, but answering, which the runner must never kill for its slowness.
//!
//! Started under a name ending in `-deaf`, it is a proxy that hangs at its start: it writes its
//! pid to `<its name>.pid`, closes its stdin and stdout (so the runner's start fails at once),
//! and never exits on its own. The runner must kill it, not leave it.
//!
//! Started under a name ending in `-mute-pages`, it answers everything until its shutdown,
//! then reads its `connections` questions and answers none: the runner must give the records
//! up as lost at its reply's bound, and let the proxy go.
//!
//! Started under a name ending in `-old`, it is a proxy from before connection records
//! (HS-111): its `ready` says nothing of `connections`, and a policy line with the field is a
//! bad line (exit 2), as the real one's `deny_unknown_fields` makes it.
//!
//! Connection records (HS-111): `ready` says it keeps them; the policy line after it, with
//! `"connections": true`, turns the recording on (`ok`). After `shutdown` (its counters, as
//! ever) it answers `connections` with the rows of `<its name>.records.json` (an array, two a
//! page) and, on the last page, the total of `<its name>.total.json` (or a count of 0), until
//! stdin's end: then it exits 0.

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Default)]
struct Counts {
    tunnels_open: AtomicU64,
    refused_greeting: AtomicU64,
    policies: AtomicU64,
}

/// The names of the policies given: (grants, `policy_changed`), and the last policy's.
#[derive(Default)]
struct Names {
    counts: BTreeMap<String, (u64, u64)>,
    last: Vec<String>,
}

impl Names {
    fn policy(&mut self, line: &serde_json::Value) {
        let given: Vec<String> = line["names"].as_array().map(|a| a.iter().filter_map(|n| n.as_str().map(String::from)).collect()).unwrap_or_default();
        for dropped in self.last.iter().filter(|n| !given.contains(n)) {
            self.counts.entry(dropped.clone()).or_default().1 += 1;
        }
        for name in &given {
            self.counts.entry(name.clone()).or_default().0 += 1;
        }
        self.last = given;
    }

    fn json(&self) -> serde_json::Value {
        self.counts
            .iter()
            .map(|(name, (granted, changed))| {
                let refused = if *changed > 0 { serde_json::json!({ "policy_changed": changed }) } else { serde_json::json!({}) };
                (name.clone(), serde_json::json!({ "granted": granted, "refused": refused }))
            })
            .collect::<serde_json::Map<_, _>>()
            .into()
    }
}

fn main() {
    for arg in std::env::args().skip(1) {
        if arg != "--own" {
            // `--own <prefix>`: taken, ignored.
        }
    }
    let me = std::env::args().next().unwrap_or_default();
    if me.ends_with("-deaf") {
        std::fs::write(format!("{me}.pid"), std::process::id().to_string()).unwrap();
        unsafe {
            libc::close(0);
            libc::close(1);
        }
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
    let listener = unsafe { UnixListener::from(OwnedFd::from_raw_fd(3)) };
    let counts = Arc::new(Counts::default());
    let c2 = counts.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            if conn.is_ok() {
                c2.tunnels_open.fetch_add(1, Ordering::Relaxed);
                c2.refused_greeting.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let mut out = std::io::stdout().lock();
    let mut stdin = std::io::stdin().lock();
    let me = std::env::args().next().unwrap_or_default();
    let old = me.ends_with("-old");
    let mut names = Names::default();
    let mut recording = false;
    let records: Vec<serde_json::Value> = std::fs::read_to_string(format!("{me}.records.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let total: serde_json::Value = std::fs::read_to_string(format!("{me}.total.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| serde_json::json!({"count": 0, "at_ms": null, "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 0}));
    let mut paged = 0usize;
    let counters = |c: &Counts, names: &Names| {
        serde_json::json!({"counters": {
            "tunnels_open": c.tunnels_open.load(Ordering::Relaxed), "granted": 0,
            "refused": {"greeting": c.refused_greeting.load(Ordering::Relaxed)},
            "egress_bytes": 0, "ingress_bytes": 0, "names": names.json(),
        }})
        .to_string()
    };
    let mut line = String::new();
    // The first line is the start policy, before `ready`.
    line.clear();
    if stdin.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let first: serde_json::Value = match serde_json::from_str(&line) {
        Ok(v) if line.trim_start().starts_with('{') => v,
        _ => std::process::exit(2),
    };
    names.policy(&first);
    counts.policies.fetch_add(1, Ordering::Relaxed);
    writeln!(out, "{}", if old { serde_json::json!({"ready": true}) } else { serde_json::json!({"ready": true, "connections": true}) }).unwrap();
    out.flush().unwrap();
    let flood = std::env::args().next().map(|a| a.ends_with("-flood")).unwrap_or(false);
    if flood {
        loop {
            if writeln!(out, r#"{{"ok":true}}"#).and_then(|_| out.flush()).is_err() {
                return;
            }
        }
    }
    let mut slow = std::env::args().next().map(|a| a.ends_with("-slow")).unwrap_or(false);
    let babble = me.ends_with("-babble");
    let mute = me.ends_with("-mute");
    let sluggish = me.ends_with("-sluggish");
    loop {
        line.clear();
        if stdin.read_line(&mut line).unwrap_or(0) == 0 {
            return; // stdin's end: a shutdown
        }
        let msg: serde_json::Value = match serde_json::from_str(line.trim()) {
            Ok(m) => m,
            Err(_) => std::process::exit(2),
        };
        if mute {
            continue;
        }
        match msg.get("op").and_then(|o| o.as_str()) {
            Some("policy") => {
                if msg.get("connections").is_some() && old {
                    std::process::exit(2);
                }
                counts.policies.fetch_add(1, Ordering::Relaxed);
                names.policy(&msg);
                if msg["connections"].as_bool() == Some(true) {
                    recording = true;
                }
                writeln!(out, r#"{{"ok":true}}"#).unwrap();
            }
            Some("counters") if babble => {
                for _ in 0..8 {
                    writeln!(out, r#"{{"babble":true}}"#).unwrap();
                }
            }
            Some("counters") => {
                if std::mem::take(&mut slow) {
                    std::thread::sleep(std::time::Duration::from_secs(6));
                }
                if sluggish {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
                writeln!(out, "{}", counters(&counts, &names)).unwrap();
            }
            Some("shutdown") => {
                writeln!(out, "{}", counters(&counts, &names)).unwrap();
                if !recording {
                    return;
                }
                // As the real one (HS-111): pages until stdin's end, then exit 0.
                loop {
                    line.clear();
                    if stdin.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let msg: serde_json::Value = match serde_json::from_str(line.trim()) {
                        Ok(m) => m,
                        Err(_) => std::process::exit(2),
                    };
                    if msg["op"] != "connections" {
                        std::process::exit(2);
                    }
                    if me.ends_with("-mute-pages") {
                        continue;
                    }
                    let page = &records[paged..(paged + 2).min(records.len())];
                    paged += page.len();
                    let more = paged < records.len();
                    let mut answer = serde_json::json!({"connections": page, "more": more});
                    if !more {
                        answer["total"] = total.clone();
                    }
                    writeln!(out, "{}", answer).unwrap();
                    out.flush().unwrap();
                }
            }
            _ => std::process::exit(2),
        }
        out.flush().unwrap();
    }
}
