//! The broker's JSON, as a person reads it: aligned columns, sizes in
//! KiB/MiB/GiB, durations as 4m30s, times as how long ago or how soon.

use crate::api::fields;
use crate::units::{fmt_bytes, fmt_ms, fmt_rel, now_ms, parse_time_ms, when, MIB, NO_END};
use serde_json::Value;

/// Render a single untrusted answer value for a terminal.
fn answer_text(value: &str) -> String {
    hostside_frame::escape_terminal(value)
}

/// Rows as aligned columns, two spaces apart; the last column is not padded.
pub fn table(rows: &[Vec<String>]) -> String {
    let escaped: Vec<Vec<String>> = rows.iter().map(|r| r.iter().map(|c| answer_text(c)).collect()).collect();
    table_with(&escaped, false)
}

/// The same layout, with the client's SGR sequences excluded from widths.
pub fn styled_table(rows: &[Vec<String>]) -> String {
    table_with(rows, true)
}

fn table_with(rows: &[Vec<String>], styled: bool) -> String {
    let length = |s: &str| if styled { crate::style::visible_len(s) } else { s.chars().count() };
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut width = vec![0usize; cols];
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            width[i] = width[i].max(length(c));
        }
    }
    let mut out = String::new();
    for r in rows {
        let mut line = String::new();
        for (i, c) in r.iter().enumerate() {
            if i + 1 < r.len() {
                line.push_str(c);
                line.push_str(&" ".repeat(width[i].saturating_sub(length(c)) + 2));
            } else {
                line.push_str(c);
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// `GET /v1/sandboxes/{name}/network`: whose session the counts are, then the names and the
/// capabilities, each with its grants and its refusals by word (`not_allowed 3, port 1`). The
/// names are the guest's choosing: escape them before printing.
pub fn network(v: &Value) -> String {
    network_styled(v, crate::style::enabled(crate::style::Stream::Stdout))
}

fn network_styled(v: &Value, styled: bool) -> String {
    let live = v.get("live").and_then(Value::as_bool) == Some(true);
    // Nothing counted: one line that says so. The line about what the counts cover reads as
    // noise above an empty answer (the owner's note of 2026-12-19).
    let nothing = |key: &str| v.get(key).and_then(Value::as_object).is_none_or(|m| m.is_empty());
    if nothing("names") && nothing("caps") {
        return String::from(if live {
            "the running session: no names asked for, no capabilities called\n"
        } else {
            "the last session: no names asked for, no capabilities called\n"
        });
    }
    let note = if live {
        "the running session, counted now: every count since it started, across any profile changes\n"
    } else {
        "the last session: every count since it started, across any profile changes\n"
    };
    let mut out = String::new();
    let rows_of = |head: &str, m: Option<&serde_json::Map<String, Value>>| -> Option<String> {
        let m = m.filter(|m| !m.is_empty())?;
        let words = |c: &Value, key: &str| -> String {
            let words: Vec<String> = c
                .get(key)
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(word, n)| format!("{word} {}", n.as_u64().unwrap_or(0)))
                .collect();
            if words.is_empty() { "-".to_string() } else { words.join(", ") }
        };
        // What the name check's `log` mode would have refused: a column only when something has one.
        let warned = m.values().any(|c| c.get("warned").and_then(Value::as_object).is_some_and(|w| !w.is_empty()));
        // Who supplied a capability, `host` or `client` (proposal 0016, `R-87`): a column when
        // the broker says it; none for `(others)`, nor from a broker from before it was said.
        let supplied = m.values().any(|c| c.get("supplier").and_then(Value::as_str).is_some());
        let mut rows = vec![vec![head.to_string()]];
        if supplied {
            rows[0].push("SUPPLIER".into());
        }
        rows[0].extend(["GRANTED".into(), "REFUSED".into()]);
        if warned {
            rows[0].push("WARNED".into());
        }
        for (name, c) in m {
            let mut row = vec![hostside_client::display::escape_display(name)];
            if supplied {
                row.push(dash(c.get("supplier").and_then(Value::as_str).map(hostside_client::display::escape_display)));
            }
            let granted = u(c, "granted").unwrap_or(0);
            let refused = hostside_client::display::escape_display(&words(c, "refused"));
            row.extend([if granted > 0 { crate::style::ok(&granted.to_string(), styled) } else { "0".into() }, if refused == "-" { refused } else { crate::style::refusal(&refused, styled) }]);
            if warned {
                row.push(hostside_client::display::escape_display(&words(c, "warned")));
            }
            rows.push(row);
        }
        let header = rows.remove(0);
        Some(crate::style::table(&header.iter().map(String::as_str).collect::<Vec<_>>(), &rows, styled))
    };
    out.push_str(&rows_of("NAME", v.get("names").and_then(Value::as_object)).unwrap_or_else(|| "no names asked for\n".into()));
    if let Some(caps) = rows_of("CAPABILITY", v.get("caps").and_then(Value::as_object)) {
        out.push('\n');
        out.push_str(&caps);
    }
    out.push('\n');
    out.push_str(&crate::style::dim(note.trim_end_matches('\n'), styled));
    out.push('\n');
    out
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// A sandbox's status, with why it is stopped where the broker says (`stopped (crash)`,
/// `stopped (out_of_memory)`, `stopped (timeout)`, `stopped (stop)` for your own stop, ...):
/// SPEC.md, *The sandbox object*. A broker from before the field sends no reason, and the
/// status stands alone.
fn status_text(b: &Value) -> String {
    let status = s(b, "status");
    match b.get("stopped_reason").and_then(Value::as_str) {
        Some(r) if !r.is_empty() && status == "stopped" => format!("{status} ({r})"),
        _ => status.to_string(),
    }
}

/// The client's name.
fn client_of(v: &Value) -> &str {
    v.get("client").and_then(Value::as_str).unwrap_or("")
}

fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

fn dash(x: Option<String>) -> String {
    x.unwrap_or_else(|| "-".into())
}

/// A record's profiles as one word: `profiles` joined by `+` when it has them (two or more, the
/// key rule), else `profile`; empty when it has neither.
fn profile_text(v: &Value) -> String {
    hostside_client::display::escape_display(&profile_raw(v))
}

/// [`profile_text`] before it is escaped.
fn profile_raw(v: &Value) -> String {
    match v.get("profiles").and_then(Value::as_array) {
        Some(a) if !a.is_empty() => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("+"),
        _ => s(v, "profile").into(),
    }
}

/// A sandbox's network as one word: its profiles ([`profile_text`]), then its own host names
/// (`allow`), each after a `+`: `github+api.example.com`. A profile's name has no dot and a host
/// name has one, so the two read apart (docs/cli.md).
fn network_text(v: &Value) -> String {
    let mut out = profile_raw(v);
    for n in v.get("allow").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
        out.push('+');
        out.push_str(n);
    }
    // Names from the broker's answer reach the terminal escaped.
    hostside_client::display::escape_display(&out)
}

fn mib(n: Option<u64>) -> Option<String> {
    n.map(|n| fmt_bytes(n * MIB))
}

/// A sandbox's granted names, each with who supplied it (proposal 0016, `R-87`): `client` when
/// its `own` has the name, else `host`; a name with a time limit (`until`, proposal 0016, `R-101`)
/// is followed by ` (until HH:MM)` in the machine's local time.
fn granted(b: &Value) -> Option<String> {
    granted_with(b, &local_offset_s)
}

/// [`granted`], with the zone's offset from UTC (in seconds) at a time (seconds since the epoch)
/// given by `offset_at`.
fn granted_with(b: &Value, offset_at: &dyn Fn(i64) -> Option<i64>) -> Option<String> {
    let a = b.get("grants")?.as_array()?;
    if a.is_empty() {
        return Some("(none)".into());
    }
    let own: Vec<&str> = b.get("own").and_then(Value::as_array).map(|o| o.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    let until = b.get("until").and_then(Value::as_object);
    let each = |n: &str| {
        let who = format!("{n} ({})", if own.contains(&n) { "client" } else { "host" });
        match until.and_then(|u| u.get(n)).and_then(Value::as_str).and_then(parse_time_ms) {
            Some(ms) => format!("{who} (until {})", clock(ms / 1000, offset_at)),
            None => who,
        }
    };
    Some(hostside_client::display::escape_display(&a.iter().filter_map(Value::as_str).map(each).collect::<Vec<_>>().join(", ")))
}

/// `HH:MM` of a time (seconds since the epoch) in the zone whose offset is `offset_at`; UTC, marked
/// so, where the machine's zone cannot be read.
fn clock(secs: i64, offset_at: &dyn Fn(i64) -> Option<i64>) -> String {
    let (off, tag) = match offset_at(secs) {
        Some(off) => (off, ""),
        None => (0, " UTC"),
    };
    let day = (secs + off).rem_euclid(86_400);
    format!("{:02}:{:02}{tag}", day / 3600, day % 3600 / 60)
}

/// The machine's zone offset from UTC at a time, from the system's `date` (which reads the zone
/// the machine is set to: `-r` for BSD, `-d @` for GNU). `None` where neither answers.
fn local_offset_s(secs: i64) -> Option<i64> {
    let date = |args: &[String]| {
        let out = std::process::Command::new("date").args(args).stderr(std::process::Stdio::null()).output().ok()?;
        out.status.success().then(|| String::from_utf8(out.stdout).ok()).flatten()
    };
    let z = date(&["-r".into(), secs.to_string(), "+%z".into()]).or_else(|| date(&["-d".into(), format!("@{secs}"), "+%z".into()]))?;
    let z = z.trim();
    let sign = match z.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (h, m): (i64, i64) = (z.get(1..3)?.parse().ok()?, z.get(3..5)?.parse().ok()?);
    Some(sign * (h * 3600 + m * 60))
}

fn names(v: Option<&Value>) -> Option<String> {
    let a = v?.as_array()?;
    // Names from the broker's answer reach the terminal escaped.
    Some(if a.is_empty() { "(none)".into() } else { hostside_client::display::escape_display(&a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")) })
}


/// When this sandbox next goes away by itself, as `in 4m30s`, or `-` for never: the session's
/// `expires_at` when it has one (a running sandbox stops then), `no end` for a session with
/// none, else the kept disk's `snapshot.expires_at` (a kept, stopped sandbox is deleted then).
fn expiry(v: &Value) -> String {
    if v.get("expires_at").and_then(Value::as_str) == Some(NO_END) {
        return "no end".into();
    }
    let t = v.get("expires_at").and_then(Value::as_str).or_else(|| v.get("snapshot")?.get("expires_at")?.as_str());
    match t {
        Some(t) => answer_text(&when(t)),
        None => "-".into(),
    }
}

/// `NAME@BUILD`, from the `{"name", "build"}` of a sandbox's `environment` or an
/// environment's `from`: the key `key` of `v`.
fn environment_ref(v: &Value, key: &str) -> Option<String> {
    let e = v.get(key)?;
    Some(format!("{}@{}", e.get("name")?.as_str()?, e.get("build")?.as_u64()?))
}

/// `yes`, `no`, or `-` for an environment's `stale` (`null`: the broker cannot tell).
fn stale(e: &Value) -> &'static str {
    match e.get("stale").and_then(Value::as_bool) {
        Some(true) => "yes",
        Some(false) => "no",
        None => "-",
    }
}

/// An environment's disk: its size, and how much of it is used when the broker says.
fn environment_disk(e: &Value) -> String {
    let size = u(e, "disk_mib").map(|m| fmt_bytes(m * MIB));
    match (u(e, "disk_used_bytes"), size) {
        (Some(used), Some(size)) => format!("{size} ({} used)", fmt_bytes(used)),
        (None, size) => dash(size),
        (Some(used), None) => format!("{} used", fmt_bytes(used)),
    }
}

/// When it was built: how long ago, from `built_ms`.
fn built(e: &Value) -> String {
    dash(u(e, "built_ms").map(|t| fmt_rel(t as i64, now_ms())))
}

/// `PUT /v1/environments/NAME`'s answer as one line: `rust-base  build 7  made`, or
/// `replaced` for the 200 (`made` is whether it was the 201).
pub fn environment_saved(e: &Value, made: bool) -> String {
    format!("{}  build {}  {}\n", answer_text(s(e, "name")), u(e, "build").map(|b| b.to_string()).unwrap_or_else(|| "-".into()), if made { "made" } else { "replaced" })
}

/// `GET /v1/environments`.
pub fn environments(v: &Value) -> String {
    environments_styled(v, crate::style::enabled(crate::style::Stream::Stdout))
}

fn environments_styled(v: &Value, styled: bool) -> String {
    let list = v.get("environments").and_then(Value::as_array).cloned().unwrap_or_default();
    if list.is_empty() {
        return "no environments\n".into();
    }
    let mut rows = vec![["NAME", "BUILD", "DISK", "STALE", "BUILT", "FROM"].iter().map(|c| c.to_string()).collect::<Vec<_>>()];
    for e in &list {
        let disk = match (u(e, "disk_used_bytes"), u(e, "disk_mib")) {
            (Some(used), Some(size)) => format!("{}/{}", fmt_bytes(used), fmt_bytes(size * MIB)),
            (None, size) => dash(mib(size)),
            (Some(used), None) => fmt_bytes(used),
        };
        rows.push(vec![
            hostside_client::display::escape_display(s(e, "name")),
            dash(u(e, "build").map(|b| b.to_string())),
            disk,
            stale(e).into(),
            built(e),
            dash(environment_ref(e, "from").map(|v| hostside_client::display::escape_display(&v))),
        ]);
    }
    let header = rows.remove(0);
    crate::style::table(&header.iter().map(String::as_str).collect::<Vec<_>>(), &rows, styled)
}

/// One environment, as `key  value` lines: what it is, then one line per default.
pub fn environment(e: &Value) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut add = |k: &str, v: String| rows.push(vec![k.to_string(), v]);
    let hex12 = |k: &str| dash(e.get(k).and_then(Value::as_str).map(|h| h.chars().take(12).collect::<String>()));
    add("name", s(e, "name").into());
    add("build", dash(u(e, "build").map(|b| b.to_string())));
    add("built", built(e));
    add("made from", dash(e.get("made_from").and_then(Value::as_str).map(String::from)));
    add("built on", dash(environment_ref(e, "from")));
    add("base image", hex12("base"));
    add("arch", dash(e.get("arch").and_then(Value::as_str).map(hostside_client::display::escape_display)));
    add("recipe", hex12("recipe"));
    add("disk", environment_disk(e));
    add("stale", stale(e).into());
    if let Some(d) = e.get("sandbox").and_then(Value::as_object) {
        let dv = |k: &str| d.get(k).filter(|v| !v.is_null());
        let listed = dv("profiles").is_some_and(|p| p.as_array().is_some_and(|a| !a.is_empty()));
        if listed || dv("profile").and_then(Value::as_str).is_some() {
            add("default profile", profile_text(&Value::Object(d.clone())));
        }
        if dv("allow").is_some_and(|a| a.as_array().is_some_and(|a| !a.is_empty())) {
            add("default allow", names(dv("allow")).unwrap_or_default());
        }
        let esc = hostside_client::display::escape_display;
        if let Some(g) = names(dv("grants")) {
            add("default grants", g);
        }
        if let Some(g) = dv("grant_set").and_then(Value::as_str) {
            add("default grant set", esc(g));
        }
        if let Some(w) = names(dv("wants")) {
            add("default wants", w);
        }
        // A line for each name that has one (proposal 0016, `R-106`).
        for (n, l) in dv("describe").and_then(Value::as_object).into_iter().flatten() {
            add(&format!("describe {}", esc(n)), esc(l.as_str().unwrap_or_default()));
        }
        if let Some(n) = dv("vcpus").and_then(Value::as_u64) {
            add("default vcpus", n.to_string());
        }
        if let Some(m) = dv("mem_mib").and_then(Value::as_u64) {
            add("default memory", fmt_bytes(m * MIB));
        }
        if let Some(k) = dv("persistent").and_then(Value::as_bool) {
            add("default kept", if k { "yes" } else { "no" }.into());
        }
        if let Some(ms) = dv("snapshot_expiry_ms").and_then(Value::as_u64) {
            add("default keep for", fmt_ms(ms));
        }
        if let Some(ms) = dv("timeout_ms").and_then(Value::as_u64) {
            add("default timeout", fmt_ms(ms));
        }
    }
    table(&rows)
}

/// `GET /v1/sandboxes`.
pub fn sandboxes(v: &Value) -> String {
    sandboxes_styled(v, crate::style::enabled(crate::style::Stream::Stdout))
}

fn sandboxes_styled(v: &Value, styled: bool) -> String {
    let list = v.get("sandboxes").and_then(Value::as_array).cloned().unwrap_or_default();
    if list.is_empty() {
        return "no sandboxes\n".into();
    }
    let mut rows = vec![["NAME", "STATUS", "PROFILE", "KEPT", "VCPUS", "MEM", "DISK", "EXPIRES", "TASK"]
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()];
    for b in &list {
        let disk = match (u(b, "disk_used_bytes"), fields::read(b, fields::DISK_READ)) {
            (Some(used), Some(size)) => format!("{}/{}", fmt_bytes(used), fmt_bytes(size * MIB)),
            (None, size) => dash(mib(size)),
            (Some(used), None) => fmt_bytes(used),
        };
        rows.push(vec![
            hostside_client::display::escape_display(s(b, "name")),
            hostside_client::display::escape_display(&status_text(b)),
            network_text(b),
            match (b.get("persistent").and_then(Value::as_bool) == Some(true), b.get("protected").and_then(Value::as_bool) == Some(true)) {
                (_, true) => "protected",
                (true, _) => "yes",
                _ => "no",
            }
            .into(),
            dash(u(b, "vcpus").map(|n| n.to_string())),
            dash(mib(fields::read(b, fields::MEM_READ))),
            disk,
            expiry(b),
            hostside_client::display::escape_display(s(b, "task")),
        ]);
    }
    let header = rows.remove(0);
    crate::style::table(&header.iter().map(String::as_str).collect::<Vec<_>>(), &rows, styled)
}

/// `GET /v1/sandboxes`, for `ls -q`: the names alone, one per line.
pub fn sandbox_names(v: &Value) -> String {
    v.get("sandboxes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|b| b.get("name").and_then(Value::as_str))
        .map(|n| format!("{}\n", answer_text(n)))
        .collect()
}

/// One sandbox object, as `key  value` lines.
pub fn sandbox(b: &Value) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut add = |k: &str, v: String| rows.push(vec![k.to_string(), v]);
    add("name", s(b, "name").into());
    add("status", status_text(b));
    if !s(b, "task").is_empty() {
        add("task", s(b, "task").into());
    }
    if let Some(e) = environment_ref(b, "environment") {
        add("environment", e);
    }
    add("profile", network_text(b));
    if let Some(a) = b.get("allow").filter(|a| a.as_array().is_some_and(|a| !a.is_empty())) {
        add("allow", names(Some(a)).unwrap_or_default());
    }
    // Each network grant (proposal 0019), with its end: a time, `withdrawn`, or `-` for a
    // `default` whose clock does not run (a stopped sandbox).
    if let Some(net) = b.get("network").and_then(Value::as_object) {
        for (grant, g) in net {
            let mut hosts: Vec<String> = g.get("profiles").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default();
            hosts.extend(g.get("allow").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>()).unwrap_or_default());
            let until = match g.get("until").and_then(Value::as_str) {
                Some("withdrawn") => "until withdrawn".to_string(),
                Some(t) => format!("until {t} ({})", when(t)),
                None => "until -".to_string(),
            };
            add(&format!("grant {}", hostside_client::display::escape_display(grant)), hostside_client::display::escape_display(&format!("{}, {until}", hosts.join("+"))));
        }
    }
    if let Some(g) = granted(b) {
        add("grants", g);
    }
    if let Some(own) = names(b.get("own")) {
        add("own", own);
    }
    add(
        "kept",
        match (b.get("persistent").and_then(Value::as_bool) == Some(true), b.get("protected").and_then(Value::as_bool) == Some(true)) {
            (_, true) => "yes (a persistent workspace), protected",
            (true, _) => "yes (a persistent workspace)",
            _ => "no",
        }
        .into(),
    );
    add("vcpus", dash(u(b, "vcpus").map(|n| n.to_string())));
    let mut mem = dash(mib(fields::read(b, fields::MEM_READ)));
    let mut now = Vec::new();
    if let Some(a) = u(b, "mem_available_bytes") {
        now.push(format!("{} available", fmt_bytes(a)));
    }
    if let Some(p) = u(b, "mem_peak_bytes") {
        now.push(format!("{} needed at most so far", fmt_bytes(p)));
    }
    if !now.is_empty() {
        mem.push_str(&format!(" ({})", now.join(", ")));
    }
    add("memory", mem);
    let mut disk = dash(mib(fields::read(b, fields::DISK_READ)));
    let mut notes = Vec::new();
    if let Some(used) = u(b, "disk_used_bytes") {
        notes.push(format!("{} used", fmt_bytes(used)));
    }
    if let Some(free) = u(b, "work_free_bytes") {
        notes.push(format!("{} free in /work", fmt_bytes(free)));
    }
    if !notes.is_empty() {
        disk.push_str(&format!(" ({})", notes.join(", ")));
    }
    add("disk", disk);
    add("cwd", s(b, "cwd").into());
    if let Some(base) = b.get("base").and_then(Value::as_str) {
        add("base image", hostside_client::display::escape_display(&base.chars().take(12).collect::<String>()));
    }
    for (k, label) in [("created_at", "created"), ("last_used_at", "last used"), ("expires_at", "expires")] {
        match b.get(k).and_then(Value::as_str) {
            Some(NO_END) if k == "expires_at" => add(label, "no end".into()),
            Some(t) => add(label, format!("{t} ({})", when(t))),
            None => {}
        }
    }
    if let Some(snap) = b.get("snapshot").filter(|v| v.is_object()) {
        let mut t = dash(u(snap, "size_bytes").map(fmt_bytes));
        match snap.get("expires_at").and_then(Value::as_str) {
            Some(e) => t.push_str(&format!(", kept until {e} ({})", when(e))),
            None => t.push_str(", kept with no expiry"),
        }
        add("workspace", t);
    }
    if let Some(us) = b.get("usage").filter(|v| v.is_object()) {
        add("last session", usage(us));
    }
    table(&rows)
}

/// A stop's `usage`: `ran 4m30s, cpu 1.4s, net in 12 KiB, net out 7.4 KiB`. The two byte counts
/// are the session's network bytes through the proxy, the outside to the guest and the guest to
/// the outside (`ingress_bytes`, `egress_bytes`). The most memory it needed is there when the host
/// knows it: `cpu 1.4s, memory at most 612 MiB, net in …`. So is a wait for the host's cores, when it
/// is long enough to matter ([`cpu_wait`]): `cpu 1.4s (12s waiting), …`.
pub fn usage(us: &Value) -> String {
    let part = |k: &str, f: &dyn Fn(u64) -> String| u(us, k).map(f).unwrap_or_else(|| "-".into());
    format!(
        "ran {}, cpu {}{}{}, net in {}, net out {}",
        part("duration_ms", &fmt_ms),
        part("active_cpu_ms", &fmt_ms),
        cpu_wait(us).map(|w| format!(" ({} waiting)", fmt_ms(w))).unwrap_or_default(),
        u(us, "mem_peak_bytes").map(|p| format!(", memory at most {}", fmt_bytes(p))).unwrap_or_default(),
        part("ingress_bytes", &fmt_bytes),
        part("egress_bytes", &fmt_bytes)
    )
}

/// The session's wait for a core, where it says something: a second or more, and a twentieth or
/// more of the CPU it used. A busy host makes it large beside the CPU; every session has a little.
fn cpu_wait(us: &Value) -> Option<u64> {
    u(us, "cpu_wait_ms").filter(|w| *w >= 1000 && *w >= u(us, "active_cpu_ms").unwrap_or(0) / 20)
}

/// `POST …/stop`.
pub fn stopped(b: &Value) -> String {
    let mut out = format!("{} {}", answer_text(s(b, "name")), answer_text(s(b, "status")));
    if let Some(us) = b.get("usage").filter(|v| v.is_object()) {
        out.push_str(&format!(": {}", usage(us)));
    }
    if let Some(snap) = b.get("snapshot").filter(|v| v.is_object()) {
        match snap.get("expires_at").and_then(Value::as_str) {
            Some(e) => out.push_str(&format!("; workspace kept until {} ({})", answer_text(e), answer_text(&when(e)))),
            None => out.push_str("; workspace kept"),
        }
    } else if b.get("persistent").and_then(Value::as_bool) == Some(false) {
        out.push_str("; not kept: the host will delete it");
    }
    out.push('\n');
    out
}

/// What a stop's peak memory says about the sandbox's size, when it says something clear: it ran
/// out or came within a tenth of all it had, or a session of a minute or more would have fitted
/// in half its size with half as much again to spare. `None` otherwise, and when the host does
/// not know the peak. Sizes are in the form `--mem` takes, powers of two from 512 MiB.
pub fn memory_advice(b: &Value) -> Option<String> {
    const MIB: u64 = 1 << 20;
    const SMALLEST: u64 = 512;
    let mem = u(b, "mem_mib").filter(|m| (1..=1 << 30).contains(m))?;
    let us = b.get("usage")?;
    let peak = u(us, "mem_peak_bytes").filter(|p| *p <= mem * MIB)?;
    let size = |mib: u64| if mib.is_multiple_of(1024) { format!("{}G", mib / 1024) } else { format!("{mib}M") };
    let (needed, had) = (fmt_bytes(peak), fmt_bytes(mem * MIB));
    if peak >= mem * MIB / 10 * 9 {
        let more = (mem + 1).next_power_of_two();
        return Some(format!("memory: it needed {needed} of its {had} and may have run out; for the same work try --mem {}", size(more)));
    }
    let enough = (peak + peak / 2).div_ceil(MIB).next_power_of_two().max(SMALLEST);
    (enough <= mem / 2 && u(us, "duration_ms")? >= 60_000)
        .then(|| format!("memory: it needed {needed} of its {had}; for the same work --mem {} would do", size(enough)))
}

/// The sandbox's session end, as `up`'s line and the changed-sandbox line say it:
/// `session ends in 4m30s`. One helper, so the two wordings cannot drift apart.
/// `session ends in 30m`, from a running sandbox's `expires_at`; `no end` for a session with none.
pub fn session_ends(t: &str) -> String {
    if t == NO_END {
        return "no end".into();
    }
    format!("session ends {}", answer_text(&when(t)))
}

/// `extend`, `profile`, `grants`, `resume`, `protect`, `unprotect`: the one line that changed.
pub fn changed(b: &Value) -> String {
    let mut parts = vec![format!("{} {}", answer_text(s(b, "name")), answer_text(s(b, "status"))), format!("profile {}", network_text(b))];
    if let Some(g) = granted(b) {
        parts.push(format!("grants {g}"));
    }
    if let Some(t) = b.get("expires_at").and_then(Value::as_str) {
        parts.push(session_ends(t));
    }
    if b.get("protected").and_then(Value::as_bool) == Some(true) {
        parts.push("protected".into());
    }
    parts.join(", ") + "\n"
}

fn cmd_flags(c: &Value) -> String {
    let mut f: Vec<String> = Vec::new();
    if let Some(sig) = c.get("signal").and_then(Value::as_str) {
        f.push(sig.to_string());
    }
    for k in ["timed_out", "capped", "log_full", "oom"] {
        if c.get(k).and_then(Value::as_bool) == Some(true) {
            f.push(k.to_string());
        }
    }
    f.join(",")
}

fn cmd_took(c: &Value) -> String {
    let start = c.get("started_at").and_then(Value::as_str).and_then(crate::units::parse_time_ms);
    let end = c.get("ended_at").and_then(Value::as_str).and_then(crate::units::parse_time_ms);
    match (start, end) {
        (Some(a), Some(b)) if b >= a => fmt_ms((b - a) as u64),
        (Some(a), None) => format!("{} so far", fmt_ms((crate::units::now_ms() - a).max(0) as u64)),
        _ => "-".into(),
    }
}

/// `GET …/commands`.
pub fn commands(v: &Value) -> String {
    let list = v.get("commands").and_then(Value::as_array).cloned().unwrap_or_default();
    if list.is_empty() {
        return "no commands\n".into();
    }
    let mut rows = vec![["ID", "STATUS", "EXIT", "STARTED", "TOOK", "NOTES"].iter().map(|c| c.to_string()).collect::<Vec<_>>()];
    for c in &list {
        rows.push(vec![
            s(c, "id").into(),
            s(c, "status").into(),
            dash(c.get("exit_code").and_then(Value::as_i64).map(|n| n.to_string())),
            c.get("started_at").and_then(Value::as_str).map(when).unwrap_or_else(|| "-".into()),
            cmd_took(c),
            cmd_flags(c),
        ]);
    }
    table(&rows)
}

/// `GET /v1/notices`: one line each, oldest first as the broker gives them: the id (what
/// `notices ack` takes), when, the kind (`type`), the sandbox, and the rest of the notice's own
/// fields, its `action` first, then each other field as `key=value` (a list joined by `+`).
/// Nothing at all when there are none: a script reads an empty stdout.
pub fn notices(v: &Value) -> String {
    let list = v.get("notices").and_then(Value::as_array).cloned().unwrap_or_default();
    if list.is_empty() {
        return String::new();
    }
    let mut rows = vec![["ID", "WHEN", "KIND", "SANDBOX", "DETAIL"].iter().map(|c| c.to_string()).collect::<Vec<_>>()];
    for n in &list {
        let mut detail: Vec<String> = Vec::new();
        if let Some(a) = n.get("action").and_then(Value::as_str) {
            detail.push(a.to_string());
        }
        if let Some(o) = n.as_object() {
            for (k, x) in o {
                if matches!(k.as_str(), "id" | "type" | "action" | "sandbox" | "at") {
                    continue;
                }
                let text = match x {
                    Value::String(t) => t.clone(),
                    Value::Array(a) => a.iter().map(|e| e.as_str().map(str::to_string).unwrap_or_else(|| e.to_string())).collect::<Vec<_>>().join("+"),
                    other => other.to_string(),
                };
                detail.push(format!("{k}={text}"));
            }
        }
        rows.push(vec![
            n.get("id").map(|i| i.to_string()).unwrap_or_else(|| "-".into()),
            n.get("at").and_then(Value::as_str).map(when).unwrap_or_else(|| "-".into()),
            s(n, "type").into(),
            dash(n.get("sandbox").and_then(Value::as_str).map(str::to_string)),
            detail.join(" "),
        ]);
    }
    table(&rows)
}

/// `GET …/commands/<id>`.
pub fn command(c: &Value) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut add = |k: &str, v: String| rows.push(vec![k.to_string(), v]);
    add("id", s(c, "id").into());
    add("status", s(c, "status").into());
    add("exit code", dash(c.get("exit_code").and_then(Value::as_i64).map(|n| n.to_string())));
    for (k, label) in [("started_at", "started"), ("ended_at", "ended")] {
        if let Some(t) = c.get(k).and_then(Value::as_str) {
            add(label, format!("{t} ({})", when(t)));
        }
    }
    add("took", cmd_took(c));
    let f = cmd_flags(c);
    if !f.is_empty() {
        add("notes", f);
    }
    table(&rows)
}

/// What one entry of `profile_networks` says, in words: `no network`, `every host`, or the hosts,
/// each with ` (closes after 15m)` when the network is held open for a limited time.
fn profile_network(entry: &Value) -> String {
    let what = match (entry.get("mode").and_then(Value::as_str), entry.get("allow").and_then(Value::as_array)) {
        (Some("deny-all"), _) => "no network".to_string(),
        (Some("allow-all"), _) => "every host".to_string(),
        (_, Some(hosts)) => hosts.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
        _ => "-".to_string(),
    };
    // A limit that is not a whole number of seconds that fits a duration is not shown.
    match entry.get("open_secs").and_then(Value::as_u64).and_then(|secs| secs.checked_mul(1000)) {
        Some(ms) => format!("{what} (closes after {})", fmt_ms(ms)),
        None => what,
    }
}

/// `GET /v1/status`.
pub fn status(v: &Value) -> String {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut add = |k: &str, v: String| rows.push(vec![k.to_string(), v]);
    // What the host runs: the broker's version and commit. A broker from before it sent them
    // sends neither key, and then there is no line.
    if let Some(version) = v.get("version").and_then(Value::as_str) {
        let commit = v.get("commit").and_then(Value::as_str);
        add("host", format!("hostside {}", hostside_client::build_stamp::describe(version, commit)));
    }
    // What its sandboxes run on (HS-257): no line for one the broker has no reading of.
    if let Some(arch) = v.get("arch").and_then(Value::as_str) {
        add("arch", hostside_client::display::escape_display(arch));
    }
    if let Some(base) = v.get("base").and_then(Value::as_str) {
        let mut line = base.chars().take(12).collect::<String>();
        let without: Vec<&str> = v.get("base_without").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        if !without.is_empty() {
            line += &format!(" (without {})", without.join(", "));
        }
        add("base image", hostside_client::display::escape_display(&line));
    }
    // How busy the host is, to a trusted client alone; no line where the broker does not know.
    if let Some(p) = v.get("host_cpu_wait_percent").and_then(Value::as_f64) {
        add("host cpu wait", format!("{p:.*}% over a recent minute (0% is no waiting for a core)", usize::from(p < 10.0)));
    }
    add("client", client_of(v).into());
    add("budget", fields::read_str(v, fields::BUDGET_READ).unwrap_or("(none)").into());
    // A trusted client's broker (SPEC.md, *Trusted clients*) says `trusted: true`, and leaves
    // `profile_rule` out unless the client's config writes `widen`: no rule judges it.
    let trusted = v.get("trusted").and_then(Value::as_bool) == Some(true);
    // The line is there either way (HS-199): `no` for a client whose answer has no `trusted`
    // (a broker before trusted clients had none, so it is true there too).
    add("trusted", if trusted { "yes" } else { "no" }.into());
    if !trusted || v.get("profile_rule").is_some() {
        add("profile rule", s(v, "profile_rule").into());
    }
    match (v.get("profiles").and_then(Value::as_array), v.get("profile_networks").and_then(Value::as_object)) {
        // One line for each profile, under the one label: what it allows, and for how long the
        // network stays open on it. A broker from before `profile_networks` sends none, and then
        // the names are one line, as before.
        (Some(list), Some(nets)) if !list.is_empty() => {
            let list: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
            let width = list.iter().map(|n| answer_text(n).chars().count()).max().unwrap_or(0);
            for (i, name) in list.iter().enumerate() {
                let what = nets.get(*name).map(profile_network).unwrap_or_default();
                add(if i == 0 { "profiles" } else { "" }, format!("{name}{}  {what}", " ".repeat(width.saturating_sub(answer_text(name).chars().count()))));
            }
        }
        _ => add("profiles", dash(names(v.get("profiles")))),
    }
    // Whether the client may name host names of its own (`--allow`); a broker from before that
    // sends no key, and then no line.
    match v.get("own_hosts").and_then(Value::as_bool) {
        Some(true) => add("own hosts", "yes".into()),
        Some(false) => add("own hosts", "no (profiles written)".into()),
        None => {}
    }
    // Whether the client may send capabilities of its own (HS-199), from the same condition
    // `supply.rs` uses so the two cannot disagree: one short line when it may not, none when it
    // may.
    if !hostside_client::preflight::may_own(v) {
        let why = if !trusted {
            "no (not trusted)"
        } else {
            match (v.get("own_hosts").and_then(Value::as_bool) == Some(false), v.get("profile_rule").is_some()) {
                (true, true) => "no (profiles and widen written)",
                (true, false) => "no (profiles written)",
                (false, true) => "no (widen written)",
                (false, false) => "no",
            }
        };
        add("own capabilities", why.into());
    }
    add("grants", dash(names(v.get("grants"))));
    if let Some(sets) = v.get("grant_sets").and_then(Value::as_object) {
        for (name, g) in sets {
            add(&format!("grant set {name}"), dash(names(Some(g))));
        }
    }
    if let Some(d) = v.get("default_grant_set").and_then(Value::as_str) {
        add("default grant set", d.into());
    }
    let caps = v.get("caps").cloned().unwrap_or(Value::Null);
    let us = v.get("usage").cloned().unwrap_or(Value::Null);
    let of = |used: Option<String>, cap: Option<String>| match (used, cap) {
        (Some(a), Some(b)) => format!("{a} of {b}"),
        (Some(a), None) => format!("{a} (no cap)"),
        (None, Some(b)) => format!("- of {b}"),
        (None, None) => "-".into(),
    };
    add("cpu this month", of(u(&us, "group_cpu_ms").map(fmt_ms), u(&caps, "cpu_ms_month").map(fmt_ms)));
    add("cpu today", of(u(&us, "group_cpu_ms_today").map(fmt_ms), u(&caps, "cpu_ms_day").map(fmt_ms)));
    add("workspaces", of(u(&us, "workspaces").map(|n| n.to_string()), u(&caps, "workspaces_max").map(|n| n.to_string())));
    add("disk held", dash(u(&us, "disk_bytes").map(fmt_bytes)));
    add("running at most", u(&caps, "running").map(|n| n.to_string()).unwrap_or_else(|| "no cap".into()));
    // A trusted client's limit left out of `caps` is the host's (the runner's, which the broker
    // does not show), or none (an extend).
    let or_host = |shown: Option<String>| match shown {
        Some(t) => t,
        None if trusted => "the host's".into(),
        None => "-".into(),
    };
    add("vcpus a sandbox", or_host(u(&caps, "vcpus_per_sandbox").map(|n| n.to_string())));
    add("memory a sandbox", or_host(mib(fields::read(&caps, fields::MEM_MAX_READ))));
    add("disk a sandbox", or_host(mib(fields::read(&caps, fields::DISK_MAX_READ))));
    add("session at most", or_host(u(&caps, "timeout_max_ms").map(fmt_ms)));
    add(
        "extend at most",
        match u(&caps, "extend_max_ms").map(fmt_ms) {
            Some(t) => t,
            None if trusted => "no limit".into(),
            None => "-".into(),
        },
    );
    add("upload at most", dash(u(&caps, "upload_max_bytes").map(fmt_bytes)));
    add("output at most", dash(u(&caps, "stream_byte_cap").map(fmt_bytes)));
    let kept = match (caps.get("persistent_allowed").and_then(Value::as_bool), u(&caps, "max_persistent")) {
        (Some(true), Some(n)) => format!("yes, {n} at most"),
        (Some(true), None) => "yes".into(),
        (Some(false), _) => "no".into(),
        _ => "-".into(),
    };
    add("kept sandboxes", kept);
    if caps.get("persistent_allowed").and_then(Value::as_bool) == Some(true) {
        let held = u(&us, "protected").map(|n| n.to_string());
        match u(&caps, "protected_max") {
            Some(max) => add("protected", of(held, Some(max.to_string()))),
            // Left out of a trusted client's answer: no count.
            None if trusted && caps.get("protected_max").is_none() => add("protected", of(held, None)),
            None => {}
        }
    }
    // Only from a broker that counts them: `usage.environments` (and `caps.environments_max`,
    // null for a client that may keep nothing).
    if let Some(held) = u(&us, "environments") {
        add(
            "environments",
            match u(&caps, "environments_max") {
                Some(max) => format!("{held} of {max}"),
                // Left out of a trusted client's answer: no count. A `null` is a client that
                // may keep nothing.
                None if trusted && caps.get("environments_max").is_none() => format!("{held} (no cap)"),
                None => format!("{held} (none allowed)"),
            },
        );
    }
    // An older broker has no `waiting` key. An empty list is deliberately silent.
    if let Some(waiting) = v.get("waiting").and_then(Value::as_array) {
        for call in waiting {
            let kind = call.get("kind").and_then(Value::as_str).unwrap_or("-");
            let sandbox = call.get("sandbox").and_then(Value::as_str);
            let label = match sandbox {
                Some(sandbox) => format!("waiting {kind} {sandbox}"),
                None => format!("waiting {kind}"),
            };
            let waits_for = call.get("waits_for").and_then(Value::as_str).unwrap_or("-");
            let arrived = call.get("arrived_at").and_then(Value::as_str).unwrap_or("-");
            let until = call.get("wait_until").and_then(Value::as_str).unwrap_or("-");
            let ahead = call.get("ahead").and_then(Value::as_u64).map(|n| n.to_string()).unwrap_or_else(|| "-".into());
            add(&label, format!("for {waits_for}; arrived {arrived}; deadline {until}; {ahead} ahead"));
        }
    }
    // The operator's drain (`null` when off; an older broker has no key): nothing new boots until
    // `until`, and the operator's reason is what they wrote.
    if let Some(d) = v.get("draining").filter(|d| d.is_object()) {
        let text = |k: &str| d.get(k).and_then(Value::as_str).map(hostside_client::display::escape_display);
        let mut line = format!("no new sandboxes until {}; since {}", text("until").unwrap_or_else(|| "-".into()), text("since").unwrap_or_else(|| "-".into()));
        if let Some(reason) = text("reason") {
            line += &format!("; {reason}");
        }
        add("draining", line);
    }
    let n = v.get("sandboxes").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
    add("sandboxes", n.to_string());
    table(&rows)
}

#[cfg(test)]
mod tests {
    #[test]
    fn all_string_leaves_of_answer_templates_are_escaped() {
        fn fill(v: &mut Value) {
            match v {
                Value::String(s) => *s = "x\u{1b}\u{9b}\u{202e}\ny".into(),
                Value::Array(a) => a.iter_mut().for_each(fill),
                Value::Object(o) => o.values_mut().for_each(fill),
                _ => {}
            }
        }
        let mut sandbox = json!({"name":"a","status":"a","task":"a","profile":"a","profiles":["a"],"allow":["a"],"grants":["a"],"own":["a"],"cwd":"a","created_at":"a","last_used_at":"a","expires_at":"a","snapshot":{"expires_at":"a"},"environment":{"name":"a","build":1}});
        let mut environment = json!({"name":"a","made_from":"a","base":"a","recipe":"a","from":{"name":"a","build":1},"sandbox":{"profile":"a","profiles":["a"],"allow":["a"],"grants":["a"],"wants":["a"],"grant_set":"a","describe":{"a":"a"}}});
        let mut status_answer = json!({"client":"a","budget":"a","profile_rule":"a","profiles":["a"],"grants":["a"],"grant_sets":{"a":["a"]},"default_grant_set":"a","waiting":[{"kind":"a","sandbox":"a","waits_for":"a","arrived_at":"a","wait_until":"a"}],"draining":{"since":"a","until":"a","reason":"a"}});
        let mut cmd = json!({"id":"a","status":"a","signal":"a","started_at":"a","ended_at":"a"});
        let mut notice = json!({"type":"a","sandbox":"a","action":"a","at":"a","detail":"a"});
        for v in [&mut sandbox, &mut environment, &mut status_answer, &mut cmd, &mut notice] { fill(v); }
        let outputs = [sandbox_names(&json!({"sandboxes":[sandbox.clone()]})), sandboxes_styled(&json!({"sandboxes":[sandbox.clone()]}), false), super::sandbox(&sandbox), changed(&sandbox), stopped(&sandbox), super::environment(&environment), environments_styled(&json!({"environments":[environment.clone()]}), false), environment_saved(&environment, true), status(&status_answer), command(&cmd), commands(&json!({"commands":[cmd]})), notices(&json!({"notices":[notice]}))];
        for output in outputs {
            for bad in ['\u{1b}', '\u{9b}', '\u{202e}'] { assert!(!output.contains(bad), "{output:?}"); }
            assert!(!output.contains("\ny"), "{output:?}");
        }
    }

    #[test]
    fn hostile_answer_fields_are_terminal_safe() {
        let bad = "x\u{1b}\u{9b}\u{202e}\ny";
        let assert_safe = |text: String| {
            for c in ['\u{1b}', '\u{9b}', '\u{202e}'] {
                assert!(!text.contains(c), "raw {c:?}: {text:?}");
            }
            assert!(!text.contains("\ny"), "raw newline: {text:?}");
        };
        let b = json!({"name":bad,"status":bad,"task":bad,"profile":bad,"profiles":[bad],
            "allow":[bad],"grants":[bad],"own":[bad],"cwd":bad,"created_at":bad,
            "last_used_at":bad,"expires_at":bad,"snapshot":{"expires_at":bad},
            "environment":{"name":bad,"build":1}});
        assert_safe(sandbox(&b));
        assert_safe(sandboxes_styled(&json!({"sandboxes":[b.clone()]}), false));
        assert_safe(sandbox_names(&json!({"sandboxes":[b.clone()]})));
        assert_safe(changed(&b));
        assert_safe(stopped(&b));
        let e = json!({"name":bad,"made_from":bad,"base":bad,"recipe":bad,
            "from":{"name":bad,"build":1},"sandbox":{"profile":bad,"profiles":[bad],
            "allow":[bad],"grants":[bad],"wants":[bad],"grant_set":bad,"describe":{bad:bad}}});
        assert_safe(environment(&e));
        assert_safe(environments_styled(&json!({"environments":[e.clone()]}), false));
        assert_safe(environment_saved(&e, true));
        assert_safe(status(&json!({"client":bad,"budget":bad,"profile_rule":bad,"profiles":[bad],
            "profile_networks":{bad:{"allow":[bad]}},"grant_sets":{bad:[bad]},
            "default_grant_set":bad,"waiting":[{"kind":bad,"sandbox":bad,"waits_for":bad,"arrived_at":bad,"wait_until":bad}]})));
        let c = json!({"id":bad,"status":bad,"signal":bad,"started_at":bad,"ended_at":bad});
        assert_safe(command(&c));
        assert_safe(commands(&json!({"commands":[c]})));
        assert_safe(notices(&json!({"notices":[{"type":bad,"sandbox":bad,"action":bad,"at":bad,"detail":bad}]})));
        assert_safe(network_styled(&json!({"names":{bad:{"supplier":bad,"refused":{bad:1},"warned":{bad:1}}}}), false));
    }

    #[test]
    fn human_tables_escape_guest_cells() {
        let value = serde_json::json!({"name": "x\x1b]0;bad\u{9b}\u{202e}", "status": "ok"});
        let text = sandbox(&value);
        assert!(text.contains("\\x1B]0;bad\\x9B\\u{202e}"), "{text:?}");
        assert!(value.to_string().contains("\\u001b"));
        let notice = notices(&serde_json::json!({"notices": [{"type": "x\u{2066}", "action": "\x1b[2J"}]}));
        assert!(notice.contains("\\u{2066}") && notice.contains("\\x1B[2J"));
    }

    use super::*;

    /// A stopped sandbox's status says why, in `show`'s line and `ls`'s column, from the
    /// broker's `stopped_reason` alone; with none (a running one, a broker from before the
    /// field, a word the broker does not give), the status stands alone.
    #[test]
    fn a_stopped_sandboxs_status_says_why() {
        let b = |status: &str, reason: Option<&str>| match reason {
            Some(r) => json!({"name": "sw-dev-1", "status": status, "stopped_reason": r}),
            None => json!({"name": "sw-dev-1", "status": status, "stopped_reason": null}),
        };
        let words = |l: String| l.split_whitespace().collect::<Vec<_>>().join(" ");
        let show = |b: &Value| words(sandbox(b).lines().find(|l| l.starts_with("status")).unwrap().to_string());
        let ls = |b: &Value| words(sandboxes_styled(&json!({"sandboxes": [b]}), false).lines().nth(1).unwrap().to_string());
        assert_eq!(show(&b("stopped", Some("out_of_memory"))), "status stopped (out_of_memory)");
        assert!(ls(&b("stopped", Some("crash"))).starts_with("sw-dev-1 stopped (crash) "), "{:?}", ls(&b("stopped", Some("crash"))));
        for status in ["running", "starting", "gone"] {
            assert_eq!(show(&b(status, Some("crash"))), format!("status {status}"), "a reason is shown of a stopped sandbox alone");
            assert_eq!(show(&b(status, None)), format!("status {status}"));
        }
        assert_eq!(show(&b("stopped", None)), "status stopped", "a broker from before the field, or an end it has no word for");
        assert!(ls(&b("stopped", None)).starts_with("sw-dev-1 stopped "), "no reason, no parenthesis");
        // The reason is the broker's word, escaped as every cell is.
        let hostile = json!({"name": "sw-dev-1", "status": "stopped", "stopped_reason": "x\u{1b}[2J\u{202e}\ny"});
        for out in [show(&hostile), ls(&hostile)] {
            assert!(!out.contains('\u{1b}') && !out.contains('\u{202e}') && !out.contains("\ny"), "{out:?}");
        }
    }

    #[test]
    fn the_status_names_its_client() {
        let t = status(&serde_json::json!({"client": "new"}));
        assert_eq!(t.lines().next().unwrap().split_whitespace().collect::<Vec<_>>().join(" "), "client new");
    }

    #[test]
    fn status_says_how_busy_the_host_is_when_it_is_told() {
        let line = |p: Value| status(&json!({"client": "dev", "host_cpu_wait_percent": p})).lines().find(|l| l.starts_with("host cpu wait")).map(|l| l.split_whitespace().skip(3).collect::<Vec<_>>().join(" "));
        assert_eq!(line(json!(37.52)).unwrap(), "38% over a recent minute (0% is no waiting for a core)");
        assert_eq!(line(json!(0.08)).unwrap(), "0.1% over a recent minute (0% is no waiting for a core)");
        assert_eq!(line(json!(0)).unwrap(), "0.0% over a recent minute (0% is no waiting for a core)");
        assert_eq!(line(Value::Null), None);
        assert!(!status(&json!({"client": "dev"})).contains("host cpu"), "not a trusted client, or an older broker");
    }

    #[test]
    fn status_prints_waiting_calls_and_omits_an_empty_or_old_key() {
        let calls = json!({"waiting": [
            {"kind": "create", "waits_for": "running", "arrived_at": "2026-12-14T12:00:00Z", "wait_until": "2026-12-14T12:10:00Z", "ahead": 0},
            {"kind": "resume", "sandbox": "sw-c-1", "waits_for": "capacity", "arrived_at": "2026-12-14T12:01:00Z", "wait_until": "2026-12-14T12:11:00Z", "ahead": 2},
            {"kind": "create", "waits_for": "disk", "arrived_at": "2026-12-14T12:02:00Z", "wait_until": "2026-12-14T12:12:00Z", "ahead": 1}
        ]});
        let printed = status(&calls);
        assert!(printed.contains("waiting create") && printed.contains("for running") && printed.contains("0 ahead"), "{printed}");
        assert!(printed.contains("waiting resume sw-c-1") && printed.contains("for capacity") && printed.contains("2 ahead"), "{printed}");
        assert!(printed.contains("for disk"), "the host's disks being full says disk (HS-232): {printed}");
        assert!(!status(&json!({"waiting": []})).contains("waiting"));
        // The operator's drain: a line while it is on, none when it is `null` or from a broker before it.
        let on = status(&json!({"client": "dev", "draining": {"since": "2026-12-27T12:00:00Z", "until": "2026-12-27T14:00:00Z", "reason": "kernel\u{1b}[2J"}}));
        assert!(on.contains("draining") && on.contains("no new sandboxes until 2026-12-27T14:00:00Z; since 2026-12-27T12:00:00Z; kernel") && !on.contains('\u{1b}'), "{on}");
        let no_reason = status(&json!({"client": "dev", "draining": {"since": "s", "until": "u", "reason": null}}));
        assert!(no_reason.contains("no new sandboxes until u; since s") && !no_reason.contains("u; since s;"), "{no_reason}");
        assert!(!status(&json!({"client": "dev", "draining": null})).contains("draining"));
        assert!(!status(&json!({"client": "dev"})).contains("draining"));
        assert!(!status(&json!({})).contains("waiting"));
    }
    use serde_json::json;

    #[test]
    fn a_network_reads_as_names_and_capabilities() {
        let v = serde_json::json!({"live": true, "names": {
            "registry.npmjs.org": {"granted": 41, "refused": {}},
            "registry.yarnpkg.com": {"granted": 0, "refused": {"not_allowed": 3}},
            "(others)": {"granted": 0, "refused": {"not_allowed": 12, "port": 1}}},
            "caps": {"github.pr": {"granted": 2, "refused": {"too_large": 1}}}});
        assert_eq!(
            network(&v),
            "NAME                  GRANTED  REFUSED\n\
             (others)              0        not_allowed 12, port 1\n\
             registry.npmjs.org    41       -\n\
             registry.yarnpkg.com  0        not_allowed 3\n\n\
             CAPABILITY  GRANTED  REFUSED\n\
             github.pr   2        too_large 1\n\n\
             the running session, counted now: every count since it started, across any profile changes\n"
        );
        // Nothing counted: one line, and no line about what the counts cover.
        assert_eq!(network(&serde_json::json!({"live": false, "names": {}, "caps": {}})), "the last session: no names asked for, no capabilities called\n");
        assert_eq!(network(&serde_json::json!({"live": true, "names": {}})), "the running session: no names asked for, no capabilities called\n");
        // Capabilities called and no name asked for: the counts' line stays, for the table under it.
        assert_eq!(
            network(&serde_json::json!({"live": true, "names": {}, "caps": {"github.pr": {"granted": 2, "refused": {}}}})),
            "no names asked for\n\n\
             CAPABILITY  GRANTED  REFUSED\n\
             github.pr   2        -\n\n\
             the running session, counted now: every count since it started, across any profile changes\n"
        );
        // A name with warnings (the name check under `log`) adds a column.
        let v = serde_json::json!({"live": false, "names": {
            "registry.npmjs.org": {"granted": 4, "refused": {}, "warned": {"tls_name": 2}},
            "github.com": {"granted": 1, "refused": {}}}, "caps": {}});
        assert_eq!(
            network(&v),
            "NAME                GRANTED  REFUSED  WARNED\n\
             github.com          1        -        -\n\
             registry.npmjs.org  4        -        tls_name 2\n\n\
             the last session: every count since it started, across any profile changes\n"
        );
    }

    #[test]
    fn list_cells_escape_external_text_before_a_header_is_styled() {
        let v = json!({"sandboxes": [{"name": "box\u{1b}[31m", "status": "running", "task": "x\ny"}]});
        let plain = sandboxes_styled(&v, false);
        let styled = sandboxes_styled(&v, true);
        assert!(!plain.contains('\x1b') && !styled.contains("box\x1b"));
        assert!(plain.contains("box\\x1B[31m") && styled.contains("x\\ny"));
        assert!(styled.starts_with("\x1b[1mNAME\x1b[0m"));
    }

    #[test]
    fn network_styling_marks_refusals_and_escapes_broker_words() {
        let v = json!({"live": true, "names": {"a\u{1b}[31m": {"granted": 1, "refused": {"not_allowed": 3}}}, "caps": {}});
        let text = network_styled(&v, true);
        assert!(text.contains("\x1b[1mNAME\x1b[0m"));
        assert!(text.contains("\x1b[31mnot_allowed 3\x1b[0m"));
        assert!(!text.contains("a\x1b[31m"));
        assert!(text.contains("\x1b[2mthe running session"));
    }

    /// Proposal 0016, `R-101`: a granted name with a time limit says when it ends, in the zone the
    /// machine is set to (the offset is given here, so the test is the same in any zone).
    #[test]
    fn a_timed_name_says_when_it_ends_in_local_time() {
        let b = json!({"name": "b", "status": "running", "grants": ["tracker.read", "tracker.write"], "own": ["tracker.write"],
                       "until": {"tracker.write": "2026-12-19T13:07:00Z"}});
        assert_eq!(granted_with(&b, &|_| Some(3600)).unwrap(), "tracker.read (host), tracker.write (client) (until 14:07)");
        assert_eq!(granted_with(&b, &|_| Some(0)).unwrap(), "tracker.read (host), tracker.write (client) (until 13:07)");
        assert_eq!(granted_with(&b, &|_| Some(-5 * 3600 - 30 * 60)).unwrap(), "tracker.read (host), tracker.write (client) (until 07:37)");
        // Where the zone cannot be read, the time is UTC and says so.
        assert!(granted_with(&b, &|_| None).unwrap().ends_with("tracker.write (client) (until 13:07 UTC)"));
        // A name with no limit gets no suffix, and no `until` at all means the line is as it was.
        let plain = json!({"name": "b", "grants": ["tracker.read"], "own": []});
        assert_eq!(granted_with(&plain, &|_| Some(3600)).unwrap(), "tracker.read (host)");
    }

    /// Proposal 0016, `R-87`: each granted name says its supplier, in `show` and in a change's
    /// line, and a session's capabilities say theirs in `network`.
    #[test]
    fn every_granted_name_says_who_supplied_it() {
        let b = json!({"name": "b", "status": "running", "grants": ["a.read", "git.fetch"], "own": ["git.fetch"]});
        let shown = sandbox(&b);
        assert!(shown.lines().any(|l| l.starts_with("grants ") && l.ends_with("a.read (host), git.fetch (client)")), "{shown}");
        assert!(shown.lines().any(|l| l.starts_with("own ") && l.ends_with("git.fetch")), "{shown}");
        assert!(changed(&b).contains("grants a.read (host), git.fetch (client)"), "{}", changed(&b));
        let v = json!({"live": true, "names": {}, "caps": {
            "git.fetch": {"granted": 2, "refused": {}, "supplier": "client"},
            "a.read": {"granted": 1, "refused": {}, "supplier": "host"},
            "(others)": {"granted": 0, "refused": {"not_granted": 1}}}});
        assert!(
            network(&v).contains(
                "CAPABILITY  SUPPLIER  GRANTED  REFUSED\n\
                 (others)    -         0        not_granted 1\n\
                 a.read      host      1        -\n\
                 git.fetch   client    2        -\n"
            ),
            "{}",
            network(&v)
        );
    }

    #[test]
    fn sandbox_own_row_only_when_present() {
        let with = sandbox(&json!({"own": ["own.a", "own.b"]}));
        assert!(with.lines().any(|line| line.starts_with("own ") && line.contains("own.a, own.b")), "{with}");
        let without = sandbox(&json!({}));
        assert!(!without.lines().any(|line| line.starts_with("own ")), "{without}");
    }

    #[test]
    fn columns_line_up() {
        let t = table(&[
            vec!["NAME".into(), "STATUS".into(), "TASK".into()],
            vec!["sw-dev-10".into(), "running".into(), "a task".into()],
            vec!["sw-dev-2".into(), "stopped".into(), "".into()],
        ]);
        assert_eq!(t, "NAME       STATUS   TASK\nsw-dev-10  running  a task\nsw-dev-2   stopped\n");
    }

    #[test]
    fn a_list_and_a_sandbox() {
        let b = json!({"name": "sw-dev-1", "task": "suite", "status": "stopped", "profile": "deny-all",
            "persistent": true, "vcpus": 2, "cwd": "/work/sandbox", "mem_mb": 1024, "disk_mb": 2048,
            "disk_used_bytes": 183_500_800u64, "created_at": "2026-11-08T12:00:00Z", "expires_at": null,
            "snapshot": {"size_bytes": 183_500_816u64, "expires_at": null}});
        let t = sandboxes(&json!({"sandboxes": [b.clone()]}));
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("NAME"));
        assert!(lines[1].contains("sw-dev-1") && lines[1].contains("stopped") && lines[1].contains("yes"));
        assert!(lines[1].contains("1 GiB") && lines[1].contains("175 MiB/2 GiB") && lines[1].ends_with("suite"));
        // A broker before lists answers `profile` alone: the profile column and line say it.
        assert_eq!(lines[1].split_whitespace().nth(2), Some("deny-all"), "{t}");
        assert_eq!(sandboxes(&json!({"sandboxes": []})), "no sandboxes\n");
        assert_eq!(sandbox_names(&json!({"sandboxes": [b, {"name": "sw-dev-2"}]})), "sw-dev-1\nsw-dev-2\n");
        assert_eq!(sandbox_names(&json!({"sandboxes": []})), "");

        let d = sandbox(&b);
        assert!(d.contains("profile    deny-all\n"), "{d}");
        assert!(d.contains("memory     1 GiB\n"), "{d}");
        assert!(d.contains("disk       2 GiB (175 MiB used)\n"), "{d}");
        assert!(d.contains("workspace  175 MiB, kept with no expiry\n"), "{d}");
        assert!(!d.contains("grants"), "no grants key, no line: {d}");
        let newer = sandbox(&json!({"name": "x", "mem_mib": 512, "mem_mb": 1024}));
        assert!(newer.lines().any(|l| l.starts_with("memory ") && l.ends_with(" 512 MiB")), "mem_mib first: {newer}");
        let g = sandbox(&json!({"name": "x", "grants": []}));
        assert!(g.lines().any(|l| l.starts_with("grants ") && l.ends_with(" (none)")), "{g}");
    }

    #[test]
    fn notices_one_line_each_and_nothing_for_none() {
        assert_eq!(notices(&json!({"notices": []})), "");
        let v = json!({"notices": [
            {"id": 412, "type": "warning", "sandbox": "sw-dev-1", "profile": "deps-npm", "profiles": ["deps-npm", "github"],
             "open_min": 10, "action": "cut_network", "at": "2026-11-08T14:30:00Z"},
            {"id": 418, "type": "environment_deleted", "environment": "rust-web", "build": 3, "reason": "disk_pressure",
             "at": "2026-11-08T14:31:00Z"}]});
        let t = notices(&v);
        let l: Vec<&str> = t.lines().collect();
        assert_eq!(l.len(), 3, "{t}");
        assert!(l[0].starts_with("ID") && l[0].contains("WHEN") && l[0].contains("KIND") && l[0].contains("SANDBOX"), "{t}");
        let squeeze = |l: &str| l.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(squeeze(l[1]).starts_with("412 ") && squeeze(l[1]).ends_with(" warning sw-dev-1 cut_network open_min=10 profile=deps-npm profiles=deps-npm+github"), "{t}");
        assert!(squeeze(l[2]).starts_with("418 ") && squeeze(l[2]).ends_with(" environment_deleted - build=3 environment=rust-web reason=disk_pressure"), "{t}");
    }

    #[test]
    fn a_stop_advises_on_memory_only_when_the_peak_is_clear() {
        let advice = |mem: u64, peak: Value, ms: u64| memory_advice(&json!({"mem_mib": mem, "usage": {"mem_peak_bytes": peak, "duration_ms": ms}}));
        let mib = |n: u64| json!(n << 20);
        assert_eq!(advice(4096, mib(612), 270_000).unwrap(), "memory: it needed 612 MiB of its 4 GiB; for the same work --mem 1G would do");
        assert_eq!(advice(2048, mib(40), 60_000).unwrap(), "memory: it needed 40 MiB of its 2 GiB; for the same work --mem 512M would do");
        assert_eq!(advice(512, mib(481), 1_000).unwrap(), "memory: it needed 481 MiB of its 512 MiB and may have run out; for the same work try --mem 1G");
        assert!(advice(1536, mib(1500), 1_000).unwrap().ends_with("--mem 2G"));
        assert_eq!(advice(4096, mib(612), 59_999), None, "too short to go by");
        assert_eq!(advice(4096, mib(1400), 270_000), None, "half its size would be tight");
        assert_eq!(advice(512, mib(40), 270_000), None, "no smaller size is advised");
        assert_eq!(advice(4096, Value::Null, 270_000), None, "not known");
        assert_eq!(advice(4096, mib(5000), 270_000), None, "more than it has");
        assert_eq!(advice(0, mib(0), 270_000), None);
        assert_eq!(advice(u64::MAX, json!(u64::MAX), 270_000), None);
        assert_eq!(memory_advice(&json!({"name": "x"})), None, "an older broker");
    }

    #[test]
    fn a_stop_and_commands() {
        let b = json!({"name": "sw-dev-1", "status": "stopped", "usage":
            {"active_cpu_ms": 1433, "duration_ms": 270_000, "egress_bytes": 7555, "ingress_bytes": 12360}});
        assert_eq!(stopped(&b), "sw-dev-1 stopped: ran 4m30s, cpu 1.4s, net in 12 KiB, net out 7.4 KiB\n", "no word on keeping when the answer does not say");
        let mut peak = b.clone();
        peak["usage"]["mem_peak_bytes"] = json!(612 << 20);
        assert_eq!(stopped(&peak), "sw-dev-1 stopped: ran 4m30s, cpu 1.4s, memory at most 612 MiB, net in 12 KiB, net out 7.4 KiB\n");
        peak["usage"]["mem_peak_bytes"] = Value::Null;
        assert_eq!(stopped(&peak), stopped(&b), "not known: not said");
        let waited = |ms: Value, cpu: Value| {
            let mut w = b.clone();
            w["usage"]["cpu_wait_ms"] = ms;
            w["usage"]["active_cpu_ms"] = cpu;
            stopped(&w)
        };
        assert_eq!(waited(json!(12_000), json!(1433)), "sw-dev-1 stopped: ran 4m30s, cpu 1.4s (12s waiting), net in 12 KiB, net out 7.4 KiB\n");
        assert_eq!(waited(json!(3_000), json!(60_000)).matches("(3s waiting)").count(), 1, "a twentieth");
        assert!(waited(json!(1_000), Value::Null).contains("cpu - (1s waiting)"), "the CPU not known");
        for (ms, cpu) in [(json!(999), 1433), (json!(0), 1433), (json!(2_999), 60_000), (Value::Null, 1433)] {
            assert!(!waited(ms.clone(), json!(cpu)).contains("waiting"), "{ms} beside {cpu}: too little to say, or not known");
        }
        let mut not_kept = b.clone();
        not_kept["persistent"] = json!(false);
        assert_eq!(stopped(&not_kept), "sw-dev-1 stopped: ran 4m30s, cpu 1.4s, net in 12 KiB, net out 7.4 KiB; not kept: the host will delete it\n");
        let mut kept = b.clone();
        kept["persistent"] = json!(true);
        kept["snapshot"] = json!({"size_bytes": 1024, "expires_at": null});
        assert_eq!(stopped(&kept), "sw-dev-1 stopped: ran 4m30s, cpu 1.4s, net in 12 KiB, net out 7.4 KiB; workspace kept\n");
        let cs = json!({"commands": [
            {"id": "c-2", "status": "finished", "exit_code": 137, "signal": "SIGKILL", "timed_out": true,
             "capped": false, "log_full": false, "oom": false,
             "started_at": "2026-11-08T12:00:00Z", "ended_at": "2026-11-08T12:00:05Z"},
            {"id": "c-1", "status": "lost", "exit_code": null, "signal": null, "capped": false, "log_full": false,
             "oom": false, "started_at": "2026-11-08T12:00:00Z", "ended_at": null}]});
        let t = commands(&cs);
        let l: Vec<&str> = t.lines().collect();
        assert!(l[1].starts_with("c-2  finished  137") && l[1].contains("5s") && l[1].ends_with("SIGKILL,timed_out"), "{t}");
        assert!(l[2].starts_with("c-1  lost      -"), "{t}");
    }

    #[test]
    fn environments_read_as_a_table_and_as_lines() {
        let now = crate::units::now_ms();
        let e = json!({"name": "rust-web", "build": 7, "built_ms": now - 3 * 3_600_000, "made_from": "sw-chatbot-a-12",
            "from": {"name": "rust-base", "build": 4}, "base": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "recipe": null, "disk_mib": 8192, "disk_used_bytes": 3_649_999_872u64, "stale": false,
            "sandbox": {"profile": "deps-rust", "grants": [], "wants": ["tracker.write"], "describe": {"tracker.write": "files the issues it finds"},
                        "vcpus": 2, "mem_mib": 1536, "persistent": true, "snapshot_expiry_ms": 604_800_000, "timeout_ms": 1_800_000}});
        let bare = json!({"name": "b", "build": 1, "built_ms": now, "made_from": "sw-a-1", "base": null, "recipe": null,
            "disk_mib": 1024, "disk_used_bytes": 0, "stale": null, "sandbox": {}});
        let t = environments(&json!({"environments": [e.clone(), bare.clone()]}));
        let l: Vec<&str> = t.lines().collect();
        assert_eq!(l.len(), 3, "{t}");
        assert!(l[0].starts_with("NAME") && l[0].contains("BUILD") && l[0].contains("DISK") && l[0].contains("STALE") && l[0].ends_with("FROM"), "{t}");
        assert!(l[1].starts_with("rust-web") && l[1].contains("3.4 GiB/8 GiB") && l[1].contains(" no ") && l[1].ends_with("rust-base@4"), "{t}");
        assert!(l[2].starts_with("b ") && l[2].contains(" - ") && l[2].ends_with(" -"), "stale unknown and built on nothing: {t}");
        assert_eq!(environments(&json!({"environments": []})), "no environments\n");

        let d = environment(&e);
        for line in [
            "name             rust-web\n",
            "build            7\n",
            "made from        sw-chatbot-a-12\n",
            "built on         rust-base@4\n",
            "base image       e3b0c44298fc\n",
            "recipe           -\n",
            "disk             8 GiB (3.4 GiB used)\n",
            "stale            no\n",
            "default profile  deps-rust\n",
            "default grants   (none)\n",
            "default wants    tracker.write\n",
            "describe tracker.write  files the issues it finds\n",
            "default vcpus    2\n",
            "default memory   1.5 GiB\n",
            "default kept     yes\n",
            "default keep for 7d\n",
            "default timeout  30m\n",
        ] {
            let norm = |x: &str| x.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(d.lines().any(|l| norm(l) == norm(line.trim_end())), "{line:?} in {d}");
        }
        let b = environment(&bare);
        assert!(!b.contains("default") && b.contains("stale") && b.lines().any(|l| l.starts_with("built on") && l.ends_with(" -")), "{b}");
        assert_eq!(environment_saved(&e, true), "rust-web  build 7  made\n");
        assert_eq!(environment_saved(&e, false), "rust-web  build 7  replaced\n");
    }

    #[test]
    fn a_sandbox_and_the_status_name_their_environments() {
        let b = sandbox(&json!({"name": "sw-a-2", "profile": "deps-rust", "environment": {"name": "rust-base", "build": 7}}));
        assert!(b.lines().any(|l| l.starts_with("environment ") && l.ends_with(" rust-base@7")), "{b}");
        assert!(!sandbox(&json!({"name": "sw-a-2"})).contains("environment"));
        let st = |us: Value, caps: Value| status(&json!({"client": "c", "usage": us, "caps": caps}));
        let line = |t: &str| t.lines().find(|l| l.starts_with("environments")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "));
        assert_eq!(line(&st(json!({"environments": 1}), json!({"environments_max": 2}))).as_deref(), Some("environments 1 of 2"));
        assert_eq!(line(&st(json!({"environments": 0}), json!({"environments_max": null}))).as_deref(), Some("environments 0 (none allowed)"));
        assert_eq!(line(&st(json!({}), json!({}))), None, "a broker that does not count them: no line");
    }

    #[test]
    fn a_trusted_clients_status_says_where_a_limit_it_has_none_of_comes_from() {
        let rows = |v: Value| -> Vec<String> { status(&v).lines().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).collect() };
        let has = |r: &[String], l: &str| r.iter().any(|x| x == l);
        let us = json!({"workspaces": 3, "protected": 1, "environments": 2});
        // Nothing written: `trusted`, no profile rule, "the host's" for the runner's, "no limit" for an extend.
        let r = rows(json!({"client": "c", "trusted": true, "profiles": ["deny-all"], "usage": us,
            "caps": {"upload_max_bytes": 1048576, "persistent_allowed": true}}));
        for want in [
            "trusted yes", "vcpus a sandbox the host's", "memory a sandbox the host's", "disk a sandbox the host's",
            "session at most the host's", "extend at most no limit", "workspaces 3 (no cap)", "kept sandboxes yes",
            "protected 1 (no cap)", "environments 2 (no cap)",
        ] {
            assert!(has(&r, want), "{want}: {r:#?}");
        }
        assert!(!r.iter().any(|l| l.starts_with("profile rule")), "{r:#?}");
        // A limit written is printed as for any client, and `widen` written shows its rule.
        let r = rows(json!({"client": "c", "trusted": true, "profile_rule": "own-profiles", "usage": us,
            "caps": {"vcpus_per_sandbox": 4, "mem_mib_max": 2048, "disk_mib_max": 8192, "timeout_max_ms": 3_600_000,
                     "extend_max_ms": 600_000, "persistent_allowed": true, "max_persistent": 3, "protected_max": 2,
                     "environments_max": 4, "workspaces_max": 9}}));
        for want in [
            "profile rule own-profiles", "vcpus a sandbox 4", "memory a sandbox 2 GiB", "session at most 1h", "extend at most 10m",
            "workspaces 3 of 9", "kept sandboxes yes, 3 at most", "protected 1 of 2", "environments 2 of 4",
        ] {
            assert!(has(&r, want), "{want}: {r:#?}");
        }
        // A client that keeps nothing: the null keeps its meaning, trusted or not.
        let r = rows(json!({"client": "c", "trusted": true, "usage": us,
            "caps": {"persistent_allowed": false, "max_persistent": null, "protected_max": null, "environments_max": null}}));
        assert!(has(&r, "kept sandboxes no") && has(&r, "environments 2 (none allowed)"), "{r:#?}");
        assert!(!r.iter().any(|l| l.starts_with("protected")), "{r:#?}");
        // A client without the key: `trusted no` (HS-199), `-` where a cap is missing, as before.
        let r = rows(json!({"client": "c", "profile_rule": "tighten-only", "usage": us, "caps": {"persistent_allowed": true}}));
        assert!(has(&r, "trusted no"), "{r:#?}");
        for want in ["profile rule tighten-only", "vcpus a sandbox -", "session at most -", "extend at most -", "environments 2 (none allowed)"] {
            assert!(has(&r, want), "{want}: {r:#?}");
        }
        assert!(!r.iter().any(|l| l.starts_with("protected")), "{r:#?}");
    }

    #[test]
    fn a_session_with_no_end_says_so() {
        let v = json!({"name": "sw-a-1", "status": "running", "expires_at": "none", "snapshot": null});
        assert_eq!(expiry(&v), "no end");
        assert_eq!(session_ends("none"), "no end");
        assert!(changed(&v).contains(", no end"), "{}", changed(&v));
    }

    #[test]
    fn ls_expires_is_the_sessions_expiry_else_the_kept_disks_else_none() {
        let soon = "2099-01-01T00:00:00Z";
        // A running sandbox: the session's expiry.
        let running = json!({"name": "sw-a-1", "status": "running", "expires_at": soon,
            "snapshot": null});
        assert_eq!(expiry(&running), when(soon), "running: the session's expiry");
        // A kept, stopped sandbox: no session expiry, the kept disk's. This is the bug.
        let kept = json!({"name": "sw-dev-4", "status": "stopped", "persistent": true, "expires_at": null,
            "snapshot": {"size_bytes": 1024u64, "expires_at": soon}});
        assert_eq!(expiry(&kept), when(soon), "kept and stopped: the kept disk's expiry");
        // A kept, stopped sandbox whose disk has no expiry: `-`.
        let kept_forever = json!({"name": "sw-dev-5", "status": "stopped", "persistent": true,
            "expires_at": null, "snapshot": {"size_bytes": 1024u64, "expires_at": null}});
        assert_eq!(expiry(&kept_forever), "-");
        // A stopped sandbox with no snapshot object: `-`.
        let no_snapshot = json!({"name": "sw-dev-6", "status": "stopped", "expires_at": null});
        assert_eq!(expiry(&no_snapshot), "-");
        let no_snapshot_key = json!({"name": "sw-dev-6", "status": "stopped", "expires_at": null, "snapshot": null});
        assert_eq!(expiry(&no_snapshot_key), "-");
        // Both set (the broker does not send that): the session's wins.
        let both = json!({"name": "sw-a-2", "status": "running", "expires_at": soon,
            "snapshot": {"size_bytes": 1024u64, "expires_at": "2098-01-01T00:00:00Z"}});
        assert_eq!(expiry(&both), when(soon), "both set: the session's expiry");
        // The table's EXPIRES cell is the same value: the kept row shows its disk's expiry.
        let t = sandboxes(&json!({"sandboxes": [kept.clone()]}));
        let cell = t.lines().nth(1).unwrap();
        assert!(cell.contains(&when(soon)), "{t}");
    }

    #[test]
    fn status_aligns_escaped_profile_names() {
        let bad = "a\u{1b}\u{9b}\u{202e}\n";
        let v = json!({"client":"c", "profiles":[bad,"long"], "profile_networks":{bad:{"mode":"deny-all"},"long":{"mode":"allow-all"}}, "usage":{},"caps":{}});
        let t = status(&v);
        let lines: Vec<_> = t.lines().filter(|l| l.contains("no network") || l.contains("every host")).collect();
        assert_eq!(lines, ["profiles          a\\x1B\\x9B\\u{202e}\\x0A  no network", "                  long                   every host"]);
    }

    #[test]
    fn status_shows_each_profile_on_a_line_of_its_own() {
        let nets = json!({
            "deny-all": {"mode": "deny-all"},
            "deps-py": {"allow": ["pypi.org", "files.pythonhosted.org"], "open_secs": 900},
            "own": {"allow": ["a.example.com"]},
            "open": {"mode": "allow-all", "open_secs": 5400}
        });
        let v = json!({"client": "dev", "profiles": ["deny-all", "deps-py", "own", "open"], "profile_networks": nets, "usage": {}, "caps": {}});
        let t = status(&v);
        let lines: Vec<&str> = t.lines().skip_while(|l| !l.starts_with("profiles")).take(4).collect();
        assert_eq!(
            lines,
            [
                "profiles          deny-all  no network",
                "                  deps-py   pypi.org, files.pythonhosted.org (closes after 15m)",
                "                  own       a.example.com",
                "                  open      every host (closes after 1h30m)",
            ]
        );
        // A limit that is no duration (too big, fractional, negative, not a number) leaves the
        // clause out and does not panic.
        for bad in [json!(18446744073709551615u64), json!(18446744073709552u64), json!(1.5), json!(-5), json!("15m")] {
            let t = status(&json!({"client": "dev", "profiles": ["own"], "profile_networks": {"own": {"allow": ["a.example.com"], "open_secs": bad}}, "usage": {}, "caps": {}}));
            assert!(t.lines().any(|l| l == "profiles          own  a.example.com"), "{bad}: {t}");
        }
        // A broker from before `profile_networks`: the names, on one line, as before.
        let old = status(&json!({"client": "dev", "profiles": ["deny-all", "deps-py"], "usage": {}, "caps": {}}));
        assert!(old.lines().any(|l| l == "profiles          deny-all, deps-py"), "{old}");
        // A name the broker sent no entry for still has its line.
        let partial = status(&json!({"client": "dev", "profiles": ["deny-all", "x"], "profile_networks": {"deny-all": {"mode": "deny-all"}}, "usage": {}, "caps": {}}));
        assert!(partial.lines().any(|l| l == "                  x"), "{partial}");
    }

    /// HS-257: the architecture and the image, each only when the broker says one.
    #[test]
    fn arch_and_base_image_are_shown_when_known() {
        let base = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let st = |arch: Value, base: Value| status(&json!({"version": "0.4.0", "arch": arch, "base": base, "client": "dev", "profiles": [], "usage": {}, "caps": {}}));
        let known = st(json!("aarch64"), json!(base));
        assert!(known.starts_with("host              hostside 0.4.0\narch              aarch64\nbase image        e3b0c44298fc\nclient"), "{known}");
        assert!(st(Value::Null, Value::Null).starts_with("host              hostside 0.4.0\nclient"));
        for (without, line) in [
            (json!(["rust"]), "base image        e3b0c44298fc (without rust)\n"),
            (json!(["rust", "node"]), "base image        e3b0c44298fc (without rust, node)\n"),
            (json!([]), "base image        e3b0c44298fc\n"),
            (Value::Null, "base image        e3b0c44298fc\n"),
        ] {
            let said = status(&json!({"version": "0.4.0", "base": base, "base_without": without, "client": "dev", "profiles": [], "usage": {}, "caps": {}}));
            assert!(said.contains(line), "{without}: {said}");
        }
        let env = |arch: Value| environment(&json!({"name": "e", "build": 1, "base": base, "arch": arch, "sandbox": {}}));
        assert!(env(json!("x86_64")).lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["arch", "x86_64"]));
        assert!(env(Value::Null).lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["arch", "-"]));
        let one = |base: Value| sandbox(&json!({"name": "sw-a-1", "status": "stopped", "base": base}));
        assert!(one(json!(base)).lines().any(|l| l.split_whitespace().collect::<Vec<_>>() == ["base", "image", "e3b0c44298fc"]));
        assert!(!one(Value::Null).contains("base image"));
    }

    #[test]
    fn status_names_the_host_it_talks_to_when_the_broker_says_so() {
        let st = |extra: Value| {
            let mut v = json!({"client": "dev", "profiles": [], "usage": {}, "caps": {}});
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            status(&v)
        };
        let first = |t: String| t.lines().next().unwrap().to_string();
        assert_eq!(first(st(json!({"version": "0.1.0", "commit": "7d36640"}))), "host              hostside 0.1.0 (7d36640)");
        assert_eq!(first(st(json!({"version": "0.1.0", "commit": null}))), "host              hostside 0.1.0");
        assert_eq!(first(st(json!({"version": "0.1.0"}))), "host              hostside 0.1.0");
        assert_eq!(first(st(json!({"version": "0.1.0", "commit": "not-a-commit"}))), "host              hostside 0.1.0");
        // A broker from before the keys: no `host` line, and the first line is the client's.
        assert!(first(st(json!({}))).starts_with("client"));
        assert!(st(json!({})).lines().all(|l| !l.starts_with("host ")));
    }

    #[test]
    fn profiles_are_joined_by_plus_and_a_lone_profile_still_prints() {
        let b = json!({"name": "sw-a-1", "status": "running", "profiles": ["deps-rust", "github"]});
        assert_eq!(profile_text(&b), "deps-rust+github");
        // The key rule: both keys for a list of one. `profiles` wins; the same name once.
        assert_eq!(profile_text(&json!({"profile": "a", "profiles": ["a"]})), "a");
        // Disagreeing keys (a broker never sends them): `profiles` wins.
        assert_eq!(profile_text(&json!({"profiles": ["a", "b"], "profile": "x"})), "a+b");
        assert!(changed(&b).starts_with("sw-a-1 running, profile deps-rust+github"));
        // Only `profile`, as an older broker or a list of one answers.
        let b = json!({"name": "sw-a-1", "status": "running", "profile": "github"});
        assert_eq!(profile_text(&b), "github");
        // Own host names follow the profiles, each after a `+`, in the lines that show a sandbox.
        let own = json!({"name": "sw-a-1", "status": "running", "profile": "github", "profiles": ["github"], "allow": ["api.example.com", "b.example.com"]});
        assert_eq!(network_text(&own), "github+api.example.com+b.example.com");
        assert_eq!(network_text(&json!({"profiles": ["deny-all"], "allow": ["a.example.com"]})), "deny-all+a.example.com");
        assert_eq!(network_text(&b), "github", "a sandbox with none shows as it did");
        assert!(changed(&own).starts_with("sw-a-1 running, profile github+api.example.com+b.example.com"), "{}", changed(&own));
        let one = sandbox(&own);
        assert!(one.lines().any(|l| l.starts_with("allow") && l.ends_with("api.example.com, b.example.com")), "{one}");
        assert!(sandbox(&b).lines().all(|l| !l.starts_with("allow")), "no line for none");
        let list = sandboxes(&json!({"sandboxes": [own]}));
        assert!(list.contains("github+api.example.com+b.example.com"), "{list}");
        // `status`: whether the client may name its own.
        let st = |own: Value| status(&json!({"client": "c", "trusted": true, "profiles": ["deny-all"], "own_hosts": own, "usage": {}, "caps": {}}));
        assert!(st(json!(true)).lines().any(|l| l.starts_with("own hosts") && l.ends_with("yes")), "{}", st(json!(true)));
        assert!(st(json!(false)).lines().any(|l| l.starts_with("own hosts") && l.ends_with("no (profiles written)")));
        assert!(status(&json!({"client": "c", "profiles": [], "usage": {}, "caps": {}})).lines().all(|l| !l.starts_with("own hosts")), "a broker without the key says nothing");
        assert!(changed(&b).starts_with("sw-a-1 running, profile github"));
        let e = json!({"name": "rust-base", "build": 1, "sandbox": {"profiles": ["deps-rust", "github"], "grants": []}});
        assert!(environment(&e).contains("default profile  deps-rust+github\n"), "{}", environment(&e));
        let e = json!({"name": "rust-base", "build": 1, "sandbox": {"profile": "deps-rust", "grants": []}});
        assert!(environment(&e).contains("default profile  deps-rust\n"));
        // HS-158: the defaults' own hosts, joined by `, `, after the profile line; none, no line.
        let e = json!({"name": "e", "build": 1, "sandbox": {"profile": "deps-rust", "allow": ["a.example.com", "b.example.com"], "grants": []}});
        let t = environment(&e);
        let rows: Vec<Vec<&str>> = t.lines().map(|l| l.split_whitespace().collect()).collect();
        let at = rows.iter().position(|r| r[..2] == ["default", "profile"]).unwrap();
        assert_eq!(rows[at + 1], ["default", "allow", "a.example.com,", "b.example.com"], "{t}");
        let e = json!({"name": "e", "build": 1, "sandbox": {"allow": ["a.example.com"]}});
        let t = environment(&e);
        assert!(t.lines().any(|l| l.starts_with("default allow") && l.ends_with("  a.example.com")) && !t.contains("default profile"), "{t}");
        let e = json!({"name": "e", "build": 1, "sandbox": {"allow": [], "grants": []}});
        assert!(!environment(&e).contains("default allow"));
    }

    /// HS-199: `hostside status` says when the client may not send capabilities of its own, from
    /// the same shared condition `supply.rs` uses (`preflight::may_own`), and prints no line when
    /// it may.
    #[test]
    fn show_prints_each_network_grant_with_its_end() {
        let t = sandbox(&json!({"name": "dev-1", "status": "running", "profiles": ["github"], "allow": ["x.example.com"],
                               "network": {"default": {"profiles": ["github"], "profile": "github", "until": null},
                                           "lookup": {"allow": ["x.example.com"], "until": "2026-12-30T12:15:00Z"},
                                           "reports": {"allow": ["x.example.com", "z.example.com"], "until": "withdrawn"}}}));
        let lines: Vec<String> = t.lines().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).collect();
        assert!(lines.contains(&"grant default github, until -".to_string()), "{t}");
        assert!(lines.iter().any(|l| l.starts_with("grant lookup x.example.com, until 2026-12-30T12:15:00Z (")), "{t}");
        assert!(lines.contains(&"grant reports x.example.com+z.example.com, until withdrawn".to_string()), "{t}");
    }

    #[test]
    fn status_own_capabilities_line_matches_may_own() {
        let own_line = |v: &Value| -> Option<String> {
            status(v).lines().find(|l| l.starts_with("own capabilities")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        };
        for (v, expected) in [
            (json!({"client": "c", "trusted": true, "own_hosts": true, "usage": {}, "caps": {}}), None),
            (json!({"client": "c", "usage": {}, "caps": {}}), Some("own capabilities no (not trusted)")),
            (json!({"client": "c", "trusted": false, "usage": {}, "caps": {}}), Some("own capabilities no (not trusted)")),
            (json!({"client": "c", "trusted": true, "own_hosts": false, "usage": {}, "caps": {}}), Some("own capabilities no (profiles written)")),
            (json!({"client": "c", "trusted": true, "own_hosts": true, "profile_rule": "tighten-only", "usage": {}, "caps": {}}), Some("own capabilities no (widen written)")),
            (json!({"client": "c", "trusted": true, "own_hosts": false, "profile_rule": "own-profiles", "usage": {}, "caps": {}}), Some("own capabilities no (profiles and widen written)")),
            (json!({"client": "c", "trusted": true, "usage": {}, "caps": {}}), Some("own capabilities no")),
        ] {
            let got = own_line(&v);
            assert_eq!(got.as_deref(), expected, "{v}");
            assert_eq!(got.is_none(), hostside_client::preflight::may_own(&v), "{v}");
        }
    }
}
