//! The admin commands, `hostsided audit` and `hostsided ps`
//! (SPEC.md, *The audit*; README.md, *Oversight*): read on the host, from the
//! broker's database opened read-only, so they work beside a running broker
//! (WAL: a reader never holds up its writer). Nothing here writes, logs or
//! serves: what they print is for the person at the terminal, and every
//! string of a client's or a guest's is printed with its control characters
//! escaped.

use crate::audit::{kind, REVOKE_APPLIED, REVOKE_FAILED};
use crate::config::Config;
use crate::{rfc3339, rfc3339_ms, runner};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

pub const AUDIT_USAGE: &str = "usage: hostsided audit [--config PATH] [--client A] [--sandbox NAME] [--kind K] [--since 1h|2d|ISO] [--json]";
pub const PS_USAGE: &str = "usage: hostsided ps [--config PATH] [--json]";

/// `--config`, else the default.
fn config_arg(f: &std::collections::BTreeMap<String, String>) -> String {
    f.get("--config").cloned().unwrap_or_else(|| crate::config::DEFAULT_PATH.to_string())
}
/// How long `ps` waits for a runner's list.
const RUNNER_WAIT: Duration = Duration::from_secs(5);

/// The config (for its `db_path`, its clients and runners), and the database
/// opened read-only.
fn open(config: &str) -> Result<(Config, Connection), String> {
    let text = crate::config::read_text(config)?;
    let cfg = Config::parse_all(&text).map_err(|p| crate::config::problem_lines(config, &p))?;
    let conn = open_read_only(&cfg.db_path)?;
    Ok((cfg, conn))
}

/// The database, read-only: no schema is made, nothing migrated, and the
/// broker's own writes go on beside it.
pub fn open_read_only(path: &Path) -> Result<Connection, String> {
    if !path.is_file() {
        return Err(format!("{}: no database there", path.display()));
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    conn.busy_timeout(Duration::from_secs(5)).map_err(|e| e.to_string())?;
    Ok(conn)
}

fn has_table(conn: &Connection, name: &str) -> Result<bool, String> {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", params![name], |_| Ok(()))
        .optional()
        .map(|r| r.is_some())
        .map_err(|e| e.to_string())
}

/// Does `table` have `col`? A database not yet opened by the broker of this version lacks the
/// columns added since (`hostsided ps` reads the file as it is).
fn has_column(conn: &Connection, table: &str, col: &str) -> bool {
    conn.query_row("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2", params![table, col], |_| Ok(())).is_ok()
}

/// Flags and their values; `--json` takes none.
fn flags(args: &[String], takes: &[&str], usage: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--json" && takes.contains(&"--json") {
            out.insert(a.clone(), String::new());
            continue;
        }
        if !takes.contains(&a.as_str()) || out.contains_key(a) {
            return Err(usage.to_string());
        }
        let v = it.next().ok_or_else(|| usage.to_string())?;
        out.insert(a.clone(), v.clone());
    }
    Ok(out)
}

// ------------------------------------------------------------------- audit

/// One row as `audit` prints it.
#[derive(Debug, Clone)]
pub struct AuditRow {
    pub id: i64,
    pub at: i64,
    pub client: String,
    pub sandbox: Option<String>,
    pub kind: String,
    pub details: Value,
}

/// `hostsided audit`: the rows that pass the filters, oldest first (so
/// the newest is last, by the prompt), as a table or as JSON lines.
/// "Oldest" is the order the broker wrote them in (HS-47): a row's time is
/// the wall clock's, which can step back, so two rows may show times out of
/// order, never the rows themselves.
pub fn audit(args: &[String], now_ms: i64) -> Result<String, String> {
    let f = flags(args, &["--config", "--client", "--sandbox", "--kind", "--since", "--json"], AUDIT_USAGE)?;
    let config = config_arg(&f);
    let config = config.as_str();
    if let Some(k) = f.get("--kind") {
        if !kind::ALL.contains(&k.as_str()) {
            return Err(format!("--kind is one of {}", kind::ALL.join(", ")));
        }
    }
    let since = match f.get("--since") {
        Some(s) => Some(since(s, now_ms)?),
        None => None,
    };
    let (_, conn) = open(config)?;
    if !has_table(&conn, "audit")? {
        return Err("this database has no audit yet: the broker makes it at its next start".into());
    }
    let rows = query(&conn, f.get("--client").map(String::as_str), f.get("--sandbox").map(String::as_str), f.get("--kind").map(String::as_str), since)?;
    Ok(if f.contains_key("--json") { json_lines(&rows) } else { table(&rows) })
}

/// The rows that pass the filters, oldest first: in the order they were
/// written (`id`), not by their time, which a wall clock stepping back can
/// put out of order. With `--since` this reads the whole table rather than
/// the `audit_at` index: 30 days of rows, read by an operator's command.
/// The rows that pass the filters. An individual `connection` row (HS-111) is among them only
/// when `--kind connection` asks for it: a session's records are not what a glance at the
/// table is for; its session row's summary and the `connection_total` rows are.
pub fn query(conn: &Connection, client: Option<&str>, sandbox: Option<&str>, kind: Option<&str>, since_ms: Option<i64>) -> Result<Vec<AuditRow>, String> {
    let mut st = conn
        .prepare(
            "SELECT id, at, agent, sandbox, kind, details FROM audit
             WHERE (?1 IS NULL OR agent = ?1) AND (?2 IS NULL OR sandbox = ?2) AND (?3 IS NULL OR kind = ?3) AND at >= ?4
               AND (?3 = 'connection' OR kind <> 'connection')
             ORDER BY id",
        )
        .map_err(|e| e.to_string())?;
    let rows = st
        .query_map(params![client, sandbox, kind, since_ms.unwrap_or(i64::MIN)], |r| {
            let details: String = r.get(5)?;
            Ok(AuditRow {
                id: r.get(0)?,
                at: r.get(1)?,
                client: r.get(2)?,
                sandbox: r.get(3)?,
                kind: r.get(4)?,
                details: serde_json::from_str(&details).unwrap_or(Value::Null),
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// `--since`: `<n>s`, `<n>m`, `<n>h`, `<n>d` or `<n>w` ago; or a UTC time,
/// `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM`, `YYYY-MM-DDTHH:MM:SS` (a space for the
/// `T`, and a `Z`, are taken). Unix ms.
pub fn since(s: &str, now_ms: i64) -> Result<i64, String> {
    let bad = || format!("--since {s:?}: say 1h, 2d (s, m, h, d, w), or a UTC time like 2026-11-29 or 2026-11-29T14:00");
    let unit = match s.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86_400,
        Some('w') => 7 * 86_400,
        _ => return iso(s).ok_or_else(bad),
    };
    let n: i64 = s[..s.len() - 1].parse().map_err(|_| bad())?;
    if n < 0 {
        return Err(bad());
    }
    Ok(now_ms.saturating_sub(n.saturating_mul(unit).saturating_mul(1000)))
}

/// A UTC time as `--since` takes one, to unix ms.
fn iso(s: &str) -> Option<i64> {
    let s = s.strip_suffix('Z').unwrap_or(s);
    let (date, time) = match s.split_once(['T', ' ']) {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let num = |t: &str, len: usize| (t.len() == len && t.bytes().all(|b| b.is_ascii_digit())).then(|| t.parse::<i64>().ok()).flatten();
    let mut d = date.split('-');
    let (y, m, day) = (num(d.next()?, 4)?, num(d.next()?, 2)?, num(d.next()?, 2)?);
    if d.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let (mut h, mut mi, mut sec) = (0, 0, 0);
    if let Some(t) = time {
        let mut p = t.split(':');
        h = num(p.next()?, 2)?;
        mi = num(p.next()?, 2)?;
        if let Some(x) = p.next() {
            sec = num(x, 2)?;
        }
        if p.next().is_some() || h > 23 || mi > 59 || sec > 60 {
            return None;
        }
    }
    Some((days_from_civil(y, m, day) * 86_400 + h * 3600 + mi * 60 + sec) * 1000)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (`civil`'s inverse).
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A string of a client's or a guest's, safe to print: every control
/// character (an escape, a newline, C1's) and every bidirectional override
/// escaped, so a row cannot move the cursor, colour the terminal or hide
/// what follows.
pub fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// An argv word as a shell would need it, cleaned.
fn word(s: &str) -> String {
    let plain = !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./=:,+@%".contains(&b));
    clean(&if plain { s.to_string() } else { format!("'{}'", s.replace('\'', r"'\''")) })
}

/// A record's list of profiles for people (SPEC.md, *Profiles that compose*): its names
/// joined by `+`, or the one name of a row written before lists, cleaned.
fn listed(d: &Value, list_key: &str, one_key: &str) -> String {
    clean(&crate::profiles::shown(d, list_key, one_key).unwrap_or_else(|| "-".into()))
}

/// [`listed`], and the sandbox's own names (`allow_key`) after the profiles, when the record has any.
fn listed_net(d: &Value, list_key: &str, one_key: &str, allow_key: &str) -> String {
    let mut out = listed(d, list_key, one_key);
    if let Some(names) = d.get(allow_key).and_then(Value::as_array) {
        for n in names {
            out += &format!("+{}", clean(n.as_str().unwrap_or("?")));
        }
    }
    out
}

/// A JSON value as text, cleaned (a string without its quotes).
fn text(v: &Value) -> String {
    match v {
        Value::String(s) => clean(s),
        Value::Null => "-".into(),
        v => clean(&v.to_string()),
    }
}

/// The words of a change the sweep made as it brought a sandbox back (`sweep::give_back`).
const RETURNED: &str = " (its guest came back)";

/// What a row says, in a line, and what a trusted client's call held or widened.
fn what(r: &AuditRow) -> String {
    let mut out = what_base(r);
    let d = &r.details;
    if d.get("refused").is_none() {
        // A secret shape a trusted client sent (an upload's names a file instead).
        if let (Some(shape), Some(place)) = (d.get("secret_shape"), d.get("secret_shape_in")) {
            out += &format!(", holding {} in {}", text(shape), text(place));
            if let Some(env) = d.get("secret_shape_env") {
                out += &format!(" {}", text(env));
            }
        }
        if d.get("widened") == Some(&Value::Bool(true)) {
            out += ", widened";
        }
    }
    out
}

fn what_base(r: &AuditRow) -> String {
    let d = &r.details;
    if let Some(code) = d.get("refused") {
        return format!("refused: {}", text(code));
    }
    let names = |v: &Value| v.as_array().map(|a| a.iter().map(text).collect::<Vec<_>>().join(",")).unwrap_or_default();
    match r.kind.as_str() {
        kind::COMMAND => {
            let argv = d["argv"].as_array().map(|a| a.iter().map(|w| word(w.as_str().unwrap_or(""))).collect::<Vec<_>>().join(" ")).unwrap_or_default();
            let mut out = format!("{} {}{}{}", text(&d["cmd"]), if d["root"] == true { "[root] " } else { "" }, if d["detach"] == true { "[detach] " } else { "" }, argv);
            out += &format!("  (cwd {}", text(&d["cwd"]));
            let env = names(&d["env_names"]);
            if !env.is_empty() {
                out += &format!("; env {env}");
            }
            out += ")";
            match d.get("outcome") {
                None => out += "  running",
                Some(o) => {
                    out += &format!("  => {}", text(o));
                    if let Some(c) = d["exit_code"].as_i64() {
                        out += &format!(" exit {c}");
                    }
                    if let Some(s) = d["signal"].as_str() {
                        out += &format!(" {}", clean(s));
                    }
                    if let Some(ms) = d["duration_ms"].as_i64() {
                        out += &format!(" in {}", duration(ms));
                    }
                }
            }
            out
        }
        kind::FILES_PUT => {
            let mut out = format!("put {} ({} bytes)", text(&d["path"]), text(&d["size"]));
            // Taken with a secret shape in it (its client's `uploads_secret_check` is off, the default).
            if let Some(shape) = d.get("secret_shape") {
                out += &format!(", holding {}", text(shape));
                if let Some(file) = d.get("secret_shape_file") {
                    out += &format!(" in {}", text(file));
                }
            }
            out
        }
        kind::FILES_GET => format!("get {} ({} bytes)", text(&d["path"]), text(&d["size"])),
        kind::STREAM => {
            if let Some(u) = d.get("unix").filter(|v| !v.is_null()) {
                format!("stream unix {}", text(u))
            } else {
                format!("stream port {}", text(&d["port"]))
            }
        }
        // A revoke that failed, and the later try that was applied (HS-294).
        kind::PROFILE if d["reason"] == REVOKE_FAILED => {
            let mut out = "revoke FAILED (by control), the guest may still hold: ".to_string();
            if d["already_revoked"] == true {
                out += "what it had before an earlier revoke";
            } else {
                out += &format!("profile {}", listed_net(d, "from_profiles", "from", "from_allow"));
                let grants = names(&d["grants"]);
                if !grants.is_empty() {
                    out += &format!(", grants {grants}");
                }
            }
            let own = names(&d["own"]);
            if !own.is_empty() {
                out += &format!(", own capabilities {own}");
            }
            out
        }
        kind::PROFILE if d["reason"] == REVOKE_APPLIED => format!("revoke applied after it had failed (by control), now {}", listed_net(d, "to_profiles", "to", "to_allow")),
        kind::PROFILE => format!("{} -> {}{}", listed_net(d, "from_profiles", "from", "from_allow"), listed_net(d, "to_profiles", "to", "to_allow"), if d["by"] == "sweep" { RETURNED } else { "" }),
        kind::OWN_KEYS => format!("renewed keys for {}", names(&d["upstreams"])),
        kind::GRANTS => {
            let list = |v: &Value| {
                let s = names(v);
                if s.is_empty() { "[]".to_string() } else { s }
            };
            let mut out = format!("{} -> {}", list(&d["from"]), list(&d["to"]));
            if d["by"] == "control" {
                out += " (by control)";
            } else if d["by"] == "time_limit" {
                out += " (time limit)";
            } else if d["by"] == "sweep" {
                out += RETURNED;
            }
            // The client's own capabilities held after the change (proposal 0016, `R-104`), by
            // name; a revoke's names those it took as `own_revoked` (a row from before, as `own`).
            let own = names(&d["own"]);
            let revoked = names(&d["own_revoked"]);
            if !revoked.is_empty() {
                out += &format!(", own capabilities {revoked} removed");
            } else if !own.is_empty() && d["by"] == "control" {
                out += &format!(", own capabilities {own} removed");
            } else if !own.is_empty() {
                out += &format!(", own capabilities {own}");
            }
            out
        }
        kind::CREATE => {
            let mut out = format!(
                "profile {}, {}{} vcpu, {} MiB, disk {} MiB",
                listed_net(d, "profiles", "profile", "allow"),
                if d["persistent"] == true { "persistent, " } else { "" },
                text(&d["vcpus"]),
                text(&d["mem_mb"]),
                text(&d["disk_mb"])
            );
            if let Some(g) = d.get("git").filter(|g| !g.is_null()) {
                out += &format!(", git {}", text(&g["url"]));
                if let Some(rev) = g["revision"].as_str() {
                    out += &format!(" @{}", clean(rev));
                }
            }
            if let Some(from) = d["from"].as_str() {
                out += &format!(", from {}", clean(from));
            }
            if let Some(env) = d.get("environment") {
                out += &format!(", from environment {} build {}", text(&env["name"]), text(&env["build"]));
            }
            let env = names(&d["env_names"]);
            if !env.is_empty() {
                out += &format!(", env {env}");
            }
            // The client's own capabilities it was made with: their names alone are recorded.
            let own = names(&d["own"]);
            if !own.is_empty() {
                out += &format!(", own capabilities {own}");
            }
            if d["undone"] == true {
                out += " (undone: its client hung up)";
            }
            out
        }
        kind::STOP | kind::DELETE => {
            let mut out = format!("was {}", text(&d["was"]));
            if d["by"] == "control" {
                out += if d["held"] == true { " (by control, held)" } else { " (by control)" };
            }
            // A revoke that stopped the guest: the client's own capabilities that went with the
            // session, by name (`own_revoked`; a row from before has them as `own`).
            let own = match names(&d["own_revoked"]) {
                s if s.is_empty() => names(&d["own"]),
                s => s,
            };
            if !own.is_empty() {
                out += &format!(", own capabilities {own} removed");
            }
            out
        }
        kind::PROTECT => {
            let mut out = if d["protected"] == true { "protected" } else { "unprotected" }.to_string();
            if d["by"] == "control" {
                out += " (by control)";
            }
            out
        }
        kind::RELEASE => format!("hold released{}", if d["by"] == "control" { " (by control)" } else { "" }),
        kind::DRAIN if d["on"] == true => {
            let mut out = format!("drain {} until {}", if d["replaced"] == true { "replaced" } else { "on" }, text(&d["until"]));
            if let Some(r) = d["reason"].as_str() {
                out += &format!(", reason {}", clean(r));
            }
            out + " (by control)"
        }
        kind::DRAIN => format!("drain off (by control), it was until {}", text(&d["until"])),
        kind::CONFIG => {
            let short = |v: &Value| v.as_str().map_or_else(|| "none".to_string(), |s| clean(&s.chars().take(12).collect::<String>()));
            let mut out = format!("config {} -> {} (by {})", short(&d["from"]), short(&d["to"]), text(&d["by"]));
            match d.get("keys").and_then(Value::as_array) {
                Some(keys) if keys.is_empty() => out += ", no key changed",
                Some(_) => out += &format!(", keys {}", names(&d["keys"])),
                None => {}
            }
            out
        }
        kind::ENVIRONMENT_PUT => {
            let mut out = format!("environment {} build {}", text(&d["environment"]), text(&d["build"]));
            if let Some(old) = d.get("replaced") {
                out += &format!(", replaced build {}", text(old));
            }
            if let Some(from) = d.get("from") {
                out += &format!(", from {} build {}", text(&from["name"]), text(&from["build"]));
            }
            if d["recipe"] == true {
                out += ", recipe";
            }
            out
        }
        kind::ENVIRONMENT_DELETE => format!(
            "environment {} build {}{}",
            text(&d["environment"]),
            text(&d["build"]),
            if d["by"] == "control" { " (by control)" } else { "" }
        ),
        kind::RESUME => {
            let mut out = format!("was {}, profile {}", text(&d["was"]), listed_net(d, "profiles", "profile", "allow"));
            if let Some(mb) = d["disk_mb"].as_i64() {
                out += &format!(", disk grown to {mb} MiB");
            }
            // The client's own capabilities this resume gave it: their names alone are recorded.
            let own = names(&d["own"]);
            if !own.is_empty() {
                out += &format!(", own capabilities {own}");
            }
            out
        }
        kind::EXTEND => {
            let until = d["expires_ms"].as_i64().map(rfc3339_ms).unwrap_or_else(|| "-".into());
            format!("+{} ms (asked {}), until {until}", text(&d["ms"]), text(&d["asked_ms"]))
        }
        kind::SESSION => {
            let u = &d["usage"];
            let mut out = format!(
                "{} ended {} ({}): cpu {} ms, {} ms, out {} bytes, in {} bytes",
                text(&d["session"]),
                text(&d["end"]),
                text(&d["runner_reason"]),
                text(&u["active_cpu_ms"]),
                text(&u["duration_ms"]),
                text(&u["egress_bytes"]),
                text(&u["ingress_bytes"])
            );
            // HS-230: the end came with no CPU figure, so the CPU above is the table's dash: the
            // session was charged nothing, and this says so.
            if d["usage_lost"] == true {
                out += "; usage lost";
            }
            let shown: Vec<String> = d["names"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(name, c)| {
                            let refused: Vec<String> = c["refused"].as_object().map(|w| w.iter().map(|(k, n)| format!("{} {}", clean(k), text(n))).collect()).unwrap_or_default();
                            let mut s = format!("{} {}", clean(name), text(&c["granted"]));
                            if !refused.is_empty() {
                                s += &format!(" (refused: {})", refused.join(", "));
                            }
                            let warned: Vec<String> = c["warned"].as_object().map(|w| w.iter().map(|(k, n)| format!("{} {}", clean(k), text(n))).collect()).unwrap_or_default();
                            if !warned.is_empty() {
                                s += &format!(" (warned: {})", warned.join(", "));
                            }
                            s
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !shown.is_empty() {
                out += &format!("; names: {}", shown.join("; "));
            }
            // Each capability called, with who supplied it after its name (proposal 0016, `R-104`):
            // a client's may carry a menu's name.
            let caps: Vec<String> = d["caps"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(name, c)| {
                            let mut s = clean(name);
                            if let Some(supplier) = c["supplier"].as_str() {
                                s += &format!(" {}", clean(supplier));
                            }
                            s += &format!(" {}", text(&c["granted"]));
                            let refused: Vec<String> = c["refused"].as_object().map(|w| w.iter().map(|(k, n)| format!("{} {}", clean(k), text(n))).collect()).unwrap_or_default();
                            if !refused.is_empty() {
                                s += &format!(" (refused: {})", refused.join(", "));
                            }
                            s
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !caps.is_empty() {
                out += &format!("; capabilities: {}", caps.join("; "));
            }
            // HS-111: the setting the session ran with, and its records' state.
            out += &format!("; connections {}", text(&d["connections"]));
            let mut flags = Vec::new();
            if d["connections_lost"] == true {
                flags.push("lost");
            }
            if d["connections_capped"] == true {
                flags.push("capped");
            }
            if !flags.is_empty() {
                out += &format!(" ({})", flags.join(", "));
            }
            out
        }
        kind::CONNECTION => format!(
            "{} {} port {}: {}, out {} bytes, in {} bytes, {}",
            text(&d["session"]),
            text(&d["host"]),
            text(&d["port"]),
            text(&d["outcome"]),
            text(&d["egress_bytes"]),
            text(&d["ingress_bytes"]),
            duration(d["duration_ms"].as_i64().unwrap_or(0))
        ),
        kind::CONNECTION_TOTAL => format!(
            "{}: {} attempts without a row, out {} bytes, in {} bytes, {}",
            text(&d["session"]),
            text(&d["count"]),
            text(&d["egress_bytes"]),
            text(&d["ingress_bytes"]),
            duration(d["duration_ms"].as_i64().unwrap_or(0))
        ),
        _ => clean(&d.to_string()),
    }
}

/// `1234` ms as `1.2s`, `61000` as `1m01s`, `3723000` as `1h02m`.
fn duration(ms: i64) -> String {
    let s = ms / 1000;
    match s {
        _ if ms < 60_000 => format!("{:.1}s", ms as f64 / 1000.0),
        _ if s < 3600 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

/// The rows as a table: time, client, sandbox, kind, and what.
pub fn table(rows: &[AuditRow]) -> String {
    if rows.is_empty() {
        return "no audit rows\n".into();
    }
    let lines: Vec<[String; 5]> = rows
        .iter()
        .map(|r| [rfc3339(r.at.div_euclid(1000)), clean(&r.client), r.sandbox.as_deref().map(clean).unwrap_or_else(|| "-".into()), clean(&r.kind), what(r)])
        .collect();
    let head = ["TIME", "CLIENT", "SANDBOX", "KIND", "WHAT"].map(String::from);
    let width = |i: usize| lines.iter().map(|l| l[i].chars().count()).chain([head[i].len()]).max().unwrap_or(0);
    let w = [width(0), width(1), width(2), width(3)];
    let mut out = String::new();
    for l in std::iter::once(&head).chain(lines.iter()) {
        out += &format!("{:w0$}  {:w1$}  {:w2$}  {:w3$}  {}\n", l[0], l[1], l[2], l[3], l[4], w0 = w[0], w1 = w[1], w2 = w[2], w3 = w[3]);
    }
    out
}

/// The rows as JSON lines, oldest first.
pub fn json_lines(rows: &[AuditRow]) -> String {
    let mut out = String::new();
    for r in rows {
        let v = json!({"id": r.id, "at": rfc3339_ms(r.at), "at_ms": r.at, "client": r.client, "sandbox": r.sandbox, "kind": r.kind, "details": r.details});
        out += &json_line(&v);
    }
    out
}

/// `v` as one line of JSON that a terminal shows as text: serde_json escapes the C0 controls;
/// DEL, C1's and the bidirectional overrides are escaped here too, as JSON takes them.
fn json_line(v: &Value) -> String {
    let mut out = String::new();
    for c in v.to_string().chars() {
        let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi {
            out += &format!("\\u{:04x}", c as u32);
        } else {
            out.push(c);
        }
    }
    out.push('\n');
    out
}

// ---------------------------------------------------------------------- ps

/// `hostsided ps`: every client's sandboxes that hold a guest (starting,
/// running, or stopped and kept), with their profile and sizes, and their
/// running commands with their age; from the table, with each runner's own
/// list beside it when the runner answers (it admits the broker's uid alone:
/// run it as that user to see them).
pub async fn ps(args: &[String], now_ms: i64) -> Result<String, String> {
    let f = flags(args, &["--config", "--json"], PS_USAGE)?;
    let config = config_arg(&f);
    let config = config.as_str();
    let (cfg, conn) = open(config)?;
    // Each runner's guests, or why not.
    let mut live: BTreeMap<String, Result<BTreeMap<String, runner::Guest>, String>> = BTreeMap::new();
    for (name, r) in &cfg.runners {
        let client = runner::Runner::new(name, &r.socket);
        let listed = match tokio::time::timeout(RUNNER_WAIT, client.list()).await {
            Ok(Ok(vms)) => Ok(vms.into_iter().map(|g| (g.id.clone(), g)).collect()),
            Ok(Err(runner::RunnerError::Refused { code, .. })) => Err(format!("refused the list ({})", clean(&code))),
            Ok(Err(runner::RunnerError::Unreachable(why))) => Err(clean(&why)),
            // A list builds no body, and carries no part: neither is answered to it.
            Ok(Err(runner::RunnerError::TooBig(_))) | Ok(Err(runner::RunnerError::BeforeOwn)) | Ok(Err(runner::RunnerError::CannotShare)) | Ok(Err(runner::RunnerError::CannotKeepCache)) | Ok(Err(runner::RunnerError::CannotKillFirst { .. })) => Err("an answer the broker cannot use".into()),
            Err(_) => Err("did not answer in time".into()),
        };
        live.insert(name.clone(), listed);
    }
    if f.contains_key("--json") {
        return ps_json(&conn, &live);
    }
    ps_text(&conn, &cfg, &live, now_ms)
}

/// Each runner's guests by id, or why there is no list.
type Live = BTreeMap<String, Result<BTreeMap<String, runner::Guest>, String>>;

/// A sandbox that holds a guest, as the table has it.
struct PsSandbox {
    client: String,
    name: String,
    status: String,
    profiles: Vec<String>,
    allow: Vec<String>,
    persistent: bool,
    held: bool,
    protected: bool,
    vcpus: i64,
    mem: Option<i64>,
    disk: Option<i64>,
    last_used: i64,
    vm: Option<String>,
    runner: Option<String>,
    commands: Vec<PsCommand>,
}

/// One of its running commands. `run` is from the audit: as root, and the argv; `None` with no row.
struct PsCommand {
    id: String,
    started_ms: Option<i64>,
    detached: bool,
    run: Option<(bool, Vec<String>)>,
}

/// What a sandbox's runner says of its guest.
enum OnRunner<'a> {
    Guest(&'a runner::Guest),
    /// The runner's list has no such guest.
    Missing,
    /// The runner gave no list.
    NoList,
    /// There is no guest or no runner to ask about.
    NotAsked,
}

impl PsSandbox {
    fn on_runner<'a>(&self, live: &'a Live) -> OnRunner<'a> {
        match (self.runner.as_deref().and_then(|r| live.get(r)), &self.vm) {
            (Some(Ok(guests)), Some(vm)) => guests.get(vm).map_or(OnRunner::Missing, OnRunner::Guest),
            (Some(Err(_)), _) => OnRunner::NoList,
            _ => OnRunner::NotAsked,
        }
    }
}

/// The sandboxes `ps` lists, by client, in the order they were made.
fn ps_sandboxes(conn: &Connection) -> Result<Vec<PsSandbox>, String> {
    let allow_col = if has_column(conn, "sandboxes", "names") { "names" } else { "NULL" };
    let mut st = conn
        .prepare(&format!(
            "SELECT id, agent, name, status, profile, persistent, vcpus, mem_mb, disk_mb, last_used, vm_id, runner, {allow_col}
             FROM sandboxes WHERE status IN ('starting','running','stopped') ORDER BY agent, id"
        ))
        .map_err(|e| e.to_string())?;
    let mut rows: Vec<(i64, PsSandbox)> = st
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                PsSandbox {
                    client: r.get(1)?,
                    name: r.get(2)?,
                    status: r.get(3)?,
                    profiles: crate::profiles::decode(&r.get::<_, String>(4)?),
                    allow: crate::profiles::decode_names(r.get::<_, Option<String>>(12)?.as_deref()),
                    persistent: r.get(5)?,
                    held: false,
                    protected: false,
                    vcpus: r.get(6)?,
                    mem: r.get(7)?,
                    disk: r.get(8)?,
                    last_used: r.get(9)?,
                    vm: r.get(10)?,
                    runner: r.get(11)?,
                    commands: Vec::new(),
                },
            ))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let audited = has_table(conn, "audit")?;
    for (id, s) in rows.iter_mut().map(|(id, s)| (*id, s)) {
        (s.held, s.protected) = conn
            .query_row("SELECT held, protected FROM sandboxes WHERE id = ?1", params![id], |r| Ok((r.get::<_, i64>(0)? == 1, r.get::<_, i64>(1)? == 1)))
            .unwrap_or((false, false));
        let mut cst = conn
            .prepare("SELECT id, started_ms, kind FROM commands WHERE sandbox = ?1 AND status = 'running' ORDER BY rowid")
            .map_err(|e| e.to_string())?;
        s.commands = cst
            .query_map(params![id], |r| Ok(PsCommand { id: r.get(0)?, started_ms: r.get(1)?, detached: r.get::<_, Option<String>>(2)?.as_deref() == Some("detached"), run: None }))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        for c in s.commands.iter_mut().filter(|_| audited) {
            c.run = conn
                .query_row("SELECT details FROM audit WHERE cmd = ?1 AND kind = 'command' ORDER BY id DESC LIMIT 1", params![c.id], |r| r.get::<_, String>(0))
                .optional()
                .map_err(|e| e.to_string())?
                .and_then(|d| serde_json::from_str::<Value>(&d).ok())
                .and_then(|d| Some((d["root"] == true, d["argv"].as_array()?.iter().map(|w| w.as_str().unwrap_or("").to_string()).collect())));
        }
    }
    Ok(rows.into_iter().map(|(_, s)| s).collect())
}

/// `ps --json`: one object, `sandboxes` (SPEC.md, *The admin commands*), every key always there.
pub fn ps_json(conn: &Connection, live: &Live) -> Result<String, String> {
    let sandboxes: Vec<Value> = ps_sandboxes(conn)?
        .iter()
        .map(|s| {
            let guest = |state: &str| json!({"state": state, "deadline": null, "disk_used_bytes": null});
            let on_runner = match s.on_runner(live) {
                OnRunner::Guest(g) => json!({
                    "state": g.state,
                    "deadline": match g.deadline_ms.filter(|_| g.running()) {
                        Some(runner::Deadline::NoEnd) => json!(crate::rules::NO_END),
                        d => json!(d.and_then(runner::Deadline::at).map(|d| rfc3339(d / 1000))),
                    },
                    "disk_used_bytes": g.disk_used_bytes,
                }),
                OnRunner::Missing => guest("missing"),
                OnRunner::NoList => guest("unknown"),
                OnRunner::NotAsked => Value::Null,
            };
            let commands: Vec<Value> = s
                .commands
                .iter()
                .map(|c| {
                    json!({
                        "id": c.id, "started": c.started_ms.map(|ms| rfc3339(ms / 1000)), "detached": c.detached,
                        "root": c.run.as_ref().map(|r| r.0), "argv": c.run.as_ref().map(|r| &r.1),
                    })
                })
                .collect();
            json!({
                "client": s.client, "name": s.name, "status": s.status, "profiles": s.profiles, "allow": s.allow,
                "persistent": s.persistent, "held": s.held, "protected": s.protected,
                "vcpus": s.vcpus, "mem_mib": s.mem, "disk_mib": s.disk, "last_used": rfc3339(s.last_used),
                "runner": s.runner, "on_runner": on_runner, "commands": commands,
            })
        })
        .collect();
    Ok(json_line(&json!({"sandboxes": sandboxes})))
}

/// `ps`'s text, from the table and the runners' lists as they came.
pub fn ps_text(conn: &Connection, cfg: &Config, live: &Live, now_ms: i64) -> Result<String, String> {
    let rows = ps_sandboxes(conn)?;
    let mut out = String::new();
    let head = ["CLIENT", "SANDBOX", "STATUS", "PROFILE", "VCPUS", "MEM_MB", "DISK_MB", "LAST USED", "ON ITS RUNNER"].map(String::from);
    let mut lines: Vec<([String; 9], Vec<String>)> = Vec::new();
    for r in &rows {
        let runner_says = match r.on_runner(live) {
            OnRunner::Guest(g) => {
                let mut s = clean(&g.state);
                match g.deadline_ms.filter(|_| g.running()) {
                    Some(runner::Deadline::At(d)) => s += &format!(", deadline in {}", duration((d - now_ms).max(0))),
                    Some(runner::Deadline::NoEnd) => s += ", no end",
                    None => {}
                }
                s += &format!(", {} MiB used", g.disk_used_bytes >> 20);
                s
            }
            OnRunner::Missing => "missing".into(),
            OnRunner::NoList => "?".into(),
            OnRunner::NotAsked => "-".into(),
        };
        let mut shown_status = if r.persistent && r.status == "stopped" { "stopped (kept)".to_string() } else { r.status.clone() };
        if r.held {
            shown_status += ", HELD";
        }
        if r.protected {
            shown_status += ", PROTECTED";
        }
        let mut cmds = Vec::new();
        for c in &r.commands {
            let age = c.started_ms.map(|s| duration((now_ms - s).max(0))).unwrap_or_else(|| "?".into());
            let argv = c.run.as_ref().map(|(root, argv)| {
                let a = argv.iter().map(|w| word(w)).collect::<Vec<_>>().join(" ");
                if *root { format!("[root] {a}") } else { a }
            });
            cmds.push(format!("    {}  running {age}  {}  {}", clean(&c.id), if c.detached { "detached" } else { "attached" }, argv.unwrap_or_else(|| "(no audit row)".into())));
        }
        let opt = |v: &Option<i64>| v.map(|x| x.to_string()).unwrap_or_else(|| "-".into());
        lines.push((
            [clean(&r.client), clean(&r.name), shown_status, clean(&crate::profiles::network_text(&r.profiles, &r.allow)), r.vcpus.to_string(), opt(&r.mem), opt(&r.disk), rfc3339(r.last_used), runner_says],
            cmds,
        ));
    }
    // Under each client, after its sandboxes: its environments, then its disks awaiting
    // deletion (SPEC.md, *The admin commands*). A database from before them has neither.
    let mut after: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if has_table(conn, "environments")? {
        type Environment = (String, String, i64, i64, String, String);
        let mut st = conn
            .prepare("SELECT client, name, build, disk_mb, runner, vm_id FROM environments ORDER BY client, name")
            .map_err(|e| e.to_string())?;
        let envs: Vec<Environment> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        for (client, name, build, disk, runner, vm) in envs {
            let runner_says = match live.get(&runner) {
                Some(Ok(guests)) => match guests.get(&vm) {
                    Some(g) => format!("{}, {} MiB used", if g.sealed { "sealed".to_string() } else { clean(&g.state) }, g.disk_used_bytes >> 20),
                    None => "missing".into(),
                },
                Some(Err(_)) => "?".into(),
                None => "-".into(),
            };
            after.entry(client.clone()).or_default().push(format!(
                "  environment {}/{}  build {build}  {disk} MiB  {runner_says}",
                clean(&client),
                clean(&name)
            ));
        }
    }
    if has_table(conn, "disks_to_delete")? {
        let mut st = conn
            .prepare("SELECT client, vm_id, runner, since_ms FROM disks_to_delete ORDER BY client, since_ms, vm_id")
            .map_err(|e| e.to_string())?;
        let owed: Vec<(String, String, String, i64)> = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        for (client, vm, runner, since) in owed {
            after.entry(client.clone()).or_default().push(format!(
                "  disk awaiting deletion {} on {}, for {}",
                clean(&vm),
                clean(&runner),
                duration((now_ms - since).max(0))
            ));
        }
    }
    if lines.is_empty() {
        out += "no sandboxes\n";
        for l in after.values().flatten() {
            out += l;
            out.push('\n');
        }
    } else {
        let width = |i: usize| lines.iter().map(|(l, _)| l[i].chars().count()).chain([head[i].len()]).max().unwrap_or(0);
        let w: Vec<usize> = (0..8).map(width).collect();
        let row = |l: &[String; 9]| {
            let mut s = String::new();
            for (i, cell) in l.iter().enumerate().take(8) {
                s += &format!("{cell:w$}  ", w = w[i]);
            }
            s + &l[8] + "\n"
        };
        out += &row(&head);
        // Rows come by client; a client's environment and disk lines follow its last row, and a
        // client with none of its sandboxes listed has its lines in its place among them.
        let flush = |out: &mut String, upto: Option<&str>, after: &mut BTreeMap<String, Vec<String>>| {
            let due: Vec<String> = after.keys().filter(|c| upto.is_none_or(|u| c.as_str() < u)).cloned().collect();
            for c in due {
                for l in after.remove(&c).unwrap_or_default() {
                    *out += &l;
                    out.push('\n');
                }
            }
        };
        for (i, (client, (l, cmds))) in rows.iter().map(|r| &r.client).zip(&lines).enumerate() {
            flush(&mut out, Some(client), &mut after);
            out += &row(l);
            for c in cmds {
                out += c;
                out.push('\n');
            }
            let last = rows.get(i + 1).is_none_or(|n| &n.client != client);
            if last {
                for l in after.remove(client).unwrap_or_default() {
                    out += &l;
                    out.push('\n');
                }
            }
        }
        flush(&mut out, None, &mut after);
    }
    for name in cfg.runners.keys() {
        out += &match live.get(name) {
            Some(Ok(guests)) => {
                let running = guests.values().filter(|g| g.running()).count();
                format!("runner {}: {} guests, {running} running\n", clean(name), guests.len())
            }
            Some(Err(why)) => format!("runner {}: no list ({why}); it admits the broker's uid alone, so run ps as that user to see it\n", clean(name)),
            None => format!("runner {}: not asked\n", clean(name)),
        };
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_takes_ages_and_utc_times() {
        let now = 1_795_000_000_000;
        assert_eq!(since("90s", now).unwrap(), now - 90_000);
        assert_eq!(since("1h", now).unwrap(), now - 3_600_000);
        assert_eq!(since("2d", now).unwrap(), now - 2 * 86_400_000);
        assert_eq!(since("1w", now).unwrap(), now - 7 * 86_400_000);
        assert_eq!(since("2026-11-08", now).unwrap(), 1_794_096_000_000);
        assert_eq!(since("2026-11-08T14:30", now).unwrap(), 1_794_148_200_000);
        assert_eq!(since("2026-11-08 14:30:00Z", now).unwrap(), 1_794_148_200_000);
        assert_eq!(since("2000-02-29", now).unwrap(), 951_782_400_000);
        for bad in ["", "h", "-1h", "1y", "2026-13-01", "2026-11-8", "2026-11-08T25:00", "yesterday", "1.5h"] {
            assert!(since(bad, now).is_err(), "{bad}");
        }
        // The inverse of the broker's own dates.
        for t in [0, 951_782_400, 1_794_148_200, 1_798_761_599] {
            assert_eq!(iso(&rfc3339(t)), Some(t * 1000), "{t}");
        }
    }

    #[test]
    fn clean_escapes_what_a_terminal_would_act_on() {
        assert_eq!(clean("ls -la"), "ls -la");
        assert_eq!(clean("a\u{1b}[2Jb"), "a\\u{1b}[2Jb");
        assert_eq!(clean("x\ny\t"), "x\\ny\\t");
        assert_eq!(clean("\u{9b}31m"), "\\u{9b}31m");
        assert_eq!(clean("abc\u{202e}fed"), "abc\\u{202e}fed");
        assert_eq!(word("echo"), "echo");
        assert_eq!(word("two words"), "'two words'");
        assert_eq!(word("it's"), r"'it'\''s'");
        assert_eq!(word(""), "''");
        let rows = [AuditRow { id: 1, at: 0, client: "a".into(), sandbox: None, kind: "command".into(), details: json!({"argv": ["\u{1b}]0;x\u{7}", "\u{9b}"]}) }];
        let j = json_lines(&rows);
        assert!(!j.chars().any(|c| c.is_control() && c != '\n'), "{j:?}");
        assert!(j.contains("\\u001b") && j.contains("\\u009b"), "{j}");
        let v: Value = serde_json::from_str(j.trim()).unwrap();
        assert_eq!(v["details"]["argv"][1], "\u{9b}", "still the same JSON");
    }

    #[test]
    fn rows_come_in_the_order_they_were_written_whatever_their_times() {
        // A wall clock that steps back (NTP, or WSL2's ~1.8 s) stamps a later
        // row with an earlier time: the order stays the order of writing (HS-47).
        let db = crate::db::Db::open(std::path::Path::new(":memory:")).unwrap();
        for (at, what) in [(5_000, "first"), (3_000, "second"), (4_000, "third")] {
            db.audit(at, "a", None, "command", None, &json!({ "what": what })).unwrap();
        }
        let rows = query(&db.conn, None, None, None, None).unwrap();
        let order: Vec<&str> = rows.iter().map(|r| r.details["what"].as_str().unwrap()).collect();
        assert_eq!(order, ["first", "second", "third"]);
        let since = query(&db.conn, None, None, None, Some(4_000)).unwrap();
        assert_eq!(since.iter().map(|r| r.details["what"].as_str().unwrap()).collect::<Vec<_>>(), ["first", "third"], "--since still judges by time");
    }

    #[test]
    fn durations() {
        assert_eq!(duration(1234), "1.2s");
        assert_eq!(duration(61_000), "1m01s");
        assert_eq!(duration(3_723_000), "1h02m");
    }

    #[test]
    fn a_connection_row_is_read_only_when_asked_for_and_says_what_it_holds() {
        // HS-111: the records are not what a glance at the table is for; the total and the
        // session's summary are.
        let db = crate::db::Db::open(std::path::Path::new(":memory:")).unwrap();
        let row = json!({"session": "s-1", "host": "h.example.net", "port": 443, "outcome": "both_fin", "egress_bytes": 10, "ingress_bytes": 20, "duration_ms": 30});
        db.audit(1, "a", Some("sb"), kind::CONNECTION, None, &row).unwrap();
        db.audit(2, "a", Some("sb"), kind::CONNECTION, None, &json!({"session": "s-1", "host": null, "port": null, "outcome": "greeting", "egress_bytes": 0, "ingress_bytes": 0, "duration_ms": 1_500})).unwrap();
        db.audit(3, "a", Some("sb"), kind::CONNECTION_TOTAL, None, &json!({"session": "s-1", "count": 2, "egress_bytes": 7, "ingress_bytes": 9, "duration_ms": 11})).unwrap();
        db.audit(4, "a", Some("sb"), kind::SESSION, None, &json!({"session": "s-1", "end": "stop", "runner_reason": "halt", "usage": {}, "usage_lost": true, "connections": "on", "connections_lost": true, "connections_capped": true})).unwrap();
        assert!(kind::ALL.contains(&kind::CONNECTION_TOTAL));
        let all = query(&db.conn, None, None, None, None).unwrap();
        let kinds: Vec<&str> = all.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(kinds, ["connection_total", "session"], "the records are left out unfiltered");
        let by_sandbox = query(&db.conn, None, Some("sb"), None, None).unwrap();
        assert_eq!(by_sandbox.len(), 2, "with --sandbox too");
        let records = query(&db.conn, None, None, Some(kind::CONNECTION), None).unwrap();
        assert_eq!(records.len(), 2, "--kind connection asks for them");
        assert_eq!(query(&db.conn, None, None, Some(kind::CONNECTION_TOTAL), None).unwrap().len(), 1, "--kind connection_total for the totals");
        assert_eq!(what(&records[0]), "s-1 h.example.net port 443: both_fin, out 10 bytes, in 20 bytes, 0.0s");
        assert_eq!(what(&records[1]), "s-1 - port -: greeting, out 0 bytes, in 0 bytes, 1.5s", "a host or port not known shows as the table's dash");
        assert_eq!(what(&all[0]), "s-1: 2 attempts without a row, out 7 bytes, in 9 bytes, 0.0s");
        assert_eq!(what(&all[1]), "s-1 ended stop (halt): cpu - ms, - ms, out - bytes, in - bytes; usage lost; connections on (lost, capped)");
        let off = AuditRow { kind: kind::SESSION.into(), details: json!({"session": "s-2", "end": "stop", "runner_reason": "halt", "usage": {}, "connections": "off"}), ..AuditRow { id: 0, at: 0, client: String::new(), sandbox: None, kind: String::new(), details: Value::Null } };
        assert_eq!(what(&off), "s-2 ended stop (halt): cpu - ms, - ms, out - bytes, in - bytes; connections off", "no flag when none is set");
    }

    #[test]
    fn what_says_protected_or_unprotected() {
        let mk = |details: Value| AuditRow {
            id: 1,
            at: 0,
            client: "bot".into(),
            sandbox: Some("sw-bot-1".into()),
            kind: kind::PROTECT.into(),
            details,
        };
        assert_eq!(what(&mk(json!({"protected": true, "was": false}))), "protected");
        assert_eq!(what(&mk(json!({"protected": false, "was": true}))), "unprotected");
        assert_eq!(what(&mk(json!({"protected": false, "was": true, "by": "control"}))), "unprotected (by control)");
    }

    #[test]
    fn what_says_what_a_trusted_clients_call_held_or_widened() {
        let mk = |kind: &str, details: Value| AuditRow {
            id: 1,
            at: 0,
            client: "bot".into(),
            sandbox: Some("sw-bot-1".into()),
            kind: kind.into(),
            details,
        };
        let cmd = |extra: Value| {
            let mut d = json!({"cmd": "c-1", "argv": ["echo", "[secret]"], "cwd": "/work", "root": false, "detach": false, "env_names": []});
            d.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            mk(kind::COMMAND, d)
        };
        let base = what(&cmd(json!({})));
        assert!(!base.contains("holding") && !base.contains("widened"), "{base}");
        let args = what(&cmd(json!({"secret_shape": "a GitHub token", "secret_shape_in": "args"})));
        assert!(args.contains("  running, holding a GitHub token in args") || args.ends_with(", holding a GitHub token in args"), "{args}");
        let env = what(&cmd(json!({"secret_shape": "a GitHub token", "secret_shape_in": "env", "secret_shape_env": "GH_TOKEN"})));
        assert!(env.ends_with(", holding a GitHub token in env GH_TOKEN"), "{env}");
        assert_eq!(
            what(&mk(kind::PROFILE, json!({"from_profiles": ["a"], "to_profiles": ["b"], "from": "a", "to": "b", "widened": true}))),
            "a -> b, widened"
        );
        // A refused call is its code alone.
        assert_eq!(what(&mk(kind::PROFILE, json!({"refused": "broker_widen"}))), "refused: broker_widen");
    }

    /// The client's own capabilities a create or a resume carried are recorded as names alone,
    /// and the line says those and nothing more of them.
    #[test]
    fn what_says_the_own_capabilities_by_their_names() {
        let mk = |kind: &str, details: Value| AuditRow {
            id: 1,
            at: 0,
            client: "maker".into(),
            sandbox: Some("sw-maker-1".into()),
            kind: kind.into(),
            details,
        };
        let made = what(&mk(kind::CREATE, json!({"persistent": true, "vcpus": 1, "mem_mb": 512, "disk_mb": 1024, "profiles": ["github"], "own": ["own.search", "own.weather"]})));
        assert!(made.ends_with(", own capabilities own.search,own.weather"), "{made}");
        let resumed = what(&mk(kind::RESUME, json!({"was": "stopped", "profiles": ["github"], "own": ["own.search"]})));
        assert_eq!(resumed, "was stopped, profile github, own capabilities own.search");
        // None: nothing is said.
        assert_eq!(what(&mk(kind::CREATE, json!({"persistent": true, "vcpus": 1, "mem_mb": 512, "disk_mb": 1024, "profiles": ["github"]}))), "profile github, persistent, 1 vcpu, 512 MiB, disk 1024 MiB");
        assert_eq!(what(&mk(kind::RESUME, json!({"was": "stopped", "profiles": ["github"]}))), "was stopped, profile github");
    }

    /// A revoke that failed never reads as one that worked, and the later one says it was applied.
    #[test]
    fn what_says_a_revoke_failed_and_was_applied_later() {
        let mk = |details: Value| AuditRow { id: 1, at: 0, client: "maker".into(), sandbox: Some("sw-maker-1".into()), kind: kind::PROFILE.into(), details };
        assert_eq!(
            what(&mk(json!({"by": "control", "reason": "revoke_failed", "session": "s-1", "from_profiles": ["a", "b"], "from_allow": ["x.example.com"], "grants": ["g.read"], "own": ["own.search"]}))),
            "revoke FAILED (by control), the guest may still hold: profile a+b+x.example.com, grants g.read, own capabilities own.search"
        );
        assert_eq!(
            what(&mk(json!({"by": "control", "reason": "revoke_failed", "session": "s-1", "already_revoked": true}))),
            "revoke FAILED (by control), the guest may still hold: what it had before an earlier revoke"
        );
        assert_eq!(
            what(&mk(json!({"by": "control", "reason": "revoke_applied", "session": "s-1", "to_profiles": ["deny-all"], "to": "deny-all"}))),
            "revoke applied after it had failed (by control), now deny-all"
        );
    }

    /// A session's capabilities, each with who supplied it after its name, and a grants change
    /// with the names the session held from its client (proposal 0016, `R-104`).
    #[test]
    fn what_says_each_capability_s_supplier_after_its_name() {
        let mk = |kind: &str, details: Value| AuditRow { id: 1, at: 0, client: "maker".into(), sandbox: Some("sw-maker-1".into()), kind: kind.into(), details };
        let ended = what(&mk(
            kind::SESSION,
            json!({"session": "s-1", "end": "stop", "runner_reason": "halt", "usage": {}, "connections": "off", "caps": {
                "git.fetch": {"granted": 2, "refused": {}, "supplier": "client"},
                "a.read": {"granted": 1, "refused": {"quota": 1}, "supplier": "host"},
                "(others)": {"granted": 0, "refused": {"not_granted": 1}},
            }}),
        ));
        assert!(ended.contains("; capabilities: (others) 0 (refused: not_granted 1); a.read host 1 (refused: quota 1); git.fetch client 2;"), "{ended}");
        let changed = what(&mk(kind::GRANTS, json!({"from": ["a.read", "git.fetch"], "to": ["git.fetch"], "own": ["git.fetch"]})));
        assert_eq!(changed, "a.read,git.fetch -> git.fetch, own capabilities git.fetch");
        let revoked = what(&mk(kind::GRANTS, json!({"from": ["a.read", "git.fetch"], "to": [], "by": "control", "own_revoked": ["git.fetch"]})));
        assert_eq!(revoked, "a.read,git.fetch -> [] (by control), own capabilities git.fetch removed");
        let expired = what(&mk(kind::GRANTS, json!({"from": ["a.read", "git.fetch"], "to": ["git.fetch"], "by": "time_limit", "own": ["git.fetch"]})));
        assert_eq!(expired, "a.read,git.fetch -> git.fetch (time limit), own capabilities git.fetch");
        let back = what(&mk(kind::GRANTS, json!({"from": ["a.read"], "to": [], "by": "sweep"})));
        assert_eq!(back, "a.read -> [] (its guest came back)");
        let older = what(&mk(kind::GRANTS, json!({"from": ["a.read"], "to": [], "by": "control", "own": ["git.fetch"]})));
        assert_eq!(older, "a.read -> [] (by control), own capabilities git.fetch removed", "a row from before own_revoked");
        // A revoke's fallback stop row, and one from before `own_revoked`.
        let stopped = what(&mk(kind::STOP, json!({"was": "running", "by": "control", "reason": "revoke_fallback", "own_revoked": ["git.fetch"]})));
        assert_eq!(stopped, "was running (by control), own capabilities git.fetch removed");
        let older = what(&mk(kind::STOP, json!({"was": "running", "by": "control", "reason": "revoke_fallback", "own": ["git.fetch"]})));
        assert_eq!(older, "was running (by control), own capabilities git.fetch removed", "a stop row from before own_revoked");
        assert_eq!(what(&mk(kind::STOP, json!({"was": "running"}))), "was running");
    }

    #[test]
    fn what_says_what_an_upload_held() {
        let mk = |details: Value| AuditRow {
            id: 1,
            at: 0,
            client: "bot".into(),
            sandbox: Some("sw-bot-1".into()),
            kind: kind::FILES_PUT.into(),
            details,
        };
        assert_eq!(what(&mk(json!({"path": "/work/sandbox", "size": 2048}))), "put /work/sandbox (2048 bytes)");
        assert_eq!(
            what(&mk(json!({"path": "/work/sandbox", "size": 2048, "secret_shape": "a GitHub token", "secret_shape_file": "src/config.json"}))),
            "put /work/sandbox (2048 bytes), holding a GitHub token in src/config.json"
        );
        // No file to name: the kind alone. A file's name is a client's string, and is escaped.
        assert_eq!(
            what(&mk(json!({"path": "/work", "size": 9, "secret_shape": "an AWS key"}))),
            "put /work (9 bytes), holding an AWS key"
        );
        let odd = what(&mk(json!({"path": "/work", "size": 9, "secret_shape": "an AWS key", "secret_shape_file": "a\u{202e}b"})));
        assert!(!odd.contains('\u{202e}'), "{odd:?}");
    }

    #[test]
    fn what_labels_root_commands() {
        let mk = |details: Value| AuditRow {
            id: 1,
            at: 0,
            client: "bot".into(),
            sandbox: Some("sw-bot-1".into()),
            kind: kind::COMMAND.into(),
            details,
        };
        let root = what(&mk(json!({"cmd": "c-2", "argv": ["id"], "cwd": "/work", "root": true, "detach": false})));
        assert!(root.starts_with("c-2 [root] id"), "{root}");
        let sandbox = what(&mk(json!({"cmd": "c-3", "argv": ["id"], "cwd": "/work/sandbox", "root": false, "detach": false})));
        assert!(sandbox.starts_with("c-3 id "), "{sandbox}");
    }
}
