//! `hostside drain`: the operator's switch on the broker's control socket (SPEC.md, *Draining a
//! host*). It is not a client's call: it never uses `$HOSTSIDE_SOCK`, and a client's socket given
//! by mistake is said to be one.

use crate::args::Global;
use hostside_client::api::{Client, Error};
use hostside_frame::escape_terminal;
use hyper::Method;
use serde_json::{json, Value};
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

/// The path of the switch on the control socket.
const PATH: &str = "/control/v1/drain";
/// How often `--wait` looks again.
const POLL: Duration = Duration::from_secs(2);
/// The most names `--wait` lists on a line.
const NAMES_MAX: usize = 10;

/// The control socket: `--sock`, else `$HOSTSIDE_CONTROL_SOCK`, and nothing else. A usage error, in
/// words, when there is neither, or when what is given is an `ssh://` address.
pub fn control_socket(sock: Option<&str>, env: Option<OsString>) -> Result<PathBuf, String> {
    let given = sock.map(OsString::from).filter(|s| !s.is_empty()).or(env.filter(|s| !s.is_empty()));
    let Some(path) = given else {
        return Err("drain needs the broker's control socket: pass --sock PATH or set HOSTSIDE_CONTROL_SOCK. \
                    The path is `[control] listen` in the broker's config. $HOSTSIDE_SOCK is a client's socket and is not used here"
            .into());
    };
    if path.to_str().is_some_and(|p| p.starts_with("ssh://")) {
        return Err("drain takes the control socket of this host, not an ssh:// address".into());
    }
    Ok(PathBuf::from(path))
}

/// What a failed call says, for the operator: the control socket's own words for the three
/// mistakes one makes with it (nothing there, a client's socket, a broker from before the switch).
pub fn explain(sock: &std::path::Path, e: &Error) -> String {
    let at = sock.display();
    match e {
        Error::Connect { err, .. } => format!(
            "cannot connect to the control socket at {at}: {err}; either the broker is not running or it has no [control] (the path is `[control] listen` in its config)"
        ),
        Error::Broker { status: 404, code, .. } if code == "broker_not_allowed" => format!(
            "{at} is a client's socket, not the control socket: pass the path `[control] listen` names in the broker's config"
        ),
        Error::Broker { status: 404, code, .. } if code == "broker_not_found" => format!(
            "the broker at {at} has no drain switch: it is from before it. An operator's fix: the broker's version"
        ),
        other => other.one_line(),
    }
}

/// What the answer says runs: `null` is not known (a runner did not list its guests, or has not answered for a resume).
fn running_of(v: &Value) -> Option<i64> {
    v["running"].as_i64()
}

/// The `; N running` of a line: or that it cannot be told.
fn running_part(v: &Value) -> String {
    match running_of(v) {
        Some(n) => format!("{n} running"),
        None => "cannot tell what runs (a runner did not list its guests, or has not answered for a resume)".to_string(),
    }
}

/// One line of the state, for a person.
pub fn state_line(v: &Value) -> String {
    if v["draining"] != true {
        return format!("not draining; {}", running_part(v));
    }
    let mut out = format!("draining until {}", escape_terminal(v["until"].as_str().unwrap_or("?")));
    if let Some(r) = v["reason"].as_str() {
        out += &format!(" ({})", escape_terminal(r));
    }
    out + &format!("; {}", running_part(v))
}

/// The sandboxes that run or boot, from the control socket's fleet list: `name (client)`, sorted.
fn running_names(fleet: &Value) -> Vec<String> {
    let mut names: Vec<String> = fleet["sandboxes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| matches!(s["status"].as_str(), Some("running" | "starting")))
        .map(|s| format!("{} ({})", escape_terminal(s["name"].as_str().unwrap_or("?")), escape_terminal(s["client"].as_str().unwrap_or("?"))))
        .collect();
    names.sort();
    names
}

/// The line `--wait` prints when what runs has changed.
pub fn running_line(running: i64, names: &[String]) -> String {
    let mut shown: Vec<&str> = names.iter().take(NAMES_MAX).map(String::as_str).collect();
    if names.len() > NAMES_MAX {
        shown.push("...");
    }
    if shown.is_empty() {
        format!("{running} still running")
    } else {
        format!("{running} still running: {}", shown.join(", "))
    }
}

fn out(line: &str) {
    println!("{line}");
}

fn say(line: &str) {
    eprintln!("hostside: {line}");
}

/// Runs the command; its exit status. Everything it has to say it says itself.
pub async fn run(g: &Global, for_secs: Option<u64>, reason: Option<String>, wait: bool, off: bool) -> i32 {
    let sock = match control_socket(g.sock.as_deref(), std::env::var_os("HOSTSIDE_CONTROL_SOCK")) {
        Ok(s) => s,
        Err(msg) => {
            say(&msg);
            return 2;
        }
    };
    let c = Client::new(&sock);
    match drain(&c, for_secs, reason, wait, off, g.json).await {
        Ok(code) => code,
        Err(e) => {
            say(&explain(&sock, &e));
            if g.json {
                if let Error::Broker { raw, .. } = &e {
                    println!("{}", String::from_utf8_lossy(raw).trim_end());
                }
            }
            1
        }
    }
}

async fn drain(c: &Client, for_secs: Option<u64>, reason: Option<String>, wait: bool, off: bool, json: bool) -> Result<i32, Error> {
    let (mut v, bytes) = if off {
        c.json(Method::DELETE, PATH, None).await?
    } else {
        let mut body = serde_json::Map::new();
        if let Some(s) = for_secs {
            body.insert("for_secs".into(), json!(s));
        }
        if let Some(r) = reason {
            body.insert("reason".into(), json!(r));
        }
        c.json(Method::PUT, PATH, Some(&Value::Object(body))).await?
    };
    show(&v, &bytes, json);
    if !wait || off {
        return Ok(0);
    }
    let mut seen: Option<(i64, Vec<String>)> = None;
    let mut said_unknown = false;
    loop {
        let running = running_of(&v);
        // The answer's own word on the switch comes first: a host that is not draining any more
        // is not empty for good, whatever runs now.
        if v["draining"] != true {
            match running {
                Some(n) => say(&format!("the switch is off (its time ran out, or someone turned it off) with {n} still running; nothing was stopped")),
                None => say("the switch is off (its time ran out, or someone turned it off), and what runs is not known; nothing was stopped"),
            }
            return Ok(1);
        }
        match running {
            Some(0) => {
                if !json {
                    out("nothing runs any more");
                }
                return Ok(0);
            }
            Some(n) => {
                // The names come from the table: a count the runner gave alone has none.
                let fleet = c.json(Method::GET, "/control/v1/sandboxes", None).await.map(|(f, _)| f).unwrap_or(Value::Null);
                let now = (n, running_names(&fleet));
                if seen.as_ref() != Some(&now) {
                    if !json {
                        out(&running_line(now.0, &now.1));
                    }
                    seen = Some(now);
                }
                said_unknown = false;
            }
            None => {
                // Nothing is named or counted that is not known. Said once for as long as it lasts.
                if !said_unknown {
                    say("cannot tell what still runs (a runner did not list its guests, or has not answered for a resume); waiting");
                    said_unknown = true;
                }
                seen = None;
            }
        }
        tokio::time::sleep(POLL).await;
        let (nv, nb) = c.json(Method::GET, PATH, None).await?;
        if nv != v {
            show(&nv, &nb, json);
        }
        v = nv;
    }
}

/// The answer: as it came with `--json`, else one line.
fn show(v: &Value, bytes: &[u8], json: bool) {
    if json {
        println!("{}", String::from_utf8_lossy(bytes).trim_end());
    } else {
        out(&state_line(v));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_is_sock_then_the_control_variable_and_nothing_else() {
        let env = |s: &str| Some(OsString::from(s));
        assert_eq!(control_socket(Some("/a"), env("/b")).unwrap(), PathBuf::from("/a"));
        assert_eq!(control_socket(None, env("/b")).unwrap(), PathBuf::from("/b"));
        // An empty value is none.
        assert_eq!(control_socket(Some(""), env("/b")).unwrap(), PathBuf::from("/b"));
        let none = control_socket(None, None).unwrap_err();
        assert!(none.contains("--sock") && none.contains("HOSTSIDE_CONTROL_SOCK") && none.contains("[control]"), "{none}");
        assert!(control_socket(None, env("")).is_err());
        assert!(control_socket(Some("ssh://op@example.com"), None).unwrap_err().contains("ssh://"));
    }

    #[test]
    fn the_lines_say_the_state() {
        let on = json!({"draining": true, "since": "2026-12-27T12:00:00Z", "until": "2026-12-27T14:00:00Z", "reason": "kernel\u{1b}[31m", "running": 3});
        let line = state_line(&on);
        assert!(line.starts_with("draining until 2026-12-27T14:00:00Z (kernel") && line.ends_with("; 3 running") && !line.contains('\u{1b}'), "{line}");
        let off = json!({"draining": false, "since": null, "until": null, "reason": null, "running": 0});
        assert_eq!(state_line(&off), "not draining; 0 running");
        let unknown = json!({"draining": true, "since": "2026-12-27T12:00:00Z", "until": "2026-12-27T14:00:00Z", "reason": null, "running": null});
        let line = state_line(&unknown);
        assert!(line.ends_with("; cannot tell what runs (a runner did not list its guests, or has not answered for a resume)") && !line.contains("0 running"), "{line}");
        assert_eq!(running_line(2, &["a (x)".into(), "b (y)".into()]), "2 still running: a (x), b (y)");
        assert_eq!(running_line(1, &[]), "1 still running");
        let many: Vec<String> = (0..12).map(|i| format!("s{i}")).collect();
        assert!(running_line(12, &many).ends_with("s9, ..."));
    }

    #[test]
    fn a_mistaken_socket_is_named() {
        let p = std::path::Path::new("/run/x.sock");
        let broker = |status, code: &str| Error::Broker { status, code: code.into(), message: "m".into(), extra: vec![], raw: Default::default() };
        let own = std::io::Error::from(std::io::ErrorKind::NotFound);
        let m = explain(p, &Error::Connect { sock: p.into(), err: own, stale: false });
        assert!(m.contains("/run/x.sock") && m.contains("broker is not running") && m.contains("no [control]"), "{m}");
        let m = explain(p, &broker(404, "broker_not_allowed"));
        assert!(m.contains("client's socket"), "{m}");
        let m = explain(p, &broker(404, "broker_not_found"));
        assert!(m.contains("no drain switch"), "{m}");
        assert!(explain(p, &broker(400, "broker_bad_request")).starts_with("broker_bad_request"));
    }
}
