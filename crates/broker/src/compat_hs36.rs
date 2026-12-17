//! compat(HS-36): what the rename of sandbox-broker to hostside keeps working for one release, and says.
//! Delete this file with the compat release (`git grep -l 'compat(HS-36)'` lists every other piece).
//!
//! The old paths still work, through symlinks `scripts/install.sh --migrate` leaves, and the old user
//! names through aliases of the same uid; this says so where a person looks, in `--check-config` and in
//! the log at the start. One copy in each of the broker, the runner and the gateway, on purpose.

/// (old prefix, new prefix) of every path the rename moved.
const PATHS: [(&str, &str); 15] = [
    // The binaries, whose file names changed with their directories (longest first).
    ("/opt/sandbox-broker/sandbox-broker", "/opt/hostside/hostsided"),
    ("/opt/sb-runner/sb-proxy", "/opt/hostside-runner/hostside-proxy"),
    ("/opt/sb-runner/sb-runner", "/opt/hostside-runner/hostside-runner"),
    ("/opt/sb-cap/sb-cap", "/opt/hostside-gateway/hostside-gateway"),
    ("/run/sandbox-broker", "/run/hostside"),
    ("/run/sb-runner", "/run/hostside-runner"),
    ("/run/sb-cap", "/run/hostside-gateway"),
    ("/var/lib/sandbox-broker", "/var/lib/hostside"),
    ("/var/lib/sb-runner", "/var/lib/hostside-runner"),
    ("/var/lib/sb-cap", "/var/lib/hostside-gateway"),
    ("/etc/sandbox-broker", "/etc/hostside"),
    ("/etc/sb-cap", "/etc/hostside-gateway"),
    ("/opt/sandbox-broker", "/opt/hostside"),
    ("/opt/sb-runner", "/opt/hostside-runner"),
    ("/opt/sb-cap", "/opt/hostside-gateway"),
];
/// (old, new) of the two system users.
const USERS: [(&str, &str); 2] = [("sandbox-broker", "hostside"), ("sb-cap", "hostside-gateway")];

/// The new name of `s` if it is an old path (the prefix ends at a path component) or an old user name.
pub fn renamed(s: &str) -> Option<String> {
    for (old, new) in PATHS {
        if let Some(rest) = s.strip_prefix(old) {
            if rest.is_empty() || rest.starts_with('/') {
                return Some(format!("{new}{rest}"));
            }
        }
    }
    USERS.iter().find(|(old, _)| s == *old).map(|(_, new)| (*new).to_string())
}

/// One line per string value of the TOML `text` that is an old path or an old user name:
/// `<path>: <key> is <value>: the name is now <new>; the old one is read through 0.2.x and removed in 0.3.0`.
/// A text that does not parse says nothing (the caller has already parsed it).
pub fn old_names_in(path: &str, text: &str) -> Vec<String> {
    let Ok(value) = text.parse::<toml::Value>() else { return Vec::new() };
    let mut lines = Vec::new();
    walk(&value, String::new(), &mut |key, s| {
        if let Some(new) = renamed(s) {
            // compat(HS-86): a file that still spells the table `agents` is named by the new table, as every other line does.
            let shown = key.strip_prefix("agents.").map(|rest| format!("clients.{rest}"));
            let key = shown.as_deref().unwrap_or(key);
            lines.push(format!("{path}: `{key}` is {s}: the name is now {new}; the old one is read through 0.2.x and removed in 0.3.0"));
        }
    });
    lines
}

fn walk(v: &toml::Value, key: String, f: &mut impl FnMut(&str, &str)) {
    match v {
        toml::Value::String(s) => f(&key, s),
        toml::Value::Table(t) => {
            for (k, v) in t {
                walk(v, if key.is_empty() { k.clone() } else { format!("{key}.{k}") }, f);
            }
        }
        toml::Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                walk(v, format!("{key}[{i}]"), f);
            }
        }
        _ => {}
    }
}

/// `--config`'s default: `/etc/hostside/config.toml`; when only the old `/etc/sandbox-broker/config.toml`
/// is there, that one, and a line for stderr.
pub fn default_config() -> (String, Option<String>) {
    const NEW: &str = "/etc/hostside/config.toml";
    const OLD: &str = "/etc/sandbox-broker/config.toml";
    if !std::path::Path::new(NEW).exists() && std::path::Path::new(OLD).exists() {
        return (OLD.to_string(), Some(format!("{OLD}: the config is at {NEW} now; the old path is read through 0.2.x and removed in 0.3.0")));
    }
    (NEW.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_paths_and_users_are_said_and_new_ones_are_not() {
        let old = "db_path = \"/var/lib/sandbox-broker/broker.db\"\n[clients.a]\nlisten = { path = \"/run/sandbox-broker/a/api.sock\", uid = \"sandbox-broker\" }\n[runners.r]\nsocket = \"/run/sb-runner/api.sock\"\n";
        let lines = old_names_in("/c.toml", old);
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].contains("`clients.a.listen.path` is /run/sandbox-broker/a/api.sock: the name is now /run/hostside/a/api.sock"), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("`clients.a.listen.uid` is sandbox-broker: the name is now hostside")));
        let old_table = old.replace("[clients.a]", "[agents.a]");
        assert_eq!(old_names_in("/c.toml", &old_table), lines, "the old table name is shown as the new one");
        let new = "db_path = \"/var/lib/hostside/broker.db\"\n[runners.r]\nsocket = \"/run/hostside-runner/api.sock\"\n";
        assert!(old_names_in("/c.toml", new).is_empty());
        assert_eq!(renamed("/run/sandbox-brokerage"), None, "a prefix ends at a path component");
        assert_eq!(renamed("/etc/sb-cap").as_deref(), Some("/etc/hostside-gateway"));
    }
}
