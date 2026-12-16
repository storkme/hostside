//! The tmpfiles lines a broker config needs (`hostside-check --tmpfiles`, proposal 0014 `R-70`):
//! one `d` line per directory a listener's socket is in, as docs/config-map.md's
//! `/etc/tmpfiles.d/hostside-clients.conf` section asks for. It reads the broker's config alone.

use std::collections::BTreeMap;

use hostsided::config::Config as BrokerConfig;

/// A client's directory: setgid, so the socket takes the client's group (the owner is the
/// broker's user).
const CLIENT_MODE: &str = "2750";
/// The control socket's directory: the broker's, and root's group.
const CONTROL_MODE: &str = "0750";

/// What was found: the lines to print (one per directory, in the order clients are named, the
/// control socket's last), and one sentence per problem.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tmpfiles {
    pub lines: Vec<String>,
    pub problems: Vec<String>,
}

/// The lines for `cfg`. `broker_user` owns each directory (the broker's `User=`). `group_of`
/// gives the name of a uid's primary group, or why there is none (a number that is no user of
/// the host); a group with no name is a number, which tmpfiles takes as it is.
pub fn tmpfiles(
    cfg: &BrokerConfig,
    broker_user: &str,
    group_of: impl Fn(u32) -> Result<String, String>,
) -> Tmpfiles {
    let mut out = Tmpfiles::default();
    // Directory -> (its line, the listener that asked for it): two listeners in one directory
    // are one line when the lines agree, and a problem when they do not.
    let mut seen: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut add = |who: String, dir: String, mode: &str, group: String, out: &mut Tmpfiles| {
        let line = format!("d {dir} {mode} {broker_user} {group} -");
        match seen.get(&dir) {
            Some((same, _)) if *same == line => {}
            Some((other, by)) => out.problems.push(format!(
                "{who}: its directory {dir} is {by}'s too, and the two lines differ ({other:?} and {line:?}): one directory has one owner, group and mode"
            )),
            None => {
                seen.insert(dir, (line.clone(), who));
                out.lines.push(line);
            }
        }
    };
    for (name, c) in &cfg.clients {
        let who = format!("client {name}");
        let Some(dir) = dir_of(&c.listen.path, &who, &mut out.problems) else {
            continue;
        };
        let uid = match c.listen.uid.resolve() {
            Ok(uid) => uid,
            Err(e) => {
                out.problems.push(format!("{who}: {e}: its group is not known"));
                continue;
            }
        };
        match group_of(uid) {
            Ok(group) if group.chars().any(|c| c.is_whitespace() || c == '%') => out.problems.push(format!(
                "{who}: its group name {group:?} has a space or a % in it: a tmpfiles line cannot name it as one word"
            )),
            Ok(group) => add(who, dir, CLIENT_MODE, group, &mut out),
            Err(e) => out.problems.push(format!("{who}: {e}")),
        }
    }
    if let Some(c) = &cfg.control {
        let who = "control".to_string();
        if let Some(dir) = dir_of(&c.listen.path, &who, &mut out.problems) {
            add(who, dir, CONTROL_MODE, "root".into(), &mut out);
        }
    }
    out
}

/// The directory a socket's path is in, when a tmpfiles line can name it: not one with a space
/// (it would be read as two fields), and not a socket with no directory.
fn dir_of(path: &std::path::Path, who: &str, problems: &mut Vec<String>) -> Option<String> {
    use std::path::Component;
    if !path.is_absolute() {
        problems.push(format!("{who}: {} is not an absolute path", path.display()));
        return None;
    }
    // Lexically: `.` is skipped, `..` pops, and `//` is one separator already.
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => parts.push(n),
            Component::ParentDir => {
                parts.pop();
            }
            _ => {}
        }
    }
    parts.pop(); // the socket's own name
    if parts.len() <= 1 {
        let named = parts.first().map_or("/".to_string(), |p| format!("/{}", p.to_string_lossy()));
        problems.push(format!(
            "{who}: {} would make a line for {named}: a listener's socket goes in a directory of its own",
            path.display()
        ));
        return None;
    }
    let mut dir = String::new();
    for p in &parts {
        dir.push('/');
        dir.push_str(&p.to_string_lossy());
    }
    if dir == "/run/hostside" {
        problems.push(format!(
            "{who}: {} is directly in /run/hostside, which deploy/hostside.tmpfiles.conf makes (`d /run/hostside 0755 root root -`): a listener's socket goes in a directory of its own",
            path.display()
        ));
        return None;
    }
    if dir.chars().any(|c| c.is_whitespace() || c == '%') {
        problems.push(format!(
            "{who}: the directory {dir} has a space or a % in it: a tmpfiles line cannot name it as one word"
        ));
        return None;
    }
    Some(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n";

    fn lines(extra: &str, user: &str) -> Tmpfiles {
        let cfg = BrokerConfig::parse_all(&format!("{HEAD}{extra}")).unwrap();
        tmpfiles(&cfg, user, |uid| match uid {
            1001 => Ok("assistant-watch".into()),
            1002 => Ok("chatbot".into()),
            n => Err(format!("uid {n} is not a user of this host")),
        })
    }

    #[test]
    fn a_derived_and_a_written_client_and_control() {
        let t = lines(
            "[clients.assistant]\nlisten = { uid = 1001 }\n[clients.chatbot-a]\nlisten = { path = \"/run/hostside/chatbot-a/api.sock\", uid = 1002 }\n[control]\nlisten = { path = \"/run/hostside/control/api.sock\", uid = 0 }\n",
            "hostside",
        );
        assert_eq!(t.problems, Vec::<String>::new());
        assert_eq!(
            t.lines,
            [
                "d /run/hostside/assistant 2750 hostside assistant-watch -",
                "d /run/hostside/chatbot-a 2750 hostside chatbot -",
                "d /run/hostside/control 0750 hostside root -",
            ]
        );
    }

    #[test]
    fn no_control_no_control_line_and_the_broker_user_is_named() {
        let t = lines("[clients.a]\nlisten = { uid = 1001 }\n", "bk");
        assert_eq!(t.lines, ["d /run/hostside/a 2750 bk assistant-watch -"]);
    }

    #[test]
    fn a_uid_that_is_no_user_is_a_problem_and_the_rest_still_print() {
        let t = lines("[clients.a]\nlisten = { uid = 4242 }\n[clients.b]\nlisten = { uid = 1002 }\n", "hostside");
        assert_eq!(t.lines, ["d /run/hostside/b 2750 hostside chatbot -"]);
        assert_eq!(t.problems, ["client a: uid 4242 is not a user of this host"]);
    }

    #[test]
    fn a_shared_directory_is_one_line_when_the_lines_agree_and_a_problem_when_not() {
        let same = lines(
            "[clients.a]\nlisten = { path = \"/run/hostside/s/a.sock\", uid = 1001 }\n[clients.b]\nlisten = { path = \"/run/hostside/s/b.sock\", uid = 1001 }\n",
            "hostside",
        );
        assert_eq!(same.lines, ["d /run/hostside/s 2750 hostside assistant-watch -"]);
        assert!(same.problems.is_empty());
        let differ = lines(
            "[clients.a]\nlisten = { path = \"/run/hostside/s/a.sock\", uid = 1001 }\n[clients.b]\nlisten = { path = \"/run/hostside/s/b.sock\", uid = 1002 }\n",
            "hostside",
        );
        assert_eq!(differ.lines.len(), 1);
        assert_eq!(differ.problems.len(), 1, "{:?}", differ.problems);
        assert!(differ.problems[0].starts_with("client b: its directory /run/hostside/s is client a's too"));
    }

    #[test]
    fn a_socket_directly_in_run_hostside_and_an_unspeakable_group_are_problems() {
        let t = lines("[clients.a]\nlisten = { path = \"/run/hostside/a.sock\", uid = 1001 }\n", "hostside");
        assert!(t.lines.is_empty());
        assert!(t.problems[0].contains("directly in /run/hostside"), "{:?}", t.problems);
        let cfg = BrokerConfig::parse_all(&format!("{HEAD}[clients.a]\nlisten = {{ uid = 1001 }}\n")).unwrap();
        let t = tmpfiles(&cfg, "hostside", |_| Ok("my group".into()));
        assert!(t.lines.is_empty());
        assert!(t.problems[0].contains("group name"), "{:?}", t.problems);
    }

    #[test]
    fn spellings_of_the_same_directory_and_directories_no_line_may_name() {
        for p in [
            "/run/hostside/a.sock",
            "/run/hostside/../hostside/api.sock",
            "//run/hostside/api.sock",
            "/run/./hostside/api.sock",
            "/api.sock",
            "/run/x.sock",
            "/var/api.sock",
            "/../x/a.sock",
            "/run/hostside/x/../a.sock",
            "relative/a.sock",
        ] {
            let t = lines(&format!("[clients.a]\nlisten = {{ path = \"{p}\", uid = 1001 }}\n"), "hostside");
            assert!(t.lines.is_empty(), "{p}: {:?}", t.lines);
            assert_eq!(t.problems.len(), 1, "{p}: {:?}", t.problems);
        }
        // A control path directly in /run/hostside is the same.
        let t = lines("[clients.z]\nlisten = { path = \"/run/hostside/z/a.sock\", uid = 1001 }\n[control]\nlisten = { path = \"/run/./hostside/c.sock\", uid = 0 }\n", "hostside");
        assert!(t.lines.len() == 1 && t.problems.len() == 1, "{t:?}");
        // A dotted path that is fine prints its normalized directory.
        let t = lines("[clients.a]\nlisten = { path = \"/run/x/../hostside/a/./api.sock\", uid = 1001 }\n", "hostside");
        assert_eq!(t.lines, ["d /run/hostside/a 2750 hostside assistant-watch -"]);
    }

    #[test]
    fn a_directory_a_line_cannot_name_is_a_problem() {
        let t = lines("[clients.a]\nlisten = { path = \"/run/host side/a.sock\", uid = 1001 }\n", "hostside");
        assert!(t.lines.is_empty());
        assert_eq!(t.problems.len(), 1, "{:?}", t.problems);
    }
}
