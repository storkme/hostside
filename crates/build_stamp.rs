//! What a program says about its own build: the workspace's version and, when the
//! build was stamped, the git commit it was built from.
//!
//! This one file is `#[path]`-included by the lib of each host program (`hostsided`,
//! `hostside`, `hostside-runner`, `hostside-gateway`, `hostside-check`, `hostside-proxy`,
//! `hostside-gateway-front`), so that they say it one way without a new crate or a new
//! dependency between them. The stamp is the compile-time variable `HOSTSIDE_BUILD_COMMIT`
//! (whoever builds a release sets it, from `git rev-parse HEAD | cut -c1-7`: exactly seven
//! characters on every clone, where `--short=7` can lengthen on an ambiguous prefix); unset, a
//! build has no commit and says only its version. The guest agent has a stamp of its own
//! (`HOSTSIDE_AGENT_BUILD`, set by `image/build.sh`) and is not part of this.

/// The workspace's version, as every crate has it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The commit this build was stamped with, as the compiler saw it: not yet checked.
const STAMP: Option<&str> = option_env!("HOSTSIDE_BUILD_COMMIT");

/// `commit`, if it is 7 to 40 lowercase hex digits; anything else (an empty string, a word,
/// capitals) is no commit.
pub fn valid_commit(commit: Option<&str>) -> Option<&str> {
    commit.filter(|c| (7..=40).contains(&c.len()) && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// This build's commit, if it was stamped with a valid one.
pub fn commit() -> Option<&'static str> {
    valid_commit(STAMP)
}

/// `<program> <version>`, with ` (<commit>)` when there is a commit.
pub fn line(program: &str, version: &str, commit: Option<&str>) -> String {
    match valid_commit(commit) {
        Some(c) => format!("{program} {version} ({c})"),
        None => format!("{program} {version}"),
    }
}

/// `--version`'s line for this build of `program`.
pub fn version_line(program: &str) -> String {
    line(program, VERSION, commit())
}

/// `<version> (<commit>)`, or `<version>` alone: the part of the line after the program's name.
pub fn describe(version: &str, commit: Option<&str>) -> String {
    match valid_commit(commit) {
        Some(c) => format!("{version} ({c})"),
        None => version.to_string(),
    }
}

/// Whether `arg` asks for the version.
pub fn is_version_flag(arg: &str) -> bool {
    arg == "--version" || arg == "-V"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamped_line_names_the_commit() {
        assert_eq!(line("hostside", "0.1.0", Some("7d36640")), "hostside 0.1.0 (7d36640)");
        assert_eq!(line("hostsided", "0.1.0", Some(&"a".repeat(40))), format!("hostsided 0.1.0 ({})", "a".repeat(40)));
    }

    #[test]
    fn an_unstamped_line_has_the_version_alone() {
        assert_eq!(line("hostside", "0.1.0", None), "hostside 0.1.0");
    }

    #[test]
    fn a_commit_that_is_not_7_to_40_lowercase_hex_is_no_commit() {
        for bad in ["", "7d3664", "7D36640", "7d3664g", "7d36640 ", &"a".repeat(41), "dirty+7d36640"] {
            assert_eq!(line("hostside", "0.1.0", Some(bad)), "hostside 0.1.0", "{bad:?}");
            assert_eq!(describe("0.1.0", Some(bad)), "0.1.0", "{bad:?}");
        }
        assert_eq!(describe("0.1.0", Some("7d36640")), "0.1.0 (7d36640)");
    }

    #[test]
    fn the_version_is_the_crates() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        assert!(is_version_flag("--version") && is_version_flag("-V") && !is_version_flag("-v"));
    }
}
