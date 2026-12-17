//! `hostside --version` and `-V`: the program's name and version, and the commit when this build was
//! stamped (`HOSTSIDE_BUILD_COMMIT`, `crates/build_stamp.rs`), on stdout, exit 0, nothing else.

use std::process::Command;

/// What the line must be: the version alone for the ordinary build every test runs in; with the
/// stamp, the line ends in the commit in parentheses.
fn check(arg: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_hostside")).arg(arg).output().expect("the program runs");
    assert!(out.status.success(), "{arg}: {:?}", out.status);
    assert!(out.stderr.is_empty(), "{arg}: stderr {:?}", String::from_utf8_lossy(&out.stderr));
    let said = String::from_utf8(out.stdout).expect("UTF-8");
    let base = concat!("hostside ", env!("CARGO_PKG_VERSION"));
    match option_env!("HOSTSIDE_BUILD_COMMIT").filter(|c| (7..=40).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
        None => assert_eq!(said, format!("{base}\n"), "{arg}"),
        Some(commit) => assert_eq!(said, format!("{base} ({commit})\n"), "{arg}"),
    }
}

#[test]
fn version_says_the_name_and_the_version() {
    check("--version");
    check("-V");
}
