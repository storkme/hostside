//! The configs the documents show, and those the Mac installer writes, pass the programs' own
//! checks (HS-318): a rule added to a check must not refuse what a reader was told to write.
//! `examples/` and `deploy/` are in off_host.rs, `install.sh --starter`'s in starter.rs.

use std::path::{Path, PathBuf};
use std::process::Command;

use hostside_check::Users;
use hostside_runner::config::{Config as RunnerConfig, OffHost};
use hostsided::config::Config as BrokerConfig;
use toml::{Table, Value};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The ```toml blocks of docs/*.md, each with the page and the line it starts at.
fn blocks() -> Vec<(String, Table)> {
    let mut pages: Vec<PathBuf> = std::fs::read_dir(root().join("docs")).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "md")).collect();
    pages.sort();
    let mut out = Vec::new();
    for page in pages {
        let text = std::fs::read_to_string(&page).unwrap();
        let mut open: Option<(usize, String)> = None;
        for (i, line) in text.lines().enumerate() {
            match &mut open {
                None if line.trim() == "```toml" => open = Some((i + 1, String::new())),
                Some((at, block)) if line.trim() == "```" => {
                    let place = format!("{}:{at}", page.file_name().unwrap().to_string_lossy());
                    if let Ok(table) = block.parse::<Table>() {
                        out.push((place, table));
                    }
                    open = None;
                }
                Some((_, block)) => {
                    block.push_str(line);
                    block.push('\n');
                }
                None => {}
            }
        }
    }
    out
}

fn table(text: &str) -> Table {
    text.parse().unwrap()
}

/// A block that adds to a broker's config, with what it adds to: a runner, and each client's
/// `listen`, budget and profiles where the block leaves them to the file.
fn completed(mut t: Table) -> Table {
    for (k, v) in table("db_path = \":memory:\"\n[runners.main]\nsocket = \"/run/hostside-runner/api.sock\"\n[profiles]\n[budgets]") {
        t.entry(k).or_insert(v);
    }
    let clients = t["clients"].as_table().unwrap().clone();
    for (name, client) in &clients {
        let client = client.as_table().unwrap();
        let at = t["clients"][name.as_str()].as_table_mut().unwrap();
        at.entry("listen").or_insert(Value::Table(table("uid = 1")));
        if let Some(budget) = client.get("budget").and_then(Value::as_str) {
            t["budgets"].as_table_mut().unwrap().entry(budget).or_insert(Value::Table(Table::new()));
        }
        for profile in client.get("profiles").and_then(Value::as_array).into_iter().flatten() {
            t["profiles"].as_table_mut().unwrap().entry(profile.as_str().unwrap()).or_insert(Value::Table(table("allow = [\"a.example.com\"]")));
        }
    }
    t
}

/// The runner's own check of `text`, off the host.
fn runner_check(text: &str) -> Result<(), Vec<String>> {
    // On either system the other's programs are unknown keys: one path stands for them.
    let theirs = |l: &str| ["jailer = ", "firecracker = ", "vm_helper = "].iter().any(|k| l.starts_with(k));
    let programs = if cfg!(target_os = "macos") { "vm_helper = \"/opt/x/hostside-vm\"\n" } else { "jailer = \"/opt/x/jailer\"\nfirecracker = \"/opt/x/firecracker\"\n" };
    let text: String = std::iter::once(programs.to_string()).chain(text.lines().filter(|l| !theirs(l)).map(|l| format!("{l}\n"))).collect();
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), text).unwrap();
    let users = Users::new();
    let user = |name: &str| Ok(name.parse().unwrap_or_else(|_| users.uid(name)));
    let off = OffHost { user: &user, unlooked: Default::default() };
    RunnerConfig::load_and_check_off_host(file.path(), Path::new("/opt/hostside-runner"), &off).map(|_| ())
}

#[test]
fn every_config_the_documents_show_is_taken() {
    let (mut brokers, mut runners) = (0, 0);
    for (place, block) in blocks() {
        if block.get("clients").is_some_and(Value::is_table) {
            let text = completed(block).to_string();
            if let Err(problems) = BrokerConfig::parse_all(&text) {
                panic!("{place}: {problems:#?}\n{text}");
            }
            brokers += 1;
        } else if block.contains_key("state_dir") {
            if let Err(problems) = runner_check(&block.to_string()) {
                panic!("{place}: {problems:#?}");
            }
            runners += 1;
        }
    }
    assert!(brokers >= 8 && runners >= 2, "{brokers} broker configs and {runners} runner configs");
}

/// `draft_configs` of scripts/mac/install.sh, run with a Mac's answers given: its three files. For users with
/// the names of our own directories too: GitHub's Macs run as `runner`.
#[test]
fn what_the_mac_installer_writes_is_taken() {
    for person in ["dev", "runner", "gateway"] {
        mac_installer_configs(person);
    }
}

fn mac_installer_configs(person: &str) {
    let dir = tempfile::tempdir().unwrap();
    let stage = dir.path().join("stage");
    std::fs::create_dir_all(stage.join("new/share")).unwrap();
    std::fs::create_dir_all(stage.join("new/bin")).unwrap();
    std::fs::copy(root().join("scripts/starter.sh"), stage.join("new/share/starter.sh")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/true", stage.join("new/bin/hostsided")).unwrap();
    let script = r#"set -eu
        eval "$(grep -E '^(OPT=|RUNNER=|GATEWAY=|VM_BASE=|CLI=)' scripts/mac/install.sh)"
        eval "$(sed -n '/^KERNEL=/p; /^draft_configs() {/,/^}/p' scripts/mac/install.sh)"
        STAGE=$1; PERSON=$2
        df() { printf 'head\nx x x 104857600\n'; }
        sysctl() { case $2 in hw.memsize) echo 17179869184 ;; hw.ncpu) echo 8 ;; esac; }
        die() { echo "$*" >&2; exit 1; }
        draft_configs"#;
    let out = Command::new("bash").args(["-c", script, "-"]).arg(&stage).arg(person).current_dir(root()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let read = |name: &str| std::fs::read_to_string(stage.join(name)).unwrap();
    let broker = BrokerConfig::parse_all(&read("config.toml")).unwrap_or_else(|p| panic!("{p:#?}"));
    assert_eq!(broker.check_config_warnings_with("c", &|_| Ok(1), true), Vec::<String>::new());
    let runner = read("runner.toml");
    assert!(runner.contains("/private/var/db/hostside/run/runner/"), "{runner}");
    runner_check(&runner).unwrap_or_else(|p| panic!("{p:#?}\n{runner}"));
}
