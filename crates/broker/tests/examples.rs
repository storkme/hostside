//! `examples/` holds the config of the quickstart's setups. Every
//! `config.toml` there is one the broker accepts, and docs/quickstart.md
//! shows the files as they are: a block under a line naming a file is that
//! file, or, where the line ends in "adds:", lines that are in it.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn example_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root().join("examples"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

#[test]
fn every_example_is_a_config_the_broker_accepts() {
    let dirs = example_dirs();
    assert!(dirs.len() >= 4, "{dirs:?}");
    for dir in dirs {
        let path = dir.join("config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        if let Err(problems) = sandbox_broker::config::Config::parse_all(&text) {
            panic!("{}: {problems:#?}", path.display());
        }
    }
}

#[test]
fn the_quickstart_page_shows_the_files_as_they_are() {
    let page = std::fs::read_to_string(root().join("docs/quickstart.md")).unwrap();
    let lines: Vec<&str> = page.lines().collect();
    let (mut whole, mut parts) = (0, 0);
    let mut i = 0;
    while i + 1 < lines.len() {
        // "`examples/<setup>/<file>`:" or "`examples/<setup>/<file>` adds:", then a fence.
        let label = lines[i].strip_prefix("`examples/").and_then(|l| l.split_once('`'));
        let fenced = lines[i + 1].starts_with("```");
        let (Some((name, rest)), true) = (label, fenced) else {
            i += 1;
            continue;
        };
        let end = (i + 2..lines.len()).find(|&j| lines[j] == "```").expect("an open fence");
        let block = lines[i + 2..end].join("\n");
        let file = std::fs::read_to_string(root().join("examples").join(name))
            .unwrap_or_else(|e| panic!("examples/{name}: {e}"));
        match rest.trim() {
            ":" => {
                assert_eq!(block.trim_end(), file.trim_end(), "examples/{name} is not what the page shows");
                whole += 1;
            }
            "adds:" => {
                assert!(file.contains(block.trim_end()), "examples/{name} lacks what the page says it adds:\n{block}");
                parts += 1;
            }
            other => panic!("examples/{name}: a label ends in \":\" or \"adds:\", not {other:?}"),
        }
        i = end + 1;
    }
    assert!(whole >= 4 && parts >= 4, "the page shows {whole} whole files and {parts} additions");
}
