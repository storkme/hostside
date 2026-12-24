//! Every `examples/*/runner.toml` has only keys the runner knows, with
//! values of the right type. The rest of `--check-config` looks at the
//! host (the files a jail is built from, the state filesystem, the users),
//! so it is not run here.

use std::path::Path;

#[test]
#[cfg_attr(target_os = "macos", ignore = "the examples are configs of a Linux host, whose keys a Mac's runner refuses")]
fn every_example_is_a_config_the_runner_reads() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut seen = 0;
    for entry in std::fs::read_dir(examples).unwrap() {
        let path = entry.unwrap().path().join("runner.toml");
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        if let Err(e) = toml::from_str::<hostside_runner::config::Config>(&text) {
            panic!("{}: {e}", path.display());
        }
        seen += 1;
    }
    assert!(seen >= 4, "{seen} runner.toml files");
}
