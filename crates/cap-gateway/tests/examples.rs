//! Every `examples/*/sb-cap.toml` is a config the gateway accepts: its
//! keys, and every rule of the menu. The credential files it names are not
//! opened here; `sb-cap --check-config` on a host does that.

use std::path::Path;

#[test]
fn every_example_is_a_config_the_gateway_accepts() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut seen = 0;
    for entry in std::fs::read_dir(examples).unwrap() {
        let path = entry.unwrap().path().join("sb-cap.toml");
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        if let Err(problems) = sb_cap_gateway::config::Config::parse(&text) {
            panic!("{}: {problems:#?}", path.display());
        }
        seen += 1;
    }
    assert!(seen >= 2, "{seen} sb-cap.toml files");
}
