//! Every `examples/*/hostside-gateway.toml` is a config the gateway accepts: its
//! keys, and every rule of the menu. The credential files it names are not
//! opened here; `hostside-gateway --check-config` on a host does that.

use std::path::Path;

#[test]
fn every_example_is_a_config_the_gateway_accepts() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut seen = 0;
    for entry in std::fs::read_dir(examples).unwrap() {
        let path = entry.unwrap().path().join("hostside-gateway.toml");
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        if let Err(problems) = hostside_gateway::config::Config::parse(&text) {
            panic!("{}: {problems:#?}", path.display());
        }
        seen += 1;
    }
    assert!(seen >= 2, "{seen} hostside-gateway.toml files");
}
