//! An image build in a VM carries out image/Dockerfile itself (image/guest/recipe.py) and knows only
//! the words that file uses today. A change that brings another one fails here.

use std::path::{Path, PathBuf};
use std::process::Output;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn check(dir: &Path) -> Output {
    std::process::Command::new("python3").arg("-I").arg(root().join("image/guest/recipe.py")).arg("--check").arg(dir).output().expect("python3")
}

#[test]
fn an_image_build_in_a_vm_knows_every_word_of_the_dockerfile() {
    let out = check(&root().join("image"));
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn a_word_it_does_not_know_is_refused() {
    let dir = std::env::temp_dir().join(format!("hs-recipe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Dockerfile"), "FROM ubuntu:24.04\nVOLUME /data\n").unwrap();
    let out = check(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stdout).contains("VOLUME"), "{out:?}");
}
