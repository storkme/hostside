#!/usr/bin/env python3
"""A skeleton of a Cargo workspace, from its manifests alone.

    skeleton.py DEPS OUT

DEPS holds a repository's Cargo.toml and Cargo.lock files at the paths they
have in the repository, and nothing else. OUT, which must not exist yet, gets
a copy of them, and beside each package's manifest an empty source file for
every target the manifest declares, so Cargo accepts the workspace and builds
its dependencies.

What a manifest does not say, the skeleton does not know. A target Cargo would
find by its file alone (src/main.rs, tests/*.rs, a build.rs of a package with
no build-dependencies) is absent here, and so is one a manifest declares with
neither a name nor a path. For this workspace the dependencies were seen to
come out the same: the real workspace, built and tested on what the skeleton
built, compiled no crate but its own. The reason to expect it is that a
package's dependencies and their features are the manifest's, not a target's,
and that every package gets a library here, whose tests need the package's
dependencies and its dev-dependencies both. That is not shown for a workspace
whose targets differ by `required-features`, or whose build depends on files
that are not manifests.
"""

import os
import shutil
import sys
import tomllib

MAIN = "fn main() {}\n"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def stub(manifest_path, out):
    base = os.path.dirname(manifest_path)

    def inside(rel):
        """A target's path, which a manifest gives from its own directory:
        refused if it is absolute or leads out of the skeleton."""
        path = os.path.normpath(os.path.join(base, rel))
        if os.path.isabs(rel) or os.path.commonpath([out, path]) != out:
            sys.exit(f"skeleton: {manifest_path}: {rel!r} leads out of the workspace")
        return path

    with open(manifest_path, "rb") as f:
        manifest = tomllib.load(f)
    package = manifest.get("package")
    if package is None:
        return  # a virtual manifest: a workspace with no package of its own
    # A library for every package: another package may depend on it, and a
    # manifest need not declare the one Cargo finds at src/lib.rs.
    write(inside(manifest.get("lib", {}).get("path", "src/lib.rs")), "")
    for kind, folder in (("bin", "src/bin"), ("test", "tests"), ("bench", "benches"), ("example", "examples")):
        for target in manifest.get(kind, []):
            name = target.get("name")
            path = target.get("path") or (f"{folder}/{name}.rs" if name else None)
            if path:
                write(inside(path), MAIN)
    # A build script the manifest names, or the build.rs Cargo would find for
    # a package that has build-dependencies: those are built for it.
    build = package.get("build")
    if isinstance(build, str):
        write(inside(build), MAIN)
    elif build is not False and "build-dependencies" in manifest:
        write(inside("build.rs"), MAIN)


def main(deps, out):
    deps, out = os.path.abspath(deps), os.path.abspath(out)
    if os.path.lexists(out):
        sys.exit(f"skeleton: {out} is already there")
    manifests = []
    for root, dirs, files in os.walk(deps):
        dirs.sort()
        for name in sorted(files):
            if name not in ("Cargo.toml", "Cargo.lock"):
                continue
            src = os.path.join(root, name)
            dst = os.path.join(out, os.path.relpath(src, deps))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(src, dst)
            if name == "Cargo.toml":
                manifests.append(dst)
    if not manifests:
        sys.exit(f"skeleton: no Cargo.toml under {deps}")
    for manifest in manifests:
        stub(manifest, out)
    print(f"skeleton: {len(manifests)} manifests in {out}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__.strip())
    main(sys.argv[1], sys.argv[2])
