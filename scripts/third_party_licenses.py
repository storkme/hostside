#!/usr/bin/env python3
"""Writes THIRD-PARTY-LICENSES for a release download to stdout.

usage: scripts/third_party_licenses.py HOST_TRIPLE MUSL_TRIPLE MUSL_COPYRIGHT

The crates linked into the host programs (HOST_TRIPLE) and into the static guest helpers
(MUSL_TRIPLE): every normal dependency cargo resolves from them, each with its licence
expression and the licence and notice files its package carries; then musl's COPYRIGHT (the file
named), as the static helpers link it. The Rust standard library's own notices are a file of rustc's,
copied beside this one by scripts/package_release.sh. A crate that carries no licence file
stops the run: nothing is left out without a word.
"""
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = ("hostsided", "hostside-runner", "hostside-proxy", "hostside-gateway-front",
        "hostside-gateway", "hostside-check", "hostside", "hostside-image-build")
GUEST = ("hostside-agent", "hostside-cap-mcp", "hostside", "hostside-image-build")
NOTICE = re.compile(r"^(licen[cs]e|copying|copyright|notice|unlicense)", re.I)


def linked(triple, roots):
    """The packages outside the workspace that `roots` link on `triple`, by id."""
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", triple],
        cwd=ROOT))
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    ours = set(meta["workspace_members"])
    queue = [i for i in ours if packages[i]["name"] in roots]
    seen = set(queue)
    while queue:
        for dep in nodes[queue.pop()]["deps"]:
            if dep["pkg"] not in seen and any(k["kind"] is None for k in dep["dep_kinds"]):
                seen.add(dep["pkg"])
                queue.append(dep["pkg"])
    return {i: packages[i] for i in seen - ours}


def texts(package):
    top = pathlib.Path(package["manifest_path"]).parent
    found = {f for f in top.iterdir() if f.is_file() and NOTICE.match(f.name)}
    if package.get("license_file"):
        found.add((top / package["license_file"]).resolve())
    return sorted(found)


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    packages = {**linked(sys.argv[1], HOST), **linked(sys.argv[2], GUEST)}
    bare = []
    out = ["Third-party software linked into the programs of this download.", ""]
    for p in sorted(packages.values(), key=lambda p: (p["name"], p["version"])):
        files = texts(p)
        if not files:
            bare.append(f"{p['name']} {p['version']}")
            continue
        out += ["=" * 78, f"{p['name']} {p['version']}: {p.get('license') or 'see the file'}", ""]
        for f in files:
            out += [f"---- {f.name}", f.read_text(encoding="utf-8", errors="replace").rstrip(), ""]
    if bare:
        sys.exit("third_party_licenses: no licence file in: " + ", ".join(bare))
    musl = pathlib.Path(sys.argv[3])
    out += ["=" * 78, "musl (linked into the static guest helpers)", "", musl.read_text(encoding="utf-8").rstrip()]
    print("\n".join(out))


if __name__ == "__main__":
    main()
