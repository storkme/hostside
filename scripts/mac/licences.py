#!/usr/bin/env python3
"""licences.py MUSL_COPYRIGHT: THIRD-PARTY-LICENSES of the Mac download, to stdout.

scripts/third_party_licenses.py's way, for the Mac's programs and for the two of crates/image-build. libkrun and
its krun-* crates (Apache-2.0) carry no licence file: theirs is written from the repository they are of,
whose LICENSE is this repository's LICENSE-APACHE byte for byte (v2.0.0, 35010041), with every copyright
line of their sources, and the BSD text that some of them name as "the THIRD-PARTY file", which libkrun
does not have either: it is Firecracker's, where those files come from (v1.10.1).
Any other crate without a licence file stops the run.
"""
import hashlib
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import third_party_licenses as t  # noqa: E402

MAC, MUSL = "aarch64-apple-darwin", "aarch64-unknown-linux-musl"
KRUN = "https://github.com/libkrun/libkrun"
PINNED = {t.ROOT / "LICENSE-APACHE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
          HERE / "licences/chromium-os-BSD-3-Clause": "a6d3ebd1c2f37d4fd83d0676621f695fc0cc2d8c6e646cdbb831b46e0650c208"}


def holders(package):
    top, found = pathlib.Path(package["manifest_path"]).parent, set()
    for f in top.rglob("*.rs"):
        found |= {m.strip() for m in re.findall(r"^\s*(?://+|/?\*+)\s*(Copyright\b.*)$", f.read_text(encoding="utf-8"), re.M)}
    return found


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    packages = {**t.linked(MAC, ("hostsided", "hostside-runner", "hostside-proxy", "hostside-gateway", "hostside-gateway-front", "hostside-vm", "hostside", "hostside-image-build")),
                **t.linked(MUSL, (*t.GUEST, "hostside-image-build"))}
    out, bare, krun, lines = ["Third-party software linked into the programs of this download.", ""], [], [], set()
    for p in sorted(packages.values(), key=lambda p: (p["name"], p["version"])):
        if p["source"] is None:   # ours, by path
            continue
        files, name = t.texts(p), f"{p['name']} {p['version']}"
        if not files and p.get("repository") == KRUN and p["license"] == "Apache-2.0":
            krun.append(name)
            lines |= holders(p)
            continue
        if not files:
            bare.append(name)
            continue
        out += ["=" * 78, f"{name}: {p.get('license') or 'see the file'}", ""]
        for f in files:
            out += [f"---- {f.name}", f.read_text(encoding="utf-8", errors="replace").rstrip(), ""]
    if bare:
        sys.exit("licences: no licence file in: " + ", ".join(bare))
    if not krun:
        sys.exit("licences: libkrun is not among what is linked")
    out += ["=" * 78, ", ".join(krun) + ": Apache-2.0", f"from {KRUN}", "", *sorted(lines), ""]
    for f, want in PINNED.items():
        raw = f.read_bytes()
        if hashlib.sha256(raw).hexdigest() != want:
            sys.exit(f"licences: {f} is not the text expected")
        out += [f"---- {f.name}", raw.decode().rstrip(), ""]
    out += ["=" * 78, "musl (linked into the static guest programs)", "", pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").rstrip()]
    print("\n".join(out))


if __name__ == "__main__":
    main()
