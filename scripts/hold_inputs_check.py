#!/usr/bin/env python3
"""Held stack, on the HOST before docker runs: the two settings that name a file or a directory.

kvm_proof.sh (HOSTSIDE_HOLD=1) calls this; it says nothing on success but the one thing the caller needs, and on a
refusal it prints one line, `kvm_proof.sh: ...`, to stderr and exits 1.

    hold_inputs_check.py profiles FILE LIST
        FILE is HOSTSIDE_HOLD_PROFILES_FILE, LIST is HOSTSIDE_HOLD_PROFILES (comma list, already shaped by the caller).
        FILE: a regular file, TOML, only a `profiles` table of tables, each only `allow` (a non-empty list of strict
        lowercase DNS names: at least two labels, each label [a-z0-9]([a-z0-9-]*[a-z0-9])? of at most 63 bytes, at most
        253 in all, none twice) and optionally `open_secs` (an integer, 301 to 86400: more than the sweep's 300 s
        warning). A name is the broker's profile-name rule (crates/broker/src/rules.rs valid_id: A-Z a-z 0-9 _ -, 1 to
        128) and is neither deny-all nor one of the closed set (github deps-npm deps-rust deps-py). At most 16 profiles.
        LIST: every name is of the closed set or of the file, and at least one is of the file.
    hold_inputs_check.py bundle DIR CLAUDE_BIN
        DIR is HOSTSIDE_HOLD_BUNDLE_DIR. Nothing in it is named `claude` at its top. It is copied with its symlinks kept
        as symlinks, so each is followed here as a guest's kernel will follow it, step by step and link by link, and must
        never leave DIR on the way (no `..` above it, no absolute link), never pass through a non-directory, and end
        on something that exists; anything else is refused (resolve_inside).
        Only files, directories and symlinks; every entry readable (directories also searchable).
        Prints the size, in MiB, of the bundle disk: (CLAUDE_BIN + DIR's contents, each file rounded up to 4 KiB, and
        16 KiB for each entry's inode) x 1.25 + 64, rounded up, never under 640.
"""
import json
import math
import os
import re
import stat
import sys
import tomllib

CLOSED = ("github", "deps-npm", "deps-rust", "deps-py")
NAME = re.compile(r"[A-Za-z0-9_-]{1,128}")  # crates/broker/src/rules.rs valid_id
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?")


class Refused(Exception):
    pass


def host_ok(h):
    labels = h.split(".")
    # The runner's own rule too (crates/runner/src/id.rs): a last label that starts with a digit is an address
    # literal (127.0.0.1, a.2b), refused there at runtime, so it is refused here first.
    return (len(h) <= 253 and len(labels) >= 2
            and all(len(x) <= 63 and LABEL.fullmatch(x) for x in labels)
            and not labels[-1][0].isdigit())


def check_profiles(path, listed):
    try:
        st = os.stat(path)
    except OSError:
        raise Refused("HOSTSIDE_HOLD_PROFILES_FILE is not a file I can read")
    if not stat.S_ISREG(st.st_mode):
        raise Refused("HOSTSIDE_HOLD_PROFILES_FILE is not a regular file")
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise Refused(f"HOSTSIDE_HOLD_PROFILES_FILE does not parse as TOML ({type(e).__name__})")
    if set(doc) != {"profiles"} or not isinstance(doc["profiles"], dict) or not doc["profiles"]:
        raise Refused("HOSTSIDE_HOLD_PROFILES_FILE must hold a [profiles.<name>] table of tables and nothing else")
    profiles = doc["profiles"]
    if len(profiles) > 16:
        raise Refused("HOSTSIDE_HOLD_PROFILES_FILE holds at most 16 profiles")
    for name, t in profiles.items():
        if not NAME.fullmatch(name):
            raise Refused("HOSTSIDE_HOLD_PROFILES_FILE: a profile name is A-Z a-z 0-9 _ - only, 1 to 128 bytes (the broker's rule)")
        if name == "deny-all" or name in CLOSED:
            raise Refused(f"HOSTSIDE_HOLD_PROFILES_FILE: {name} is built in and cannot be defined here")
        if not isinstance(t, dict) or not set(t) <= {"allow", "open_secs"} or "allow" not in t:
            raise Refused(f"HOSTSIDE_HOLD_PROFILES_FILE: profile {name} holds allow (and optionally open_secs) and nothing else")
        allow = t["allow"]
        if not isinstance(allow, list) or not allow or not all(isinstance(h, str) for h in allow):
            raise Refused(f"HOSTSIDE_HOLD_PROFILES_FILE: profile {name}: allow is a non-empty list of host names")
        for h in allow:
            if not host_ok(h):
                raise Refused(f"HOSTSIDE_HOLD_PROFILES_FILE: profile {name}: a host in allow is not a lowercase DNS name of two or more labels (a-z 0-9 - and dots, each label at most 63, the name at most 253, the last not starting with a digit: an address is refused, as the runner refuses it)")
        if len(set(allow)) != len(allow):
            raise Refused(f"HOSTSIDE_HOLD_PROFILES_FILE: profile {name}: allow names a host twice")
        if "open_secs" in t:
            o = t["open_secs"]
            if isinstance(o, bool) or not isinstance(o, int) or not 301 <= o <= 86400:
                raise Refused(f"HOSTSIDE_HOLD_PROFILES_FILE: profile {name}: open_secs must be a whole number of seconds, 301 to 86400 (more than the sweep's 300 s warning)")
    names = listed.split(",")
    for n in names:
        if n not in CLOSED and n not in profiles:
            raise Refused(f"HOSTSIDE_HOLD_PROFILES: no profile {n} (not of the closed set: {' '.join(CLOSED)}; nor in HOSTSIDE_HOLD_PROFILES_FILE)")
    if not any(n in profiles for n in names):
        raise Refused("HOSTSIDE_HOLD_PROFILES_FILE names profiles but HOSTSIDE_HOLD_PROFILES names none of them; the file would do nothing")
    # What the container gets: the listed profiles of the file as checked here, so it never reads the file again. It goes
    # in one docker -e argument and one argument of the menu check: well under Linux's 128 KiB for one argument.
    out = {n: {k: profiles[n][k] for k in ("allow", "open_secs") if k in profiles[n]} for n in names if n in profiles}
    if len(json.dumps(out, sort_keys=True, separators=(",", ":"))) > 65536:
        raise Refused("HOSTSIDE_HOLD_PROFILES_FILE: the listed profiles come to more than 64 KiB of host names; use fewer")
    return out


def resolve_inside(top, rel):
    """Follow the symlink at DIR/rel the way a guest's kernel will, with DIR mounted anywhere: component by component,
    each link expanded where it is met, `..` taken on the path as resolved so far. Refused when a step would leave DIR
    (a `..` above it, an absolute link), meets a missing entry, goes through something that is not a directory, ends
    with a `/` on a non-directory, or takes more than 40 links. Nothing outside DIR is ever looked at."""
    where = rel.split(os.sep)[:-1]          # the link's directory, as components below DIR
    todo = os.readlink(os.path.join(top, rel)).split("/")
    hops = 1
    while todo:
        comp = todo.pop(0)
        if comp in ("", "."):
            continue
        if comp == "..":
            if not where:
                return "climbs out of the directory"
            where.pop()
            continue
        here = os.path.join(top, *where, comp)
        try:
            m = os.lstat(here).st_mode
        except FileNotFoundError:
            return "points to nothing"
        if stat.S_ISLNK(m):
            hops += 1
            if hops > 40:
                return "goes through more than 40 links"
            target = os.readlink(here)
            if target.startswith("/"):
                return "goes through an absolute symlink"
            todo = target.split("/") + todo
            continue
        if not stat.S_ISDIR(m) and todo:   # more to come, even a trailing / or a `.`: it must be a directory
            return "goes through something that is not a directory"
        where.append(comp)
    return None


def check_entry(top, p, rel):
    """One entry of the bundle tree: refused, or the bytes its data takes (a file's, in 4 KiB blocks; else 0)."""
    if os.path.islink(p):
        if os.readlink(p).startswith("/"):
            raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: {rel} is an absolute symlink (it would point elsewhere in a guest): make it relative")
        why = resolve_inside(top, rel)
        if why:
            raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: {rel} is a symlink that {why}")
        return 0
    m = os.lstat(p).st_mode
    if stat.S_ISDIR(m):
        if not os.access(p, os.R_OK | os.X_OK):
            raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: cannot read {rel}")
        return 0
    if not stat.S_ISREG(m):
        raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: {rel} is not a file, directory or symlink")
    if not os.access(p, os.R_OK):
        raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: cannot read {rel}")
    return math.ceil(os.lstat(p).st_size / 4096) * 4096


def check_bundle(root, claude):
    root = root.rstrip("/") or "/"   # a trailing / would hide a symlink from islink
    if not os.path.isdir(root) or os.path.islink(root):
        raise Refused("HOSTSIDE_HOLD_BUNDLE_DIR is not a directory (a symlink to one is refused: resolve it first)")
    top = os.path.realpath(root)
    if os.path.lexists(os.path.join(root, "claude")):
        raise Refused("HOSTSIDE_HOLD_BUNDLE_DIR holds an entry named claude at its top, which would shadow the CLI")
    try:
        total = os.stat(claude).st_size
    except OSError:
        raise Refused("HOSTSIDE_CLAUDE_BIN is not a file I can read")
    total = math.ceil(total / 4096) * 4096
    def walk_error(e):
        raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: cannot read {os.path.relpath(e.filename or root, root)} ({type(e).__name__})")
    # The container copies the tree with its symlinks kept as symlinks (never followed), so a link is judged by where it
    # will point in a guest: relative, and to something inside the tree. Its target is counted where it is.
    for here, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        total += 16384
        for name in dirs + files:
            p = os.path.join(here, name)
            rel = os.path.relpath(p, root)
            # Each entry takes an inode, and mke2fs gives a disk of 512 MiB or more one inode per 16 KiB: counting
            # 16 KiB an entry keeps the inodes ahead of the tree, however many small files or symlinks it has.
            total += 16384
            try:
                total += check_entry(top, p, rel)
            except OSError as e:
                raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: cannot read {rel} ({type(e).__name__})")
    mib = math.ceil(total / 1048576 * 1.25 + 64)
    mib = max(mib, 640)
    if mib > 16384:
        raise Refused(f"HOSTSIDE_HOLD_BUNDLE_DIR: the bundle disk would be {mib} MiB; at most 16384")
    return mib


def main(argv):
    try:
        if len(argv) == 3 and argv[0] == "profiles":
            print(json.dumps(check_profiles(argv[1], argv[2]), sort_keys=True, separators=(",", ":")))
        elif len(argv) == 3 and argv[0] == "bundle":
            print(check_bundle(argv[1], argv[2]))
        else:
            raise Refused("hold_inputs_check.py: arguments")
    except Refused as e:
        msg = str(e)
        print(msg if msg.startswith("kvm_proof.sh:") else "kvm_proof.sh: " + msg, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
