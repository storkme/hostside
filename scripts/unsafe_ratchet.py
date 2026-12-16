#!/usr/bin/env python3
"""The unsafe ratchet: `unsafe` added to the tree comes with a reason.

    python3 scripts/unsafe_ratchet.py

It compares HEAD with the branch it will merge into (origin/$GITHUB_BASE_REF
in a pull request's CI run, origin/main otherwise; set GITHUB_BASE_REF to a
branch for a branch stacked on another). Every `unsafe` the branch *adds* —
an `unsafe { ... }` block, `unsafe fn`, `unsafe impl`, `unsafe extern`,
`unsafe trait` — must carry a `// SAFETY:` (or `# Safety` on the item) within
eight lines above it, saying why the preconditions hold.

It is a ratchet, not an audit: it looks only at what the branch adds, so the
justifications the tree does not yet have are not a build failure, and the
next `unsafe` cannot arrive without one. A line that already existed in the
base (moved, or re-wrapped by a formatter) is not "added".

Exit 0 when every added `unsafe` is justified or none was added; 1 when one
was not; 2 when it cannot find the base.
"""

import os
import re
import subprocess
import sys

# An `unsafe` that is a use of the keyword, not the word in a string or comment.
UNSAFE = re.compile(r"\bunsafe\s*(\{|fn\b|impl\b|extern\b|trait\b)")
SAFETY = re.compile(r"SAFETY|#[^A-Za-z]*Safety\b", re.IGNORECASE)
WINDOW = 8  # lines above the `unsafe` a SAFETY comment may sit


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True)


def norm(line):
    return " ".join(line.split())


def main():
    base_name = os.environ.get("GITHUB_BASE_REF") or "main"
    base_ref = f"origin/{base_name}"
    if git("rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}").returncode != 0:
        print(f"unsafe_ratchet: cannot find {base_ref}; fetch it first (git fetch origin)", file=sys.stderr)
        return 2
    merge = git("merge-base", base_ref, "HEAD").stdout.strip()
    if not merge:
        print(f"unsafe_ratchet: no merge base with {base_ref}", file=sys.stderr)
        return 2

    diff = git("diff", "-U0", "--no-renames", merge, "HEAD", "--", "*.rs").stdout

    added = {}
    path, n = None, None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            path, n = line[6:], None
        elif line.startswith("@@"):
            m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
            n = int(m.group(1)) if m else None
        elif path is None or n is None:
            continue
        elif line.startswith("+"):
            if UNSAFE.search(line[1:]):
                added.setdefault(path, []).append(n)
            n += 1
        # A "-" line is not in the new file, so the new line number does not move; -U0 has no context.

    bad = []
    for path, nums in added.items():
        base = git("show", f"{merge}:{path}")
        old = {norm(l) for l in base.stdout.splitlines()} if base.returncode == 0 else set()
        try:
            content = open(path, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            continue
        for k in nums:
            line = content[k - 1]
            if norm(line) in old:  # moved or re-wrapped, not added
                continue
            window = content[max(0, k - 1 - WINDOW):k]
            if not any(SAFETY.search(w) for w in window):
                bad.append((path, k, line.strip()))

    if bad:
        print("unsafe_ratchet: unsafe added with no `// SAFETY:` (or `# Safety`) near it:")
        for p, k, text in bad:
            print(f"  {p}:{k}  {text}")
        print("Say why the preconditions hold, on or above the unsafe.")
        return 1
    total = sum(len(v) for v in added.values())
    print(f"unsafe_ratchet: ok ({total} unsafe line(s) added, each justified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
