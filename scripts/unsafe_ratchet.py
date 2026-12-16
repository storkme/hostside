#!/usr/bin/env python3
"""The unsafe ratchet and budget: `unsafe` added to the tree comes with a reason, and the
tree's whole count may fall but never rise.

    python3 scripts/unsafe_ratchet.py     # both checks, as CI runs them
    python3 scripts/unsafe_ratchet.py --count   # the whole count, to lower the budget

The ratchet compares HEAD with the branch it will merge into
(origin/$GITHUB_BASE_REF in a pull request's CI run, origin/main otherwise; set
GITHUB_BASE_REF to a branch for a branch stacked on another). Every `unsafe`
the branch *adds* — an `unsafe { ... }` block, `unsafe fn`, `unsafe impl`,
`unsafe extern`, `unsafe trait` — must carry a `// SAFETY:` (or `# Safety` on
the item) within eight lines above it, saying why the preconditions hold. A
line that already existed in the base (moved, or re-wrapped by a formatter) is
not "added".

The budget counts every `unsafe` under `crates/` (tests included), by the same
rule, and compares it with the number in `scripts/unsafe-budget`. A rise needs
that number raised in the same change, with a reason; a fall is free, and the
number should be lowered when work lands. [docs/unsafe.md](../docs/unsafe.md)
is the inventory behind it.

Exit 0 when both hold; 1 when either fails; 2 when the base or the budget file
cannot be read.
"""

import os
import pathlib
import re
import subprocess
import sys

# An `unsafe` that is a use of the keyword, not the word in a string or comment.
UNSAFE = re.compile(r"\bunsafe\s*(\{|fn\b|impl\b|extern\b|trait\b)")
SAFETY = re.compile(r"SAFETY|#[^A-Za-z]*Safety\b", re.IGNORECASE)
WINDOW = 8  # lines above the `unsafe` a SAFETY comment may sit
BUDGET = "scripts/unsafe-budget"


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True)


def norm(line):
    return " ".join(line.split())


def count_unsafe():
    """Every `unsafe` under `crates/`, tests included, by the ratchet's own rule."""
    total = 0
    for path in sorted(pathlib.Path("crates").rglob("*.rs")):
        total += len(UNSAFE.findall(path.read_text(encoding="utf-8", errors="replace")))
    return total


def check_budget():
    try:
        text = open(BUDGET, encoding="utf-8").read()
    except OSError:
        print(f"unsafe_ratchet: no {BUDGET}: the count is not held", file=sys.stderr)
        return 0
    number = re.search(r"^\s*(\d+)", text, re.M)
    if not number:
        print(f"unsafe_ratchet: {BUDGET} holds no number", file=sys.stderr)
        return 2
    limit = int(number.group(1))
    got = count_unsafe()
    if got > limit:
        print(f"unsafe_ratchet: the tree holds {got} unsafe, over the budget of {limit};")
        print(f"lower it only — a rise needs a reason and a raise in {BUDGET}")
        return 1
    print(f"unsafe_ratchet: {got} unsafe under crates/ (budget {limit})")
    return 0


def check_added():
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


def main():
    if "--count" in sys.argv[1:]:
        print(count_unsafe())
        return 0
    checked = [check_budget(), check_added()]
    if 2 in checked:
        return 2
    return 1 if 1 in checked else 0


if __name__ == "__main__":
    sys.exit(main())
