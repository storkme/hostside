#!/usr/bin/env python3
"""Runs walkthroughs 1 to 7 against a held stack (the opt-in walkthrough 6 is compared with the page and never run) and checks
that docs/walkthroughs.md still shows every walkthrough verbatim.

    python3 scripts/walkthroughs/run_all.py --dir "$HOSTSIDE_HOLD_DIR"            # exit 0: all passed or skipped; 1: a walkthrough failed or the page differs
    python3 scripts/walkthroughs/run_all.py --dir "$HOSTSIDE_HOLD_DIR" --only 03  # the walkthroughs whose file name holds this; exit 2 if none does
    python3 scripts/walkthroughs/run_all.py --sync-page                     # rewrites the script blocks of the page from the files

A walkthrough that exits 3 skipped itself (its stack lacks something, and says what); that is not a failure. Exit 2 from a
walkthrough (the stack is not the stand-in, or is not there) is a failure here: the runner is for the stand-in stack.
An opt-in walkthrough (OPT_IN: it makes real network requests) is compared with the page and never run from here.
"""
import argparse
import glob
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(HERE, "..", "..", "docs", "walkthroughs.md")
OPT_IN = {"06_rust_build_in_a_window.py"}      # real requests to the public crate registry: started by hand, on purpose
BLOCK = re.compile(r"(<!-- script: (\S+) -->\n```python\n)(.*?)(```\n)", re.S)


def page_blocks(text):
    return {m.group(2): m.group(3) for m in BLOCK.finditer(text)}


def main():
    ap = argparse.ArgumentParser()
    # compat(HS-36): SB_HOLD_DIR is the old name of HOSTSIDE_HOLD_DIR; read second
    ap.add_argument("--dir", default=(os.environ.get("HOSTSIDE_HOLD_DIR") or os.environ.get("SB_HOLD_DIR", "")))
    ap.add_argument("--sync-page", action="store_true")
    ap.add_argument("--only", default="", help="a substring of a walkthrough's file name")
    a = ap.parse_args()
    files = sorted(glob.glob(os.path.join(HERE, "[0-9][0-9]_*.py")))
    text = open(PAGE).read()
    if a.sync_page:
        new = BLOCK.sub(lambda m: m.group(1) + open(os.path.join(HERE, m.group(2))).read() + m.group(4), text)
        open(PAGE, "w").write(new)
        print("page rewritten" if new != text else "page already matches")
        return 0
    names = [os.path.basename(f) for f in files]
    if a.only and not any(a.only in n for n in names if n not in OPT_IN):
        print(f"run_all.py: --only {a.only!r} names no walkthrough that is run from here (these are: {', '.join(n for n in names if n not in OPT_IN)})")
        return 2
    bad = []
    shown = page_blocks(text)
    for f in files:
        name = os.path.basename(f)
        if shown.get(name) != open(f).read():
            print(f"PAGE  {name}: docs/walkthroughs.md does not show this file verbatim (python3 scripts/walkthroughs/run_all.py --sync-page)")
            bad.append(name)
    for name in shown:
        if not os.path.exists(os.path.join(HERE, name)):
            print(f"PAGE  {name}: shown on the page, but the file is not there")
            bad.append(name)
    passed, skipped = [], []
    for f in files:
        name = os.path.basename(f)
        if name in OPT_IN or (a.only and a.only not in name):
            continue
        print(f"\n=== {name}", flush=True)
        rc = subprocess.run([sys.executable, f, "--dir", a.dir], env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1")).returncode
        if rc == 3:
            skipped.append(name)
        elif rc != 0:
            bad.append(name)
        else:
            passed.append(name)
    print(f"\n{len(passed)} passed, {len(skipped)} skipped {skipped}, {len(bad)} failed {bad}; not run, opt-in: {sorted(OPT_IN)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
