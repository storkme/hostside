"""recipe.py KIT ROOT: carries out image/Dockerfile (KIT/Dockerfile) on the directory ROOT, in the builder guest.
Only what that file uses: FROM, SHELL, ENV, ARG, RUN and COPY --chmod. Anything else is refused, so a Dockerfile that
grows a new word fails here and is not half followed.
recipe.py --check DIR: reads DIR/Dockerfile to its end and runs nothing, for CI (crates/image-build/tests/recipe.rs): so such a word fails the change that brings it."""
import os, re, shlex, shutil, subprocess, sys, time
check = sys.argv[1] == "--check"
kit, root = (sys.argv[2], None) if check else sys.argv[1:3]
given = {"WITHOUT": os.environ.get("WITHOUT", "")}
lines, cur = [], ""
for line in open(kit + "/Dockerfile", encoding="utf-8"):
    if line.lstrip().startswith("#"): continue          # a comment, inside a RUN too, as Docker has it
    line = line.rstrip("\n")
    if cur == "" and not line.strip(): continue
    if line.rstrip().endswith("\\"): cur += line.rstrip()[:-1]; continue
    lines.append(cur + line); cur = ""
assert cur == "", "the Dockerfile ends in the middle of a line"
env, args, shell = {"HOME": "/root"}, {}, ["/bin/sh", "-c"]
proxy = {k: "http://127.0.0.1:1080" for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")}
def say(*a): print("image:", *a, flush=True)
for n, line in enumerate(lines, 1):
    word, rest = line.split(None, 1); t = time.monotonic()
    if word == "FROM":
        assert n == 1 and rest == "ubuntu:24.04", rest    # its files are what init.sh unpacked
    elif word == "SHELL": shell = __import__("json").loads(rest)
    elif word == "ENV": env.update(p.split("=", 1) for p in shlex.split(rest))
    elif word == "ARG":
        k, v = rest.split("=", 1); args[k] = given.get(k) or v
    elif word == "COPY":
        mode, src, dst = re.fullmatch(r"--chmod=(0[0-7]{3}) ([\w.-]+) (/\S+)", rest).groups()
        if check: continue
        shutil.copyfile(f"{kit}/{src}", root + dst); os.chown(root + dst, 0, 0); os.chmod(root + dst, int(mode, 8)); say("copied", src)
    elif word == "RUN":
        if check: continue
        e = {**env, **args, **proxy, "APT_CONFIG": "/tmp/apt.conf"}
        say(f"step {n} of {len(lines)}:", rest[:70])
        r = subprocess.run([*shell, rest], env=e, preexec_fn=lambda: (os.chroot(root), os.chdir("/")), stdin=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        if r.returncode: say(f"step {n} failed ({r.returncode})"); sys.exit(1)
        say(f"step {n} took {time.monotonic() - t:.0f} s")
    else: say("a word this does not know:", word); sys.exit(1)
