#!/usr/bin/env python3
"""Walkthrough 6 (opt-in): a Rust build in a guest, with the network open only while the dependencies are fetched.

THIS ONE MAKES REAL REQUESTS, from the guest through the stack's proxy, with no credential of any kind: a few to the
public crate registry (index.crates.io, static.crates.io), to fetch one tiny crate. run_all.py never runs it, and it
does nothing without --real-network.

A sandbox starts on `deny-all`. The client opens the profile `deps-rust` (an allowlist of the registry's two hosts),
the guest runs `cargo fetch`, the client cuts the sandbox back to `deny-all`, and the build runs offline: what is
compiled and run has no network.
    python3 scripts/walkthroughs/06_rust_build_in_a_window.py --dir "$HOSTSIDE_HOLD_DIR" --real-network
Needs the stack started with HOSTSIDE_HOLD_PROFILES=deps-rust HOSTSIDE_HOLD_MEM_MB_MAX=4096 HOSTSIDE_HOLD_DISK_MB_MAX=24576 (see the
page); without them the walkthrough says so and skips.
"""
import json
from wlib import expect, failed, open_stack, request, say, skip

stack = open_stack()
status = stack.status()
caps = status["caps"]
if "deps-rust" not in status["profiles"] or caps["mem_mb_max"] < 4096 or caps["disk_mb_max"] < 24576:
    skip("this stack has no profile `deps-rust`, or only small sandboxes: start it with HOSTSIDE_HOLD_PROFILES=deps-rust HOSTSIDE_HOLD_MEM_MB_MAX=4096 HOSTSIDE_HOLD_DISK_MB_MAX=24576 (docs/walkthroughs.md, walkthrough 6)")
if not stack.real_network:
    skip("this walkthrough makes real requests to the public crate registry: to run it, add --real-network")

REGISTRY = "curl -sS -m 20 -o /dev/null -I https://index.crates.io/config.json"
TINY = "cd /work/sandbox/tiny && "
NO = "response 403"                                           # the proxy's answer to a CONNECT for a host off the list, as curl reports it


def profile(sb, name):                                        # the client moves the sandbox between its profiles
    st, _, out = request(stack.api_sock, "PUT", f"/v1/sandboxes/{sb.name}/profile", {"profile": name})
    return st, json.loads(out or b"{}").get("profile")


# The size of a real build (2 vCPUs, 4 GB, a 24 GB disk), and no grant at all: this sandbox needs no capability.
with stack.sandbox(task="walkthrough-build", vcpus=2, mem_mb=4096, disk_mb=24576, timeout_ms=900000) as sb:
    code, _, err = sb.run("""cd /work/sandbox && cargo new -q tiny && cd tiny && echo 'itoa = "=1.0.1"' >> Cargo.toml &&
        echo 'fn main() { println!("built offline: {}", itoa::Buffer::new().format(6 * 7)); }' > src/main.rs""")
    expect(code == 0, "a new project with one dependency, the crate itoa", err[-200:])
    code, _, err = sb.run(REGISTRY)
    expect(failed(code) and NO in err, "on deny-all the registry is out of reach", f"exit {code}: {err[-200:]}")
    say("  " + (err.strip().splitlines() or [""])[-1])

    st, now = profile(sb, "deps-rust")                                     # the window opens: PUT profile
    expect(st == 200 and now == "deps-rust", "the client opens the window: profile deps-rust", f"{st} {now}")
    code, _, err = sb.run(TINY + "cargo fetch", 150000)
    expect(code == 0, "cargo fetch gets the dependency from the registry, through the proxy", err[-300:])
    code, _, err = sb.run("curl -sS -m 20 -o /dev/null https://example.org")
    expect(failed(code) and NO in err, "on deps-rust any other host is still refused (the proxy holds the list)", f"exit {code}: {err[-200:]}")
    say("  " + (err.strip().splitlines() or [""])[-1])

    st, now = profile(sb, "deny-all")                                      # and closes, before anything fetched is run
    expect(st == 200 and now == "deny-all", "the client cuts the sandbox back to deny-all", f"{st} {now}")
    code, _, err = sb.run(REGISTRY)
    expect(failed(code) and NO in err, "the registry is out of reach again", f"exit {code}: {err[-200:]}")
    code, out, err = sb.run(TINY + "cargo build --offline && ./target/debug/tiny", 300000)
    expect(code == 0 and "built offline: 42" in out, "cargo build --offline, and the program runs", err[-300:])
    say("  " + out.strip().splitlines()[-1])

    say("\nwhat is refused, and by whom (the broker):")
    over = {"task": "walkthrough-too-big", "profile": "deny-all", "mem_mb": caps["mem_mb_max"] + 1}
    st, h, out = request(stack.api_sock, "POST", "/v1/sandboxes", over)
    if st == 201:
        request(stack.api_sock, "DELETE", "/v1/sandboxes/" + json.loads(out)["name"])
    expect(st == 403 and b"broker_quota" in out, f"a create that asks for more memory than the client's ceiling ({caps['mem_mb_max']} MB)", f"{st}")
    say(f"  {st} {out.decode()[:200]}")
