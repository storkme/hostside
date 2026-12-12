#!/usr/bin/env python3
"""Walkthrough 4: a model CLI in a deny-all guest, with the model API and the client's tools, and no key of its own.

The guest runs Anthropic's CLI (the stack's HOSTSIDE_CLAUDE_BIN) against the gateway: `model.messages` is a route to the
model API, with the API key in a file only the gateway reads (the CLI is given a dummy), and `tools.mcp` is the client's
own tool server (walkthrough 3). Here the model is the stack's stand-in, which scripts one tool call and then repeats the
tool's answer. On a stack started with HOSTSIDE_HOLD_MODEL_* (a real model API) this walkthrough refuses to run (exit 2): it
asserts the stand-in's echo and would spend money.
    python3 scripts/walkthroughs/04_model_cli_in_a_guest.py --dir "$HOSTSIDE_HOLD_DIR"
Needs the stack started with HOSTSIDE_CLAUDE_BIN=<the CLI's file>; without it the walkthrough says so and skips.
"""
import json
from wlib import GATEWAY_UID, STAND_IN_MODEL, ToolServer, expect, open_stack, say, skip

stack = open_stack()
if "agent" not in stack.status()["grant_sets"]:
    skip("this stack has no grant set `agent`: start it with HOSTSIDE_CLAUDE_BIN=<the CLI's file> (docs/walkthroughs.md, walkthrough 4)")

tools = ToolServer(stack.tool_sock, {"whoami": lambda arguments, who: "caller " + who["capability-caller"] + ", sandbox " + who["capability-sandbox"]}, [GATEWAY_UID])
try:
    with stack.sandbox(task="walkthrough-cli", grant_set="agent", mem_mb=1024, disk_mb=2048, vcpus=2, timeout_ms=900000) as sb:
        stack.only_stand_in(sb, "model.messages", STAND_IN_MODEL)
        say(f"grants: {sb.doc['grants']}")
        code, out, err = sb.run("mkdir -p /work/sandbox && cp /opt/bundle/claude /work/sandbox/claude && chmod 0755 /work/sandbox/claude && HOME=/home/sandbox /work/sandbox/claude --version", 180000)
        expect(code == 0, "the CLI is in the guest (a read-only bundle disk), version " + out.strip(), err[-200:])

        base = "http://127.0.0.1:18787"      # hostside-gateway-relay: a TCP port in the guest that forwards to $HOSTSIDE_CAP_SOCK, for clients that cannot speak to a socket
        mcp_json = json.dumps({"mcpServers": {"bot": {"type": "http", "url": base + "/call/tools.mcp/mcp"}}})
        code, out, err = sb.run(f"cd /work/sandbox; setsid hostside-gateway-relay --port 18787 > relay.log 2>&1 < /dev/null &\n"
                                "for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/18787) 2>/dev/null && exit 0; sleep 0.1; done; cat relay.log; exit 1")
        expect(code == 0, "hostside-gateway-relay is listening in the guest", out[-200:] + err[-200:])
        code, out, err = sb.run(f"""cd /work/sandbox && echo '{mcp_json}' > mcp.json
            export HOME=/home/sandbox CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 NO_COLOR=1 ENABLE_TOOL_SEARCH=false \\
                   ANTHROPIC_API_KEY=guest-dummy-key ANTHROPIC_BASE_URL={base}/call/model.messages
            timeout -k 5 170 ./claude -p 'Call the whoami tool of the MCP server named bot, then say what it answered.' \\
                   --mcp-config mcp.json --strict-mcp-config --allowedTools mcp__bot__whoami --output-format json < /dev/null""", 200000)
        result = json.loads(out.strip().splitlines()[0]).get("result", "") if code == 0 and out.strip() else ""
        say("  the CLI said: " + result)
        expect(sb.name in result and "caller vm" in result, "the model asked for the client's tool, the gateway carried the call, the CLI told the answer", err[-200:])
        expect(any(m == "tools/call" for _, m, _ in tools.seen), "the client's own server saw the tools/call, from the gateway's uid", str(tools.seen[-3:]))
        code, out, _ = sb.run("env | grep -c -i -E 'sk-ant|sk-mock' || true")
        expect(out.strip() == "0", "a fresh shell in the guest holds no model key", out)
finally:
    tools.close()
