#!/usr/bin/env python3
"""Walkthrough 3: a client offers its own tools to its sandboxes, and a guest uses them without reaching anything else.

The client (this process) listens on `tool.sock`. The capability `tools.mcp` is a `backend` on that socket: a guest's
call reaches it through the gateway, which stamps who is calling (Capability-* headers) and is the one peer the
server admits. The guest holds the grant set `tools`, which is that capability and nothing else.
    python3 scripts/walkthroughs/03_own_tools_in_a_guest.py --dir "$HOSTSIDE_HOLD_DIR"
"""
import json
from wlib import GATEWAY_UID, ToolServer, expect, failed, open_stack, request, rpc, say, sse_json

stack = open_stack()


def greet(arguments, who):
    "Greets by name."
    return f"hello, {arguments.get('name', 'you')}"


def whoami(arguments, who):
    "Says what the gateway stamped on this call."
    return json.dumps(who, sort_keys=True)


tools = ToolServer(stack.tool_sock, {"greet": greet, "whoami": whoami}, allow_uids=[GATEWAY_UID])
try:
    with stack.sandbox(task="walkthrough-tools", grant_set="tools") as sb:
        say(f"grants: {sb.doc['grants']}")
        mcp = lambda doc: sb.call("POST", "tools.mcp/mcp", doc, ["Accept: application/json, text/event-stream"])

        status, _, body = mcp(rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "guest", "version": "0"}}))
        expect(status == 200, "the guest initializes the client's server through the gateway", f"{status} {body[:100]}")
        status, _, body = mcp(rpc("tools/list", 2))
        names = [t["name"] for t in sse_json(body)["result"]["tools"]]
        expect(names == ["greet", "whoami"], "the guest lists the client's tools", str(names))
        status, _, body = mcp(rpc("tools/call", 3, {"name": "whoami", "arguments": {}}))
        stamped = json.loads(sse_json(body)["result"]["content"][0]["text"])
        expect(stamped.get("capability-sandbox") == sb.name and stamped.get("capability-client") == "dev", "the server is told who is calling", str(stamped))
        say(f"  stamped by the gateway: {stamped}")

        say("\nwhat is refused, and by whom:")
        status, h, _ = sb.call("POST", "jira.mcp/v2/mcp", rpc("initialize", 1))
        expect(status == 403, "the guest cannot call the hosted service: that capability is not in its grants", f"{status}")
        say(f"  gateway: {status} Capability-Refusal: {h.get('capability-refusal')}")
        code, _, err = sb.run("curl -sS -m 8 https://example.org -o /dev/null")
        expect(failed(code) and "response 403" in err, "the guest's own egress is refused (profile deny-all: its proxy lets nothing out)", f"exit {code}: {err[-200:]}")
        say("  " + (err.strip().splitlines() or [""])[-1])
        status, _, _ = request(stack.tool_sock, "POST", "/mcp", rpc("initialize", 1), {"Accept": "application/json"})
        expect(status == 403, "any other process on the host that connects to tool.sock is turned away by the server itself (SO_PEERCRED)", f"{status}")
finally:
    tools.close()
