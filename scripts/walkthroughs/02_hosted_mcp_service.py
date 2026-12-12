#!/usr/bin/env python3
"""Walkthrough 2: a host process uses a hosted MCP service through the gateway, holding no credential of the service's.

The process on the host calls its own socket, `cap.sock`, as client `dev`. The capability `jira.mcp` is an
`http_route` to the service; the gateway adds the bearer token, which is a file only it can read. Here the service
is the stack's stand-in (scripts/mock_mcp.py). On a stack whose `jira.mcp` points at a real service (HOSTSIDE_HOLD_MCP_BASE)
this walkthrough refuses to run (exit 2): it expects the stand-in's path and tools. The check for a real service is
scripts/dev_stack_mcp_check.py --real-upstream.
    python3 scripts/walkthroughs/02_hosted_mcp_service.py --dir "$HOSTSIDE_HOLD_DIR"
"""
import json
from wlib import STAND_IN_MCP, expect, open_stack, request, rpc, say, sse_json

stack = open_stack()
stack.only_stand_in(None, "jira.mcp", STAND_IN_MCP)          # asked of the gateway on the host's own socket, before any call
ASK = {"Accept": "application/json, text/event-stream"}      # what a streamable-HTTP MCP server asks of a client


def call(doc=None, session=None, http="POST"):
    headers = dict(ASK, **({"Mcp-Session-Id": session} if session else {}))
    return request(stack.cap_sock, http, "/call/jira.mcp/v2/mcp", doc, headers)       # no Authorization header: none is held


status, headers, body = call(rpc("initialize", 1, {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "walkthrough", "version": "0"}}))
session = headers.get("mcp-session-id")
expect(status == 200 and session, "initialize: a session id comes back", f"{status}")
say("  server: " + sse_json(body)["result"]["serverInfo"]["name"])

status, _, _ = call(rpc("notifications/initialized"), session)
expect(status == 202, "notifications/initialized is accepted (202)", f"{status}")

status, _, body = call(rpc("tools/list", 2), session)
names = [t["name"] for t in sse_json(body)["result"]["tools"]]
expect(status == 200 and {"echo", "whoami"} <= set(names), "tools/list", f"{status} {names[:5]}")
say(f"  {len(names)} tools, among them {names[:3]}")

status, _, body = call(rpc("tools/call", 3, {"name": "echo", "arguments": {"text": "hello from the host"}}), session)
text = sse_json(body)["result"]["content"][0]["text"]
expect(status == 200 and "hello from the host" in text, "tools/call echo", f"{status} {text}")
say("  the tool said: " + text)

# The same call with a made-up Authorization header of our own: the gateway does not pass it on, and holds its own.
status, _, body = request(stack.cap_sock, "POST", "/call/jira.mcp/v2/mcp", rpc("tools/list", 4), dict(ASK, **{"Mcp-Session-Id": session, "Authorization": "Bearer not-the-token"}))
expect(status == 200, "a caller's own Authorization header changes nothing (it is dropped, the gateway's token is sent)", f"{status}")

say("\nwhat is refused, and by whom (the gateway):")
status, h, _ = call(session=session, http="GET")
expect(status == 405, "GET on the route is refused: the capability lists POST and DELETE", f"{status}")
say(f"  {status} Capability-Refusal: {h.get('capability-refusal')}")
status, h, _ = request(stack.cap_sock, "POST", "/call/github.pr/repos/test-org/test-repo/pulls", {"title": "x"})
expect(status == 403, "a capability this caller was not granted is refused", f"{status}")
say(f"  {status} Capability-Refusal: {h.get('capability-refusal')}")

status, _, _ = call(session=session, http="DELETE")
expect(status in (200, 204), "DELETE ends the session", f"{status}")
