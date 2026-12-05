#!/usr/bin/env python3
"""Real Streamable HTTP MCP smoke against a local disposable Postmaster container.

No mail sends, credentials, production volumes or outbound provider calls.
Uses only Python stdlib. Validates MCP initialize/tools/list/tools/call.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request


class SmokeFailure(RuntimeError):
    pass


def mcp_call(base_url: str, method: str, params: dict | None, request_id: int) -> dict:
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": method,
        "params": {} if params is None else params,
    }
    request = urllib.request.Request(
        base_url.rstrip("/") + "/mcp",
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            if response.status != 200:
                raise SmokeFailure("unexpected MCP HTTP response")
            media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip()
            raw = response.read(2_000_000)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        # Never echo HTTP response bodies or server error traces: tests may
        # run in environments that someday have secrets.
        raise SmokeFailure(f"MCP request {method} failed: {type(exc).__name__}") from None
    if media_type == "application/json":
        message = json.loads(raw)
    elif media_type == "text/event-stream":
        messages = [
            json.loads(line[5:].strip())
            for line in raw.decode("utf-8").splitlines()
            if line.startswith("data: ") and line[6:].strip().startswith("{")
        ]
        message = next((entry for entry in messages if entry.get("id") == request_id), None)
        if message is None:
            raise SmokeFailure("SSE stream missing JSON-RPC response")
    else:
        raise SmokeFailure("MCP response is not JSON or SSE")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise SmokeFailure("invalid MCP JSON-RPC envelope")
    if message.get("id") != request_id:
        raise SmokeFailure("unexpected response request ID")
    if "error" in message:
        error = message["error"]
        # Error details are deliberately not printed.
        code = error.get("code") if isinstance(error, dict) else "unknown"
        raise SmokeFailure(f"MCP error {code} during {method}")
    if not isinstance(message.get("result"), dict):
        raise SmokeFailure("MCP response has no result object")
    return message["result"]


def run_smoke(base_url: str) -> dict:
    hello = mcp_call(
        base_url, "initialize",
        {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "postmaster-oci-github-actions", "version": "0.1.0"},
        }, 1,
    )
    server = hello.get("serverInfo")
    if not isinstance(server, dict) or not server.get("name"):
        raise SmokeFailure("server did not return valid MCP serverInfo")
    if not hello.get("protocolVersion"):
        raise SmokeFailure("server did not negotiate MCP protocol version")

    tool_names: set[str] = set()
    cursor: str | None = None
    for page in range(20):
        params = {"cursor": cursor} if cursor else {}
        listing = mcp_call(base_url, "tools/list", params, 100 + page)
        tools = listing.get("tools")
        if not isinstance(tools, list):
            raise SmokeFailure("tools/list did not return a tool list")
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                raise SmokeFailure("invalid tool descriptor")
            tool_names.add(tool["name"])
        next_cursor = listing.get("nextCursor")
        if not next_cursor:
            break
        if not isinstance(next_cursor, str) or next_cursor == cursor:
            raise SmokeFailure("invalid MCP tools pagination")
        cursor = next_cursor
    else:
        raise SmokeFailure("unbounded tools pagination")

    if "build_status" not in tool_names:
        raise SmokeFailure("build_status missing from MCP tool registry")
    if len(tool_names) < 10:
        raise SmokeFailure("unexpectedly small MCP registry")

    result = mcp_call(
        base_url,
        "tools/call",
        {"name": "build_status", "arguments": {}},
        1000,
    )
    if result.get("isError"):
        raise SmokeFailure("build_status returned tool error")
    content = result.get("content")
    if not isinstance(content, list) or not content:
        raise SmokeFailure("build_status produced no MCP content")
    tool_data = result.get("structuredContent")
    if not isinstance(tool_data, dict):
        for part in content:
            if isinstance(part, dict) and part.get("type") == "text":
                try:
                    decoded = json.loads(part.get("text", ""))
                except (TypeError, ValueError):
                    continue
                if isinstance(decoded, dict):
                    tool_data = decoded
                    break
    if not isinstance(tool_data, dict) or tool_data.get("ok") is not True:
        raise SmokeFailure("build_status payload not successful")
    if not tool_data.get("version"):
        raise SmokeFailure("build_status missing version")
    return {
        "ok": True,
        "protocol": hello["protocolVersion"],
        "tool_count": len(tool_names),
        "has_build_status": True,
        "build_status_version": str(tool_data["version"]),
        "transport": "Streamable HTTP",
        "sent_messages": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:18887")
    parser.add_argument("--wait-seconds", type=float, default=75.0)
    args = parser.parse_args()
    deadline = time.monotonic() + args.wait_seconds
    last_failure = "not ready"
    while time.monotonic() < deadline:
        try:
            result = run_smoke(args.url)
            print(json.dumps(result, sort_keys=True))
            return 0
        except (SmokeFailure, ValueError, json.JSONDecodeError) as exc:
            last_failure = str(exc)
            # Retry only during a bounded startup wait. This smoke never
            # issues state-changing calls, so repeating it is safe.
            time.sleep(2)
    print(json.dumps({"ok": False, "error": last_failure}), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
