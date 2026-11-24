#!/usr/bin/env python3
"""Smoke test for a running Browser MCP.

Opens an MCP session, lists the tools, loads a page and reads it back.

Usage:
    python3 scripts/smoke-test.py http://127.0.0.1:8931/mcp [--host my-mcp.example.com] [--header "X-API-Key: ..."]
"""
import argparse
import json
import urllib.request


class Mcp:
    def __init__(self, url, host=None, headers=()):
        self.url = url
        self.headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if host:
            self.headers["Host"] = host
        for h in headers:
            name, _, value = h.partition(":")
            self.headers[name.strip()] = value.strip()
        self.session = None
        self.next_id = 0

    def post(self, payload, timeout=90):
        headers = dict(self.headers)
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        req = urllib.request.Request(self.url, data=json.dumps(payload).encode(), headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            self.session = resp.headers.get("Mcp-Session-Id", self.session)
            body = resp.read().decode()
        for line in body.splitlines():
            if line.startswith("data: "):
                line = line[len("data: "):]
            line = line.strip()
            if line.startswith("{"):
                return json.loads(line)
        return None

    def call(self, method, params=None):
        self.next_id += 1
        return self.post({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}})

    def notify(self, method):
        self.post({"jsonrpc": "2.0", "method": method})

    def tool(self, name, arguments=None):
        return self.call("tools/call", {"name": name, "arguments": arguments or {}})["result"]


def text_of(result):
    return "\n".join(c.get("text", "") for c in result.get("content", []) if c["type"] == "text")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--host")
    ap.add_argument("--header", action="append", default=[])
    ap.add_argument("--page", default="https://example.com/")
    args = ap.parse_args()

    mcp = Mcp(args.url, args.host, args.header)
    info = mcp.call("initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "smoke-test", "version": "1"},
    })["result"]
    print("server:", info["serverInfo"], "| session:", "yes" if mcp.session else "no")
    mcp.notify("notifications/initialized")

    tools = [t["name"] for t in mcp.call("tools/list")["result"]["tools"]]
    print(len(tools), "tools:", ", ".join(tools))

    result = mcp.tool("browser_navigate", {"url": args.page})
    print("navigate error:" if result.get("isError") else "navigate ok:", text_of(result)[:600].replace("\n", " | "))

    shot = mcp.tool("browser_take_screenshot", {})
    kinds = [(c["type"], c.get("mimeType"), len(c.get("data", "")) * 3 // 4) for c in shot.get("content", [])]
    print("screenshot:", kinds)


if __name__ == "__main__":
    main()
