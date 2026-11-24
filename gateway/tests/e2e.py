#!/usr/bin/env python3
"""End-to-end test of the gateway against a real browser and a stand-in vault.

Run through scripts/e2e-test.sh, which starts a throwaway copy of the stack.

    python3 gateway/tests/e2e.py http://127.0.0.1:18931/mcp <gateway token>
"""
import importlib.util
import os
import sys
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("smoke", os.path.join(HERE, "..", "..", "scripts", "smoke-test.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)

PASSWORD, WORK_PASSWORD, CODE = "T3st-Pa55word!x", "W0rk-Secret-9z", "424242"
PAGES = "http://gateway:9000"
failures = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def main():
    url, token = sys.argv[1], sys.argv[2]

    # no token -> refused
    try:
        smoke.Mcp(url).call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                           "clientInfo": {"name": "e2e", "version": "1"}})
        check("request without the gateway token is refused", False)
    except urllib.error.HTTPError as e:
        check("request without the gateway token is refused", e.code == 401, str(e.code))

    mcp = smoke.Mcp(url, headers=[f"Authorization: Bearer {token}"])
    info = mcp.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                   "clientInfo": {"name": "e2e", "version": "1"}})["result"]
    mcp.notify("notifications/initialized")
    check("instructions are sent to the client", "vault_fill_login" in (info.get("instructions") or ""))

    tools = [t["name"] for t in mcp.call("tools/list")["result"]["tools"]]
    check("browser tools are forwarded", "browser_navigate" in tools and "browser_snapshot" in tools)
    check("vault tools are offered", {"vault_fill_login", "vault_find_logins", "vault_status"} <= set(tools))
    check("tools that can read form values are hidden",
          "browser_run_code_unsafe" not in tools and "browser_evaluate" not in tools)

    def tool(name, args=None):
        r = mcp.tool(name, args)
        return smoke.text_of(r), bool(r.get("isError"))

    text, err = tool("browser_evaluate", {"function": "() => 1"})
    check("a hidden tool cannot be called anyway", err, text[:80])

    # username + password on one page
    tool("browser_navigate", {"url": f"{PAGES}/login.html"})
    text, err = tool("vault_fill_login")
    check("fills username and password", not err and "username and password" in text, text[:160])
    check("the reply does not contain the password", PASSWORD not in text)
    snap, _ = tool("browser_snapshot")
    check("the username is in the page", "owner@example.com" in snap, snap[:200])
    check("the snapshot hides the password", PASSWORD not in snap and "<hidden by vault>" in snap, snap[:300])
    check("the search box was left alone", snap.count("owner@example.com") == 1)

    # submit, then the code page
    text, err = tool("vault_fill_login", {"submit": True})
    check("submit=true submits the form", not err and "submitted" in text, text[:160])
    tabs, _ = tool("browser_tabs", {"action": "list"})
    check("the browser moved to the code page", "code.html" in tabs, tabs[:200])
    check("no result leaks the password after submit", PASSWORD not in tabs and PASSWORD not in text)
    text, err = tool("vault_fill_login")
    check("fills the verification code", not err and "Filled code" in text, text[:160])
    snap, _ = tool("browser_snapshot")
    check("the snapshot hides the code", CODE not in snap and "<hidden by vault>" in snap, snap[:300])

    # username-only step
    tool("browser_navigate", {"url": f"{PAGES}/username.html"})
    text, err = tool("vault_fill_login")
    check("fills a username-only step", not err and "Filled username for" in text, text[:160])

    # several matching logins
    tool("browser_navigate", {"url": f"{PAGES}/two-accounts.html"})
    text, err = tool("vault_fill_login")
    check("asks which login when several match", err and "work@example.com" in text and "owner@example.com" in text,
          text[:200])
    check("the list of choices has no passwords", PASSWORD not in text and WORK_PASSWORD not in text)
    text, err = tool("vault_fill_login", {"item": "work@example.com"})
    check("fills the chosen login", not err and "work@example.com" in text, text[:160])
    snap, _ = tool("browser_snapshot")
    check("the chosen login's password is hidden too", WORK_PASSWORD not in snap and "work@example.com" in snap)

    # nothing to fill / unknown site / plain http
    tool("browser_navigate", {"url": f"{PAGES}/plain.html"})
    text, err = tool("vault_fill_login")
    check("refuses when no login field is visible", err and "No username, password or code field" in text, text[:120])
    tool("browser_navigate", {"url": "https://example.com/"})
    text, err = tool("vault_fill_login")
    check("refuses on a site with no fields or no saved login", err, text[:120])
    # the same test page under a host name that is not on the plain-http allow list
    tool("browser_navigate", {"url": "http://bmtest-gateway:9000/login.html"})
    text, err = tool("vault_fill_login")
    check("refuses on a plain http page", err and "https" in text, text[:120])

    # owner-only pages: the password manager's prompts live on chrome-extension:// pages
    text, err = tool("browser_navigate", {"url": "chrome://version"})
    check("cannot open a browser-internal page", err and "owner" in text, text[:120])
    text, err = tool("browser_navigate", {"url": "chrome-extension://abcdefghijklmnop/popup/index.html"})
    check("cannot open a password-manager page", err and "owner" in text, text[:120])
    text, err = tool("browser_tabs", {"action": "new", "url": "chrome-extension://abcdefghijklmnop/popup/index.html"})
    check("cannot open one in a new tab either", err and "owner" in text, text[:120])
    text, err = tool("browser_tabs", {"action": "select", "index": 0})
    check("switching to an ordinary tab still works", not err, text[:120])

    text, err = tool("vault_find_logins", {"query": "test"})
    check("vault_find_logins lists names without passwords",
          not err and "Test Site" in text and PASSWORD not in text and WORK_PASSWORD not in text, text[:200])
    text, err = tool("vault_status")
    check("vault_status reports unlocked", "unlocked" in text, text[:120])

    print(f"\n{len(failures)} failed" if failures else "\nall checks passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
