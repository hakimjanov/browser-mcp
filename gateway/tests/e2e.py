#!/usr/bin/env python3
"""End-to-end test of the gateway against a real browser and a stand-in vault.

Run through scripts/e2e-test.sh, which starts a throwaway copy of the stack.

    python3 gateway/tests/e2e.py http://127.0.0.1:18931/mcp <gateway token>
"""
import importlib.util
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("smoke", os.path.join(HERE, "..", "..", "scripts", "smoke-test.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)

PASSWORD, WORK_PASSWORD, CODE = "T3st-Pa55word!x", "W0rk-Secret-9z", "424242"
CARD_NUMBER, CARD_GROUPED, CARD_CODE = "4000123412341234", "4000 1234 1234 1234", "737"
PAGES = "http://gateway:9000"
INTERNAL_HOST = "gateway:8930"
failures = []


def owner_answers(base, decision, key=None, host=INTERNAL_HOST):
    """Play the owner: find the newest approval request and press Approve or Deny.

    The request id is only in the gateway's log and the answer key only in the
    page itself, which is exactly what a client cannot get at.
    """
    import re
    import subprocess
    log = subprocess.run(["docker", "logs", "--tail", "200", os.environ.get("GATEWAY_CONTAINER", "bmtest-gateway")],
                         capture_output=True, text=True)
    ids = re.findall(r"Approval requested: .* \(id ([A-Za-z0-9_-]+)\)", log.stdout + log.stderr)
    url = f"{base}/approval/{ids[-1]}"

    def fetch(data=None, extra=None):
        req = urllib.request.Request(url, data=data, headers={"Host": host, **(extra or {})})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    status, page = fetch()
    if decision is None:
        return status, page
    found = re.search(r'name="key" value="([^"]+)"', page)
    form = urllib.parse.urlencode({"key": key or (found.group(1) if found else ""), "decision": decision}).encode()
    return fetch(form, {"Origin": f"http://{INTERNAL_HOST}", "Content-Type": "application/x-www-form-urlencoded"})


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

    text, err = tool("browser_snapshot", {"filename": "page.md"})
    check("a snapshot cannot be written to a file, around the scrubbing", err and "filename" in text, text[:120])
    for address in ("javascript:document.title='ran'", "java\nscript:document.title='ran'",
                    "javascript:1/(document.title='ran')", "data:text/html,<title>ran</title>", "about:version"):
        text, err = tool("browser_navigate", {"url": address})
        check(f"cannot open {address!r}", err and "http" in text, text[:120])
    tabs, _ = tool("browser_tabs", {"action": "list"})
    check("none of them ran in the page", "ran]" not in tabs and "Sign in" in tabs, tabs[:200])

    # submit, then the code page
    text, err = tool("vault_fill_login", {"submit": True})
    check("submit=true submits the form", not err and "submitted" in text, text[:160])
    tabs, _ = tool("browser_tabs", {"action": "list"})
    check("the browser moved to the code page", "code.html" in tabs, tabs[:200])
    check("no result leaks the password after submit", PASSWORD not in tabs and PASSWORD not in text)
    text, _ = tool("browser_network_requests", {"static": True})
    check("the submitted password is hidden in its encoded form too",
          "code.html" in text and "Pa55word" not in text, text[-300:])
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

    # payment card: needs the owner's approval, each time
    base = url.rsplit("/mcp", 1)[0]
    tool("browser_navigate", {"url": f"{PAGES}/checkout.html"})
    text, err = tool("vault_fill_card")
    check("a card is not filled before the owner approves", not err and "approve" in text.lower()
          and "Filled" not in text, text[:160])
    check("the request does not reveal the card", CARD_NUMBER not in text and CARD_CODE not in text)
    snap, err = tool("browser_snapshot")
    check("browser tools are paused while the request waits", err and "approval" in snap.lower(), snap[:120])
    tabs, err = tool("browser_tabs", {"action": "list"})
    check("the approval page cannot be found through the tab list", "/approval/" not in tabs, tabs[:160])
    text, err = tool("vault_fill_card")
    check("asking again while waiting does not fill either", not err and "waiting" in text.lower(), text[:120])
    status, _ = owner_answers(base, None, host="127.0.0.1:18931")
    check("the approval page is not served under another host name", status == 404, str(status))
    status, _ = owner_answers(base, "approve", key="wrong-key")
    check("an answer without the page's key is ignored", status == 404, str(status))
    text, err = tool("vault_fill_card")
    check("still not filled after a forged answer", "Filled" not in text, text[:120])
    status, page = owner_answers(base, "approve")
    check("the owner can approve", status == 200 and "Approved" in page, f"{status} {page[:80]}")
    time.sleep(3)
    text, err = tool("vault_fill_card")
    check("the approved card is filled", not err and "card number" in text and "security code" in text
          and "expiry month" in text and "name on card" in text, text[:200])
    check("the reply names the card by its last digits only", "1234" in text and CARD_NUMBER not in text)
    snap, _ = tool("browser_snapshot")
    check("the browser is back on the checkout page", "Pay 12.00" in snap, snap[:200])
    check("the snapshot hides the card number", CARD_NUMBER not in snap and CARD_GROUPED not in snap, snap[:300])
    check("the snapshot hides the security code", CARD_CODE not in snap, snap[-500:])
    check("number and code are hidden, the name is shown", "Test Owner" in snap
          and snap.count("<hidden by vault>") == 2, snap[-500:])
    check("month and year were chosen in the dropdowns", "09" in snap and "2031" in snap, snap[:500])

    # one approval, one fill; and a denial
    text, err = tool("vault_fill_card")
    check("a second fill needs a new approval", not err and "approve" in text.lower() and "Filled" not in text,
          text[:120])
    status, page = owner_answers(base, "deny")
    check("the owner can deny", status == 200 and "Denied" in page, f"{status} {page[:80]}")
    time.sleep(3)
    text, err = tool("vault_fill_card")
    check("a denied card is not filled", err and "denied" in text.lower(), text[:120])

    # card fields inside a frame from another host, as payment providers do
    tool("browser_navigate", {"url": f"{PAGES}/checkout-frame.html"})
    tool("vault_fill_card")
    owner_answers(base, "approve")
    time.sleep(3)
    text, err = tool("vault_fill_card")
    check("fills card fields inside a provider frame", not err and "card number" in text
          and "expiry date" in text and "security code" in text, text[:200])
    text, err = tool("vault_fill_card", {"item": "no such card"})
    check("an unknown card name is refused with the choices", err and "Everyday card" in text
          and CARD_NUMBER not in text, text[:160])

    # secure notes
    text, err = tool("vault_find_notes", {"query": "wifi"})
    check("vault_find_notes lists names only", not err and "Wifi at home" in text and "Wifi at work" in text
          and "correct-horse" not in text, text[:200])
    text, err = tool("vault_read_note", {"item": "Wifi at home"})
    check("vault_read_note returns the note and its fields", not err and "correct-horse-battery" in text
          and "router: 192.168.1.1" in text, text[:200])
    text, err = tool("vault_read_note", {"item": "wifi"})
    check("an ambiguous note name asks which one", err and "Wifi at work" in text and "ask reception" not in text,
          text[:200])

    # files: save from an address, a download the page starts itself, links
    text, err = tool("browser_save_url", {"url": f"{PAGES}/files/report.csv"})
    check("browser_save_url saves a file", not err and "Saved report.csv" in text, text[:160])
    tool("browser_navigate", {"url": f"{PAGES}/download.html"})
    snap, _ = tool("browser_snapshot")
    ref = re.search(r'link "Download statement" \[ref=(\w+)\]', snap)
    text, err = tool("browser_click", {"target": ref.group(1) if ref else "text=Download statement"})
    time.sleep(2)
    text, err = tool("browser_list_files")
    check("browser_list_files shows both files", "report.csv" in text and "statement.csv" in text, text[:300])
    check("the browser's own log files are not listed", "console-" not in text and ".yml" not in text, text[:300])
    text, err = tool("browser_file_link", {"name": "report.csv"})
    link = re.search(r"https?://\S+", text)
    check("browser_file_link returns a link", not err and link is not None, text[:160])
    if link:
        with urllib.request.urlopen(link.group(0), timeout=20) as r:
            body = r.read().decode()
        check("the link downloads the file", body.startswith("id,amount") and "30.00" in body, body[:80])
        broken = re.sub(r"/files/[^/]+/", "/files/" + "A" * 43 + "/", link.group(0))
        try:
            urllib.request.urlopen(broken, timeout=20)
            check("a wrong token gets nothing", False)
        except urllib.error.HTTPError as e:
            check("a wrong token gets nothing", e.code == 404, str(e.code))
    for bad in ("http://browser:8931/mcp", "http://169.254.169.254/latest/meta-data", "http://127.0.0.1:8930/mcp",
                "file:///etc/passwd", "http://localhost/"):
        text, err = tool("browser_save_url", {"url": bad})
        check(f"refuses to fetch {bad.split('/')[2] or bad}", err, text[:100])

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
