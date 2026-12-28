"""Fills a saved login into the page that is open in the browser.

The work happens in two calls to the browser, both through its own MCP server:

1. probe  - read the page address and which login fields are visible
2. fill   - type only the values those fields need

The vault lookup sits between the two and is keyed on the page address from
the probe, so a login is only ever offered for the site it was saved for. The
fill step re-checks the address and refuses if the page changed in between.
"""
import json
from urllib.parse import urlparse

from .config import Config
from .redact import redactor
from .upstream import session_lost, upstream
from .vault import VaultError, vault

# Selectors and the field-picking logic run inside the browser's Playwright server.
_PAGE_HELPERS = r"""
  const USER = ['input[autocomplete~="username" i]', 'input[type="email"]', 'input[name="identifier"]',
    'input[name*="user" i]', 'input[id*="user" i]', 'input[name*="email" i]', 'input[id*="email" i]',
    'input[name*="login" i]', 'input[id*="login" i]', 'input[name*="account" i]', 'input[id*="account" i]'];
  const CODE = ['input[autocomplete~="one-time-code" i]', 'input[name*="otp" i]', 'input[id*="otp" i]',
    'input[name*="totp" i]', 'input[id*="totp" i]', 'input[name*="2fa" i]', 'input[id*="2fa" i]',
    'input[name*="verification" i]', 'input[id*="verification" i]', 'input[name*="code" i]', 'input[id*="code" i]'];
  const NOT_TEXT = ['password', 'hidden', 'search', 'checkbox', 'radio', 'submit', 'button', 'file', 'image', 'reset'];
  const top = new URL(page.url());
  const site = (host) => host.split('.').slice(-2).join('.');
  // Only the page itself and frames of the same site are touched, never an embedded third party.
  const allowedFrame = (frame) => {
    if (frame === page.mainFrame()) return true;
    try {
      const u = new URL(frame.url());
      return u.protocol === top.protocol && site(u.hostname) === site(top.hostname);
    } catch (e) { return false; }
  };
  const firstUsable = async (frame, selectors, skipTypes) => {
    for (const selector of selectors) {
      const all = frame.locator(selector);
      const count = Math.min(await all.count(), 8);
      for (let i = 0; i < count; i++) {
        const el = all.nth(i);
        if (!(await el.isVisible()) || !(await el.isEditable())) continue;
        const type = ((await el.getAttribute('type')) || 'text').toLowerCase();
        if (skipTypes.includes(type)) continue;
        return el;
      }
    }
    return null;
  };
  // Shown as dots, like a password field, so that a screenshot does not reveal the value.
  const mask = (el) => el.evaluate(n => n.style.setProperty('-webkit-text-security', 'disc', 'important'));
  // With a host given, only frames of that host are searched.
  const findFields = async (host) => {
    for (const frame of page.frames()) {
      if (!allowedFrame(frame)) continue;
      const frameHost = new URL(frame.url()).hostname;
      if (host && frameHost !== host) continue;
      const password = await firstUsable(frame, ['input[type="password"]'], []);
      const code = password ? null : await firstUsable(frame, CODE, NOT_TEXT);
      const username = code ? null : await firstUsable(frame, USER, NOT_TEXT);
      if (password || code || username) return { password, code, username, frameHost, frameUrl: frame.url() };
    }
    return { password: null, code: null, username: null, frameUrl: null };
  };
"""

_PROBE = "async (page) => {" + _PAGE_HELPERS + r"""
  const f = await findFields();
  return { url: page.url(), password: !!f.password, code: !!f.code, username: !!f.username, frame: f.frameUrl };
}"""

_FILL = "async (page) => {" + _PAGE_HELPERS + r"""
  const data = __DATA__;
  if (top.hostname !== data.host) return { error: 'page-changed', url: page.url() };
  const f = await findFields(data.frameHost);
  const filled = [];
  if (f.username && data.username) { await f.username.fill(data.username); filled.push('username'); }
  if (f.password && data.password) { await mask(f.password); await f.password.fill(data.password); filled.push('password'); }
  if (f.code && data.code) { await mask(f.code); await f.code.fill(data.code); filled.push('code'); }
  let submitted = false;
  if (data.submit && filled.length) {
    await (f.password || f.code || f.username).press('Enter');
    submitted = true;
  }
  return { filled, submitted };
}"""


class FillError(Exception):
    """A problem that is safe to show to the client."""


async def _run_in_browser(code: str) -> dict:
    """Run a snippet in the browser and return its JSON result.

    The browser echoes the snippet back in its reply, secrets included, so the
    raw reply never leaves this function.
    """
    for attempt in (1, 2):
        browser = await upstream.client()
        try:
            async with browser:
                result = await browser.call_tool("browser_run_code_unsafe", {"code": code}, raise_on_error=False)
            break
        except Exception as e:
            if attempt == 2 or not session_lost(e):
                raise FillError("The browser could not be reached for the fill step.")
            await upstream.reset()  # the browser restarted: open a new session and try once more
    text = "\n".join(getattr(c, "text", "") for c in result.content)
    marker = "### Result\n"
    if result.is_error or marker not in text:
        raise FillError("The browser could not run the fill step on this page.")
    body = text.split(marker, 1)[1].split("\n###", 1)[0].strip()
    try:
        return json.loads(body)
    except ValueError:
        raise FillError("The browser returned an unexpected reply to the fill step.")


def _label(item: dict) -> str:
    username = (item.get("login") or {}).get("username") or "no username"
    return f"{item.get('name', 'unnamed')} ({username})"


def _pick(items: list, wanted: str | None) -> dict | None:
    if len(items) == 1 and not wanted:
        return items[0]
    if not wanted:
        return None
    wanted = wanted.strip().lower()
    exact = [i for i in items
             if wanted in (i.get("id", "").lower(), i.get("name", "").lower(),
                           ((i.get("login") or {}).get("username") or "").lower())]
    if len(exact) == 1:
        return exact[0]
    partial = [i for i in items if wanted in _label(i).lower()]
    return partial[0] if len(partial) == 1 else None


async def fill_login(item: str | None = None, submit: bool = False) -> str:
    probe = await _run_in_browser(_PROBE)
    page = urlparse(probe.get("url", ""))
    host = page.hostname or ""
    if page.scheme != "https" and host not in Config.ALLOW_HTTP_HOSTS:
        raise FillError("Logins are only filled on https pages. Open the site's sign-in page first.")
    if not (probe["password"] or probe["code"] or probe["username"]):
        raise FillError("No username, password or code field is visible on this page. "
                        "Open the sign-in form first, then call this again.")

    matches = await vault.logins_for_url(probe["url"])
    if not matches:
        raise FillError(f"The vault has no saved login for {host}.")
    # The form can sit in a frame from a neighbouring host (accounts.example.com on
    # www.example.com). The login has to match that address as well, by the same rules.
    frame_host = urlparse(probe["frame"]).hostname or ""
    if frame_host != host:
        allowed = {i.get("id") for i in await vault.logins_for_url(probe["frame"])}
        matches = [i for i in matches if i.get("id") in allowed]
        if not matches:
            raise FillError(f"The sign-in form belongs to {frame_host}, and no login saved for {host} is saved for it.")
    chosen = _pick(matches, item)
    if chosen is None:
        options = "\n".join(f"- {_label(i)}" for i in matches)
        raise FillError(f"Several saved logins match {host}. Call again with `item` set to one of:\n{options}")

    login = chosen["login"]
    data = {"host": host, "frameHost": frame_host, "submit": bool(submit)}
    if probe["username"]:
        data["username"] = login.get("username") or ""
    if probe["password"]:
        data["password"] = login.get("password") or ""
        redactor.remember(data["password"], minutes=12 * 60)
    if probe["code"]:
        if not login.get("totp"):
            raise FillError(f"This page asks for a verification code, but the saved login {_label(chosen)} "
                            "has no code generator in the vault. The owner has to enter the code.")
        data["code"] = await vault.totp(chosen["id"])
        redactor.remember(data["code"], minutes=5)

    result = await _run_in_browser(_FILL.replace("__DATA__", json.dumps(data)))
    if result.get("error") == "page-changed":
        raise FillError("The page changed while the login was being looked up, so nothing was filled. Try again.")
    filled = result.get("filled") or []
    if not filled:
        raise FillError("The login fields could not be filled on this page.")

    parts = [f"Filled {' and '.join(filled)} for {_label(chosen)} on {host}."]
    if result.get("submitted"):
        parts.append("The form was submitted; take a snapshot to see the result.")
    else:
        parts.append("Not submitted yet: press the site's sign-in or continue button.")
    if "password" in filled and login.get("totp"):
        parts.append("If the site then asks for a verification code, call this tool again on that page.")
    if filled == ["username"]:
        parts.append("If the next step asks for the password, call this tool again on that page.")
    return " ".join(parts)


async def list_logins(query: str) -> str:
    items = await vault.search_logins(query)
    if not items:
        return f"No saved login matches '{query}'."
    lines = []
    for i in items[:25]:
        uris = [u.get("uri", "") for u in (i["login"].get("uris") or []) if u.get("uri")]
        site = urlparse(uris[0]).hostname or uris[0] if uris else "no site saved"
        lines.append(f"- {_label(i)}: {site}")
    more = f"\n({len(items) - 25} more not shown)" if len(items) > 25 else ""
    return "Saved logins (names and usernames only):\n" + "\n".join(lines) + more


__all__ = ["fill_login", "list_logins", "FillError", "VaultError"]
