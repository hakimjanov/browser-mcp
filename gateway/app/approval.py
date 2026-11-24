"""Owner approvals for sensitive vault actions.

Some actions (filling a payment card) must be approved by the browser's owner
each time. The gateway opens an approval page in a new browser tab; the owner
sees it in the live view and presses Approve or Deny. Clients cannot open,
read or operate that page (see OWNER_ONLY_PREFIXES), and its address is
scrubbed from tool results.

An approval is for one action on one site, can be used once, and expires.
"""
import asyncio
import html
import logging
import re
import secrets
import time
from urllib.parse import parse_qs

from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, Response

from .config import Config
from .upstream import upstream

logger = logging.getLogger("gateway.approval")

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Approval needed</title>
<style>
  body {{ font: 20px/1.5 system-ui, sans-serif; margin: 0; background: #f4f5f7; color: #1b1f24; }}
  main {{ max-width: 720px; margin: 8vh auto; background: #fff; border-radius: 16px; padding: 40px 48px;
         box-shadow: 0 6px 30px rgba(0,0,0,.12); }}
  h1 {{ font-size: 30px; margin: 0 0 8px; }}
  .what {{ font-size: 24px; font-weight: 600; margin: 24px 0 4px; }}
  .where {{ color: #4a5560; margin: 0 0 32px; }}
  button {{ font: inherit; font-weight: 600; padding: 18px 40px; border-radius: 12px; border: 0; cursor: pointer;
           margin-right: 16px; }}
  .yes {{ background: #1a7f37; color: #fff; }}
  .no {{ background: #e6e8eb; color: #1b1f24; }}
  small {{ display: block; margin-top: 28px; color: #6b7682; font-size: 15px; }}
</style></head><body><main>
<h1>{title}</h1>
{body}
</main></body></html>"""

FORM = """<p>The assistant using this browser is asking to:</p>
<p class="what">{action}</p>
<p class="where">on <strong>{host}</strong></p>
<form method="post">
  <input type="hidden" name="key" value="{key}">
  <button class="yes" name="decision" value="approve">Approve</button>
  <button class="no" name="decision" value="deny">Deny</button>
</form>
<small>Approving allows this one action on this one site. It expires in {minutes} minutes.</small>"""


class Approval:
    def __init__(self, kind: str, item_id: str, host: str, action: str, return_url: str) -> None:
        self.id = secrets.token_urlsafe(24)
        self.key = secrets.token_urlsafe(24)   # only present inside the page; needed to answer it
        self.kind, self.item_id, self.host, self.action = kind, item_id, host, action
        self.return_url = return_url           # tab to go back to afterwards
        self.status = "pending"                # pending | approved | denied | used
        self.expires = time.time() + Config.APPROVAL_MINUTES * 60

    @property
    def url(self) -> str:
        return f"{Config.INTERNAL_URL}/approval/{self.id}"


class Approvals:
    def __init__(self) -> None:
        self._items = {}

    def _prune(self) -> None:
        now = time.time()
        self._items = {k: a for k, a in self._items.items() if a.expires > now}

    def pending(self) -> bool:
        self._prune()
        return any(a.status == "pending" for a in self._items.values())

    def waiting(self, kind: str):
        """A request of this kind that the owner has not answered yet, if any."""
        self._prune()
        return next((a for a in self._items.values() if a.kind == kind and a.status == "pending"), None)

    def find(self, kind: str, item_id: str, host: str):
        """The newest live approval for exactly this action, if any."""
        self._prune()
        matches = [a for a in self._items.values()
                   if (a.kind, a.item_id, a.host) == (kind, item_id, host) and a.status != "used"]
        return matches[-1] if matches else None

    async def request(self, kind: str, item_id: str, host: str, action: str, return_url: str) -> Approval:
        approval = Approval(kind, item_id, host, action, return_url)
        self._items[approval.id] = approval
        logger.info("Approval requested: %s on %s (id %s)", action, host, approval.id)
        browser = await upstream.client()
        async with browser:
            await browser.call_tool("browser_tabs", {"action": "new", "url": approval.url}, raise_on_error=False)
        return approval

    def get(self, approval_id: str):
        self._prune()
        return self._items.get(approval_id)


approvals = Approvals()


async def _close_tab_and_return(approval: Approval) -> None:
    """Close the approval tab and put the tab the request came from back in front."""
    await asyncio.sleep(1.2)  # let the owner see the confirmation first
    try:
        browser = await upstream.client()
        async with browser:
            listing = await browser.call_tool("browser_tabs", {"action": "list"}, raise_on_error=False)
            text = "\n".join(getattr(c, "text", "") for c in listing.content)
            tabs = re.findall(r"^- (\d+):.*\]\((.*)\)\s*$", text, re.M)
            for index, url in tabs:
                if approval.id in url:
                    await browser.call_tool("browser_tabs", {"action": "close", "index": int(index)},
                                            raise_on_error=False)
                    break
            listing = await browser.call_tool("browser_tabs", {"action": "list"}, raise_on_error=False)
            text = "\n".join(getattr(c, "text", "") for c in listing.content)
            for index, url in re.findall(r"^- (\d+):.*\]\((.*)\)\s*$", text, re.M):
                if url == approval.return_url:
                    await browser.call_tool("browser_tabs", {"action": "select", "index": int(index)},
                                            raise_on_error=False)
                    break
    except Exception as e:
        logger.warning("Could not tidy up after an approval: %s", e)


async def approval_page(request: Request) -> Response:
    # Only the browser itself, over the internal network, may reach this page.
    if request.headers.get("host", "") != Config.INTERNAL_HOST:
        return PlainTextResponse("Not found", status_code=404)
    approval = approvals.get(request.path_params["approval_id"])
    if approval is None:
        return HTMLResponse(PAGE.format(title="This approval has expired", body="<p>Nothing was done.</p>"),
                            status_code=404)

    if request.method == "POST":
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode(errors="replace")).items()}
        same_origin = request.headers.get("origin", Config.INTERNAL_URL) == Config.INTERNAL_URL
        if not same_origin or not secrets.compare_digest(str(form.get("key", "")), approval.key):
            return PlainTextResponse("Not found", status_code=404)
        if approval.status == "pending":
            approval.status = "approved" if form.get("decision") == "approve" else "denied"
            logger.info("Approval %s: %s on %s", approval.status, approval.action, approval.host)
            asyncio.create_task(_close_tab_and_return(approval))
        title = "Approved" if approval.status == "approved" else "Denied"
        return HTMLResponse(PAGE.format(title=title, body="<p>Returning to the page…</p>"))

    if approval.status != "pending":
        return HTMLResponse(PAGE.format(title="Already answered", body="<p>Nothing more to do here.</p>"))
    body = FORM.format(action=html.escape(approval.action), host=html.escape(approval.host),
                       key=approval.key, minutes=Config.APPROVAL_MINUTES)
    return HTMLResponse(PAGE.format(title="Approval needed", body=body),
                        headers={"Cache-Control": "no-store"})
