"""Payment cards and secure notes from the vault.

A card is typed into the checkout form that is open, never returned. Unlike a
login, a card is not tied to a site, so there is nothing to match it against:
the owner approves each use instead (see approval.py), for one card on one
site. Payment forms usually live in a frame from the payment provider, so the
card fields are looked for in every frame of the page.

Secure notes are different: their text is what the client asked for, so it is
returned. Whether that needs an approval too is the owner's choice
(VAULT_APPROVAL_TYPES).
"""
import asyncio
import json
from urllib.parse import urlparse

from .approval import approvals
from .config import Config
from .fill import FillError, _run_in_browser
from .redact import redactor
from .vault import CARD_TYPE, NOTE_TYPE, vault

_CARD_HELPERS = r"""
  const SEL = {
    number: ['[autocomplete~="cc-number" i]', '[data-elements-stable-field-name="cardNumber"]',
      'input[name*="cardnumber" i]', 'input[id*="cardnumber" i]', 'input[name*="card-number" i]',
      'input[id*="card-number" i]', 'input[name*="card_number" i]', 'input[id*="card_number" i]',
      'input[name*="ccnumber" i]', 'input[id*="ccnumber" i]', 'input[name*="cc-number" i]', 'input[id*="cc-number" i]'],
    name: ['[autocomplete~="cc-name" i]', 'input[name*="cardholder" i]', 'input[id*="cardholder" i]',
      'input[name*="card-name" i]', 'input[id*="card-name" i]', 'input[name*="nameoncard" i]',
      'input[id*="nameoncard" i]', 'input[name*="ccname" i]', 'input[id*="ccname" i]', 'input[name*="cc-name" i]'],
    month: ['[autocomplete~="cc-exp-month" i]', '[name*="exp-month" i]', '[id*="exp-month" i]', '[name*="expmonth" i]',
      '[id*="expmonth" i]', '[name*="exp_month" i]', '[id*="exp_month" i]', '[name*="expirymonth" i]', '[id*="expirymonth" i]'],
    year: ['[autocomplete~="cc-exp-year" i]', '[name*="exp-year" i]', '[id*="exp-year" i]', '[name*="expyear" i]',
      '[id*="expyear" i]', '[name*="exp_year" i]', '[id*="exp_year" i]', '[name*="expiryyear" i]', '[id*="expiryyear" i]'],
    expiry: ['[autocomplete~="cc-exp" i]', '[data-elements-stable-field-name="cardExpiry"]', 'input[name*="expiry" i]',
      'input[id*="expiry" i]', 'input[name*="exp-date" i]', 'input[id*="exp-date" i]', 'input[name*="expdate" i]',
      'input[id*="expdate" i]', 'input[name*="cc-exp" i]', 'input[id*="cc-exp" i]', 'input[name="exp"]'],
    code: ['[autocomplete~="cc-csc" i]', '[data-elements-stable-field-name="cardCvc"]', 'input[name*="cvc" i]',
      'input[id*="cvc" i]', 'input[name*="cvv" i]', 'input[id*="cvv" i]', 'input[name*="securitycode" i]',
      'input[id*="securitycode" i]', 'input[name*="security-code" i]', 'input[id*="security-code" i]',
      'input[name*="csc" i]', 'input[id*="csc" i]'],
  };
  // Shown as dots, like a password field, so that a screenshot does not reveal the value.
  const mask = (el) => el.evaluate(n => n.style.setProperty('-webkit-text-security', 'disc', 'important'));
  const SKIP = ['hidden', 'search', 'checkbox', 'radio', 'submit', 'button', 'file', 'image', 'reset'];
  const usable = async (frame, selectors) => {
    for (const selector of selectors) {
      const all = frame.locator(selector);
      const count = Math.min(await all.count(), 6);
      for (let i = 0; i < count; i++) {
        const el = all.nth(i);
        try {
          if (!(await el.isVisible()) || !(await el.isEnabled())) continue;
          const type = ((await el.getAttribute('type')) || 'text').toLowerCase();
          if (SKIP.includes(type)) continue;
          return el;
        } catch (e) { /* the frame went away */ }
      }
    }
    return null;
  };
  // Payment providers put card fields in their own frames, so every frame is searched.
  const findCardFields = async () => {
    const found = {};
    for (const frame of page.frames()) {
      for (const kind of Object.keys(SEL)) {
        if (found[kind]) continue;
        const el = await usable(frame, SEL[kind]);
        if (el) found[kind] = el;
      }
    }
    return found;
  };
"""

_CARD_PROBE = "async (page) => {" + _CARD_HELPERS + r"""
  const f = await findCardFields();
  return { url: page.url(), fields: Object.keys(f) };
}"""

_CARD_FILL = "async (page) => {" + _CARD_HELPERS + r"""
  const data = __DATA__;
  if (new URL(page.url()).hostname !== data.host) return { error: 'page-changed' };
  const f = await findCardFields();
  const filled = [];
  const put = async (el, text, options) => {
    const tag = await el.evaluate(n => n.tagName.toLowerCase());
    if (tag === 'select') {
      for (const option of options || [text]) {
        try { await el.selectOption(option, { timeout: 1500 }); return true; } catch (e) {}
        try { await el.selectOption({ label: option }, { timeout: 1500 }); return true; } catch (e) {}
      }
      return false;
    }
    await el.fill(text);
    return true;
  };
  if (f.number && data.number) await mask(f.number);
  if (f.number && data.number && await put(f.number, data.number)) filled.push('card number');
  if (f.name && data.name && await put(f.name, data.name)) filled.push('name on card');
  if (f.month && data.mm && await put(f.month, data.mm, [data.mm, String(Number(data.mm))])) filled.push('expiry month');
  if (f.year && data.yyyy && await put(f.year, data.yyyy, [data.yyyy, data.yy])) filled.push('expiry year');
  if (f.expiry && !f.month && data.mm && data.yy) {
    const hint = ((await f.expiry.getAttribute('placeholder')) || '') + ((await f.expiry.getAttribute('maxlength')) || '');
    const long = /yyyy/i.test(hint) || /7$/.test(hint);
    if (await put(f.expiry, data.mm + '/' + (long ? data.yyyy : data.yy))) filled.push('expiry date');
  }
  if (f.code && data.code) await mask(f.code);
  if (f.code && data.code && await put(f.code, data.code)) filled.push('security code');
  return { filled };
}"""


def _card_label(item: dict) -> str:
    card = item.get("card") or {}
    number = "".join(ch for ch in (card.get("number") or "") if ch.isdigit())
    brand = card.get("brand") or "card"
    return f"{item.get('name', 'unnamed')} ({brand} ending {number[-4:] or '????'})"


def _choose(items: list, wanted: str | None, label):
    if len(items) == 1 and not wanted:
        return items[0]
    if not wanted:
        return None
    wanted = wanted.strip().lower()
    hits = [i for i in items if wanted in label(i).lower() or wanted == i.get("id", "").lower()]
    return hits[0] if len(hits) == 1 else None


WAITING = ("Still waiting: the approval request is open in the browser, but the owner has not answered yet. "
           "Ask the user to open their live view and press Approve, then call this tool again.")


async def fill_card(item: str | None = None) -> str:
    # While a request is open the browser shows the approval page, not the shop.
    if approvals.waiting("card"):
        return WAITING
    probe = await _run_in_browser(_CARD_PROBE)
    if probe.get("url", "").startswith(Config.INTERNAL_URL):
        await asyncio.sleep(2.5)  # just answered: the browser is on its way back to the shop page
        probe = await _run_in_browser(_CARD_PROBE)
    page = urlparse(probe.get("url", ""))
    host = page.hostname or ""
    if page.scheme != "https" and host not in Config.ALLOW_HTTP_HOSTS:
        raise FillError("Cards are only filled on https pages.")
    if not probe.get("fields"):
        raise FillError("No card fields are visible on this page. Open the payment form first, then call this again.")

    cards = await vault.items_of_type(CARD_TYPE)
    if not cards:
        raise FillError("The vault has no saved payment cards.")
    chosen = _choose(cards, item, _card_label)
    if chosen is None:
        options = "\n".join(f"- {_card_label(c)}" for c in cards)
        raise FillError(f"Which card? Call again with `item` set to one of:\n{options}")
    label = _card_label(chosen)

    if "card" in Config.APPROVAL_TYPES:
        approval = approvals.find("card", chosen["id"], host)
        if approval is None:
            await approvals.request("card", chosen["id"], host, f"Fill the card {label}", probe["url"])
            return (f"The owner has to approve this first. An approval request for {label} on {host} is now "
                    "open in the browser. Ask the user to open their live view of this browser and press "
                    "Approve, then call this tool again. Do not use other browser tools until they have answered.")
        if approval.status == "pending":
            return WAITING
        if approval.status == "denied":
            approval.status = "used"
            raise FillError(f"The owner denied filling {label} on {host}. Do not ask again unless the user tells you to.")
        approval.status = "used"  # one approval, one fill

    card = chosen.get("card") or {}
    number = "".join(ch for ch in (card.get("number") or "") if ch.isdigit())
    month = (card.get("expMonth") or "").strip().zfill(2) if card.get("expMonth") else ""
    year = (card.get("expYear") or "").strip()
    if len(year) == 2:
        year = "20" + year
    data = {"host": host, "number": number, "name": card.get("cardholderName") or "",
            "mm": month, "yyyy": year, "yy": year[-2:], "code": card.get("code") or ""}

    grouped = " ".join(number[i:i + 4] for i in range(0, len(number), 4))
    for form in (number, grouped):
        redactor.remember(form, minutes=12 * 60)
    if len(data["code"]) >= 4:
        redactor.remember(data["code"], minutes=12 * 60)
    redactor.remember_field_value(data["code"], minutes=12 * 60)

    result = await _run_in_browser(_CARD_FILL.replace("__DATA__", json.dumps(data)))
    if result.get("error") == "page-changed":
        raise FillError("The page changed while waiting, so nothing was filled. Open the payment form and try again.")
    filled = result.get("filled") or []
    if not filled:
        raise FillError("The card fields could not be filled on this page.")
    return (f"Filled {', '.join(filled)} for {label} on {host}. Nothing was submitted: review the order "
            "with the user before pressing any pay or confirm button.")


def _note_label(item: dict) -> str:
    return item.get("name", "unnamed")


async def find_notes(query: str) -> str:
    notes = await vault.items_of_type(NOTE_TYPE, query)
    if not notes:
        return f"No secure note matches '{query}'."
    lines = [f"- {_note_label(n)}" for n in notes[:40]]
    more = f"\n({len(notes) - 40} more not shown)" if len(notes) > 40 else ""
    return "Secure notes (names only):\n" + "\n".join(lines) + more


async def read_note(item: str) -> str:
    notes = await vault.items_of_type(NOTE_TYPE, item)
    exact = [n for n in notes if _note_label(n).lower() == item.strip().lower()]
    chosen = exact[0] if len(exact) == 1 else (notes[0] if len(notes) == 1 else None)
    if chosen is None:
        if not notes:
            raise FillError(f"No secure note matches '{item}'.")
        options = "\n".join(f"- {_note_label(n)}" for n in notes[:20])
        raise FillError(f"Several secure notes match. Call again with the exact name of one of:\n{options}")

    if "note" in Config.APPROVAL_TYPES:
        approval = approvals.find("note", chosen["id"], "vault")
        if approval is None:
            await approvals.request("note", chosen["id"], "vault", f"Read the secure note \"{_note_label(chosen)}\"",
                                    "")
            return ("The owner has to approve this first. An approval request is now open in the browser. Ask "
                    "the user to open their live view and press Approve, then call this tool again.")
        if approval.status == "pending":
            return "Still waiting for the owner to answer the approval request in their live view."
        if approval.status == "denied":
            approval.status = "used"
            raise FillError("The owner denied reading this note.")
        approval.status = "used"

    text = chosen.get("notes") or ""
    fields = [f"{f.get('name')}: {f.get('value')}" for f in (chosen.get("fields") or []) if f.get("name")]
    body = text + ("\n\nFields:\n" + "\n".join(fields) if fields else "")
    return f"Secure note \"{_note_label(chosen)}\":\n\n{body or '(empty)'}"
