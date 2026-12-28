"""Scrubs vault secrets out of everything the gateway returns.

A page snapshot shows the text of form fields, including a password that was
just filled in. Every secret the vault hands to the browser is remembered here
for a while and replaced with a placeholder in all later text results, also in
the encodings a web page normally sends it in (URL, form, JSON, HTML).

This protects against accidental exposure. It is not a hard boundary: a value
that has been transformed in another way (split, reversed) is not recognised.
Images cannot be scrubbed; the fill tools mask the fields themselves instead.
"""
import html
import json
import re
import time
from urllib.parse import quote, quote_plus

PLACEHOLDER = "<hidden by vault>"
MIN_LENGTH = 4  # shorter strings would blank out ordinary text


def _forms(secret: str) -> set:
    """The secret as it is, and as it appears in addresses, form posts, JSON and HTML."""
    form_post = quote_plus(secret, safe="*").replace("~", "%7E")
    return {secret, quote(secret, safe=""), quote(secret, safe="!'()*"), quote_plus(secret), form_post,
            json.dumps(secret, ensure_ascii=False)[1:-1], html.escape(secret), html.escape(secret, quote=False)}


class Redactor:
    def __init__(self) -> None:
        self._secrets = {}       # value -> expiry (unix time)
        self._field_values = {}  # short values, hidden only as a whole field value

    def remember(self, value: str, minutes: float) -> None:
        if value and len(value) >= MIN_LENGTH:
            self._secrets[value] = max(self._secrets.get(value, 0), time.time() + minutes * 60)

    def remember_field_value(self, value: str, minutes: float) -> None:
        """For secrets too short to replace everywhere (a 3-digit card code):
        hidden only where they are the whole content of a form field."""
        if value:
            self._field_values[value] = max(self._field_values.get(value, 0), time.time() + minutes * 60)

    def _active(self) -> list:
        now = time.time()
        self._secrets = {v: exp for v, exp in self._secrets.items() if exp > now}
        # longest first, so a secret that contains another is replaced whole
        return sorted({form for secret in self._secrets for form in _forms(secret)}, key=len, reverse=True)

    def text(self, text: str) -> str:
        for secret in self._active():
            if secret in text:
                text = text.replace(secret, PLACEHOLDER)
        now = time.time()
        self._field_values = {v: exp for v, exp in self._field_values.items() if exp > now}
        for value in self._field_values:
            # snapshot lines look like:  - textbox "Security code" [ref=e12]: "123"
            text = re.sub(r"(?m)^(\s*- (?:textbox|spinbutton|combobox)\b.*\]: )\"?" + re.escape(value) + r"\"?\s*$",
                          r"\g<1>" + PLACEHOLDER, text)
        return text

    def structure(self, data):
        if data is None or not self._secrets:
            return data
        dumped = json.dumps(data, ensure_ascii=False)
        for secret in self._active():
            dumped = dumped.replace(json.dumps(secret, ensure_ascii=False)[1:-1], PLACEHOLDER)
        return json.loads(dumped)


redactor = Redactor()
