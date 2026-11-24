"""Scrubs vault secrets out of everything the gateway returns.

A page snapshot shows the text of form fields, including a password that was
just filled in. Every secret the vault hands to the browser is remembered here
for a while and replaced with a placeholder in all later tool results.

This protects against accidental exposure. It is not a hard boundary: a value
that has been transformed (encoded, split, reversed) will not be recognised.
"""
import json
import time

PLACEHOLDER = "<hidden by vault>"
MIN_LENGTH = 4  # shorter strings would blank out ordinary text


class Redactor:
    def __init__(self) -> None:
        self._secrets = {}  # value -> expiry (unix time)

    def remember(self, value: str, minutes: float) -> None:
        if value and len(value) >= MIN_LENGTH:
            self._secrets[value] = max(self._secrets.get(value, 0), time.time() + minutes * 60)

    def _active(self) -> list:
        now = time.time()
        self._secrets = {v: exp for v, exp in self._secrets.items() if exp > now}
        # longest first, so a secret that contains another is replaced whole
        return sorted(self._secrets, key=len, reverse=True)

    def text(self, text: str) -> str:
        for secret in self._active():
            if secret in text:
                text = text.replace(secret, PLACEHOLDER)
        return text

    def structure(self, data):
        if data is None or not self._secrets:
            return data
        dumped = json.dumps(data, ensure_ascii=False)
        for secret in self._active():
            # inside JSON a secret may appear with quotes and backslashes escaped
            for form in {secret, json.dumps(secret, ensure_ascii=False)[1:-1]}:
                dumped = dumped.replace(form, PLACEHOLDER)
        return json.loads(dumped)


redactor = Redactor()
