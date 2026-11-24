"""Thin wrapper around the Bitwarden CLI (`bw`).

The vault is unlocked once by the owner (see app/vault_login.py), which leaves
a session key in SESSION_FILE. Every call here passes that key to `bw`; nothing
in this module logs or returns a secret except to its caller in this process.
"""
import asyncio
import json
import os
import time

from .config import Config

LOGIN_TYPE, NOTE_TYPE, CARD_TYPE = 1, 2, 3


class VaultError(Exception):
    """A vault problem that is safe to show to the client."""


class Vault:
    def __init__(self) -> None:
        self._last_sync = 0.0

    def _session(self) -> str:
        try:
            with open(Config.SESSION_FILE) as f:
                return f.read().strip()
        except OSError:
            return ""

    async def _run(self, *args: str, timeout: float = 90) -> str:
        session = self._session()
        if not session:
            raise VaultError("The password vault is not unlocked on the server. "
                             "Its owner has to run the vault login once.")
        env = dict(os.environ, BW_SESSION=session, BITWARDENCLI_APPDATA_DIR=Config.BW_DATA_DIR,
                   BW_NOINTERACTION="true")
        proc = await asyncio.create_subprocess_exec(
            Config.BW_BIN, *args, "--nointeraction",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise VaultError("The password vault did not answer in time.")
        if proc.returncode != 0:
            message = (err.decode(errors="replace").strip().splitlines() or ["unknown error"])[-1]
            lowered = message.lower()
            if "locked" in lowered or "not logged in" in lowered or "session" in lowered:
                raise VaultError("The password vault is locked on the server. "
                                 "Its owner has to run the vault login again.")
            raise VaultError(f"The password vault reported an error: {message[:200]}")
        return out.decode(errors="replace").strip()

    async def status(self) -> dict:
        return json.loads(await self._run("status"))

    async def sync_if_stale(self) -> None:
        if time.time() - self._last_sync < Config.SYNC_MINUTES * 60:
            return
        try:
            await self._run("sync")
        except VaultError:
            return  # a failed refresh is not fatal: the cached vault still works
        self._last_sync = time.time()

    async def _logins(self, *filter_args: str) -> list:
        await self.sync_if_stale()
        items = json.loads(await self._run("list", "items", *filter_args) or "[]")
        return [i for i in items if i.get("type") == LOGIN_TYPE and i.get("login")]

    async def logins_for_url(self, url: str) -> list:
        """Saved logins whose URIs match this page, by Bitwarden's own matching rules."""
        return await self._logins("--url", url)

    async def search_logins(self, query: str) -> list:
        return await self._logins("--search", query)

    async def items_of_type(self, item_type: int, query: str | None = None) -> list:
        await self.sync_if_stale()
        args = ("--search", query) if query else ()
        items = json.loads(await self._run("list", "items", *args) or "[]")
        return [i for i in items if i.get("type") == item_type]

    async def totp(self, item_id: str) -> str:
        return await self._run("get", "totp", item_id)


vault = Vault()
