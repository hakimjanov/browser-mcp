"""One long-lived MCP session to the browser.

The browser's MCP server ties its tabs to the session that opened them, and
drops them when that session ends. A proxy that opened a new session for each
request would therefore lose the page after every call. All requests share
this single session instead; it is opened on first use and reopened if the
browser container restarts.
"""
import asyncio
import logging

from fastmcp import Client

from .config import Config

logger = logging.getLogger("gateway.upstream")


class Upstream:
    def __init__(self) -> None:
        self._client = None
        self._lock = asyncio.Lock()

    async def client(self) -> Client:
        async with self._lock:
            if self._client is not None and self._client.is_connected() and await self._alive():
                return self._client
            await self._drop()
            client = Client(Config.UPSTREAM_URL)
            await client.__aenter__()
            self._client = client
            logger.info("Connected to the browser at %s", Config.UPSTREAM_URL)
            return client

    async def _alive(self) -> bool:
        """Ask the browser whether it still knows our session (it forgets it on restart)."""
        try:
            await asyncio.wait_for(self._client.ping(), timeout=5)
            return True
        except Exception as e:
            logger.warning("Browser session is gone (%s); reconnecting", type(e).__name__)
            return False

    async def reset(self) -> None:
        """Forget the session; the next request opens a new one."""
        async with self._lock:
            await self._drop()

    async def _drop(self) -> None:
        if self._client is None:
            return
        try:
            await self._client.__aexit__(None, None, None)
        except Exception:
            pass
        self._client = None


def session_lost(error: Exception) -> bool:
    """True when an error means the browser forgot our session (it restarted)."""
    text = f"{type(error).__name__} {error}".lower()
    return any(hint in text for hint in ("session terminated", "session not found", "connection",
                                         "closedresource", "brokenresource", "disconnected"))


upstream = Upstream()
