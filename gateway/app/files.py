"""Getting files out of the browser.

Files land in one folder that the browser and the gateway share:
- downloads the browser starts itself (a click on a download link),
- files fetched with browser_save_url, which uses the browser's own sign-ins
  (its cookies and user agent) so that files behind a login can be saved too.

browser_file_link turns a saved file into a download link. A link carries a
long random token, works for a limited time and needs no login, so it can be
opened on any device. Treat a link like the file itself.
"""
import asyncio
import ipaddress
import json
import os
import re
import secrets
import socket
import time
from urllib.parse import quote, unquote, urljoin, urlparse

import httpx
from starlette.requests import Request
from starlette.responses import FileResponse, PlainTextResponse, Response

from .config import Config
from .fill import FillError, _run_in_browser

_links = {}  # token -> (file name, expiry)

# Files in the shared folder that are the browser's own bookkeeping, not the user's.
_INTERNAL = re.compile(r"^(console-.*\.log|.*\.ya?ml|\..*|.*\.(part|crdownload|tmp))$", re.I)

_COOKIES = r"""async (page) => {
  const cookies = await page.context().cookies([__URL__]);
  let ua = '';
  try { ua = await page.evaluate(() => navigator.userAgent); } catch (e) {}
  return { cookie: cookies.map(c => c.name + '=' + c.value).join('; '), ua, referer: page.url() };
}"""


def _size(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.0f} KB"
    return f"{num / (1024 * 1024):.1f} MB"


async def _check_public(url: str) -> None:
    """Refuse anything that is not an ordinary web address on the public internet."""
    parts = urlparse(url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        raise FillError("Only http and https web addresses can be saved.")
    if host in Config.ALLOW_HTTP_HOSTS:
        return  # test pages
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM)
    except OSError:
        raise FillError(f"The address {host} could not be found.")
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise FillError("Only addresses on the public internet can be saved.")


def _clean_name(name: str) -> str:
    name = os.path.basename((name or "").replace("\\", "/")).strip()
    name = re.sub(r"[\x00-\x1f\x7f<>:\"/|?*]", "_", name).lstrip(".").strip()
    return name[:150] or "download"


def _name_from(response: httpx.Response) -> str:
    disposition = response.headers.get("content-disposition", "")
    star = re.search(r"filename\*\s*=\s*(?:UTF-8'')?([^;]+)", disposition, re.I)
    plain = re.search(r'filename\s*=\s*"?([^";]+)"?', disposition, re.I)
    if star:
        return unquote(star.group(1).strip().strip('"'))
    if plain:
        return plain.group(1).strip()
    return unquote(urlparse(str(response.url)).path.rsplit("/", 1)[-1])


def _unique(name: str) -> str:
    base, ext = os.path.splitext(name)
    candidate, n = name, 2
    while os.path.exists(os.path.join(Config.FILES_DIR, candidate)):
        candidate, n = f"{base} ({n}){ext}", n + 1
    return candidate


def _entries() -> list:
    """User files in the shared folder, newest first. Also removes old ones."""
    try:
        names = os.listdir(Config.FILES_DIR)
    except OSError:
        return []
    now, keep = time.time(), Config.FILES_KEEP_HOURS * 3600
    entries = []
    for name in names:
        path = os.path.join(Config.FILES_DIR, name)
        if _INTERNAL.match(name) or not os.path.isfile(path):
            continue
        stat = os.stat(path)
        if now - stat.st_mtime > keep:
            try:
                os.remove(path)
            except OSError:
                pass
            continue
        entries.append((stat.st_mtime, name, stat.st_size))
    return sorted(entries, reverse=True)


def list_files(query: str | None = None) -> str:
    entries = [e for e in _entries() if not query or query.lower() in e[1].lower()]
    if not entries:
        return "No saved files" + (f" match '{query}'." if query else " yet.")
    now = time.time()
    lines = []
    for mtime, name, size in entries[:40]:
        minutes = int((now - mtime) / 60)
        when = f"{minutes} min ago" if minutes < 120 else f"{minutes // 60} h ago"
        lines.append(f"- {name} ({_size(size)}, {when})")
    more = f"\n({len(entries) - 40} older files not shown)" if len(entries) > 40 else ""
    return "Files saved by the browser, newest first:\n" + "\n".join(lines) + more


def file_link(name: str) -> str:
    if not Config.FILES_BASE_URL:
        raise FillError("Download links are not set up on this server.")
    entries = _entries()
    matches = [e for e in entries if e[1] == name] or [e for e in entries if name.lower() in e[1].lower()]
    if len(matches) != 1:
        if not matches:
            raise FillError(f"No saved file is called '{name}'. Use browser_list_files to see what is there.")
        options = "\n".join(f"- {e[1]}" for e in matches[:15])
        raise FillError(f"Several files match. Call again with the exact name of one of:\n{options}")
    _, real_name, size = matches[0]
    now = time.time()
    for token in [t for t, (_, exp) in _links.items() if exp < now]:
        del _links[token]
    token = secrets.token_urlsafe(32)
    _links[token] = (real_name, now + Config.FILES_TTL_MINUTES * 60)
    return (f"Download link for {real_name} ({_size(size)}):\n"
            f"{Config.FILES_BASE_URL}/{token}/{quote(real_name)}\n"
            f"It works for {Config.FILES_TTL_MINUTES} minutes and needs no login; give it only to the user.")


async def _browser_identity(url: str) -> dict:
    return await _run_in_browser(_COOKIES.replace("__URL__", json.dumps(url)))


async def save_url(url: str, filename: str | None = None) -> str:
    limit = Config.FILES_MAX_MB * 1024 * 1024
    target = url
    async with httpx.AsyncClient(follow_redirects=False, timeout=httpx.Timeout(30, read=300)) as http:
        for _ in range(6):  # the address itself plus up to five redirects, each checked
            await _check_public(target)
            ident = await _browser_identity(target)
            headers = {"User-Agent": ident.get("ua") or "Mozilla/5.0"}
            if ident.get("cookie"):
                headers["Cookie"] = ident["cookie"]
            referer = urlparse(ident.get("referer") or "")
            if referer.scheme in ("http", "https"):
                # like a browser: other sites only learn which site the request came from
                same_host = referer.hostname == urlparse(target).hostname
                headers["Referer"] = ident["referer"] if same_host else f"{referer.scheme}://{referer.netloc}/"
            async with http.stream("GET", target, headers=headers) as response:
                if response.is_redirect and response.headers.get("location"):
                    target = urljoin(target, response.headers["location"])
                    continue
                if response.status_code >= 400:
                    raise FillError(f"The site answered with status {response.status_code}.")
                if int(response.headers.get("content-length") or 0) > limit:
                    raise FillError(f"The file is larger than this server allows ({Config.FILES_MAX_MB} MB).")
                os.makedirs(Config.FILES_DIR, exist_ok=True)
                name = _unique(_clean_name(filename or _name_from(response)))
                partial = os.path.join(Config.FILES_DIR, f".{name}.part")
                size = 0
                try:
                    with open(partial, "wb") as out:
                        async for chunk in response.aiter_bytes():
                            size += len(chunk)
                            if size > limit:
                                raise FillError(f"The file is larger than this server allows ({Config.FILES_MAX_MB} MB).")
                            out.write(chunk)
                    os.replace(partial, os.path.join(Config.FILES_DIR, name))
                finally:
                    if os.path.exists(partial):
                        os.remove(partial)
                kind = response.headers.get("content-type", "unknown type").split(";")[0]
                return (f"Saved {name} ({_size(size)}, {kind}). Call browser_file_link with that name "
                        "to get a download link for the user.")
    raise FillError("Too many redirects.")


async def serve_file(request: Request) -> Response:
    token = request.path_params["token"]
    entry = _links.get(token)
    if not entry or entry[1] < time.time():
        return PlainTextResponse("Not found", status_code=404)
    path = os.path.join(Config.FILES_DIR, entry[0])
    if not os.path.isfile(path):
        return PlainTextResponse("Not found", status_code=404)
    return FileResponse(path, filename=entry[0],
                        headers={"Cache-Control": "private, no-store", "X-Robots-Tag": "noindex"})
