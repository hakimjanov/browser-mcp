# Browser MCP

A self-hosted browser that an AI assistant can drive from any device through a remote MCP connector.

It is a real Google Chrome running on a virtual screen inside one Docker container, controlled by Microsoft's [Playwright MCP](https://github.com/microsoft/playwright-mcp). The browser profile lives on disk, so sites stay signed in between sessions. A live view of the same screen lets you open the browser from your own phone or laptop to log in, enter a 2FA code or solve a CAPTCHA by hand.

## How it fits together

```
MCP client ───────HTTPS──▶ nginx ──▶ 127.0.0.1:8931  Playwright MCP ─┐
                             │                                         ├─ Chrome on Xvfb (:99)
your phone ───────HTTPS──▶ nginx ──▶ 127.0.0.1:6080  noVNC ─ x11vnc ──┘
```

Inside the container, supervisord runs five processes: `Xvfb` (the virtual screen), `openbox` (keeps the browser maximised), `x11vnc` and `websockify`/noVNC (the live view), and `playwright-mcp`.

| Path in the container | What it holds |
|---|---|
| `/data/profile` | Chrome profile: cookies, logins, history |
| `/data/output` | Screenshots and other files the browser saves (capped, oldest evicted) |

## Security model

A signed-in browser is the most sensitive thing on the server, so nothing is reachable without passing every gate.

**MCP endpoint**

1. **Secret path.** The endpoint lives under a random 128-bit path; every other path on the host returns 404.
2. **Source address.** Only the address ranges your MCP client connects from are accepted. Hosted clients publish their outbound ranges.
3. **Request header.** The connector must send a 256-bit token as `X-API-Key` (or `Authorization: Bearer`).

A request that fails any gate gets the same 404 as a wrong path, so nothing reveals which gate failed. Playwright MCP additionally rejects any `Host` header other than the configured one.

**Live view**

Secret path plus a password. It cannot be limited by source address because you open it from wherever you are. VNC passwords are only 8 characters, so the path is the real protection: treat the live-view link like a password.

**Container**

- Both ports are published on the host's loopback only.
- Runs as an unprivileged user with all capabilities dropped and `no-new-privileges`.
- Chrome's own sandbox stays on. `docker/seccomp-chrome.json` is Docker's default profile plus the four syscalls the sandbox needs; most setups switch the sandbox off with `--no-sandbox` instead.
- Memory and CPU are capped so a runaway page cannot starve the host.

**What this does not protect against**

- Anyone who has the connector URL *and* the header token, and can send requests from an allowed range, can use the browser.
- Web pages can contain text aimed at the assistant. Keep that in mind before giving the browser access to high-value accounts.

## Deploy

On the server (Docker and an nginx site with TLS and a catch-all `location / { return 404; }` already in place):

```bash
cp .env.example .env
# set MCP_ALLOWED_HOSTS to the public host name and VIEW_PASSWORD to `openssl rand -base64 6`
chmod 600 .env
mkdir -p data && chown 1000:1000 data && chmod 700 data
docker compose up -d --build
```

Check it locally:

```bash
python3 scripts/smoke-test.py http://127.0.0.1:8931/mcp --host <public host name>
```

Publish it through nginx with fresh secrets:

```bash
python3 deploy/install-route.py /etc/nginx/sites-available/<site> <public host name> \
    --allow <client range> --allow <another range>
cat /root/browser-mcp-access.txt
```

`install-route.py` backs up the site file, restores it if `nginx -t` fails, and writes the connector URL, the header token and the live-view link to `/root/browser-mcp-access.txt` (root-only). Run it with `--rotate` (and the same `--allow` ranges) to replace every secret, then update the connector. Without `--allow` the source-address gate is left open.

`deploy/nginx-browser.conf.example` shows the resulting nginx configuration.

## Connect a client

Add a remote MCP server (Streamable HTTP) in your MCP client:

- **URL:** the `URL` line from the access file
- **Authentication:** request header `X-API-Key` with the `Header value` from the access file (`Authorization: Bearer <value>` works too)

## Using the live view

Open the live-view link from the access file and enter `VIEW_PASSWORD`. You see and control the same browser the assistant uses.

To skip the prompt, bookmark the link with `#password=<VIEW_PASSWORD>` added to the end. The part after `#` stays in your browser and is never sent to the server.

Typical uses:

- the first sign-in to a site (the session then persists in the profile)
- 2FA codes and CAPTCHAs
- checking what the assistant is doing

## Operations

| Task | Command |
|---|---|
| Logs | `docker logs -f browser-mcp` |
| Restart | `docker compose restart` |
| Update Playwright MCP | change `PLAYWRIGHT_MCP_VERSION` in `Dockerfile`, then `docker compose up -d --build` |
| Apply a changed seccomp profile | `docker compose up -d --force-recreate` |
| Wipe all logins | stop the container, delete `data/profile`, start it again |
| Rotate secrets | `python3 deploy/install-route.py <site> <host> --rotate` |

Regenerate the seccomp profile after a major Docker upgrade:

```bash
curl -fsSL https://raw.githubusercontent.com/moby/moby/v<docker version>/profiles/seccomp/default.json -o default.json
python3 scripts/make-seccomp.py default.json docker/seccomp-chrome.json
```

## Notes and known limits

- **Page content:** action tools such as `browser_navigate` reply with the page title and URL only (`--snapshot-mode none`). The assistant calls `browser_snapshot` to read the page. In the default mode Playwright MCP links to a snapshot file on the server, which a remote client cannot open.
- **One browser, shared:** every MCP session and the live view use the same browser and tabs (`--shared-browser-context`).
- **Idle shutdown:** Chrome closes after `BROWSER_IDLE_MINUTES` (default 120) without a tool call and starts again on the next one. While it is closed the live view shows an empty screen.
- **Bot checks:** the server has a datacenter address. Some sites, Google sign-in in particular, challenge or refuse automated browsers; signing in by hand through the live view gives the best odds.
- **Client ranges change.** If your MCP client's provider publishes new outbound ranges, run `deploy/install-route.py` again with `--rotate` and the new `--allow` list.
