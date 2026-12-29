# Browser MCP

A self-hosted browser that an AI assistant can drive from any device through a remote MCP connector, with sign-ins handled by your password manager.

It is a real Google Chrome running on a virtual screen, controlled by Microsoft's [Playwright MCP](https://github.com/microsoft/playwright-mcp). The browser profile lives on disk, so sites stay signed in between sessions. A live view of the same screen ([KasmVNC](https://github.com/kasmtech/KasmVNC)'s web client) lets you open the browser from your own phone or laptop to log in, enter a 2FA code or solve a CAPTCHA by hand. A small gateway in front adds instructions for the assistant and tools that fill logins from a Bitwarden vault without ever showing the credentials.

## How it fits together

```
MCP client ──HTTPS──▶ nginx ──▶ gateway ──▶ browser: Playwright MCP ─┐
                        │        │  └─ Bitwarden CLI + vault cache    ├─ Chrome on KasmVNC
your phone ──HTTPS──▶ nginx ─────┼──────▶ browser: KasmVNC web ──────┘
                                 └─ instructions, vault tools, secret scrubbing
```

Two containers:

| Container | What runs in it | What it stores |
|---|---|---|
| `browser` | Chrome, Playwright MCP, the live view (KasmVNC's X server and web client, openbox) | `data/profile` (cookies, logins), `data/output` (screenshots) |
| `gateway` | The MCP endpoint clients talk to, plus the Bitwarden CLI | `vault/` (encrypted vault cache and its session key) |

Only the gateway can reach the browser's MCP port, and the vault lives only in the gateway, so a compromised page has no path to it.

## What the gateway adds

- **Instructions** sent to the client on connect: the browser keeps its state, read pages with `browser_snapshot`, how to sign in, when to hand over to the owner.
- **`vault_fill_login`** types the saved username, password or verification code for the site that is open straight into the page. It works across multi-page sign-ins and never returns the values.
- **`vault_find_logins`** lists saved logins by name, username and site. No passwords.
- **`vault_fill_card`** types a saved payment card into the payment form that is open, including forms inside a payment provider's frame. The owner approves each use first (see below). Nothing is submitted.
- **`vault_find_notes`** and **`vault_read_note`** list secure notes by name and return the text of one.
- **`browser_save_url`**, **`browser_list_files`** and **`browser_file_link`** get files out of the browser. A file the browser downloads, or one fetched by address with the browser's sign-ins, is saved on the server; `browser_file_link` turns it into a download link that works on any device for `GATEWAY_FILES_TTL_MINUTES` (default 60) and needs no login. Saved files are deleted after a day. `browser_save_url` only fetches public internet addresses.
- **`vault_status`** says whether the vault is unlocked and when it last synced.
- **Secret scrubbing.** A page snapshot shows form field contents, including a password that was just filled. Every secret the vault hands to the browser is replaced with a placeholder in all later text results, also where it appears URL-, form-, JSON- or HTML-encoded. Filled passwords, codes, card numbers and security codes are shown as dots in the page, so screenshots do not reveal them. Tools that could write page text to a file, around this filter, are refused when asked to.
- **Hidden tools.** `browser_run_code_unsafe` and `browser_evaluate` are not offered to clients, because they can read form values back out of a page. For the same reason only `http` and `https` addresses can be opened, not `javascript:` ones. Change this with `GATEWAY_HIDDEN_TOOLS`.
- **Owner-only pages.** Clients cannot open, switch to or operate `chrome-extension://` and `chrome://` pages. The password manager's extension shows its passkey and unlock prompts there, so those approvals stay with the owner, who answers them in the live view.

### Owner approval

A card is not tied to a site the way a login is, so there is nothing to match it against. Instead the owner approves each use:

1. The client calls `vault_fill_card`. The gateway opens an approval page in a new browser tab and returns "the owner has to approve this first".
2. The owner opens the live view, sees *Fill the card "Everyday card (Visa ending 1234)" on shop.example.com* and presses Approve or Deny.
3. The tab closes, the browser returns to the shop page, and the client's next `vault_fill_card` call fills the form.

An approval is for one card on one site, can be used once and expires after `VAULT_APPROVAL_MINUTES`. While a request is waiting, the browser tools are paused. Clients cannot open or operate the approval page, its address is scrubbed from tool results, and an answer is only accepted with a key that exists nowhere but inside the page.

Secure notes are returned without approval by default, since their text is what the client asked for. Add `note` to `VAULT_APPROVAL_TYPES` to require approval for them too.

Rules the login fill tool enforces:

- A login is only filled on the site it is saved for, using Bitwarden's own URL matching, and the page address is checked again right before typing.
- Only `https` pages.
- Only the page itself and frames of the same site, never an embedded third party. A form in a frame from another host is only filled if the login matches that host too.
- Only the values the visible fields need: a username-only page gets no password.

## Security model

A signed-in browser with a password vault behind it is the most sensitive thing on the server, so nothing is reachable without passing every gate.

**MCP endpoint**

1. **Secret path.** The endpoint lives under a random 128-bit path; every other path on the host returns 404.
2. **Source address.** Only the address ranges your MCP client connects from are accepted. Hosted clients publish their outbound ranges.
3. **Request header.** The connector must send a 256-bit token as `X-API-Key` (or `Authorization: Bearer`).
4. **Gateway token.** After those checks nginx adds the gateway's own bearer token, so nothing on the server can use the gateway by going around nginx.

A request that fails a gate gets the same 404 as a wrong path, so nothing reveals which gate failed.

**Live view**

The secret path is the only lock, so treat the live-view link like a password. It cannot be limited by source address because you open it from wherever you are.

**Containers**

- All ports are published on the host's loopback only.
- Both run as an unprivileged user with all capabilities dropped and `no-new-privileges`.
- Chrome's own sandbox stays on. `docker/seccomp-chrome.json` is Docker's default profile plus the four syscalls the sandbox needs; most setups switch the sandbox off with `--no-sandbox` instead.
- Memory and CPU are capped so a runaway page cannot starve the host.

**What this does not protect against**

- Anyone who has the connector URL *and* the header token, and can send requests from an allowed range, can use the browser and sign in with any saved login.
- The vault's session key and encrypted cache sit on the server's disk. Whoever has root on the server can read the vault.
- Web pages can contain text aimed at the assistant. The scrubbing and hidden tools stop a password from being read back by accident; they are not a hard boundary against a determined attacker who already controls what the assistant does.

## Deploy

On the server (Docker and an nginx site with TLS and a catch-all `location / { return 404; }` already in place):

```bash
cp .env.example .env
# set GATEWAY_TOKEN (openssl rand -hex 32)
chmod 600 .env
mkdir -p data/output vault && chown -R 1000:1000 data vault && chmod 700 data vault
docker compose up -d --build
```

Publish it through nginx:

```bash
python3 deploy/install-route.py /etc/nginx/sites-available/<site> <public host name> \
    --allow <client range> --allow <another range>
cat /root/browser-mcp-access.txt
```

`install-route.py` backs up the site file, restores it if `nginx -t` fails, writes the connector URL, the header token and the live-view links to `/root/browser-mcp-access.txt` (root-only), and sets `GATEWAY_FILES_BASE_URL` in `.env` for download links (apply with `docker compose up -d gateway`). Run it again to apply configuration changes with the same secrets, or with `--rotate` to replace the secret paths and the header token. Without `--allow` the source-address gate is left open.

`deploy/nginx-browser.conf.example` shows the resulting nginx configuration.

## Unlock the vault

```bash
scripts/vault-login.sh
```

It asks for your Bitwarden personal API key (web vault: Settings → Security → Keys → View API key) and your master password. Nothing you type is shown or stored. Afterwards the gateway can use the vault; no restart is needed. `scripts/vault-login.sh --logout` removes the session key and the vault cache again.

For bitwarden.eu or a self-hosted server, set `VAULT_SERVER` in `.env` first.

## Connect a client

Add a remote MCP server (Streamable HTTP) in your MCP client:

- **URL:** the `URL` line from the access file
- **Authentication:** request header `X-API-Key` with the `Header value` from the access file (`Authorization: Bearer <value>` works too)

## Using the live view

Open the live-view link from the access file and bookmark it. You see and control the same browser the assistant uses.

On a phone the screen resizes to fit your device, and the control bar on the left has a keyboard button for typing. When nobody has been watching for a minute, the screen goes back to its normal size (`SCREEN_WIDTH` x `SCREEN_HEIGHT`). A key that is still held when you disconnect is released.

Typical uses:

- the first sign-in to a site that needs a human (the session then persists in the profile)
- 2FA prompts and CAPTCHAs
- checking what the assistant is doing

## Test

```bash
scripts/e2e-test.sh
```

Starts a throwaway copy of the stack with a stand-in vault and local test pages, runs 73 checks against a real browser (files and download links, logins, multi-step sign-in, choosing between logins, cards with approval and denial, card forms in frames, notes, refusals, scrubbing, hidden tools, owner-only pages, the token) and removes the copy again. The real deployment is not touched.

`scripts/smoke-test.py` loads one page through any MCP endpoint and takes a screenshot.

## Operations

| Task | Command |
|---|---|
| Logs | `docker logs -f browser-mcp` / `docker logs -f browser-mcp-gateway` |
| Restart | `docker compose restart` |
| Update Playwright MCP | change `PLAYWRIGHT_MCP_VERSION` in `Dockerfile`, then `docker compose up -d --build` |
| Update the Bitwarden CLI | change `BITWARDEN_CLI_VERSION` in `gateway/Dockerfile`, then `docker compose up -d --build` |
| Apply a changed seccomp profile | `docker compose up -d --force-recreate` |
| Wipe all browser logins | stop the stack, delete `data/profile`, start it again |
| Lock the vault | `scripts/vault-login.sh --logout` |
| Rotate connector secrets | `python3 deploy/install-route.py <site> <host> --rotate` |

Regenerate the seccomp profile after a major Docker upgrade:

```bash
curl -fsSL https://raw.githubusercontent.com/moby/moby/v<docker version>/profiles/seccomp/default.json -o default.json
python3 scripts/make-seccomp.py default.json docker/seccomp-chrome.json
```

## Notes and known limits

- **Page content:** action tools such as `browser_navigate` reply with the page title and URL only (`--snapshot-mode none`). The assistant calls `browser_snapshot` to read the page.
- **One browser, one session:** the gateway holds a single long-lived session to the browser. Playwright MCP drops a session's tabs when the session ends, so a session per request would lose the page after every call. The gateway reconnects by itself if the browser container restarts.
- **Idle shutdown:** Chrome closes after `BROWSER_IDLE_MINUTES` (default 120) without a tool call and starts again on the next one. While it is closed the live view shows an empty screen.
- **Bot checks:** the server has a datacenter address. Some sites, Google sign-in in particular, challenge or refuse automated browsers; signing in by hand through the live view gives the best odds.
- **Vault scope:** the gateway fills logins, verification codes and payment cards, and reads secure notes. Identities (name and address forms) are not handled. Passkeys work through the Bitwarden browser extension: install it in the browser through the live view and log in to it once. When a site asks for a passkey, the extension opens its prompt and the owner approves it in the live view.
- **Extension lock:** by default the Bitwarden extension locks when the browser restarts, which also happens after the idle shutdown. Unlock it in the live view, or change its vault timeout in the extension's settings.
- **Client ranges change.** If your MCP client's provider publishes new outbound ranges, run `deploy/install-route.py` again with the new `--allow` list.
- **Pinned library:** the gateway uses `fastmcp` 2.14, pinned in `gateway/uv.lock`.

## License

[MIT](LICENSE)
