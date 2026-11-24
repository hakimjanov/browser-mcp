#!/bin/bash
set -euo pipefail

# Playwright MCP has no authentication of its own. It listens inside the
# container only; the reverse proxy in front of it enforces every gate.
#
# --allowed-hosts        Host header the proxy forwards (DNS-rebinding check).
# --user-data-dir        persistent Chrome profile: logins survive restarts.
# --shared-browser-context  every MCP client sees the same browser, so the
#                        human on the live view and the assistant share tabs.
# --sandbox              keep Chrome's own sandbox on (needs the seccomp profile).
# --ignore-roots         do not ask the client for workspace folders. The
#                        gateway cannot answer that question, and the browser
#                        would wait for the answer before starting Chrome.
# --idle-timeout         close Chrome after this long without a tool call; the
#                        next call starts it again. Logins live in the profile,
#                        so nothing is lost. 0 keeps it open forever.
exec playwright-mcp \
    --host 0.0.0.0 \
    --port 8931 \
    --allowed-hosts "${MCP_ALLOWED_HOSTS:-localhost}" \
    --browser chrome \
    --sandbox \
    --user-data-dir /data/profile \
    --output-dir /data/output \
    --shared-browser-context \
    --ignore-roots \
    --idle-timeout "$(( ${BROWSER_IDLE_MINUTES:-120} * 60000 ))" \
    ${MCP_EXTRA_ARGS:-}
