#!/bin/bash
set -euo pipefail

mkdir -p /data/profile /data/output

# The live view is as powerful as the MCP itself, so it never starts without a password.
if [ -z "${VIEW_PASSWORD:-}" ]; then
    echo "VIEW_PASSWORD is not set; refusing to start." >&2
    exit 1
fi
x11vnc -storepasswd "$VIEW_PASSWORD" /tmp/vnc.pass >/dev/null 2>&1
chmod 600 /tmp/vnc.pass
unset VIEW_PASSWORD

# A lock left by an unclean shutdown would stop Chrome from reopening the profile.
rm -f /data/profile/SingletonLock /data/profile/SingletonCookie /data/profile/SingletonSocket

export SCREEN_WIDTH="${SCREEN_WIDTH:-1280}"
export SCREEN_HEIGHT="${SCREEN_HEIGHT:-800}"

exec supervisord -c /etc/browser-mcp/supervisord.conf
