#!/bin/bash
set -euo pipefail

mkdir -p /data/profile /data/output

# A lock left by an unclean shutdown would stop Chrome from reopening the profile.
rm -f /data/profile/SingletonLock /data/profile/SingletonCookie /data/profile/SingletonSocket
# The container is stopped, not Chrome closed, so Chrome would think it crashed
# and show a "Restore pages?" bubble over every first page.
sed -i 's/"exit_type":"Crashed"/"exit_type":"Normal"/' /data/profile/Default/Preferences 2>/dev/null || true

export SCREEN_WIDTH="${SCREEN_WIDTH:-1280}"
export SCREEN_HEIGHT="${SCREEN_HEIGHT:-800}"

exec supervisord -c /etc/browser-mcp/supervisord.conf
