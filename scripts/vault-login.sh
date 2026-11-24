#!/bin/bash
# Unlock the password vault for the gateway (or remove it again with --logout).
# Run on the server, in a terminal: you type the Bitwarden API key and master
# password yourself. Nothing you type is shown or stored.
set -euo pipefail
cd "$(dirname "$0")/.."
exec docker compose run --rm -it --no-deps gateway python -m app.vault_login "$@"
