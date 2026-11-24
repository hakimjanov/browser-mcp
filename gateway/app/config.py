import os


def _csv(name: str) -> set:
    return {v.strip() for v in os.getenv(name, "").split(",") if v.strip()}


class Config:
    # Playwright MCP inside the browser container.
    UPSTREAM_URL = os.getenv("UPSTREAM_URL", "http://browser:8931/mcp")

    HOST = os.getenv("GATEWAY_HOST", "0.0.0.0")
    PORT = int(os.getenv("GATEWAY_PORT", "8930"))
    # Bearer token the reverse proxy sends after its own checks. Required.
    TOKEN = os.getenv("GATEWAY_TOKEN", "")

    # Browser tools that are not offered to the client. Both can read form
    # values back out of a page, which would defeat the vault's "fill without
    # revealing" promise.
    HIDDEN_TOOLS = _csv("GATEWAY_HIDDEN_TOOLS") or {"browser_run_code_unsafe", "browser_evaluate"}

    # Pages the client may not open or operate. The password manager's extension
    # shows its approval prompts (passkeys, unlock) on chrome-extension:// pages;
    # keeping clients out of them leaves every such approval to the owner, who
    # answers it in the live view.
    # Address of this gateway as the browser container sees it. Approval pages
    # are served from here and are owner-only as well.
    INTERNAL_HOST = os.getenv("GATEWAY_INTERNAL_HOST", "gateway:8930")
    INTERNAL_URL = f"http://{INTERNAL_HOST}"
    OWNER_ONLY_PREFIXES = (tuple(_csv("GATEWAY_OWNER_ONLY_PREFIXES")) or (
        "chrome-extension://", "chrome://", "devtools://", "file://", "view-source:")
    ) + (f"{INTERNAL_URL}/approval/",)

    # Vault actions the owner must approve each time, in the live view.
    # Possible values: card, note.
    APPROVAL_TYPES = _csv("VAULT_APPROVAL_TYPES") or {"card"}
    APPROVAL_MINUTES = int(os.getenv("VAULT_APPROVAL_MINUTES", "10"))

    # Files: the folder the browser saves into (shared with the gateway) and the
    # public address in front of the gateway's /files/ route.
    FILES_DIR = os.getenv("GATEWAY_FILES_DIR", "/files")
    FILES_BASE_URL = os.getenv("GATEWAY_FILES_BASE_URL", "").rstrip("/")
    FILES_TTL_MINUTES = int(os.getenv("GATEWAY_FILES_TTL_MINUTES", "60"))
    FILES_MAX_MB = int(os.getenv("GATEWAY_FILES_MAX_MB", "2000"))
    FILES_KEEP_HOURS = int(os.getenv("GATEWAY_FILES_KEEP_HOURS", "24"))

    # Bitwarden CLI.
    BW_BIN = os.getenv("VAULT_BW_BIN", "bw")
    BW_DATA_DIR = os.getenv("BITWARDENCLI_APPDATA_DIR", "/vault/cli")
    SESSION_FILE = os.getenv("VAULT_SESSION_FILE", "/vault/session")
    SYNC_MINUTES = int(os.getenv("VAULT_SYNC_MINUTES", "30"))
    # Logins are only filled on https pages. Hosts listed here are exempt
    # (meant for tests against a local page).
    ALLOW_HTTP_HOSTS = _csv("VAULT_ALLOW_HTTP_HOSTS")
