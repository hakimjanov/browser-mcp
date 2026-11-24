"""Unlock the Bitwarden vault for the gateway. Run interactively by the vault's owner:

    scripts/vault-login.sh

You type the personal API key (Bitwarden web vault: Settings > Security > Keys >
View API key) and the master password. Nothing typed here is printed, logged or
stored. What is stored, in the gateway's private volume, is the encrypted vault
cache and a session key that can decrypt it. Remove both with:

    scripts/vault-login.sh --logout
"""
import getpass
import json
import os
import subprocess
import sys

from .config import Config


def bw(*args: str, env_extra: dict | None = None, check: bool = True) -> str:
    env = dict(os.environ, BITWARDENCLI_APPDATA_DIR=Config.BW_DATA_DIR, **(env_extra or {}))
    proc = subprocess.run([Config.BW_BIN, *args], capture_output=True, text=True, env=env)
    if check and proc.returncode != 0:
        message = (proc.stderr.strip().splitlines() or proc.stdout.strip().splitlines() or ["unknown error"])[-1]
        sys.exit(f"Bitwarden said: {message}")
    return proc.stdout.strip()


def logout() -> None:
    bw("logout", check=False)
    try:
        os.remove(Config.SESSION_FILE)
    except OSError:
        pass
    print("Logged out. The session key and the vault cache are removed.")


def main() -> None:
    os.makedirs(Config.BW_DATA_DIR, exist_ok=True)
    if "--logout" in sys.argv:
        return logout()

    server = os.getenv("VAULT_SERVER", "").strip()
    if server:
        bw("logout", check=False)  # the server can only be changed while logged out
        bw("config", "server", server)

    print("Bitwarden personal API key (web vault: Settings > Security > Keys > View API key)")
    client_id = input("  client_id: ").strip()
    client_secret = getpass.getpass("  client_secret (hidden): ").strip()
    password = getpass.getpass("Master password (hidden): ")

    bw("logout", check=False)
    bw("login", "--apikey", env_extra={"BW_CLIENTID": client_id, "BW_CLIENTSECRET": client_secret})
    session = bw("unlock", "--passwordenv", "BW_PASSWORD", "--raw", env_extra={"BW_PASSWORD": password})
    if not session:
        sys.exit("Unlock did not return a session key; nothing was saved.")

    old_umask = os.umask(0o077)
    try:
        with open(Config.SESSION_FILE, "w") as f:
            f.write(session)
    finally:
        os.umask(old_umask)

    bw("sync", env_extra={"BW_SESSION": session})
    status = json.loads(bw("status", env_extra={"BW_SESSION": session}))
    items = json.loads(bw("list", "items", env_extra={"BW_SESSION": session}) or "[]")
    logins = sum(1 for i in items if i.get("type") == 1)
    print(f"\nVault unlocked for {status.get('userEmail')}: {len(items)} items, {logins} of them logins.")
    print("The gateway can use it now; no restart is needed.")


if __name__ == "__main__":
    main()
