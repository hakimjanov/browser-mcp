#!/usr/bin/env python3
"""Add the Browser MCP routes to an existing nginx site, with freshly generated secrets.

Run as root on the server:

    python3 deploy/install-route.py /etc/nginx/sites-available/my-mcp.example.com my-mcp.example.com \\
        --allow 203.0.113.0/24 --allow 198.51.100.0/24

It inserts two locations in front of the site's catch-all `location /`:

  /<mcp secret>/    -> 127.0.0.1:<MCP_PORT>   the MCP endpoint, behind three gates
                                                (secret path, source address, header token)
  /<view secret>/   -> 127.0.0.1:<VIEW_PORT>  the live view (asks for VIEW_PASSWORD)

and writes everything needed to connect to ACCESS_FILE (root-only). Nothing secret
is printed. The site file is backed up first and restored if `nginx -t` fails.

Running it again rewrites the routes with the same secrets and source ranges,
which is how configuration changes are applied. --rotate replaces every secret.

After its own checks nginx adds the gateway's bearer token (GATEWAY_TOKEN from
the project's .env) to the request, so the gateway cannot be used by anything
on the server that bypasses nginx.

--allow takes the address ranges your MCP client connects from (hosted clients
publish their outbound ranges). Give it once per range. Without --allow the
source-address gate is left open and only the path and the token protect the
endpoint.
"""
import argparse
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

ACCESS_FILE = "/root/browser-mcp-access.txt"
BEGIN, END = "# >>> browser-mcp", "# <<< browser-mcp"

HTTP_BLOCK = """{begin} (http level)
# Gate 2: only these source addresses may reach the MCP endpoint
# (127.0.0.1 allows tests from the server itself).
geo $browser_mcp_allowed_source {{
    default {default};
{ranges}
    127.0.0.1 1;
}}
# Gate 3: the connector must send the token, as "X-API-Key: <token>" or
# "Authorization: Bearer <token>".
map "$http_x_api_key|$http_authorization" $browser_mcp_token_ok {{
    default 0;
    "~^{token}\\|" 1;
    "~\\|Bearer {token}$" 1;
}}
{end} (http level)

"""

LOCATIONS = """    {begin} (locations)
    # Browser MCP (127.0.0.1:{mcp_port}). Gate 1 is the secret path itself; a request
    # that fails any gate gets the same 404 as every other path on this host.
    location /{mcp_secret}/ {{
        if ($browser_mcp_allowed_source = 0) {{ return 404; }}
        if ($browser_mcp_token_ok = 0) {{ return 404; }}

        proxy_pass http://127.0.0.1:{mcp_port}/;
        proxy_set_header Host $host;
        proxy_set_header X-API-Key "";
        proxy_set_header Authorization "Bearer {gateway_token}";
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }}

    # Download links for files the browser saved (gateway /files/ route). No header
    # check: each link carries its own long random token and expires by itself.
    location /{files_secret}/ {{
        limit_except GET HEAD {{ deny all; }}
        proxy_pass http://127.0.0.1:{mcp_port}/files/;
        proxy_set_header Host $host;
        proxy_set_header Authorization "";
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }}

    # Live view of the same browser (127.0.0.1:{view_port}), for logging in and
    # solving challenges by hand. Open from any device; it asks for VIEW_PASSWORD.
    location /{view_secret}/ {{
        proxy_pass http://127.0.0.1:{view_port}/;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_buffering off;
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }}
    {end} (locations)

"""


def read_env(path: str) -> dict:
    values = {}
    try:
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip()
    except OSError:
        pass
    return values


def existing_settings(conf: str) -> dict:
    """Secrets and ranges of an earlier install, read back from the site file."""
    found = {}
    token = re.search(r'\$browser_mcp_token_ok \{\s*default 0;\s*"~\^([0-9a-f]{64})', conf)
    paths = re.findall(r"location /([0-9a-f]{32})/ \{", "".join(
        re.findall(re.escape(BEGIN) + r" \(locations\).*?" + re.escape(END), conf, re.S)))
    geo = re.search(r"geo \$browser_mcp_allowed_source \{(.*?)\}", conf, re.S)
    if token and len(paths) >= 2:
        # order in the block: MCP, then downloads (if present), then the live view
        found.update(token=token.group(1), mcp_secret=paths[0], view_secret=paths[-1])
        if len(paths) == 3:
            found["files_secret"] = paths[1]
    if geo:
        found["ranges"] = [r for r in re.findall(r"^\s*(\S+) 1;", geo.group(1), re.M) if r != "127.0.0.1"]
    return found


def strip_existing(conf: str) -> str:
    pattern = re.compile(r"[ \t]*" + re.escape(BEGIN) + r".*?" + re.escape(END) + r"[^\n]*\n\n?", re.S)
    return pattern.sub("", conf)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("site_file")
    ap.add_argument("host")
    ap.add_argument("--mcp-port", type=int, default=8931)
    ap.add_argument("--view-port", type=int, default=6080)
    ap.add_argument("--allow", action="append", default=[], metavar="CIDR",
                    help="source range allowed to reach the MCP endpoint (repeatable)")
    ap.add_argument("--env-file", default=".env", help="project .env holding GATEWAY_TOKEN (default: ./.env)")
    ap.add_argument("--rotate", action="store_true", help="replace the existing secrets")
    args = ap.parse_args()

    os.umask(0o077)
    conf = open(args.site_file).read()
    env = read_env(args.env_file)
    gateway_token, view_password = env.get("GATEWAY_TOKEN", ""), env.get("VIEW_PASSWORD", "")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{16,}", gateway_token):
        sys.exit(f"GATEWAY_TOKEN is missing from {args.env_file} (or has unusual characters); nothing changed")
    previous = existing_settings(conf)
    keep = bool(previous.get("token")) and not args.rotate
    if not args.allow and previous.get("ranges"):
        args.allow = previous["ranges"]

    catch_all = re.search(r"^[ \t]*(#[^\n]*\n[ \t]*)?location / \{", conf, re.M)
    if not catch_all:
        sys.exit("no catch-all `location / {` found in the site file; nothing changed")

    backup_dir = "/root/nginx-backups"
    os.makedirs(backup_dir, exist_ok=True)
    backup = f"{backup_dir}/{os.path.basename(args.site_file)}.{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(args.site_file, backup)

    conf = strip_existing(conf)
    catch_all = re.search(r"^[ \t]*(#[^\n]*\n[ \t]*)?location / \{", conf, re.M)
    if keep:
        token, mcp_secret, view_secret = previous["token"], previous["mcp_secret"], previous["view_secret"]
        files_secret = previous.get("files_secret") or secrets.token_hex(16)
    else:
        token = secrets.token_hex(32)
        mcp_secret, view_secret, files_secret = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(16)

    http_block = HTTP_BLOCK.format(
        begin=BEGIN, end=END, token=token,
        default=0 if args.allow else 1,
        ranges="\n".join(f"    {r} 1;" for r in args.allow),
    )
    locations = LOCATIONS.format(
        begin=BEGIN, end=END, mcp_port=args.mcp_port, view_port=args.view_port,
        mcp_secret=mcp_secret, view_secret=view_secret, gateway_token=gateway_token,
        files_secret=files_secret,
    )
    conf = http_block + conf[:catch_all.start()] + locations + conf[catch_all.start():]
    with open(args.site_file, "w") as f:
        f.write(conf)
    os.chmod(args.site_file, 0o600)

    test = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
    if test.returncode != 0:
        shutil.copy2(backup, args.site_file)
        sys.exit("nginx -t failed; site file restored from backup")
    subprocess.run(["systemctl", "reload", "nginx"], check=True)

    base = f"https://{args.host}"

    # The gateway builds download links from this address.
    files_line = f"GATEWAY_FILES_BASE_URL={base}/{files_secret}"
    try:
        env_lines = open(args.env_file).read().splitlines()
        if files_line not in env_lines:
            env_lines = [l for l in env_lines if not l.startswith("GATEWAY_FILES_BASE_URL=")] + [files_line]
            with open(args.env_file, "w") as f:  # rewritten in place: permissions stay as they were
                f.write("\n".join(env_lines) + "\n")
            print(f"download address written to {args.env_file}; apply it with: docker compose up -d gateway")
    except OSError as e:
        print(f"note: could not update {args.env_file} ({e}); set {files_line.split('=')[0]} there yourself")
    with open(ACCESS_FILE, "w") as f:
        f.write(
            "Browser MCP connector\n"
            f"  URL:            {base}/{mcp_secret}/mcp\n"
            "  Request header: X-API-Key\n"
            f"  Header value:   {token}\n"
            "\n"
            "Live view (open in any browser, then enter VIEW_PASSWORD from .env)\n"
            f"  {base}/{view_secret}/vnc.html?path={view_secret}/websockify&autoconnect=1&resize=scale\n"
            "\n"
            "Bookmark that opens without the password prompt (the part after # stays in\n"
            "your browser and is never sent to the server or written to its logs)\n"
            f"  {base}/{view_secret}/vnc.html?path={view_secret}/websockify&autoconnect=1&resize=scale"
            f"#password={view_password or '<VIEW_PASSWORD>'}\n"
        )
    os.chmod(ACCESS_FILE, 0o600)
    print(f"routes {'refreshed with the same secrets' if keep else 'installed with new secrets'}; nginx reloaded")
    print(f"connection details are in {ACCESS_FILE}")
    if not args.allow:
        print("note: no --allow ranges given, so the source-address gate is open")
    print(f"site file backup: {backup}")


if __name__ == "__main__":
    main()
