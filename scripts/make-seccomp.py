#!/usr/bin/env python3
"""Build docker/seccomp-chrome.json from Docker's default seccomp profile.

Chrome's sandbox isolates each page in its own user namespace. Docker's default
profile forbids creating one, which is why most guides switch the sandbox off
with --no-sandbox. This script takes Docker's default profile unchanged and adds
one rule that allows the four syscalls the sandbox needs, so the sandbox can
stay on.

Usage:
    curl -fsSL https://raw.githubusercontent.com/moby/moby/v<DOCKER_VERSION>/profiles/seccomp/default.json -o default.json
    python3 scripts/make-seccomp.py default.json docker/seccomp-chrome.json

Regenerate after a major Docker upgrade so new default rules are picked up.
"""
import json
import sys

ALLOW_USER_NAMESPACES = {
    # clone/unshare/setns: create the namespaces. chroot: the sandbox confines
    # itself to an empty directory; Docker only allows it with CAP_SYS_CHROOT,
    # which the container drops (inside its own user namespace Chrome has it).
    "names": ["clone", "setns", "unshare", "chroot"],
    "action": "SCMP_ACT_ALLOW",
    "comment": "Chrome sandbox: allow creating user namespaces",
}


def main(source: str, target: str) -> None:
    with open(source) as f:
        profile = json.load(f)
    rules = [r for r in profile["syscalls"] if r.get("comment") != ALLOW_USER_NAMESPACES["comment"]]
    profile["syscalls"] = [ALLOW_USER_NAMESPACES] + rules
    with open(target, "w") as f:
        json.dump(profile, f, indent=2)
        f.write("\n")
    print(f"wrote {target}: {len(profile['syscalls'])} rules")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
