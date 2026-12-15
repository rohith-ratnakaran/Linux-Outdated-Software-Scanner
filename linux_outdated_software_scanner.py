import argparse
import json
import os
import re
import shutil
import subprocess
import sys

import requests

RED, YELLOW, GREEN, RESET = "\033[91m", "\033[93m", "\033[92m", "\033[0m"
if not sys.stdout.isatty():
    RED = YELLOW = GREEN = RESET = ""


def run(cmd):
    env = dict(os.environ, LANG="C", LC_ALL="C")
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def os_release():
    info = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    info[k] = v.strip('"')
    except OSError:
        pass
    return info


def detect_manager():
    for name in ("apt", "dnf", "pacman", "zypper"):
        if shutil.which(name):
            return name
    return None


def check_apt():
    out = run(["apt", "list", "--upgradable"]).stdout
    pattern = re.compile(
        r"^(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: (\S+)\]")
    items = []
    for line in out.splitlines():
        m = pattern.match(line)
        if m:
            name, suite, new, old = m.groups()
            items.append({"name": name, "installed": old, "available": new,
                          "security": "-security" in suite})
    return items


def check_dnf():
    res = run(["dnf", "check-update", "-q"])
    sec = set()
    sec_out = run(["dnf", "updateinfo", "list", "security", "-q"]).stdout
    for line in sec_out.splitlines():
        parts = line.split()
        if parts:
            sec.add(re.sub(r"-\d.*$", "", parts[-1]))
    items = []
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and "." in parts[0]:
            name = parts[0].rsplit(".", 1)[0]
            installed = run(["rpm", "-q", "--qf",
                             "%{VERSION}-%{RELEASE}", name]).stdout.strip()
            items.append({"name": name, "installed": installed,
                          "available": parts[1], "security": name in sec})
    return items


def check_pacman():
    cmd = ["checkupdates"] if shutil.which("checkupdates") else ["pacman", "-Qu"]
    out = run(cmd).stdout
    items = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "->":
            items.append({"name": parts[0], "installed": parts[1],
                          "available": parts[3], "security": False})
    return items


def check_zypper():
    out = run(["zypper", "--quiet", "list-updates"]).stdout
    items = []
    for line in out.splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) >= 5 and cols[0] == "v":
            items.append({"name": cols[2], "installed": cols[3],
                          "available": cols[4], "security": False})
    return items


CHECKERS = {"apt": check_apt, "dnf": check_dnf,
            "pacman": check_pacman, "zypper": check_zypper}


def osv_ecosystem(manager):
    info = os_release()
    distro, ver = info.get("ID", ""), info.get("VERSION_ID", "")
    major = ver.split(".")[0]
    if manager == "apt" and distro == "debian":
        return f"Debian:{ver}"
    if manager == "apt" and distro == "ubuntu":
        return f"Ubuntu:{ver}"
    if distro == "rocky":
        return f"Rocky Linux:{major}"
    if distro == "almalinux":
        return f"AlmaLinux:{major}"
    return None


def cve_lookup(items, ecosystem, limit):
    for item in items[:limit]:
        try:
            r = requests.post(
                "https://api.osv.dev/v1/query",
                json={"package": {"name": item["name"], "ecosystem": ecosystem},
                      "version": item["installed"]},
                timeout=15)
            r.raise_for_status()
            vulns = r.json().get("vulns", [])
            item["vulns"] = [v["id"] for v in vulns]
        except Exception:
            item["vulns"] = None


def main():
    ap = argparse.ArgumentParser(description="Show outdated software.")
    ap.add_argument("--json", metavar="FILE", help="save report as JSON")
    ap.add_argument("--cve", action="store_true",
                    help="look up known vulnerabilities (needs internet)")
    ap.add_argument("--cve-limit", type=int, default=20,
                    help="max packages to look up (default 20)")
    args = ap.parse_args()

    manager = detect_manager()
    if not manager:
        print("No supported package manager found (apt, dnf, pacman, zypper).")
        sys.exit(1)

    print(f"Package manager: {manager}\n")
    items = CHECKERS[manager]()
    if not items:
        print(f"{GREEN}Everything is up to date.{RESET}")
        return

    items.sort(key=lambda i: (not i["security"], i["name"]))

    if args.cve:
        eco = osv_ecosystem(manager)
        if eco:
            print(f"Looking up vulnerabilities ({eco})...\n")
            cve_lookup(items, eco, args.cve_limit)
        else:
            print("CVE lookup is not supported for this distro yet.\n")

    for i in items:
        tag = f"{RED}[SECURITY]{RESET} " if i["security"] else ""
        print(f"{tag}{i['name']}: {i['installed']} -> {i['available']}")
        vulns = i.get("vulns")
        if vulns:
            shown = ", ".join(vulns[:5])
            more = f" (+{len(vulns) - 5} more)" if len(vulns) > 5 else ""
            print(f"    {YELLOW}Known vulnerabilities: {shown}{more}{RESET}")

    sec = sum(1 for i in items if i["security"])
    print(f"\n{len(items)} updates available, {sec} marked as security fixes.")
    print("This tool only reports. Nothing was changed on your system.")

    if args.json:
        with open(args.json, "w") as f:
            json.dump({"manager": manager, "updates": items}, f, indent=2)
        print(f"Report saved to {args.json}")


if __name__ == "__main__":
    main()
