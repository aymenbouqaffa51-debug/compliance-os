#!/usr/bin/env python3
"""KratoSsec endpoint posture agent.

Zero dependencies: standard library only, so it runs on a stock macOS, Windows or Linux
machine without pip, node or a package manager. It reads local OS posture READ-ONLY and
posts it once per invocation -- drop it in cron / Task Scheduler / systemd timer.

WHAT IT READS (never writes)
  disk encryption   macOS:   fdesetup status (FileVault)
                    Windows: manage-bde -status
                    Linux:   lsblk/cryptsetup (LUKS) or /etc/crypttab
  screen lock       macOS:   com.apple.screensaver askForPasswordDelay
                    Windows: registry ScreenSaveTimeOut
                    Linux:   gsettings lock-delay
  host firewall     macOS:   /usr/libexec/ApplicationFirewall/socketfilterfw
                    Windows: netsh advfirewall show allprofiles
                    Linux:   ufw status / firewall-cmd --state
  EDR presence      process table scan for known EDR agents

A value it cannot read is sent as null. The server treats null as UNKNOWN, never as a pass,
so a half-read machine cannot inflate the fleet score.

USAGE
  KRATOSSEC_URL=https://app.example.com \\
  KRATOSSEC_CLIENT_ID=<client id> \\
  KRATOSSEC_ENROLLMENT_TOKEN=<kre_...> \\
  python3 kratossec-endpoint-agent.py
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import urllib.request

AGENT_VERSION = "1.0.0"
#: Processes whose presence indicates an endpoint agent is running.
EDR_PROCESS_MARKERS = (
    "falcon", "csagent", "sentinelagent", "sentineld", "mdatp", "wdav",
    "crowdstrike", "carbonblack", "cbdefense", "eset", "sophos", "tanium",
    "defender", "xagt",
)


def run(cmd):
    """Run a command, returning stdout or None. Never raises."""
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=15, text=True)
        return out.stdout if out.returncode == 0 else None
    except Exception:
        return None


def os_family():
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "linux"


def disk_encrypted(family):
    if family == "macos":
        out = run(["fdesetup", "status"])
        if out is None:
            return None
        return "FileVault is On" in out
    if family == "windows":
        out = run(["manage-bde", "-status"])
        if out is None:
            return None
        text = out.lower()
        # Protection On is the only state that means encrypted-at-rest.
        return "protection on" in text and "percentage encrypted" in text
    # Linux: LUKS via lsblk FSTYPE=crypto_LUKS, or an entry in /etc/crypttab.
    out = run(["lsblk", "-o", "FSTYPE", "-n"])
    if out is not None and "crypto_luks" in out.lower():
        return True
    try:
        with open("/etc/crypttab", encoding="utf-8", errors="replace") as handle:
            return any(line.strip() and not line.startswith("#") for line in handle)
    except OSError:
        return None


def screen_lock_seconds(family):
    if family == "macos":
        out = run(["defaults", "-currentHost", "read", "com.apple.screensaver",
                   "askForPasswordDelay"])
        if out is None:
            return None
        try:
            return int(out.strip())
        except ValueError:
            return None
    if family == "windows":
        out = run(["reg", "query", "HKCU\\Control Panel\\Desktop", "/v",
                   "ScreenSaveTimeOut"])
        if out is None:
            return None
        for token in out.split():
            if token.isdigit():
                return int(token)
        return None
    out = run(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-delay"])
    if out is None:
        return None
    try:
        return int(out.strip().split()[-1].rstrip("u"))
    except (ValueError, IndexError):
        return None


def firewall_enabled(family):
    if family == "macos":
        out = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
        if out is None:
            return None
        return "enabled" in out.lower()
    if family == "windows":
        out = run(["netsh", "advfirewall", "show", "allprofiles"])
        if out is None:
            return None
        text = out.lower()
        return text.count("state on") >= 1 and "state off" not in text
    out = run(["ufw", "status"])
    if out is not None:
        return "status: active" in out.lower()
    out = run(["firewall-cmd", "--state"])
    if out is not None:
        return "running" in out.lower()
    return None


def edr_running():
    """True/False when the process table is readable, None when it is not."""
    out = run(["ps", "-A", "-o", "comm="])
    if out is None:
        return None
    text = out.lower()
    return any(marker in text for marker in EDR_PROCESS_MARKERS)


def hardware_serial():
    family = os_family()
    if family == "macos":
        out = run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        if out:
            for line in out.splitlines():
                if "IOPlatformSerialNumber" in line:
                    return line.split('"')[-2]
    elif family == "windows":
        out = run(["wmic", "bios", "get", "serialnumber"])
        if out:
            parts = [p.strip() for p in out.splitlines() if p.strip()]
            return parts[1] if len(parts) > 1 else ""
    else:
        for path in ("/sys/class/dmi/id/product_serial", "/etc/machine-id"):
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    value = handle.read().strip()
                    if value:
                        return value
            except OSError:
                continue
    return ""


def build_posture():
    family = os_family()
    return {
        "hostname": platform.node(),
        "os_family": family,
        "os_version": platform.release(),
        "disk_encrypted": disk_encrypted(family),
        "firewall_enabled": firewall_enabled(family),
        "edr_running": edr_running(),
        "screen_lock_seconds": screen_lock_seconds(family),
        "serial": hardware_serial(),
        "agent_version": AGENT_VERSION,
    }


def main():
    base = (os.environ.get("KRATOSSEC_URL") or "").rstrip("/")
    client = os.environ.get("KRATOSSEC_CLIENT_ID") or ""
    token = os.environ.get("KRATOSSEC_ENROLLMENT_TOKEN") or ""
    if not (base and client and token):
        print("set KRATOSSEC_URL, KRATOSSEC_CLIENT_ID and KRATOSSEC_ENROLLMENT_TOKEN",
              file=sys.stderr)
        return 2

    posture = build_posture()
    body = json.dumps(posture).encode()
    request = urllib.request.Request(
        "%s/api/clients/%s/endpoints/checkin" % (base, client),
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-Enrollment-Token": token,
            "User-Agent": "KratoSsec-Agent/" + AGENT_VERSION,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            print(response.read().decode("utf-8", "replace"))
            return 0
    except Exception as exc:  # noqa: BLE001
        print("check-in failed: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
