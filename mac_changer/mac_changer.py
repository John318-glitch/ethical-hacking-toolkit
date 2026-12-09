#!/usr/bin/env python3
"""
mac_changer.py - Change, randomise, and restore a network interface's MAC.

Part of the Ethical Hacking Toolkit by Yehia Hamad (BAU Computer Science).
Based on the MAC-changer exercise from the "Complete Ethical Hacking Bootcamp:
Zero to Mastery" course, extended with random/locally-administered MAC
generation, a save/restore workflow, vendor-prefix spoofing and robust parsing.

WHAT IT DOES
    Reads and rewrites the hardware (MAC) address of a Linux network interface
    via `ip`/`ifconfig`. Changing your MAC is a legitimate privacy and testing
    technique: it defeats MAC-based tracking on public networks, lets you test
    how your own network's MAC filtering behaves, and resets state during lab
    work. The address change is not persistent - a reboot restores the
    hardware default.

    The tool remembers the original MAC in a small state file so you can always
    put the interface back exactly as it was with `--restore`.

ETHICAL USE
    Change the MAC only on interfaces of devices you own or are authorised to
    administer. Impersonating another device to bypass access controls you do
    not own may be illegal. See the repository README and DISCLAIMER.

REQUIREMENTS
    - Linux with `iproute2` (`ip`) or `net-tools` (`ifconfig`)
    - Root / sudo privileges
    - Python 3.8+

EXAMPLES
    sudo python3 mac_changer.py -i eth0 --show
    sudo python3 mac_changer.py -i eth0 -m 00:11:22:33:44:55
    sudo python3 mac_changer.py -i eth0 --random
    sudo python3 mac_changer.py -i eth0 --random --vendor-prefix 00:0C:29
    sudo python3 mac_changer.py -i eth0 --restore
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import random
import re
import shutil
import subprocess
import sys

__author__ = "Yehia Hamad"
__version__ = "1.1.0"

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
STATE_FILE = os.path.join(
    os.path.expanduser("~"), ".ethical-hacking-toolkit", "mac_originals.json")

log = logging.getLogger("mac_changer")


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"


if not sys.stdout.isatty():
    for _n in list(vars(C)):
        if _n.isupper():
            setattr(C, _n, "")


# ----------------------------------------------------------------------------
# MAC helpers
# ----------------------------------------------------------------------------


def normalise_mac(mac: str) -> str | None:
    """Accept 00:11:.., 00-11-.. or 001122334455 -> canonical colon form."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(cleaned) != 12:
        return None
    pairs = [cleaned[i:i + 2] for i in range(0, 12, 2)]
    candidate = ":".join(pairs).upper()
    return candidate if MAC_RE.match(candidate) else None


def random_mac(vendor_prefix: str | None = None) -> str:
    """
    Generate a random MAC. When no vendor prefix is given, the first octet is
    forced to be *unicast* and *locally administered* (bit1 set, bit0 clear),
    which is the correct, well-behaved way to mint a fake address.
    """
    if vendor_prefix:
        prefix = normalise_mac(vendor_prefix + ":00:00:00")
        if not prefix:
            raise ValueError(f"invalid vendor prefix '{vendor_prefix}'")
        head = prefix.split(":")[:3]
    else:
        first = (random.randint(0x00, 0xff) & 0xFE) | 0x02
        head = [f"{first:02X}",
                f"{random.randint(0, 255):02X}",
                f"{random.randint(0, 255):02X}"]
    tail = [f"{random.randint(0, 255):02X}" for _ in range(3)]
    return ":".join(head + tail)


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    log.debug("exec: %s", " ".join(cmd))
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _tool() -> str:
    """Prefer iproute2's `ip`, fall back to `ifconfig`."""
    if shutil.which("ip"):
        return "ip"
    if shutil.which("ifconfig"):
        return "ifconfig"
    log.error("Neither 'ip' nor 'ifconfig' found. Install iproute2/net-tools.")
    sys.exit(1)


def get_current_mac(iface: str) -> str | None:
    tool = _tool()
    if tool == "ip":
        result = _run(["ip", "link", "show", iface])
    else:
        result = _run(["ifconfig", iface])
    if result.returncode != 0:
        return None
    match = re.search(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", result.stdout)
    return match.group(1).upper() if match else None


def set_mac(iface: str, mac: str) -> bool:
    """Bring the interface down, set the MAC, bring it back up."""
    tool = _tool()
    log.info("Setting %s -> %s", iface, mac)
    if tool == "ip":
        steps = [
            ["ip", "link", "set", "dev", iface, "down"],
            ["ip", "link", "set", "dev", iface, "address", mac.lower()],
            ["ip", "link", "set", "dev", iface, "up"],
        ]
    else:
        steps = [
            ["ifconfig", iface, "down"],
            ["ifconfig", iface, "hw", "ether", mac.lower()],
            ["ifconfig", iface, "up"],
        ]
    for step in steps:
        result = _run(step)
        if result.returncode != 0:
            log.error("Command failed: %s\n%s", " ".join(step),
                      result.stderr.strip())
            return False
    return True


# ----------------------------------------------------------------------------
# Original-MAC persistence (so --restore always works)
# ----------------------------------------------------------------------------


def _load_state() -> dict:
    try:
        with open(STATE_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def remember_original(iface: str, mac: str) -> None:
    """Record the factory MAC once, the first time we ever touch an iface."""
    state = _load_state()
    if iface not in state:
        state[iface] = mac
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        with open(STATE_FILE, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        log.debug("Saved original MAC for %s", iface)


def original_for(iface: str) -> str | None:
    return _load_state().get(iface)


# ----------------------------------------------------------------------------
# Actions
# ----------------------------------------------------------------------------


def verify_and_report(iface: str, intended: str) -> int:
    current = get_current_mac(iface)
    if current is None:
        log.error("Could not read back MAC for %s.", iface)
        return 1
    if current == intended.upper():
        print(f"{C.GREEN}{C.BOLD}[+] Success:{C.RESET} {iface} is now "
              f"{C.CYAN}{current}{C.RESET}")
        return 0
    log.error("%sMAC did not change as expected (now %s, wanted %s).%s",
              C.RED, current, intended.upper(), C.RESET)
    return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mac_changer",
        description="Change / randomise / restore a NIC's MAC address "
                    "(authorised use only).",
        epilog="Example: sudo python3 mac_changer.py -i eth0 --random",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-i", "--iface", required=True,
                   help="Network interface (e.g. eth0, wlan0).")
    action = p.add_mutually_exclusive_group(required=True)
    action.add_argument("-m", "--mac", help="Set a specific MAC address.")
    action.add_argument("--random", action="store_true",
                        help="Set a random locally-administered MAC.")
    action.add_argument("--restore", action="store_true",
                        help="Restore the original (factory) MAC.")
    action.add_argument("--show", action="store_true",
                        help="Just print the current MAC and exit.")
    p.add_argument("--vendor-prefix",
                   help="With --random: keep this OUI (e.g. 00:0C:29).")
    p.add_argument("--debug", action="store_true", help="Verbose logging.")
    p.add_argument("-v", "--version", action="version",
                   version=f"%(prog)s {__version__} by {__author__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format=f"{C.DIM}[%(levelname)s]{C.RESET} %(message)s",
    )

    current = get_current_mac(args.iface)
    if current is None:
        log.error("Interface '%s' not found or unreadable.", args.iface)
        return 2
    log.info("Current MAC of %s: %s%s%s", args.iface, C.CYAN, current, C.RESET)

    if args.show:
        saved = original_for(args.iface)
        if saved and saved != current:
            print(f"{C.DIM}Original (saved) MAC: {saved}{C.RESET}")
        return 0

    # Any mutating action needs root.
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        log.error("%sChanging a MAC requires root. Re-run with sudo.%s",
                  C.RED, C.RESET)
        return 1

    # Record the factory MAC before our first change to this interface.
    remember_original(args.iface, current)

    # Decide the target MAC.
    if args.restore:
        target = original_for(args.iface)
        if not target:
            log.error("No saved original MAC for %s on this machine.",
                      args.iface)
            return 1
    elif args.random:
        try:
            target = random_mac(args.vendor_prefix)
        except ValueError as exc:
            log.error("%s", exc)
            return 2
    else:  # --mac
        target = normalise_mac(args.mac)
        if not target:
            log.error("Invalid MAC '%s'. Expected format AA:BB:CC:DD:EE:FF.",
                      args.mac)
            return 2

    if target.upper() == current.upper():
        print(f"{C.YELLOW}[i] {args.iface} already has {target}; "
              f"nothing to do.{C.RESET}")
        return 0

    if not set_mac(args.iface, target):
        return 1
    return verify_and_report(args.iface, target)


if __name__ == "__main__":
    raise SystemExit(main())
