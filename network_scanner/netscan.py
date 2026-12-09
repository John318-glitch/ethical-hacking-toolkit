#!/usr/bin/env python3
"""
netscan.py - Local network host discovery via ARP sweeping.

Part of the Ethical Hacking Toolkit by Yehia Hamad (BAU Computer Science).
Originally built while following the "Complete Ethical Hacking Bootcamp:
Zero to Mastery" course, then extended with vendor lookup, reverse-DNS
resolution, structured export (JSON/CSV) and a friendlier CLI.

WHAT IT DOES
    Sends ARP "who-has" requests across a target subnet and collects the
    replies. Every device on a local Ethernet/Wi-Fi segment must answer ARP
    to communicate, so this reliably enumerates live hosts even when they
    drop ICMP (ping). This is a reconnaissance / asset-discovery tool.

ETHICAL USE
    Only scan networks you own or are explicitly authorised to assess.
    Unauthorised scanning may be illegal in your jurisdiction. See the
    repository README and DISCLAIMER for the full policy.

REQUIREMENTS
    - Python 3.8+
    - scapy  (pip install scapy)
    - Root / administrator privileges (raw sockets)
    - Linux recommended (built & tested on Kali Linux)

EXAMPLES
    sudo python3 netscan.py -t 192.168.1.0/24
    sudo python3 netscan.py -t 192.168.1.1/24 --resolve --json hosts.json
    sudo python3 netscan.py -t 10.0.0.0/24 -i eth0 --timeout 3 --csv out.csv
"""

from __future__ import annotations

import argparse
import csv
import datetime
import ipaddress
import json
import logging
import os
import socket
import sys

__author__ = "Yehia Hamad"
__version__ = "1.1.0"

# ----------------------------------------------------------------------------
# Terminal colours (degrade gracefully when output is piped / unsupported)
# ----------------------------------------------------------------------------


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    CYAN = "\033[36m"

    @classmethod
    def disable(cls) -> None:
        for name in dir(cls):
            if name.isupper():
                setattr(cls, name, "")


if not sys.stdout.isatty() or os.name == "nt":
    # Windows terminals and non-TTY pipes get plain text.
    C.disable()


BANNER = rf"""{C.CYAN}{C.BOLD}
   _  __     __  ____
  / |/ /__  / /_/ __/______ ____
 /    / -_)/ __/\ \/ __/ _ `/ _ \     netscan v{__version__}
/_/|_/\__/ \__/___/\__/\_,_/_//_/     by {__author__}
{C.RESET}{C.DIM}ARP-based host discovery - authorised use only{C.RESET}
"""

log = logging.getLogger("netscan")


# ----------------------------------------------------------------------------
# OUI / vendor lookup
# ----------------------------------------------------------------------------

# A tiny built-in OUI table so the tool is useful offline without shipping the
# full 30k-entry IEEE registry. If scapy's own database is present we prefer it.
_FALLBACK_OUI = {
    "00:00:0C": "Cisco",
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "08:00:27": "VirtualBox (Oracle)",
    "52:54:00": "QEMU/KVM",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "00:1A:11": "Google",
    "AC:DE:48": "Apple (private)",
    "F0:18:98": "Apple",
    "A4:83:E7": "Apple",
    "00:1B:63": "Apple",
    "D8:3A:DD": "Apple",
    "E4:5F:01": "Raspberry Pi",
}


def lookup_vendor(mac: str) -> str:
    """Return a best-effort vendor name for a MAC address."""
    mac = mac.upper()
    # Prefer scapy's bundled manufacturer database when available.
    try:
        from scapy.all import conf  # type: ignore

        if getattr(conf, "manufdb", None):
            name = conf.manufdb._get_manuf(mac)
            if name and name.lower() not in ("", "unknown"):
                return name
    except Exception:  # noqa: BLE001 - lookup is best-effort only
        pass
    return _FALLBACK_OUI.get(mac[:8], "Unknown")


def reverse_dns(ip: str) -> str:
    """Best-effort PTR lookup; returns '' on failure."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


# ----------------------------------------------------------------------------
# Core scan
# ----------------------------------------------------------------------------


def arp_scan(target: str, iface: str | None, timeout: float, retries: int,
             resolve: bool) -> list[dict]:
    """Perform an ARP sweep and return a list of discovered host dicts."""
    # Import scapy lazily so `--help` works without root or the dependency.
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore
    except ImportError:
        log.error("scapy is not installed. Run: pip install scapy")
        sys.exit(1)

    log.info("Scanning %s%s (timeout=%ss, retries=%d)", target,
             f" via {iface}" if iface else "", timeout, retries)

    # Broadcast an ARP request for every address in the target range.
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
    answered, _ = srp(request, timeout=timeout, retry=retries,
                       iface=iface, verbose=0)

    hosts: list[dict] = []
    for _sent, received in answered:
        host = {
            "ip": received.psrc,
            "mac": received.hwsrc.upper(),
            "vendor": lookup_vendor(received.hwsrc),
            "hostname": reverse_dns(received.psrc) if resolve else "",
        }
        hosts.append(host)

    # Sort numerically by IP so the table reads naturally.
    hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
    return hosts


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------


def print_table(hosts: list[dict], resolve: bool) -> None:
    if not hosts:
        print(f"\n{C.YELLOW}No live hosts responded on this segment.{C.RESET}")
        return

    print(f"\n{C.GREEN}{C.BOLD}[+] {len(hosts)} host(s) up{C.RESET}\n")
    headers = ["IP Address", "MAC Address", "Vendor"]
    widths = [16, 18, 28]
    if resolve:
        headers.append("Hostname")
        widths.append(28)

    header_row = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    print(f"{C.BOLD}{header_row}{C.RESET}")
    print(C.DIM + "-" * len(header_row) + C.RESET)

    for h in hosts:
        row = [h["ip"].ljust(widths[0]),
               h["mac"].ljust(widths[1]),
               h["vendor"][:widths[2]].ljust(widths[2])]
        if resolve:
            row.append((h["hostname"] or "-")[:widths[3]].ljust(widths[3]))
        print(f"{C.CYAN}" + "  ".join(row) + C.RESET)
    print()


def export(hosts: list[dict], target: str, json_path: str | None,
           csv_path: str | None) -> None:
    meta = {
        "scanner": "netscan",
        "version": __version__,
        "author": __author__,
        "target": target,
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "host_count": len(hosts),
    }
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump({"meta": meta, "hosts": hosts}, fh, indent=2)
        log.info("Wrote JSON -> %s", json_path)
    if csv_path:
        with open(csv_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(
                fh, fieldnames=["ip", "mac", "vendor", "hostname"])
            writer.writeheader()
            writer.writerows(hosts)
        log.info("Wrote CSV -> %s", csv_path)


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netscan",
        description="ARP-based local network host discovery (authorised use only).",
        epilog="Example: sudo python3 netscan.py -t 192.168.1.0/24 --resolve",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-t", "--target", required=True,
                   help="Target IP, range or CIDR (e.g. 192.168.1.0/24).")
    p.add_argument("-i", "--iface", default=None,
                   help="Network interface to use (e.g. eth0, wlan0).")
    p.add_argument("--timeout", type=float, default=2.0,
                   help="Seconds to wait for replies (default: 2).")
    p.add_argument("--retries", type=int, default=1,
                   help="ARP retransmissions (default: 1).")
    p.add_argument("--resolve", action="store_true",
                   help="Attempt reverse-DNS hostname resolution.")
    p.add_argument("--json", metavar="FILE", help="Write results as JSON.")
    p.add_argument("--csv", metavar="FILE", help="Write results as CSV.")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Suppress the banner and info logging.")
    p.add_argument("-v", "--version", action="version",
                   version=f"%(prog)s {__version__} by {__author__}")
    return p


def validate_target(target: str) -> None:
    """Fail early on obviously malformed targets."""
    try:
        if "/" in target:
            ipaddress.ip_network(target, strict=False)
        else:
            ipaddress.ip_address(target)
    except ValueError:
        log.error("Invalid target '%s'. Use an IP or CIDR like 192.168.1.0/24.",
                  target)
        sys.exit(2)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format=f"{C.DIM}[%(asctime)s]{C.RESET} %(message)s",
        datefmt="%H:%M:%S",
    )

    if not args.quiet:
        print(BANNER)

    validate_target(args.target)

    # Friendly privilege check (raw sockets need root/admin).
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        log.warning("%sNot running as root - ARP scanning will likely fail. "
                    "Try: sudo python3 netscan.py ...%s", C.YELLOW, C.RESET)

    try:
        hosts = arp_scan(args.target, args.iface, args.timeout,
                         args.retries, args.resolve)
    except PermissionError:
        log.error("Permission denied opening a raw socket. Run with sudo.")
        return 1
    except KeyboardInterrupt:
        log.warning("Interrupted by user.")
        return 130

    print_table(hosts, args.resolve)
    export(hosts, args.target, args.json, args.csv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
