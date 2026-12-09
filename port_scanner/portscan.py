#!/usr/bin/env python3
"""
portscan.py - Multithreaded TCP port scanner with banner grabbing.

Part of the Ethical Hacking Toolkit by Yehia Hamad (BAU Computer Science).
Grown out of the single-threaded scanner from the "Complete Ethical Hacking
Bootcamp: Zero to Mastery" course, then rebuilt with a thread pool, service
and banner detection, port presets and structured export.

WHAT IT DOES
    Performs a TCP connect() scan against a host: it opens a full three-way
    handshake to each requested port and records which ones accept the
    connection. Open ports are then (optionally) fingerprinted by reading the
    service banner. This is the "enumeration" phase of a pentest - mapping the
    attack surface of a single authorised target.

    A connect() scan is used (rather than a raw SYN scan) because it needs no
    special privileges and behaves identically on every OS. It is louder than
    a SYN scan, which is the honest trade-off for a portable, legal-by-default
    learning tool.

ETHICAL USE
    Only scan hosts you own or are explicitly authorised to test. Port
    scanning third-party systems without permission is unlawful in many
    places. See the repository README and DISCLAIMER.

EXAMPLES
    python3 portscan.py -t scanme.nmap.org --top
    python3 portscan.py -t 192.168.1.10 -p 1-1024 --threads 400 --banner
    python3 portscan.py -t 10.0.0.5 -p 22,80,443,8080 --json report.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import logging
import socket
import sys
import threading

__author__ = "Yehia Hamad"
__version__ = "1.1.0"

# ----------------------------------------------------------------------------
# Terminal colours
# ----------------------------------------------------------------------------


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"

    @classmethod
    def disable(cls) -> None:
        for name in dir(cls):
            if name.isupper():
                setattr(cls, name, "")


if not sys.stdout.isatty():
    C.disable()


BANNER = rf"""{C.CYAN}{C.BOLD}
   ___           _   ___
  / _ \___  ____| |_/ __| __ __ _ _ _
 / ___/ _ \/ __/  _\__ \/ _/ _` | ' \    portscan v{__version__}
/_/   \___/_/   \__|___/\__\__,_|_||_|   by {__author__}
{C.RESET}{C.DIM}Multithreaded TCP connect scanner - authorised use only{C.RESET}
"""

log = logging.getLogger("portscan")
_print_lock = threading.Lock()

# A compact, high-signal set of ports for quick "--top" scans.
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
    465, 587, 993, 995, 1433, 1521, 1723, 2049, 3000, 3306, 3389, 5432,
    5900, 5985, 6379, 8000, 8080, 8443, 9000, 9200, 27017,
]

# Fallback service names for ports not in the system services database.
_SERVICE_HINTS = {
    3000: "node/dev", 5432: "postgresql", 6379: "redis", 8080: "http-alt",
    8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
    5985: "winrm", 3389: "ms-wbt-server", 1433: "ms-sql-s",
}


def service_name(port: int) -> str:
    """Resolve a port number to a service name (system DB, then hints)."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return _SERVICE_HINTS.get(port, "unknown")


# ----------------------------------------------------------------------------
# Scanning
# ----------------------------------------------------------------------------


def scan_port(host: str, port: int, timeout: float,
              grab_banner: bool) -> dict | None:
    """Return a result dict if the port is open, else None."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) != 0:
            return None  # closed / filtered

        banner = ""
        if grab_banner:
            banner = _read_banner(sock, host, port, timeout)

        result = {"port": port, "service": service_name(port), "banner": banner}
        with _print_lock:
            line = (f"{C.GREEN}[+] {port:>5}/tcp open{C.RESET}  "
                    f"{C.CYAN}{result['service']:<14}{C.RESET}")
            if banner:
                line += f"{C.DIM}{banner[:60]}{C.RESET}"
            print(line)
        return result


def _read_banner(sock: socket.socket, host: str, port: int,
                 timeout: float) -> str:
    """Best-effort banner grab. Nudges HTTP services that stay silent."""
    try:
        sock.settimeout(min(timeout, 2.0))
        # Many services (SSH, FTP, SMTP) announce themselves immediately.
        data = sock.recv(256)
        if not data and port in (80, 8080, 8000, 8443):
            # HTTP waits for a request before saying anything.
            sock.sendall(
                f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            data = sock.recv(256)
        return data.decode("latin-1", "replace").strip().replace("\r\n", " | ")
    except OSError:
        return ""


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec like '22,80,443' or '1-1024' or '80,443,8000-8100'."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            lo, hi = int(lo), int(hi)
            if not (0 < lo <= hi <= 65535):
                raise ValueError(f"bad range '{chunk}'")
            ports.update(range(lo, hi + 1))
        else:
            port = int(chunk)
            if not 0 < port <= 65535:
                raise ValueError(f"bad port '{chunk}'")
            ports.add(port)
    return sorted(ports)


def run_scan(host: str, ports: list[int], threads: int, timeout: float,
             grab_banner: bool) -> list[dict]:
    open_ports: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(scan_port, host, p, timeout, grab_banner): p
            for p in ports
        }
        try:
            for fut in concurrent.futures.as_completed(futures):
                result = fut.result()
                if result:
                    open_ports.append(result)
        except KeyboardInterrupt:
            log.warning("Interrupted - cancelling remaining probes...")
            for fut in futures:
                fut.cancel()
            raise
    open_ports.sort(key=lambda r: r["port"])
    return open_ports


# ----------------------------------------------------------------------------
# Output
# ----------------------------------------------------------------------------


def export(host: str, ip: str, open_ports: list[dict], total: int,
           elapsed: float, json_path: str | None) -> None:
    if not json_path:
        return
    report = {
        "meta": {
            "scanner": "portscan",
            "version": __version__,
            "author": __author__,
            "target": host,
            "resolved_ip": ip,
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "ports_scanned": total,
            "duration_seconds": round(elapsed, 2),
        },
        "open_ports": open_ports,
    }
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    log.info("Wrote JSON -> %s", json_path)


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="portscan",
        description="Multithreaded TCP connect scanner (authorised use only).",
        epilog="Example: python3 portscan.py -t 192.168.1.10 -p 1-1024 --banner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-t", "--target", required=True,
                   help="Hostname or IP address of the authorised target.")
    group = p.add_mutually_exclusive_group()
    group.add_argument("-p", "--ports", default="1-1024",
                       help="Ports: '22,80,443' or '1-1024' (default: 1-1024).")
    group.add_argument("--top", action="store_true",
                       help="Scan a curated list of common ports instead.")
    p.add_argument("--threads", type=int, default=200,
                   help="Concurrent connections (default: 200).")
    p.add_argument("--timeout", type=float, default=1.0,
                   help="Per-port connection timeout in seconds (default: 1).")
    p.add_argument("--banner", action="store_true",
                   help="Grab service banners from open ports.")
    p.add_argument("--json", metavar="FILE", help="Write results as JSON.")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Suppress the banner and info logging.")
    p.add_argument("-v", "--version", action="version",
                   version=f"%(prog)s {__version__} by {__author__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format=f"{C.DIM}[%(asctime)s]{C.RESET} %(message)s",
        datefmt="%H:%M:%S",
    )

    if not args.quiet:
        print(BANNER)

    # Resolve the target up front so we fail fast on typos.
    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        log.error("Could not resolve host '%s'.", args.target)
        return 2

    try:
        ports = TOP_PORTS if args.top else parse_ports(args.ports)
    except ValueError as exc:
        log.error("Invalid port specification: %s", exc)
        return 2

    if args.threads < 1:
        log.error("--threads must be >= 1")
        return 2

    log.info("Target %s (%s) - scanning %d port(s) with %d threads",
             args.target, ip, len(ports), args.threads)
    print(C.DIM + "-" * 52 + C.RESET)

    start = datetime.datetime.now()
    try:
        open_ports = run_scan(ip, ports, args.threads, args.timeout,
                              args.banner)
    except KeyboardInterrupt:
        return 130
    elapsed = (datetime.datetime.now() - start).total_seconds()

    print(C.DIM + "-" * 52 + C.RESET)
    if open_ports:
        print(f"{C.GREEN}{C.BOLD}[+] {len(open_ports)} open port(s){C.RESET} "
              f"found in {elapsed:.2f}s")
    else:
        print(f"{C.YELLOW}[-] No open ports found in {elapsed:.2f}s "
              f"(host may be filtered).{C.RESET}")

    export(args.target, ip, open_ports, len(ports), elapsed, args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
