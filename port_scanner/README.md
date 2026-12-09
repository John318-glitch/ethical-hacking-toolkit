# portscan — Multithreaded TCP Port Scanner

A fast, portable TCP **connect()** scanner with service and banner detection.
Part of the **Ethical Hacking Toolkit** by Yehia Hamad.

## What it does

`portscan` maps the attack surface of a single authorised host by opening a
full TCP handshake to each requested port and recording which ones accept the
connection. Open ports are optionally fingerprinted by reading their service
banner (e.g. `OpenSSH_8.9`, `nginx/1.24.0`). This is the **enumeration** phase
of a penetration test.

It uses a `connect()` scan rather than a raw SYN scan on purpose: it needs **no
root privileges** and behaves identically on every operating system. That makes
it a little louder than a stealth SYN scan — an honest, deliberate trade-off
for a portable, legal-by-default learning tool.

## Usage

```bash
# Quick scan of common ports
python3 portscan.py -t scanme.nmap.org --top

# Full well-known range, 400 threads, grab banners
python3 portscan.py -t 192.168.1.10 -p 1-1024 --threads 400 --banner

# Specific ports, export a JSON report
python3 portscan.py -t 10.0.0.5 -p 22,80,443,8080 --json report.json
```

Run `python3 portscan.py --help` for every option.

## Sample output

```
[+]    22/tcp open  ssh           SSH-2.0-OpenSSH_8.9p1 Ubuntu
[+]    80/tcp open  http          HTTP/1.1 200 OK | Server: nginx
[+]   443/tcp open  https
----------------------------------------------------
[+] 3 open port(s) found in 0.41s
```

## My additions beyond the course version

The course version scanned ports one at a time in a simple loop. I reworked it
into a tool I'd actually reach for:

- **Thread pool** (`concurrent.futures`) — a /24-worth of ports in well under a
  second instead of minutes, with graceful Ctrl-C cancellation.
- **Service + banner detection** — resolves port → service name and reads
  banners, including an HTTP `HEAD` nudge for web servers that stay silent.
- **Flexible port specs** — `22,80,443`, ranges like `1-1024`, mixes of both,
  plus a curated `--top` preset of high-signal ports.
- **JSON reporting** with scan metadata (target, resolved IP, duration, count).
- **A real CLI** — hostname resolution up front, validation, thread/timeout
  controls, quiet mode, thread-safe colourised output.

## Requirements

- Python 3.8+ (standard library only — no external dependencies)
- Works on Linux, macOS and Windows

## ⚠️ Authorised use only

Only scan hosts you **own** or are **explicitly authorised** to test.
`scanme.nmap.org` is a host the Nmap project provides specifically for scan
practice. Everything else needs written permission. See the repository
[DISCLAIMER](../DISCLAIMER.md).
