# Ethical Hacking Toolkit

A small collection of Python network-security tools I built while completing
the **Complete Ethical Hacking Bootcamp: Zero to Mastery**, then extended into
reusable command-line utilities with proper CLIs, structured reporting and
documentation.

> **Author:** Yehia Hamad — B.Sc. Computer Science, Beirut Arab University
> **Context:** Senior project / internship-substitute portfolio
> **Scope:** Reconnaissance & network utilities for **authorised** testing only

---

## Why these tools?

The three phases at the start of any penetration test are *discovery*,
*enumeration*, and *preparing your own identity on the network*. Rather than
only running existing tools like Nmap, I rebuilt the core ideas from scratch to
prove I understand the protocols underneath them — then polished each one into
something I'd actually keep in my own kit.

| Tool | Phase | What it demonstrates |
|------|-------|----------------------|
| [**netscan**](network_scanner/) | Host discovery | Layer-2 ARP, raw sockets, OUI vendor lookup, reverse DNS |
| [**portscan**](port_scanner/) | Enumeration | TCP handshakes, thread pools, service/banner fingerprinting |
| [**mac_changer**](mac_changer/) | Identity / anti-tracking | Interface management, MAC semantics, safe save/restore |

Each tool lives in its own folder with a dedicated README explaining what it
does, how to run it, and specifically **what I added beyond the course
version**.

## Quick start

```bash
# Clone and enter the toolkit
git clone <your-repo-url> ethical-hacking-toolkit
cd ethical-hacking-toolkit

# Install the one external dependency (only netscan needs it)
pip install -r requirements.txt

# Try each tool's help
python3 network_scanner/netscan.py --help
python3 port_scanner/portscan.py  --help
python3 mac_changer/mac_changer.py --help
```

`portscan` and `mac_changer` use only the Python standard library.
`netscan` needs `scapy` and root privileges for raw ARP.

## Design principles I applied across all three

- **Fail safe and fail early** — target/MAC/port validation before any action.
- **Least surprise** — consistent `argparse` CLIs, `--help`, `--version`,
  `--quiet`, colour that degrades gracefully when piped.
- **Reportable output** — JSON/CSV export with run metadata, because findings
  are only useful if you can hand them to someone.
- **Honest trade-offs** — e.g. a `connect()` scan instead of a stealth SYN
  scan so the tool stays portable and privilege-free; documented, not hidden.

## Tech stack

Python 3 · scapy · sockets · threading · argparse · subprocess / iproute2

## ⚠️ Legal & ethical use

These tools are for **education** and for testing systems you **own** or are
**explicitly authorised** to assess. Read [DISCLAIMER.md](DISCLAIMER.md) before
use. Unauthorised scanning, interception or impersonation is illegal in most
jurisdictions and is never endorsed by this project.

## License

[MIT](LICENSE) — with the ethical-use expectation described in the disclaimer.
