# netscan — ARP Network Scanner

Local-network host discovery built with Python + [scapy](https://scapy.net/).
Part of the **Ethical Hacking Toolkit** by Yehia Hamad.

## What it does

`netscan` broadcasts ARP *who-has* requests across a target subnet and lists
every device that replies. Because any host on a local Ethernet/Wi-Fi segment
**must** answer ARP in order to communicate, this discovers live hosts even
when they are configured to drop ICMP (ping) — a very common defensive
setting. It is the first step of any internal assessment: *know what's on the
wire before you touch it.*

For each host it reports the **IP**, **MAC**, best-effort **vendor** (from the
MAC's OUI prefix), and optionally the **reverse-DNS hostname**.

## Why ARP instead of ping?

| Method | Sees ping-silent hosts? | Scope | Needs root? |
|--------|:-----------------------:|-------|:-----------:|
| ICMP ping sweep | ❌ | routable | no |
| TCP/UDP probe | partial | routable | sometimes |
| **ARP sweep (this tool)** | ✅ | local segment only | yes |

ARP operates at layer 2, so it is both fast and hard to hide from — but it is
limited to your own broadcast domain, which is exactly the scope of an
authorised internal scan.

## Usage

```bash
# Basic sweep of a /24
sudo python3 netscan.py -t 192.168.1.0/24

# Resolve hostnames and save a report
sudo python3 netscan.py -t 192.168.1.0/24 --resolve --json hosts.json

# Pick an interface, be patient, export CSV
sudo python3 netscan.py -t 10.0.0.0/24 -i eth0 --timeout 3 --csv out.csv
```

Run `python3 netscan.py --help` for every option.

## My additions beyond the course version

The original course exercise simply printed IP/MAC pairs. I extended it into a
reusable recon utility:

- **Vendor identification** from the MAC OUI (uses scapy's manufacturer DB when
  present, falls back to a small built-in table so it still works offline).
- **Reverse-DNS resolution** (`--resolve`) to turn addresses into names.
- **Structured export** to JSON (with scan metadata) and CSV for reporting.
- **A real CLI** with `argparse`: target validation, interface/timeout/retry
  flags, quiet mode and `--version`.
- **Quality-of-life polish**: colourised table output that degrades gracefully
  when piped, a numeric IP sort, lazy scapy import so `--help` works without
  root, and a friendly privilege check.

## Requirements

- Python 3.8+
- `scapy` (`pip install scapy`)
- Root / administrator privileges (raw sockets)
- Linux recommended (built and tested on Kali Linux)

## ⚠️ Authorised use only

Only scan networks you **own** or are **explicitly authorised** to assess.
Unauthorised scanning may be illegal. See the repository
[DISCLAIMER](../DISCLAIMER.md).
