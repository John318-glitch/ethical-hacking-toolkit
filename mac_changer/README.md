# mac_changer — MAC Address Changer

Change, randomise, and restore the hardware (MAC) address of a Linux network
interface. Part of the **Ethical Hacking Toolkit** by Yehia Hamad.

## What it does

Every network card ships with a MAC address burned in by the manufacturer.
`mac_changer` rewrites that address on a running Linux interface (via `ip` or
`ifconfig`). This is a legitimate privacy and testing technique:

- **Privacy** — defeat MAC-based tracking and device fingerprinting on public
  Wi-Fi.
- **Testing** — verify how *your own* network's MAC filtering / access control
  reacts to a changed address.
- **Lab hygiene** — reset interface identity between experiments.

The change is **not persistent** — a reboot restores the factory MAC. The tool
also saves the original address the first time it touches an interface, so
`--restore` always puts it back exactly as it was.

## Usage

```bash
# Show the current (and saved original) MAC
sudo python3 mac_changer.py -i eth0 --show

# Set a specific address
sudo python3 mac_changer.py -i eth0 -m 00:11:22:33:44:55

# Set a random, well-formed address
sudo python3 mac_changer.py -i eth0 --random

# Random address that keeps a given vendor OUI (e.g. look like a VMware NIC)
sudo python3 mac_changer.py -i eth0 --random --vendor-prefix 00:0C:29

# Put it back to factory
sudo python3 mac_changer.py -i eth0 --restore
```

Run `python3 mac_changer.py --help` for every option.

## My additions beyond the course version

The course exercise set a hard-coded MAC with `ifconfig`. I turned it into a
safe, repeatable utility:

- **Correct random MACs** — a plain `--random` forces the address to be
  *unicast* and *locally administered* (the `0x02` bit), which is the right way
  to mint an address that won't collide with a real vendor range.
- **Save / restore workflow** — the factory MAC is remembered in a small state
  file so `--restore` is always available, even days later.
- **Vendor-prefix spoofing** — `--vendor-prefix` keeps a chosen OUI so the
  interface can be made to *look* like a specific vendor's hardware for lab
  testing.
- **Robust input** — accepts `AA:BB:..`, `AA-BB-..` or `aabbccddeeff` and
  normalises them; validates before touching the interface.
- **`ip` **and** `ifconfig` support**, a no-op guard when the MAC is already
  set, a read-back verification step, and a clear root-privilege check.

## Requirements

- Linux with `iproute2` (`ip`) or `net-tools` (`ifconfig`)
- Root / sudo privileges
- Python 3.8+ (standard library only)

## ⚠️ Authorised use only

Change the MAC only on devices you **own** or are **authorised to administer**.
Impersonating another device to bypass access controls you don't own may be
illegal. See the repository [DISCLAIMER](../DISCLAIMER.md).
