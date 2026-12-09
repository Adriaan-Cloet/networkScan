# netscan.py

Find every device on a network and report what each one is, what ports it has
open, and **where its security can be improved** — in plain English, with a
suggested fix for each problem.

Built for Ubuntu/Linux. Standard-library Python only. Needs `nmap` and `iproute2`.

```bash
sudo apt update && sudo apt install -y nmap iproute2
chmod +x netscan.py
```

> Only scan networks you own or have **written permission** to scan.

---

## Quick start

```bash
# 1. What's on my network? (fast, no security check)
sudo python3 netscan.py

# 2. Full audit: ports, services, OS, and security findings
sudo python3 netscan.py --full

# 3. Full audit saved to files (keep the detailed .txt for your records)
sudo python3 netscan.py --full --out report.txt --csv report.csv
```

Run with `sudo`. Without it, nmap falls back to TCP-connect scanning and you lose
MAC addresses and OS detection.

---

## What the output looks like

By default the screen shows a **brief** view, three parts:

1. **SUMMARY** — one row per device (IP, MAC, vendor, OS guess, open-port count).
2. **SECURITY OVERVIEW** — devices that have findings, worst first, with counts
   of CRITICAL / HIGH / MEDIUM / LOW.
3. **SECURITY FINDINGS BY DEVICE** — each problem and a one-line fix.

The long per-device detail (every port, service version, TLS cert, raw script
output) is **not** shown on screen by default. To see it:

- `--full-output` — print the full detail on screen, or
- `--out report.txt` — the file **always** contains the full detail, even while
  the screen stays brief.

### Severity

| Level | Meaning |
|-------|---------|
| CRITICAL | Someone on the network can take over the device now (e.g. no-password VNC, default login, confirmed exploitable flaw). |
| HIGH | Serious exposure (Telnet, anonymous FTP, SMBv1, open setup page). |
| MEDIUM | Weak config or outdated service (old TLS, exposed database, old SSH). |
| LOW | Hardening opportunity (plain HTTP page, raw printing open, SMB signing not required). |

Checks include: Telnet / anonymous & cleartext FTP, plain-HTTP logins, open setup
pages, old/weak SSH, outdated TLS and weak ciphers, expired or weak certificates,
RDP/VNC exposure (and no-password VNC), exposed databases, Redis/MongoDB without
auth, **MQTT brokers** (and anonymous message leaks), **UPnP/IGD port-forwarding**,
**cleartext mail (POP3/IMAP/SMTP)**, NFS/rsync open shares, SNMP default community,
raw printing, SMBv1 / guest SMB / unsigned SMB, and confirmed-vulnerable results
from nmap's safe `*-vuln-*` scripts.

**A device with no findings is not proven safe** — see *Limits* below.

---

## Common tasks

```bash
# Scan a specific network / host / range
sudo python3 netscan.py 192.168.1.0/24
sudo python3 netscan.py 192.168.1.50
sudo python3 netscan.py 192.168.1.1-50

# Only one interface
sudo python3 netscan.py --iface eth0 --full

# Scan more ports (reaches services like MQTT, Redis, databases)
sudo python3 netscan.py --full --top 1000

# Deep-dive one host: all 65535 TCP ports
sudo python3 netscan.py 192.168.1.50 --full --ports 1-65535 --rate 500

# Quiet down on fragile equipment (skips the security checks)
sudo python3 netscan.py --full --no-audit

# Exclude a host from being scanned or reported
sudo python3 netscan.py --full --exclude 192.168.1.10
```

---

## Deeper security checks (opt-in)

These need `--full` and are **off by default** because they do more than observe.

### `--cve` — online CVE lookup

```bash
sudo python3 netscan.py --full --cve
```

Runs nmap's `vulners` script: it sends the detected **service names and versions**
(e.g. `OpenSSH 6.6.1p1`) to **vulners.com** and lists known CVEs with CVSS scores.

- Leaves your network — don't use it on a client's network without their OK.
- Matches on the version string only. A vendor may have **back-ported** the fix
  without changing the version, so a listed CVE is a *lead to verify*, not proof.

### `--check-defaults` — default-password check

```bash
sudo python3 netscan.py --full --check-defaults
```

Runs nmap's `http-default-accounts`: tries **known vendor default logins**
(admin/admin, etc.) against web admin pages, one request each. It is **not** a
brute-force and won't lock accounts on typical gear. A hit is a CRITICAL finding.

---

## Scanning a client's network

1. Get **written permission** first — which ranges, and when.
2. Connect to their network, then:

```bash
sudo python3 netscan.py --full --top 1000 --client "Client name" --out client.txt --csv client.csv

# other VLANs / subnets
sudo python3 netscan.py 10.0.10.0/24 10.0.20.0/24 --full --client "Client name" --out client.txt
```

`--client "Name"`:
- puts the name in the report header, and
- creates the output files **readable by you only** (`chmod 600`).

Across a router or VPN there are no MAC addresses or vendors (those only appear on
the local segment). The script warns you if any target is a public IP range.

---

## Scheduled / unattended runs

`--fail-on` makes the script usable from cron or CI: it exits `2` when a finding
reaches the chosen severity, `0` when clean, and `1` only on an error.

```bash
# nightly: write a report, and alert (non-zero exit) if anything HIGH+ appears
sudo python3 netscan.py --full --top 1000 --out /var/log/netscan/$(date +%F).txt --fail-on high
```

## Tests

The audit logic is pure and covered by a `pytest` suite (no network, no nmap):

```bash
python3 -m pytest        # from the project root
```

## Output files

| Flag | Contents |
|------|----------|
| `--out FILE`  | Full plain-text report (always detailed). |
| `--csv FILE`  | One row per device incl. a `findings` column — open in a spreadsheet. |
| `--json FILE` | Machine-readable, incl. a structured `findings` list per device. |

---

## Options reference

| Option | What it does |
|--------|--------------|
| `--full` | Port scan + service/version + OS detection + NSE scripts + security audit. |
| `--top N` | With `--full`: scan the N most common TCP ports (default 100). |
| `--ports SPEC` | Explicit nmap port spec, e.g. `22,80,443,1-1024` or `T:22,U:53,U:161`. |
| `--no-audit` | With `--full`: skip the security checks entirely. |
| `--cve` | With `--full`: online CVE lookup via vulners.com. |
| `--check-defaults` | With `--full`: try known default logins on web UIs. |
| `--full-output` | Print the long per-device detail on screen (default is brief). |
| `--fail-on LEVEL` | Exit with code 2 if any finding is at/above `critical\|high\|medium\|low` (for cron/CI). |
| `--client NAME` | Label the report and restrict output files to your user only. |
| `--iface IF` | Only networks on this interface (repeatable). |
| `--exclude IP/CIDR` | Never scan or report this (repeatable). |
| `--no-osdetect` | Skip OS detection. |
| `--no-dns` / `--no-arp` | Skip extra DNS / ARP-cache enrichment. |
| `--no-ping` | Treat every host as up (`-Pn`). |
| `--scripts LIST` | Override the NSE script list (`none` to disable). |
| `--timing 0-5` | nmap timing template (default 4). |
| `--rate N` | nmap `--min-rate`. |
| `--host-timeout T` | nmap `--host-timeout`, e.g. `30m`. |
| `--out` / `--csv` / `--json` | Write report files (see above). |
| `--full-output` / `-v` / `--no-color` | Screen detail / nmap's own output / no colours. |

Run `python3 netscan.py -h` for the complete list.

---

## Limits — read before trusting "no findings"

- **Not a full penetration test.** No real exploits are run and (unless `--cve`)
  no CVE database is consulted. The findings come from open ports, service
  versions, and safe read-only scripts.
- **Only scanned ports are judged.** The default is the top 100 TCP ports; use
  `--top 1000` or `--ports` to look wider. A closed/filtered port is invisible here.
- **No password testing** beyond the opt-in `--check-defaults` default-login check.
- **`--cve` matches version strings**, which back-ported fixes can make look
  worse than reality — verify before acting.
- The TLS cipher check (`ssl-enum-ciphers`) opens many connections; nmap labels it
  *intrusive*. Use `--no-audit` on fragile hardware.
