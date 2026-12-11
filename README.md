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

## Cheat sheet — which command do I run?

Pick the row that matches what you want. Copy the command as-is.

| I want to… | Command |
|------------|---------|
| **See what's on my network** (fast, no security check) | `sudo python3 netscan.py` |
| **Audit my network** (ports, services, OS, findings) | `sudo python3 netscan.py --full` |
| **Thorough audit** — also reach IoT, Redis, databases | `sudo python3 netscan.py --full --top 1000` |
| **Audit one device**, every TCP port | `sudo python3 netscan.py 192.168.1.50 --full --ports 1-65535` |
| **Save a report** to keep or share | `sudo python3 netscan.py --full --out report.txt --csv report.csv` |
| **Also list known CVEs** (sends versions to vulners.com) | `sudo python3 netscan.py --full --top 1000 --cve` |
| **Also test web default logins** (admin/admin on web UIs) | `sudo python3 netscan.py --full --check-defaults` |
| **Also test SSH/FTP/DB default logins** ⚠️ intrusive | `sudo python3 netscan.py --full --check-defaults-all` |
| 🔭 **The fullest scan possible** (slow + intrusive) | `sudo python3 netscan.py --full --ports 1-65535 --cve --check-defaults-all` |
| **Fast pass over a big subnet** | `sudo python3 netscan.py 10.0.0.0/16 --full --top 20 --rate 2000` |
| **Scan a client's network**, locked-down report | `sudo python3 netscan.py --full --top 1000 --client "Name" --out client.txt` |

### The 4 flags that decide how much it does

Almost every scan is built from these. Everything else is tuning or output.

1. **`--full`** — the master switch. Without it you only get a list of live
   devices. **With it** you get ports, service versions, OS detection, NSE
   scripts and the security audit. *If in doubt, use `--full`.*
2. **`--top N` / `--ports SPEC`** — *how many ports.* Default is the top 100 TCP
   ports. `--top 1000` reaches IoT/databases; `--ports 1-65535` checks all of
   them (slower); `--ports T:22,U:53,U:161` adds UDP.
3. **`--cve`** — *check versions against the online CVE database.* Leaves your
   network (sends service/version strings to vulners.com).
4. **`--check-defaults` / `--check-defaults-all`** — *try default passwords.*
   The first is web-UIs-only and safe; the second (⚠️ intrusive) also tries
   SSH/Telnet/FTP/SNMP/databases and can lock accounts.

`--cve`, `--check-defaults` and `--check-defaults-all` are **opt-in** and all
require `--full`. See *Deeper security checks* for the details.

---

## What the output looks like

While nmap runs, a progress bar shows the current phase, percentage, time left
and hosts done:

```
  Service scan                 [#############       ]  66.7%  0:00:04 left    elapsed 0:00:07, 0 hosts done (1 up)
```

A `--full` scan goes through several phases (ping, port scan, service scan, OS
detection, scripts), and the bar restarts for each one. It only appears in a
terminal; use `--no-progress` to hide it or `-v` to see nmap's raw output instead.

When the scan is done, the screen shows a **brief** view by default, in three parts:

1. **SUMMARY** — one row per device (IP, MAC, vendor, OS guess, open-port count).
2. **SECURITY OVERVIEW** — devices that have findings, worst first, with counts
   of CRITICAL / HIGH / MEDIUM / LOW.
3. **SECURITY FINDINGS BY DEVICE** — each problem and a one-line fix.

The long per-device detail is **not** shown on screen by default. Per device it
has: IP(s), MAC + vendor, IPv6 addresses from the neighbour cache, hostnames (and
*where* each name came from), nmap state/reason, a TTL-based OS family hint, nmap's
OS match with confidence, open ports with service/product/version, NSE script
output (SMB domain, UPnP model, SSH host keys, TLS cert…), TCP latency, and a
plain-English "looks like" guess (router / printer / NAS / Windows RDP / MQTT /
camera…). To see it:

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

## More examples

(The most common commands are in the *Cheat sheet* above — these cover the rest.)

```bash
# Pick what to scan: a network, a single host, a range, or several at once
sudo python3 netscan.py 192.168.1.0/24
sudo python3 netscan.py 192.168.1.50
sudo python3 netscan.py 192.168.1.1-50
sudo python3 netscan.py 192.168.1.0/24 10.10.0.0/24 --full

# Limit to one interface
sudo python3 netscan.py --iface eth0 --full

# Include some UDP ports (DNS, SNMP) alongside TCP
sudo python3 netscan.py 192.168.1.1 --full --ports T:22,80,443,U:53,U:161

# Run only specific NSE scripts instead of the default set
sudo python3 netscan.py --iface wlan0 --full --scripts smb-os-discovery,upnp-info

# IPv6 (not auto-detected; give addresses explicitly)
sudo python3 netscan.py fe80::1%eth0 --full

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

This covers **web admin UIs only** — it does not test SSH, Telnet, FTP, SNMP or
databases. For those, see `--check-defaults-all` below.

### `--check-defaults-all` — broad default-login check (INTRUSIVE)

```bash
sudo python3 netscan.py --full --check-defaults-all
```

Everything `--check-defaults` does, **plus** nmap's `*-brute` scripts against
SSH, Telnet, FTP, SNMP and common databases (MySQL, MS-SQL, PostgreSQL, Oracle),
as well as VNC, rsync and rlogin. These try nmap's built-in list of
**default/common credentials**.

> ⚠️ **This is intrusive.** It makes many real login attempts, shows up in the
> target's logs, and **can lock accounts out**. To keep it bounded it stops at
> the first valid login per service and retries once (`brute.firstonly`,
> `brute.retries=1`), but you should still only run it against networks you are
> **authorised** to test. The script prints a warning before it starts.

Scripts that aren't installed on your machine are skipped with a notice rather
than failing the scan. Any working login is reported as a CRITICAL finding
naming the service and the account found (e.g. `root:toor`).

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

Every option the script accepts, grouped by purpose. Options can be combined
freely unless a row says otherwise. `python3 netscan.py -h` prints the same list.

### What to scan

| Option | What it does |
|--------|--------------|
| `TARGET ...` | What to scan: a network (`192.168.1.0/24`), an IP (`192.168.1.50`), a range (`192.168.1.1-50`) or a hostname. Give several separated by spaces. **Default:** every IPv4 network this machine is connected to. IPv4 and IPv6 targets need separate runs. |
| `--iface IF` | Only auto-detect networks on this interface, e.g. `wlan0` (repeatable). With sudo and one interface, nmap is also forced to use it. Docker/libvirt interfaces are skipped unless you name them here. |
| `--exclude IP/CIDR` | Never scan or report this host or network (repeatable). |

### How deep to scan

| Option | What it does |
|--------|--------------|
| *(none)* | Quick scan: host discovery only (which devices are up), no ports. |
| `--full` | Port scan + service/version detection + OS detection + NSE scripts + security audit. Slower. |
| `--top N` | With `--full`: scan the N most common TCP ports. **Default 100.** Use `1000` to reach MQTT, Redis, databases. |
| `--ports SPEC` | With `--full`: exact ports instead of `--top`, e.g. `22,80,443`, `1-65535` or `T:22,U:53,U:161`. `U:` (UDP) **needs sudo**. |
| `--no-osdetect` | Skip OS detection. (Without sudo it is skipped anyway.) |
| `--scripts LIST` | Replace the default NSE script list with your own, comma-separated. `none` runs no scripts. Fewer scripts means fewer findings. |
| `--traceroute` | Also trace the route to each host. **Needs sudo.** |

### Security checks (all need `--full`)

| Option | What it does |
|--------|--------------|
| *(default)* | The security audit runs automatically with `--full`. |
| `--no-audit` | Skip the security checks and findings, e.g. on fragile equipment. |
| `--cve` | Look up known CVEs online. **Sends service names and versions to vulners.com.** See *Deeper security checks*. |
| `--check-defaults` | Try known vendor **default logins** on web admin pages. Only with permission. See *Deeper security checks*. |
| `--check-defaults-all` | **Intrusive.** Also try default/common logins against SSH, Telnet, FTP, SNMP and databases. Can lock accounts; only with authorisation. Implies `--check-defaults`. |
| `--fail-on LEVEL` | Exit with code `2` if any finding is at or above `critical`, `high`, `medium` or `low`. For cron/CI. |

### Device details (enrichment)

| Option | What it does |
|--------|--------------|
| `--no-dns` | Skip reverse/forward DNS lookups for hostnames. `/etc/hosts` is still used. |
| `--no-arp` | Don't read the local ARP/neighbour cache. Also stops adding devices that are only in that cache. |
| `--oui FILE` | Extra MAC-vendor file to recognise device makers (repeatable). Its entries win over the built-in ones. |

### nmap tuning

| Option | What it does |
|--------|--------------|
| `--timing 0-5` | nmap timing template, slowest (`0`) to fastest (`5`). **Default 4.** Lower is gentler on the network. |
| `--rate N` | Send at least N packets per second (nmap `--min-rate`), e.g. `1000`. |
| `--host-timeout T` | Give up on a host after this long, e.g. `30m`. |
| `--no-ping` | Treat every address as up and scan it anyway (nmap `-Pn`). Use when devices don't answer pings. Much slower on big ranges. |

### Report files

| Option | What it does |
|--------|--------------|
| `--out FILE` | Plain-text report, always with full per-device detail. |
| `--csv FILE` | One row per device, including a `findings` column. Opens in a spreadsheet. |
| `--json FILE` | Machine-readable, with a structured `findings` list per device. |
| `--client NAME` | Put the client's name in the report header and make the report files readable by you only. |

### Screen output

| Option | What it does |
|--------|--------------|
| `--full-output` | Show the long per-device detail on screen (default is the brief view). |
| `--no-progress` | Hide the progress bar shown while nmap runs. |
| `-v`, `--verbose` | Show nmap's own output instead of the progress bar. |
| `--no-color` | No colours. Setting the `NO_COLOR` environment variable does the same. |
| `-h`, `--help` | Print the list of options and exit. |

---

## Notes & gotchas

- **sudo matters.** As root, nmap can do an ARP scan, a SYN scan and OS detection
  (`-O`): that's where MAC addresses and OS guesses come from. Without root it
  still works, but only sees what a TCP `connect()` can.
- **Only IPv4 is auto-detected.** Pass IPv6 addresses explicitly. A whole /64 is
  too large to sweep, and IPv4 and IPv6 need separate runs.
- **UDP is only scanned when you ask for it**, with `U:` ports in `--ports`.
- **Docker/libvirt interfaces** (`docker0`, `br-*`, `virbr*`, `veth*`, …) are
  skipped during auto-detection to keep the report clean. Name one with `--iface`
  to scan it.
- **VMs, containers and firewalls:** inside a VM or LXC container you only see
  what that namespace can reach. A host with `ufw` enabled is still *seen*, but
  many of its ports show as `filtered`.
- **Timing:** a quick scan of a /24 takes seconds. `--full` on a /24 (100 ports +
  version + OS detection) can take a few minutes. Use `--top 20` for a fast pass,
  `--top 1000` for a thorough one.
- **Linux only:** the script reads network info with `ip` (iproute2), which
  doesn't exist on macOS or Windows.

---

## Limits — read before trusting "no findings"

- **Not a full penetration test.** No real exploits are run and (unless `--cve`)
  no CVE database is consulted. The findings come from open ports, service
  versions, and safe read-only scripts.
- **Only scanned ports are judged.** The default is the top 100 TCP ports; use
  `--top 1000` or `--ports` to look wider. A closed/filtered port is invisible here.
- **No password testing** unless you opt in: `--check-defaults` (web UIs, one
  request each) or `--check-defaults-all` (intrusive login attempts against
  SSH/Telnet/FTP/SNMP/databases). Neither runs by default.
- **`--cve` matches version strings**, which back-ported fixes can make look
  worse than reality — verify before acting.
- The TLS cipher check (`ssl-enum-ciphers`) opens many connections; nmap labels it
  *intrusive*. Use `--no-audit` on fragile hardware.
