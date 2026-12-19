# netscan

A command-line tool that finds every device on your network, shows which ports
and services are open, and explains **where security can be improved**, with a
suggested fix for each problem.

It runs [nmap](https://nmap.org), combines the results with what your machine
already knows about the network, and turns them into a report in plain English.

- **One file, no Python packages:** only the standard library, plus `nmap` and `iproute2`
- **Findings ranked by severity**, from CRITICAL to LOW, each with a fix
- **Careful by default:** no password attempts and no online lookups unless you ask for them
- **Reports** as text, CSV or JSON
- **Works unattended:** an exit code for cron or CI when a finding is too severe

> [!WARNING]
> Only scan networks you own or have **written permission** to scan. Scanning
> someone else's network without permission can be illegal.

## Example output

Part of a report, made from the fictional scan in [`tests/fixtures`](tests/fixtures):

```text
 SECURITY OVERVIEW - where to improve
------------------------------------------------------------------------------
 CRITICAL: 1   HIGH: 2   MEDIUM: 4   LOW: 0   (2 of 2 devices have findings)
 CRITICAL  10.0.0.5         camera                            6 finding(s)
 MEDIUM    10.0.0.1         gw                                1 finding(s)
 Based only on the ports scanned. No passwords were tried. No CVE-database lookup was done.
 A device with no findings is not proven safe.

 SECURITY FINDINGS BY DEVICE
------------------------------------------------------------------------------

 10.0.0.5        camera
   CRITICAL 1883/tcp: MQTT broker accepts anonymous subscribers and is leaking messages.
            Fix: Turn on authentication and ACLs now.
   HIGH     23/tcp: Telnet is enabled: logins and commands travel unencrypted.
            Fix: Disable Telnet in the device settings; use SSH or HTTPS instead.
   HIGH     21/tcp: FTP allows anonymous login (no password).
            Fix: Turn off anonymous access.
   MEDIUM   21/tcp: FTP is enabled: passwords travel unencrypted.
            Fix: Disable FTP, or use SFTP/FTPS.
   MEDIUM   1883/tcp: MQTT broker is reachable from the network.
            Fix: Require a username/password and restrict who can connect.
   MEDIUM   143/tcp: Mail service (IMAP) is reachable in cleartext; logins can be sniffed unless STARTTLS is enforced.
            Fix: Require TLS/STARTTLS, or restrict the service to trusted hosts.

 10.0.0.1        gw
   MEDIUM   1900/tcp: UPnP Internet Gateway (port-forwarding) service is exposed.
            Fix: Disable UPnP on the router unless a device truly needs it; it lets any LAN app open firewall holes.
```

## Getting started

You need Linux (built for Ubuntu) and Python 3.7 or newer.

```bash
sudo apt update && sudo apt install -y git nmap iproute2
git clone https://github.com/Adriaan-Cloet/networkScan.git
cd networkScan

# Which devices are on my network? (quick, no security check)
sudo python3 netscan.py

# Full audit: ports, services, OS and security findings
sudo python3 netscan.py --full
```

Run it with `sudo`. Without it the scan still works, but you lose MAC addresses
and OS detection.

## Common commands

| I want to... | Command |
|---|---|
| See which devices are online | `sudo python3 netscan.py` |
| Audit my network | `sudo python3 netscan.py --full` |
| Also reach IoT devices and databases | `sudo python3 netscan.py --full --top 1000` |
| Check every TCP port of one device | `sudo python3 netscan.py 192.168.1.50 --full --ports 1-65535` |
| Include UDP ports (DNS, SNMP) | `sudo python3 netscan.py 192.168.1.1 --full --ports T:22,80,443,U:53,U:161` |
| Scan several networks | `sudo python3 netscan.py 192.168.1.0/24 10.10.0.0/24 --full` |
| Skip a device | `sudo python3 netscan.py --full --exclude 192.168.1.10` |
| Go easy on fragile devices | `sudo python3 netscan.py --full --no-audit` |
| Save the full report | `sudo python3 netscan.py --full --out report.txt --csv report.csv` |

The screen shows a short view. `--out` always writes the full detail per device,
and `--full-output` shows it on screen.

## What it checks

| Area | Examples |
|---|---|
| Remote access | Telnet, outdated or weak SSH, exposed RDP, VNC without a password |
| File sharing | Anonymous or unencrypted FTP, SMBv1, guest access, open NFS and rsync shares |
| Web and TLS | Logins over plain HTTP, open setup pages, old TLS versions, weak ciphers, expired certificates |
| Databases | Exposed databases, Redis and MongoDB without a password |
| IoT and network | MQTT brokers that leak messages, UPnP port forwarding, default SNMP community |
| Mail and printing | Unencrypted POP3, IMAP and SMTP, open raw printing |
| Known flaws | Results from nmap's checks for flaws such as MS17-010 and Heartbleed |

| Severity | Meaning |
|---|---|
| CRITICAL | Someone on the network can take over the device or read its data now |
| HIGH | Serious exposure, such as Telnet or anonymous FTP |
| MEDIUM | Weak configuration or an outdated service |
| LOW | A chance to harden the device further |

## Opt-in checks

These do more than observe, so they are off by default. All of them need `--full`.

| Option | What it does | Keep in mind |
|---|---|---|
| `--cve` | Looks up known CVEs for the detected versions | Sends service names and versions to vulners.com |
| `--check-defaults` | Tries known vendor default logins on web admin pages | Makes real login attempts |
| `--check-defaults-all` | Also tries common logins on SSH, Telnet, FTP, SNMP, VNC and databases | **Intrusive:** shows up in logs and can lock accounts |

A CVE match is based on the version number only. Vendors sometimes fix a flaw
without changing that number, so treat a match as a lead to verify.

## How it works

1. **Discover:** finds the networks your machine is connected to, skipping Docker and VM interfaces.
2. **Scan:** runs nmap and reads its XML output.
3. **Enrich:** adds hostnames, MAC vendors, IPv6 addresses and devices from the neighbour cache.
4. **Audit:** checks each device against a set of rules that produce a severity, a problem and a fix.
5. **Report:** prints the result and writes the files you asked for.

Names and banners come from devices you may not trust, so control characters are
stripped before they reach your terminal.

## Scheduled scans and client reports

With `--fail-on`, the exit code is `2` when a finding reaches the chosen severity,
`0` when none does and `1` on an error:

```bash
sudo python3 netscan.py --full --top 1000 --out nightly.txt --fail-on high
```

With `--client`, the client's name is added to the report and only you can read
the files:

```bash
sudo python3 netscan.py 10.0.10.0/24 --full --client "Client name" --out client.txt
```

Reports contain real network data. The `.gitignore` keeps them out of git.

## Limitations

- **This is not a penetration test, and a device with no findings is not proven safe.**
- Only the scanned ports are judged. The default is the 100 most common TCP ports.
- UDP is only scanned when you add `U:` ports to `--ports`.
- Only IPv4 networks are detected automatically. Give IPv6 addresses yourself, in a separate run.
- MAC addresses and vendors are only visible on your own network segment, not across a router or VPN.
- The TLS check opens many connections. Use `--no-audit` on fragile devices.
- It only runs on Linux, because it reads network information with `ip`.

## Tests

The audit rules are tested with `pytest`. The tests need no network and no nmap:

```bash
python3 -m pip install pytest   # in a virtual environment
python3 -m pytest
```

## All options

<details>
<summary>Show every option</summary>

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
| `--cve` | Look up known CVEs online. **Sends service names and versions to vulners.com.** See [Opt-in checks](#opt-in-checks). |
| `--check-defaults` | Try known vendor **default logins** on web admin pages. Only with permission. See [Opt-in checks](#opt-in-checks). |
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

</details>

## License

[MIT](LICENSE)
