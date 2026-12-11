#!/usr/bin/env python3
"""netscan.py -- find the devices on your local network(s) and describe them."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field

# --------------------------------------------------------------------------- #
# colour / output helpers
# --------------------------------------------------------------------------- #
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def bold(t): return _c("1", t)
def dim(t):  return _c("2", t)
def red(t):  return _c("31", t)
def grn(t):  return _c("32", t)
def yel(t):  return _c("33", t)
def cya(t):  return _c("36", t)
def mag(t):  return _c("35", t)
def bcy(t):  return _c("1;36", t)

ANSI_RE = re.compile(r"\033\[[\d;]*m")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def clean(s: str) -> str:
    """Strip control characters: names and banners come from untrusted devices."""
    return CONTROL_RE.sub("", s or "")


def die(msg: str, code: int = 1) -> None:
    print(f"\n{red('[!] ')}{msg}", file=sys.stderr)
    sys.exit(code)


def warn(msg: str) -> None:
    print(f"{yel('[!]')} {msg}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# small utilities
# --------------------------------------------------------------------------- #
MAC_RE = re.compile(r"^([0-9a-f]{2}[:\-.]){5}[0-9a-f]{2}$", re.I)


def norm_mac(raw: str) -> str:
    if not raw:
        return ""
    if not MAC_RE.match(raw.strip()):
        return raw.strip().lower()
    h = re.sub(r"[^0-9a-fA-F]", "", raw)
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).lower()


def is_mac(raw: str) -> bool:
    return bool(raw and MAC_RE.match(raw.strip()))


def sh(cmd: list, timeout: int = 20) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return subprocess.CompletedProcess(cmd, 1, "", "not available")


def ip_sort_key(s: str):
    try:
        return (0, int(ipaddress.ip_address(s).packed))
    except ValueError:
        return (1, s or "")


def trunc(s: str, w: int) -> str:
    s = "" if s is None else str(s)
    if w > 1 and len(s) > w:
        return s[: w - 1] + "~"
    return s.ljust(w)


# --------------------------------------------------------------------------- #
# data model
# --------------------------------------------------------------------------- #
@dataclass
class Port:
    proto: str = ""
    portid: str = ""
    state: str = ""
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    method: str = ""
    conf: str = ""
    tunnel: str = ""
    scripts: list = field(default_factory=list)


@dataclass
class Device:
    ip: str = ""
    mac: str = ""
    vendor: str = ""
    hostnames: set = field(default_factory=set)
    hostname_src: dict = field(default_factory=dict)
    ifaces: set = field(default_factory=set)
    ipv6: set = field(default_factory=set)
    extra_ips: set = field(default_factory=set)
    state: str = ""
    state_reason: str = ""
    ttl: int = 0
    hops: str = ""
    osmatches: list = field(default_factory=list)
    osclasses: list = field(default_factory=list)
    ports: list = field(default_factory=list)
    scripts: list = field(default_factory=list)
    sources: set = field(default_factory=set)
    latency: str = ""
    latency_port: str = ""
    kind: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    def absorb(self, other: "Device") -> None:
        """Merge identity info from a second record of the same physical device."""
        self.hostnames |= other.hostnames
        self.hostname_src.update(other.hostname_src)
        self.ifaces |= other.ifaces
        self.ipv6 |= other.ipv6
        self.sources |= other.sources
        self.vendor = self.vendor or other.vendor
        if other.ip:
            if self.ip and other.ip != self.ip:
                self.extra_ips.add(other.ip)
            else:
                self.ip = self.ip or other.ip
        if not self.mac and other.mac:
            self.mac = other.mac
        self.state = self.state or other.state
        self.state_reason = self.state_reason or other.state_reason
        self.ttl = self.ttl or other.ttl
        self.osmatches += other.osmatches
        self.osclasses += other.osclasses
        have = {(p.proto, p.portid) for p in self.ports}
        self.ports += [p for p in other.ports if (p.proto, p.portid) not in have]
        self.scripts += [x for x in other.scripts if x not in self.scripts]

    @property
    def open_ports(self):
        return [p for p in self.ports if p.state == "open"]

    def all_ips(self):
        s = set()
        if self.ip:
            s.add(self.ip)
        s |= self.extra_ips
        return sorted(s, key=ip_sort_key)


# --------------------------------------------------------------------------- #
# OS facts: local interfaces, networks, gateway, neighbour cache
# --------------------------------------------------------------------------- #
SKIP_IFACE_RE = re.compile(r"^(docker|br-|virbr|veth|lxc|kube|cni|flannel|dummy|tailscale0?|zt)", re.I)


def local_addresses(args) -> list:
    """Return [{ip, prefixlen, iface, mac}] for locally configured IPv4 addresses."""
    addrs = []
    mac_by_iface = {}
    r = sh(["ip", "-j", "-4", "addr", "show", "up"])
    if r.returncode == 0:
        try:
            for entry in json.loads(r.stdout or "[]"):
                ifname = entry.get("ifname", "?")
                if ifname == "lo":
                    continue
                wanted = {i.lower() for i in args.iface}
                if wanted and ifname.lower() not in wanted:
                    continue
                if not wanted and SKIP_IFACE_RE.match(ifname):
                    continue
                for ai in entry.get("addr_info", []):
                    local, plen = ai.get("local"), ai.get("prefixlen")
                    if not local or plen is None or ai.get("scope") == "link":
                        continue
                    try:
                        net = ipaddress.ip_network(f"{local}/{plen}", strict=False)
                    except ValueError:
                        continue
                    if net.num_addresses < 4:
                        continue
                    addrs.append({"ip": local, "prefixlen": plen, "iface": ifname,
                                  "net": net, "mac": mac_by_iface.get(ifname, "")})
        except json.JSONDecodeError:
            pass

    r = sh(["ip", "-j", "link", "show"])
    if r.returncode == 0:
        try:
            for entry in json.loads(r.stdout or "[]"):
                if entry.get("address"):
                    mac_by_iface[entry.get("ifname", "")] = norm_mac(entry["address"])
        except json.JSONDecodeError:
            pass
    for a in addrs:
        a["mac"] = mac_by_iface.get(a["iface"], "")
    return addrs


def default_gateways() -> list:
    r = sh(["ip", "-4", "route", "show", "default"])
    if r.returncode != 0:
        return []
    return re.findall(r"(?:^|\s)via\s+([0-9a-fA-F.:]+)", r.stdout)


def ipv6_by_mac() -> dict:
    """MAC -> [IPv6 addresses] taken from the IPv6 neighbour cache."""
    out = {}
    r = sh(["ip", "-j", "-6", "neigh", "show"])
    if r.returncode != 0:
        return out
    try:
        for entry in json.loads(r.stdout or "[]"):
            m = norm_mac(entry.get("lladdr", ""))
            ip = entry.get("dst") or entry.get("ip")
            if m and ip:
                out.setdefault(m, set()).add(ip)
    except json.JSONDecodeError:
        pass
    return out


def ipv4_neighbour_cache() -> dict:
    """IP -> (MAC, state) from the ARP/IPv4 neighbour cache."""
    out = {}
    r = sh(["ip", "-j", "-4", "neigh", "show"])
    if r.returncode != 0:
        return out
    try:
        for entry in json.loads(r.stdout or "[]"):
            state = entry.get("state") or ""
            if isinstance(state, list):                 # iproute2 returns ["REACHABLE"]
                state = ",".join(state)
            state = state.lower()
            if state in ("failed", "incomplete", ""):
                continue
            m = norm_mac(entry.get("lladdr", ""))
            ip = entry.get("dst") or entry.get("ip")
            if ip and m:
                out[ip] = (m, state)
    except json.JSONDecodeError:
        pass
    return out


def etc_hosts() -> dict:
    """IP -> hostname from /etc/hosts."""
    out = {}
    try:
        with open("/etc/hosts", errors="replace") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    for name in parts[1:]:
                        out.setdefault(parts[0], set()).add(name)
    except OSError:
        pass
    return out


# --------------------------------------------------------------------------- #
# MAC OUI vendor database
# --------------------------------------------------------------------------- #
OUI_CANDIDATES = [
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/share/ieee-data/oui.txt",
    "/var/lib/ieee-data/oui.txt",
]
OUI_JUNK = {"(base 16)", "(hex)", "(ma-l)", "(ma-m)", "(ma-s)", "(ma-c)", "(ci)"}


def load_oui(extra_paths=()) -> dict:
    db = {}
    # later files overwrite earlier ones, so the user's own files go last
    for path in OUI_CANDIDATES[::-1] + list(extra_paths):
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, errors="replace") as fh:
                for line in fh:
                    if not line.strip() or line.lstrip().startswith(("#", "%")):
                        continue
                    parts = [p.strip() for p in re.split(r"\t+", line.rstrip("\n"))]
                    parts = [p for p in parts if p and p.lower() not in OUI_JUNK]
                    if len(parts) >= 2:
                        key = re.sub(r"[^0-9A-Fa-f]", "", parts[0])[:6].upper()
                        if len(key) == 6:
                            db[key] = " ".join(parts[1:])
                            continue
                    m = re.match(r"\s*([0-9A-Fa-f]{2})[:\- ]?([0-9A-Fa-f]{2})[:\- ]?"
                                 r"([0-9A-Fa-f]{2})[\s\t]+(.+)$", line)
                    if m:
                        db[(m.group(1) + m.group(2) + m.group(3)).upper()] = m.group(4).strip()
        except OSError:
            continue
    return db


# --------------------------------------------------------------------------- #
# nmap
# --------------------------------------------------------------------------- #
def find_nmap() -> str:
    nmap = shutil.which("nmap")
    if not nmap:
        die("nmap is not installed.  Run:\n\n    sudo apt update && sudo apt install -y nmap iproute2\n")
    return nmap


def nmap_version(nmap: str) -> str:
    r = sh([nmap, "--version"], timeout=10)
    m = re.search(r"version\s+([\d.]+)", r.stdout or "")
    return m.group(1) if m else "unknown"


def nmap_scripts_dir() -> str:
    for d in ("/usr/share/nmap/scripts", "/usr/local/share/nmap/scripts"):
        if os.path.isdir(d):
            return d
    return ""


DEFAULT_SCRIPTS = [
    "smb-os-discovery",   # Windows/Samba host, domain, time
    "nbstat",              # NetBIOS name table / workgroup
    "upnp-info",           # router / IGD model info
    "http-title",          # web UI title
    "ssl-cert",            # TLS certificate subject/issuer
    "ssh-hostkey",         # SSH host keys (fingerprint / OS hint)
    "dns-nsid",            # DNS server identity
    "snmp-sysdescr",       # only if 161/udp is scanned
]


# extra read-only checks for the security findings: no password guessing, no exploits.
# (nmap files ssl-enum-ciphers under "intrusive" because it opens many connections)
AUDIT_SCRIPTS = [
    "ftp-anon", "smb-protocols", "smb-security-mode", "smb2-security-mode",
    "smb-vuln-ms17-010", "ssl-enum-ciphers", "ssl-heartbleed", "ssh2-enum-algos",
    "rdp-enum-encryption", "vnc-info", "realvnc-auth-bypass", "nfs-showmount",
    "rsync-list-modules", "redis-info", "mongodb-databases", "mqtt-subscribe",
]


# INTRUSIVE: these nmap *-brute scripts actually attempt to log in with nmap's
# built-in list of default/common credentials. They make many login attempts,
# are noisy in logs, and can lock accounts. Only run with --check-defaults-all,
# and only against networks you are authorised to test. Scripts not installed
# on this host are filtered out before nmap runs (see filter_installed).
CRED_SCRIPTS = [
    "ftp-brute", "ssh-brute", "telnet-brute", "snmp-brute",
    "mysql-brute", "ms-sql-brute", "pgsql-brute", "oracle-brute",
    "vnc-brute", "rsync-brute", "rlogin-brute",
]


def filter_installed(scripts: list) -> tuple:
    """Split scripts into (present, missing) against the installed NSE set.

    If the scripts directory can't be located we can't verify, so everything is
    treated as present (nmap itself will complain if a name is wrong) - this
    matches pick_scripts' behaviour and never silently drops a script.
    """
    sdir = nmap_scripts_dir()
    if not sdir:
        return list(scripts), []
    have = {os.path.splitext(f)[0] for f in os.listdir(sdir) if f.endswith(".nse")}
    present = [s for s in scripts if s in have]
    missing = [s for s in scripts if s not in have]
    return present, missing


def max_severity(devices: list) -> str | None:
    """The single worst finding severity across all devices, or None if clean."""
    present = {f.severity for d in devices for f in d.findings}
    for sev in SEVERITIES:                       # SEVERITIES is worst-first
        if sev in present:
            return sev
    return None


def at_or_above(threshold: str, devices: list) -> bool:
    """True if any finding is at least as severe as threshold."""
    worst = max_severity(devices)
    return worst is not None and SEVERITIES.index(worst) <= SEVERITIES.index(threshold)


def pick_scripts(requested: str | None, audit: bool = True) -> list:
    if requested is not None:
        if requested.strip().lower() in ("none", "no", ""):
            return []
        return [s.strip() for s in requested.split(",") if s.strip()]
    wanted = DEFAULT_SCRIPTS + (AUDIT_SCRIPTS if audit else [])
    sdir = nmap_scripts_dir()
    if not sdir:
        return wanted
    have = {os.path.splitext(f)[0] for f in os.listdir(sdir) if f.endswith(".nse")}
    return [s for s in wanted if s in have]


PROGRESS_RE = re.compile(r"^(.+?) Timing: About ([\d.]+)% done(?:; ETC: \S+ \((\S+) remaining\))?")
STATS_RE = re.compile(r"^Stats: (\S+) elapsed; (\d+) hosts completed \((\d+) up\)")


def run_with_progress(cmd: list) -> subprocess.CompletedProcess:
    """Run nmap and draw a one-line progress bar on stderr from its --stats-every output."""
    width = shutil.get_terminal_size((100, 20)).columns - 1
    state = {"elapsed": "0:00:00", "done": "0", "up": "0", "phase": "starting", "pct": 0.0, "left": ""}

    def draw():
        bar = "#" * int(state["pct"] / 5)
        left = f"{state['left']} left" if state["left"] else ""
        main = f"  {state['phase'][:28]:<28} [{bar:<20}] {state['pct']:5.1f}%  {left:<14}"
        info = f"  elapsed {state['elapsed']}, {state['done']} hosts done ({state['up']} up)"
        main = main[:width]
        info = info[:max(0, width - len(main))]
        sys.stderr.write("\r" + main + dim(info) + "\033[K")
        sys.stderr.flush()

    # stderr goes to a file, not a pipe: an unread pipe could fill up and stall nmap
    with tempfile.TemporaryFile(mode="w+") as err:
        proc = subprocess.Popen(cmd + ["--stats-every", "2s"], stdout=subprocess.PIPE,
                                stderr=err, text=True, bufsize=1)
        try:
            draw()
            for raw in proc.stdout:
                line = raw.strip()
                m = STATS_RE.match(line)
                if m:
                    state["elapsed"], state["done"], state["up"] = m.groups()
                    draw()
                    continue
                m = PROGRESS_RE.match(line)
                if m:
                    state["phase"], state["pct"], state["left"] = m.group(1), float(m.group(2)), m.group(3) or ""
                    draw()
            proc.wait()
        finally:
            sys.stderr.write("\r\033[K")                    # clear the progress line
            sys.stderr.flush()
        err.seek(0)
        return subprocess.CompletedProcess(cmd, proc.returncode, "", err.read())


def run_nmap(nmap: str, targets: list, args, is_root: bool, xml_path: str) -> None:
    cmd = [nmap, "-oX", xml_path, f"-T{args.timing}"]
    if args.ipv6:
        cmd.append("-6")
    if args.exclude:
        cmd += ["--exclude", ",".join(args.exclude)]

    if args.full:
        cmd.append("-sS" if is_root else "-sT")          # SYN needs root, fall back to connect()
        if args.ports:
            if "U:" in args.ports:
                cmd.append("-sU")
            cmd += ["-p", args.ports]
        elif args.top:
            cmd += ["--top-ports", str(args.top)]
        cmd += ["-sV", "--version-light"]
        if not args.no_osdetect and is_root:
            cmd += ["-O", "--osscan-limit"]
        elif not args.no_osdetect:
            warn("OS detection (-O) needs root - skipped. Re-run with sudo for OS guesses.")
        scripts = pick_scripts(args.scripts, not args.no_audit)
        extra = []
        if args.check_defaults and "http-default-accounts" not in scripts:
            extra.append("http-default-accounts")      # tries known vendor default logins
        if args.check_defaults_all:
            extra += [s for s in CRED_SCRIPTS if s not in scripts]  # INTRUSIVE brute logins
        if args.cve and "vulners" not in scripts:
            extra.append("vulners")                    # CVE lookup against vulners.com (online)
        present, missing = filter_installed(extra)
        if missing:
            warn("these requested scripts are not installed and were skipped: "
                 + ", ".join(sorted(missing)))
        scripts += present
        if scripts:
            cmd += ["--script", ",".join(scripts)]
        script_args = []
        if args.cve:
            script_args.append("mincvss=4.0")
        if args.check_defaults_all:
            # stop at the first valid login per service and cap the attempts, so
            # the scan stays bounded and is less likely to lock accounts out.
            script_args += ["brute.firstonly=true", "brute.retries=1"]
        if script_args:
            cmd += ["--script-args", ",".join(script_args)]
    else:
        cmd.append("-sn")                                  # ping/host discovery only

    if args.no_ping:
        cmd.append("-Pn")
    if is_root and args.iface and len(args.iface) == 1:
        cmd += ["-e", args.iface[0]]                        # force ARP discovery on that NIC
    if args.traceroute:
        if is_root:
            cmd.append("--traceroute")
        else:
            warn("--traceroute needs root - skipped.")
    if args.host_timeout:
        cmd += ["--host-timeout", args.host_timeout]
    if args.rate:
        cmd += ["--min-rate", str(args.rate)]
    cmd += targets

    print(f"{dim('$')} {' '.join(cmd)}", file=sys.stderr)
    t0 = time.time()

    if args.verbose:
        proc = subprocess.run(cmd)
        if proc.returncode != 0 and not os.path.exists(xml_path):
            die(f"nmap failed (exit {proc.returncode})")
    elif sys.stderr.isatty() and not args.no_progress and os.environ.get("TERM") != "dumb":
        proc = run_with_progress(cmd)
    else:
        with open(os.devnull, "wb") as devnull:
            proc = subprocess.run(cmd, stdout=devnull, stderr=subprocess.PIPE, text=True)

    if proc.returncode != 0 and not os.path.exists(xml_path):
        die("nmap failed:\n" + (proc.stderr or "").strip())
    if proc.returncode != 0 and proc.stderr:
        for line in proc.stderr.strip().splitlines():
            if line.strip():
                warn(line.strip())

    if not os.path.exists(xml_path) or os.path.getsize(xml_path) == 0:
        die("nmap produced no XML output. Try running with sudo.")
    print(dim(f"  scan finished in {time.time() - t0:.1f}s"), file=sys.stderr)


def parse_nmap_xml(path: str) -> list:
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as e:
        die(f"could not parse nmap's XML output: {e}")

    devices = []
    for h in root.findall("host"):
        d = Device()
        d.sources.add("nmap")

        st = h.find("status")
        if st is not None:
            d.state = st.get("state", "")
            d.state_reason = st.get("reason", "")
            ttl = st.get("reason_ttl")
            if ttl and str(ttl).isdigit():
                d.ttl = int(ttl)

        for a in h.findall("address"):
            atype, val, vend = a.get("addrtype", ""), a.get("addr", ""), a.get("vendor", "")
            vend = clean(vend)
            if atype == "ipv4" or (atype == "ipv6" and not d.ip):
                d.ip = val
                d.vendor = vend or d.vendor
            elif atype == "mac":
                d.mac = norm_mac(val)
                d.vendor = vend or d.vendor
            elif val:
                d.extra_ips.add(val)

        hn = h.find("hostnames")
        if hn is not None:
            for n in hn.findall("hostname"):
                name = clean(n.get("name", "")).lower()
                if name:
                    d.hostnames.add(name)
                    d.hostname_src[name] = "nmap"

        dist = h.find("distance")
        if dist is not None and dist.get("value"):
            d.hops = dist.get("value")

        ports = h.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                pd = Port(proto=p.get("protocol", ""), portid=p.get("portid", ""))
                s = p.find("state")
                pd.state = s.get("state", "") if s is not None else ""
                svc = p.find("service")
                if svc is not None:
                    for k in ("name", "product", "version", "extrainfo", "method", "conf", "tunnel"):
                        v = clean(svc.get(k, ""))
                        if v:
                            setattr(pd, k, v)
                for sc in p.findall("script"):
                    pd.scripts.append((sc.get("id", ""), clean(sc.get("output", ""))))
                d.ports.append(pd)

        osel = h.find("os")
        if osel is not None:
            for m in osel.findall("osmatch"):
                d.osmatches.append((clean(m.get("name", "")), m.get("accuracy", "")))
            # nmap nests <osclass> inside <osmatch>
            for oc in osel.iter("osclass"):
                entry = {k: oc.get(k, "") for k in
                         ("type", "vendor", "osfamily", "osgen", "accuracy")}
                if entry not in d.osclasses:
                    d.osclasses.append(entry)

        hs = h.find("hostscript")
        if hs is not None:
            for sc in hs.findall("script"):
                d.scripts.append((sc.get("id", ""), clean(sc.get("output", ""))))

        devices.append(d)
    return devices


# --------------------------------------------------------------------------- #
# enrichment
# --------------------------------------------------------------------------- #
def merge_devices(devices: list) -> list:
    """Combine duplicate records of one address (overlapping targets).

    Keyed on IP, not MAC: several IPs can share a MAC (aliases, proxy ARP) and
    each has its own ports.
    """
    by_key = {}
    for d in devices:
        key = d.ip or d.mac or f"noid:{id(d)}"
        if key in by_key:
            by_key[key].absorb(d)
        else:
            by_key[key] = d
    return list(by_key.values())


def enrich_names(devices: list, do_dns: bool) -> None:
    hosts = etc_hosts()
    for d in devices:
        for ip in d.all_ips():
            for name in hosts.get(ip, ()):
                d.hostnames.add(name.lower())
                d.hostname_src.setdefault(name.lower(), "/etc/hosts")
    if not do_dns:
        return

    def rev(ip):
        try:
            return clean(socket.gethostbyaddr(ip)[0]).lower()
        except (OSError, UnicodeError):
            return None

    def fwd(name):
        try:
            return socket.gethostbyname(name)
        except (OSError, UnicodeError):
            return None

    with ThreadPoolExecutor(max_workers=32) as ex:
        tasks = [(d, ex.submit(rev, ip)) for d in devices for ip in d.all_ips()]
        for d, fut in tasks:
            name = fut.result()
            if name:
                d.hostnames.add(name)
                d.hostname_src.setdefault(name, "reverse DNS")
        # forward-resolve each device's own names (multi-homed boxes, VLANs)
        tasks = [(d, ex.submit(fwd, n)) for d in devices if ":" not in d.ip for n in d.hostnames]
        for d, fut in tasks:
            ip = fut.result()
            # Ubuntu maps the machine's own name to 127.0.1.1: not a real address
            if ip and ip != d.ip and not ipaddress.ip_address(ip).is_loopback:
                d.extra_ips.add(ip)


def target_networks(targets: list) -> list:
    """The targets that are an IP or CIDR (ranges and hostnames are left out)."""
    nets = []
    for t in targets:
        try:
            nets.append(ipaddress.ip_network(t, strict=False))
        except ValueError:
            pass
    return nets


def in_networks(ip: str, nets: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def enrich_from_cache(devices: list, use_arp: bool, nets: list) -> None:
    """Add MACs from the neighbour cache, plus cached hosts inside the targets."""
    if not use_arp:
        return
    by_ip = {d.ip: d for d in devices if d.ip}
    for ip, (mac, state) in ipv4_neighbour_cache().items():
        d = by_ip.get(ip)
        if d:
            d.mac = d.mac or mac
            d.sources.add("arp-cache")
        elif in_networks(ip, nets):
            # a cache entry can be old, so do not claim the host is up
            devices.append(Device(ip=ip, mac=mac, state="unconfirmed",
                                  state_reason=f"arp-cache ({state})", sources={"arp-cache"}))


def mark_local(devices: list, local: list) -> None:
    """nmap reports no MAC for the scanning machine itself, so match on IP."""
    for d in devices:
        for a in local:
            if d.ip == a["ip"]:
                d.mac = d.mac or a["mac"]
                d.ifaces.add(f"{a['iface']} ({a['ip']}/{a['prefixlen']})")


def enrich_ipv6(devices: list) -> None:
    table = ipv6_by_mac()
    for d in devices:
        if d.mac:
            d.ipv6 |= table.get(d.mac, set())


def enrich_vendors(devices: list, oui: dict) -> None:
    for d in devices:
        if d.mac and not d.vendor:
            d.vendor = oui.get(d.mac.replace(":", "")[:6].upper(), "")
            if d.vendor:
                d.sources.add("oui-db")


def enrich_latency(devices: list) -> None:
    def probe(d):
        cands = [p for p in d.open_ports if p.proto == "tcp" and p.portid.isdigit()]
        cands.sort(key=lambda p: int(p.portid))
        for p in cands[:2]:
            t = time.perf_counter()
            try:
                with socket.create_connection((d.ip, int(p.portid)), timeout=1.0):
                    return (time.perf_counter() - t) * 1000, f"{p.proto}/{p.portid}"
            except OSError:
                continue
        return None

    with ThreadPoolExecutor(max_workers=32) as ex:
        futs = {ex.submit(probe, d): d for d in devices if d.ip and d.open_ports}
        for fut in as_completed(futs):
            res = fut.result()
            if res:
                futs[fut].latency = f"{res[0]:.1f} ms"
                futs[fut].latency_port = res[1]


TTL_HINT = lambda ttl: ("Linux/Unix" if ttl <= 64 else "Windows" if ttl <= 128 else "network gear / Solaris") if ttl else ""


def classify(devices: list, gateways: set, local_ips: set, full: bool) -> None:
    for d in devices:
        tags = []
        ports = {int(p.portid) for p in d.open_ports if p.portid.isdigit()}

        def has(*p): return bool(ports & set(p))

        if d.ip in local_ips:
            tags.append("this machine")
        if gateways & set(d.all_ips()):
            tags.append("default gateway")
        if "nmap" not in d.sources:
            tags.append("only seen in ARP/neighbour cache")
        elif full and not d.open_ports:
            tags.append("no open ports found")
        if has(53): tags.append("DNS server?")
        if has(67): tags.append("DHCP server?")
        if has(80, 443, 8080, 8443) and has(53, 1900, 5353): tags.append("router/web admin UI?")
        if has(515, 631, 9100): tags.append("printer?")
        if has(554): tags.append("IP camera (RTSP)?")
        if has(139, 445): tags.append("Windows/SMB file sharing")
        if has(3389): tags.append("Windows RDP")
        if has(2049): tags.append("NAS/NFS")
        if has(22): tags.append("SSH server")
        if has(1883, 8883): tags.append("MQTT / IoT")
        if has(5351, 5353): tags.append("mDNS")
        d.kind = tags


# --------------------------------------------------------------------------- #
# security findings
# --------------------------------------------------------------------------- #
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


@dataclass(frozen=True)
class Finding:
    severity: str
    where: str
    issue: str
    fix: str


def older_than(version: str, minimum: tuple) -> bool:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", version or "")
    return bool(m) and tuple(int(x or 0) for x in m.groups())[:len(minimum)] < minimum


def audit_device(d) -> list:
    """Turn open ports and script output into findings with a suggested fix."""
    found = []

    def add(severity, where, issue, fix):
        f = Finding(severity, where, issue, fix)
        if f not in found:
            found.append(f)

    def has_https_redirect(text):
        return bool(re.search(r"(redirect to|resource was) https://", text))

    tls_available = any(p.tunnel == "ssl" or "ssl-cert" in dict(p.scripts) for p in d.open_ports)

    for p in d.open_ports:
        where = f"{p.portid}/{p.proto}"
        port = int(p.portid) if p.portid.isdigit() else 0
        name, product = p.name.lower(), p.product.lower()
        scripts = dict(p.scripts)

        if name == "telnet" or port == 23:
            add("HIGH", where, "Telnet is enabled: logins and commands travel unencrypted.",
                "Disable Telnet in the device settings; use SSH or HTTPS instead.")

        if name == "ftp" or port == 21:
            add("MEDIUM", where, "FTP is enabled: passwords travel unencrypted.",
                "Disable FTP, or use SFTP/FTPS.")
            if "Anonymous FTP login allowed" in scripts.get("ftp-anon", ""):
                add("HIGH", where, "FTP allows anonymous login (no password).",
                    "Turn off anonymous access.")

        title = scripts.get("http-title", "")
        if (name.startswith("http") and p.method == "probed" and p.tunnel != "ssl"
                and "ssl-cert" not in scripts and port not in (5357, 8008, 8009)
                and not has_https_redirect(title) and not title.startswith("400")):
            add("LOW" if tls_available else "MEDIUM", where,
                "Web page served over unencrypted HTTP; any login on it can be sniffed.",
                "Force HTTPS in the device settings." if tls_available else
                "Enable HTTPS if the device supports it, or limit who can reach it.")
        if re.search(r"eerste beheerder|create (the |your )?(first )?admin|initial setup|"
                     r"(setup|installation) wizard", title, re.I):
            add("HIGH", where, "A first-time setup page is open; anyone on the network may claim the admin account.",
                "Finish the setup now and set a strong password.")
        if "Default Page" in title:
            add("LOW", where, "Web server still shows its default page.",
                "Stop the web server if unused, or remove the default site.")

        if product == "openssh" and older_than(p.version, (8, 0)):
            add("MEDIUM", where, f"Old SSH server (OpenSSH {p.version}).",
                "Update the firmware/OS. Distros backport fixes, so check the release is still supported.")
        if product == "dropbear sshd" and older_than(p.version, (2022,)):
            add("MEDIUM", where, f"Old SSH server (Dropbear {p.version}).", "Update the device firmware.")
        weak = sorted(set(re.findall(
            r"(?<![\w-])(diffie-hellman-group1-sha1|ssh-dss|arcfour\d*|3des-cbc|hmac-md5)(?![\w-])",
            scripts.get("ssh2-enum-algos", ""))))
        if weak:
            add("LOW", where, f"SSH offers weak algorithms: {', '.join(weak)}.",
                "Remove them from the SSH server configuration or update the firmware.")

        ciphers = scripts.get("ssl-enum-ciphers", "")
        old_tls = re.findall(r"^\s*(SSLv[23]|TLSv1\.[01]):", ciphers, re.M)
        if old_tls:
            add("MEDIUM", where, f"Outdated encryption protocols accepted: {', '.join(old_tls)}.",
                "Allow only TLS 1.2 and newer.")
        if re.search(r"least strength:\s*[C-F]", ciphers):
            add("MEDIUM", where, "Weak TLS ciphers accepted.", "Disable weak ciphers or update the firmware.")
        cert = scripts.get("ssl-cert", "")
        expiry = re.search(r"Not valid after:\s*(\d{4}-\d\d-\d\d)", cert)
        if expiry and expiry.group(1) < time.strftime("%Y-%m-%d"):
            add("LOW", where, f"TLS certificate expired on {expiry.group(1)}.", "Renew or regenerate the certificate.")
        bits = re.search(r"Public Key type:\s*rsa\s+(?:ssl-cert:\s*)?Public Key bits:\s*(\d+)", cert)
        if bits and int(bits.group(1)) < 2048:
            add("MEDIUM", where, f"Weak certificate key (RSA {bits.group(1)} bit).",
                "Regenerate with at least 2048 bit.")

        if port == 3389:
            add("MEDIUM", where, "Remote Desktop is reachable from the network.",
                "Disable if unused; require Network Level Authentication and strong passwords.")
            if re.search(r"Native RDP:\s*SUCCESS", scripts.get("rdp-enum-encryption", "")):
                add("HIGH", where, "RDP accepts the old security layer without Network Level Authentication.",
                    "Require Network Level Authentication.")
        if name.startswith("vnc") or "vnc-info" in scripts:
            add("MEDIUM", where, "VNC remote control is reachable from the network.",
                "Disable if unused, or tunnel it through SSH/VPN.")
            if re.search(r"None \(1\)", scripts.get("vnc-info", "")):
                add("CRITICAL", where, "VNC requires no password: anyone can take over the screen.",
                    "Set a password or disable VNC now.")

        if port == 2375 and "docker" in f"{name} {product}":
            add("CRITICAL", where, "Docker API is open without TLS: this gives full control of the host.",
                "Stop exposing the Docker API on TCP.")
        if name in ("mysql", "postgresql", "ms-sql-s", "mongodb", "mongod", "redis"):
            add("MEDIUM", where, f"Database ({name}) is reachable from the whole network.",
                "Bind it to localhost or firewall it to the hosts that need it.")
        if scripts.get("redis-info"):
            add("CRITICAL", where, "Redis answers without a password.",
                "Set requirepass/ACLs and bind to localhost.")
        mongo = scripts.get("mongodb-databases", "")
        if re.search(r"\bok = 1\b", mongo) and "databases" in mongo:
            add("CRITICAL", where, "MongoDB lists its databases without a login.",
                "Enable authentication and bind to localhost.")

        if scripts.get("rsync-list-modules"):
            add("MEDIUM", where, "rsync lists its shared folders to anyone.",
                "Require authentication and limit allowed hosts.")
        if re.search(r"\s(\*|0\.0\.0\.0/0)(\s|$)", scripts.get("nfs-showmount", "")):
            add("MEDIUM", where, "NFS share is exported to every host.", "Limit the export to specific IP addresses.")
        if product == "netatalk" and older_than(p.version, (3, 1, 12)):
            add("MEDIUM", where, f"Netatalk {p.version} (AFP) has known remote code flaws unless patched by the vendor.",
                "Disable AFP (use SMB) or update the device.")
        if name == "rtsp":
            add("LOW", where, "Video stream service is reachable from the network (password not tested).",
                "Set a strong password; put cameras on a separate VLAN.")
        if port == 9100:
            add("LOW", where, "Raw printing is open: anyone on the network can send print jobs.",
                "Disable port 9100 if unused, or restrict the printer to trusted hosts.")
        if "snmp-sysdescr" in scripts:
            add("MEDIUM", where, "SNMP answers to a default community string.",
                "Disable SNMP v1/v2c or change the community string.")

        if name == "mqtt" or port in (1883, 8883):
            add("MEDIUM", where, "MQTT broker is reachable from the network.",
                "Require a username/password and restrict who can connect.")
            sub = scripts.get("mqtt-subscribe", "")
            if re.search(r"Topic:|payload|message", sub, re.I):
                add("CRITICAL", where, "MQTT broker accepts anonymous subscribers and is leaking messages.",
                    "Turn on authentication and ACLs now.")

        upnp = scripts.get("upnp-info", "")
        if port == 1900 or "InternetGatewayDevice" in upnp or re.search(r"\bIGD\b", upnp):
            add("MEDIUM", where, "UPnP Internet Gateway (port-forwarding) service is exposed.",
                "Disable UPnP on the router unless a device truly needs it; it lets any LAN app open firewall holes.")

        tls_mail = port in (465, 993, 995) or p.tunnel == "ssl"
        if name in ("pop3", "imap", "smtp") and not tls_mail:
            add("MEDIUM", where, f"Mail service ({name.upper()}) is reachable in cleartext; logins can be sniffed "
                                 "unless STARTTLS is enforced.",
                "Require TLS/STARTTLS, or restrict the service to trusted hosts.")

        dft = scripts.get("http-default-accounts", "")
        if re.search(r"credentials found|valid credentials", dft, re.I):
            vendor = "; ".join(sorted(set(re.findall(r"\[([^\]]+)\]", dft)))) or "a web admin UI"
            add("CRITICAL", where, f"Default login still works ({vendor}): anyone on the network can log in.",
                "Change the admin password now.")

        # --check-defaults-all: any nmap *-brute script that found a working login
        for sname, sout in scripts.items():
            if sname.endswith("-brute") and re.search(r"valid credentials", sout, re.I):
                svc = sname[:-len("-brute")].upper()
                accts = sorted(set(re.findall(r"(\S+:\S*)\s*-\s*Valid credentials", sout, re.I)))
                who = ", ".join(accts) or "a default/common account"
                add("CRITICAL", where,
                    f"Default or weak {svc} login works ({who}): anyone on the network can log in.",
                    "Change the password now (and disable the account if it is not needed).")

        vulners = scripts.get("vulners", "")
        if vulners:
            cves = re.findall(r"\b([A-Z]+-\d{3,}[\w-]*)\s+(\d+\.\d+)", vulners)
            cves = [(cid, float(score)) for cid, score in cves]
            if cves:
                top = max(score for _, score in cves)
                worst = ", ".join(f"{cid} ({score})" for cid, score in
                                  sorted(cves, key=lambda c: c[1], reverse=True)[:3])
                sev = ("CRITICAL" if top >= 9 else "HIGH" if top >= 7
                       else "MEDIUM" if top >= 4 else "LOW")
                svc = (f"{p.product} {p.version}".strip() or p.name or "this service")
                exploit = " (public exploit listed)" if "*EXPLOIT*" in vulners else ""
                add(sev, where,
                    f"{len(cves)} known vulnerabilities for {svc}, worst CVSS {top}{exploit}: {worst}.",
                    "Update the software/firmware to a fixed version. Note: a vendor may have "
                    "back-ported the fix without changing the version string, so confirm before acting.")

    # checks that nmap reports per host (SMB) or per port (the others)
    every = d.scripts + [x for p in d.open_ports for x in p.scripts]
    for sid, text in every:
        if re.search(r"State:\s*(LIKELY )?VULNERABLE", text):
            lines = [x.strip() for x in text.splitlines() if x.strip()]
            title = next((lines[i + 1] for i, x in enumerate(lines[:-1]) if x == "VULNERABLE:"), "known flaw")
            add("CRITICAL", sid, f"Confirmed by nmap: {title}", "Patch or update this device as soon as possible.")
        if sid == "smb-protocols" and "SMBv1" in text:
            add("HIGH", "smb", "SMBv1 is enabled (the protocol abused by WannaCry).", "Disable SMBv1.")
        if sid == "smb2-security-mode" and "enabled but not required" in text:
            add("LOW", "smb", "SMB message signing is not required.", "Require SMB signing on this server.")
        if sid == "smb-security-mode" and re.search(r"account_used:\s*guest", text):
            add("MEDIUM", "smb", "SMB accepts guest sessions.", "Disable guest access and check share permissions.")

    return sorted(found, key=lambda f: SEVERITIES.index(f.severity))


def severity_text(sev: str) -> str:
    colour = {"CRITICAL": "1;31", "HIGH": "31", "MEDIUM": "33", "LOW": "36"}[sev]
    return _c(colour, f"{sev:<8}")


def render_security_overview(devices: list, meta: dict) -> list:
    """Which devices need attention, worst first."""
    out = ["", bold(" SECURITY OVERVIEW - where to improve"), "-" * 100]
    hit = [d for d in devices if d.findings]
    counts = {s: sum(f.severity == s for d in hit for f in d.findings) for s in SEVERITIES}
    out.append(" " + "   ".join(f"{s}: {n}" for s, n in counts.items()) +
               f"   ({len(hit)} of {len(devices)} devices have findings)")
    hit.sort(key=lambda d: ([-sum(f.severity == s for f in d.findings) for s in SEVERITIES], ip_sort_key(d.ip)))
    for d in hit:
        name = ", ".join(sorted(d.hostnames)) or d.vendor or "unknown device"
        out.append(f" {severity_text(d.findings[0].severity)}  {d.ip:<15}  {trunc(name, 32)}  "
                   f"{len(d.findings)} finding(s)")
    note = " Based only on the ports scanned."
    if meta.get("check_defaults_all"):
        note += " Default/common logins were attempted against SSH/Telnet/FTP/SNMP/databases and web UIs."
    elif meta.get("check_defaults"):
        note += " Default logins were tried on web admin UIs only."
    else:
        note += " No passwords were tried."
    note += " CVEs checked online via vulners." if meta.get("cve") else " No CVE-database lookup was done."
    out.append(dim(note))
    out.append(dim(" A device with no findings is not proven safe."))
    return out


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #
def ttl_guess(d) -> str:
    return TTL_HINT(d.ttl) if d.ttl else ""


def render(devices: list, meta: dict, brief: bool = False) -> str:
    out = []
    W = 100
    bar = "=" * W
    thin = "-" * W

    out.append(bar)
    out.append(bold(" NETWORK SCAN REPORT"))
    out.append(bar)
    if meta["client"]:
        out.append(f" Client         : {meta['client']}")
    out.append(f" Scanned at     : {meta['when']}")
    out.append(f" Local host     : {meta['hostname']}   ({', '.join(sorted(meta['local_ips'], key=ip_sort_key)) or 'n/a'})")
    out.append(f" Scanned targets: {meta['targets']}")
    out.append(f" Nmap version   : {meta['nmap_version']}   scan type: {meta['scan_type']}")
    out.append(f" Duration       : {meta['duration']}")
    out.append(f" Devices found  : {len(devices)}"
               f"  ({sum(1 for d in devices if 'nmap' in d.sources)} seen by the scan,"
               f" {sum(1 for d in devices if 'nmap' not in d.sources)} only in local caches)")
    out.append(bar)

    # ---------------- summary table ----------------
    if devices:
        headers = ["#", "IP ADDRESS", "MAC ADDRESS", "MAC VENDOR", "HOSTNAMES",
                   "OS GUESS", "KIND", "OPEN"]
        rows = []
        for i, d in enumerate(sorted(devices, key=lambda d: ip_sort_key(d.ip) if d.ip else (2, "")), 1):
            rows.append([
                str(i),
                d.ip or "?",
                d.mac or "-",
                d.vendor or "",
                ", ".join(sorted(d.hostnames)) if d.hostnames else "-",
                (d.osmatches[0][0] if d.osmatches else (d.osclasses[0].get("osfamily", "") if d.osclasses else "")),
                ", ".join(d.kind) if d.kind else "",
                str(len(d.open_ports)),
            ])
        widths = [min(max(len(c) for c in column), 46) for column in zip(headers, *rows)]

        out.append("")
        out.append(bold(" SUMMARY"))
        out.append(thin)
        out.append(bold("  ".join(trunc(h, w) for h, w in zip(headers, widths))))
        out.append(thin)
        for r in rows:
            out.append("  ".join(trunc(c, w) for c, w in zip(r, widths)))
        out.append(thin)
        out.append(dim(f" {len(rows)} rows"))

    if devices and meta["audit"]:
        out += render_security_overview(devices, meta)

    # ---------------- brief view: findings only, no port/OS dump ----------------
    if brief:
        out.append("")
        out.append(bold(" SECURITY FINDINGS BY DEVICE"))
        out.append(thin)
        if not meta["audit"]:
            out.append(dim(" Security was not checked - add --full (and run with sudo) to audit devices."))
        else:
            any_hit = False
            for d in sorted(devices, key=lambda d: ([-sum(f.severity == s for f in d.findings)
                                                     for s in SEVERITIES], ip_sort_key(d.ip))):
                if not d.findings:
                    continue
                any_hit = True
                name = ", ".join(sorted(d.hostnames)) or d.vendor or "unknown device"
                out.append("")
                out.append(bold(f" {d.ip or '?':<15} ") + grn(name))
                for f in d.findings:
                    out.append(f"   {severity_text(f.severity)} {f.where}: {f.issue}")
                    out.append(f"            {dim('Fix:')} {f.fix}")
            if not any_hit:
                out.append(dim(" No findings on the ports scanned."))
        out.append("")
        out.append(bar)
        out.append(dim(" Brief view (default). For ports, services, OS and raw script output,"
                       " re-run with --full-output or write a file with --out FILE."))
        out.append(bar)
        return "\n".join(out)

    # ---------------- per device ----------------
    for i, d in enumerate(sorted(devices, key=lambda d: ip_sort_key(d.ip) if d.ip else (2, "")), 1):
        out.append("")
        title = []
        if d.ip: title.append(bcy(d.ip))
        if d.mac: title.append(dim(d.mac))
        if d.hostnames: title.append(grn(", ".join(sorted(d.hostnames))))
        flags = []
        if d.ip and any(d.ip == g for g in meta["gateways"]):
            flags.append("GATEWAY")
        if d.ip in meta["local_ips"]:
            flags.append("THIS HOST")
        if d.extra_ips:
            flags.append(f"{len(d.extra_ips)} MORE IP(S)")
        if meta["full"] and not d.open_ports:
            flags.append("NO OPEN PORTS")
        out.append(thin)
        out.append(bold(f" [{i}/{len(devices)}]  " + "  ".join(title) +
                        ("  " + yel(" ".join(flags)) if flags else "")))
        out.append(thin)

        def row(label, value):
            if value:
                out.append(f"   {dim(label + ':'):<22} {value}")

        row("IP address", ", ".join(d.all_ips()) or "-")
        row("Interface(s)", ", ".join(sorted(d.ifaces)) or "-")
        row("MAC address", (bold(d.mac) + (f"  {cya(d.vendor)}" if d.vendor else "")) if d.mac else "-")
        if d.ipv6:
            row("IPv6 (neighbours)", ", ".join(sorted(d.ipv6)))
        if d.hostnames:
            row("Hostnames", ", ".join(
                f"{n}" + dim(f" ({d.hostname_src.get(n, '?')})") for n in sorted(d.hostnames)))
        row("Scan state", (f"{d.state} " + dim(f"({d.state_reason})" if d.state_reason else "")) or "-")
        if d.ttl:
            row("IP TTL", f"{d.ttl} -> likely {ttl_guess(d)}")
        if d.hops:
            row("TTL hops", d.hops)
        if d.latency:
            row("TCP latency", f"{d.latency} (connect to {d.latency_port})")
        if d.osmatches or d.osclasses:
            best = ""
            if d.osmatches:
                m = max(d.osmatches, key=lambda t: int(t[1]) if t[1].isdigit() else 0)
                best = f"{m[0]} ({m[1]}% confidence)"
            fams = "; ".join(sorted({f"{c.get('vendor','')} {c.get('osfamily','')}".strip()
                                     for c in d.osclasses}))
            row("OS guess", best + (dim(f"  |  classes: {fams}") if fams else ""))
        if d.kind:
            row("Looks like", mag(", ".join(d.kind)))

        if d.open_ports:
            ports = sorted(d.open_ports, key=lambda p: int(p.portid) if p.portid.isdigit() else 0)
            out.append(f"   {dim('Open ports:'):<22} {len(ports)} found"
                       + dim(f"  ({len(d.ports)} probed in total)"))
            ph = ["PROTO", "PORT", "STATE", "SERVICE", "VERSION", "EXTRA"]
            pw = [5, 7, 8, 14, 34, 40]
            out.append("     " + dim("  ".join(trunc(h, w) for h, w in zip(ph, pw))))
            for p in ports:
                ver = " ".join(x for x in (p.product, p.version, p.extrainfo) if x)
                cells = [p.proto, f"{p.portid}/{p.proto}", p.state, p.name, ver,
                         f"[{p.method} conf {p.conf}]" if p.method else ""]
                out.append("     " + "  ".join(trunc(c, w) for c, w in zip(cells, pw)))
                for sid, sout in p.scripts:
                    for line in (sout or "").strip().splitlines():
                        out.append(f"       {dim(sid + ':')} {line.strip()}")
        if d.scripts:
            out.append(f"   {dim('NSE scripts:')}")
            for sid, sout in d.scripts:
                for line in (sout or "").strip().splitlines():
                    out.append(f"     {dim(sid + ':')} {line.strip()}")
        if not d.open_ports and not d.scripts:
            out.append(dim("   (no TCP service information - run with --full, and with sudo, for more)"))

        out.append(f"   {bold('Security findings:')}")
        if not meta["audit"]:
            out.append(dim("     not checked (needs --full without --no-audit)"))
        elif d.findings:
            for f in d.findings:
                out.append(f"     {severity_text(f.severity)} {f.where}: {f.issue}")
                out.append(f"              {dim('Fix:')} {f.fix}")
        elif d.open_ports:
            out.append("     none detected on the ports checked")
        else:
            out.append("     no open ports seen, so nothing could be checked")

    out.append("")
    out.append(bar)
    out.append(dim(" Notes: '--full' performs a port scan + service/version/OS detection and runs"
                   " read-only NSE scripts; it is much slower.\n"
                   " Absence of a port means 'closed or filtered', not necessarily unused."))
    out.append(bar)
    return "\n".join(out)


def csv_safe(value):
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t")):
        return "'" + value
    return value


def write_csv(path: str, devices: list) -> None:
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ip", "other_ips", "mac", "mac_vendor", "hostnames", "interfaces", "ipv6",
                    "state", "reason", "ttl", "os_guess", "os_classes", "open_ports",
                    "services", "kind", "latency", "sources", "findings"])
        for d in sorted(devices, key=lambda d: ip_sort_key(d.ip) if d.ip else (2, "")):
            os_guess = d.osmatches[0][0] if d.osmatches else ""
            classes = "; ".join(f"{c.get('vendor','')}/{c.get('osfamily','')}/{c.get('osgen','')}"
                                for c in d.osclasses)
            ports = "; ".join(f"{p.proto}/{p.portid}" for p in sorted(
                d.open_ports, key=lambda p: int(p.portid) if p.portid.isdigit() else 0))
            svcs = "; ".join(f"{p.proto}/{p.portid}={p.name or '?'}"
                             f"{' ' + p.product if p.product else ''}"
                             f"{' ' + p.version if p.version else ''}"
                             for p in sorted(d.open_ports,
                                             key=lambda p: int(p.portid) if p.portid.isdigit() else 0))
            w.writerow([csv_safe(v) for v in [d.ip, "|".join(sorted(d.extra_ips, key=ip_sort_key)), d.mac, d.vendor,
                        "|".join(sorted(d.hostnames)), "|".join(sorted(d.ifaces)),
                        "|".join(sorted(d.ipv6)), d.state, d.state_reason, d.ttl,
                        os_guess, classes, ports, svcs, "; ".join(d.kind),
                        d.latency, "|".join(sorted(d.sources)),
                        " | ".join(f"{f.severity} {f.where}: {f.issue} Fix: {f.fix}" for f in d.findings)]])


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or higher")
    return value


def give_to_invoking_user(path: str) -> None:
    """Under sudo, hand a report back to the user instead of leaving it root-owned."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid and os.geteuid() == 0:
        try:
            os.chown(path, int(uid), int(gid), follow_symlinks=False)
        except (OSError, ValueError):
            pass


def check_args(args, targets: list, is_root: bool) -> None:
    """Fail before the scan, not after it."""
    for spec in args.exclude:
        try:
            ipaddress.ip_network(spec, strict=False)
        except ValueError:
            die(f"bad --exclude value (need an IP or CIDR): {spec}")
    for path in (args.out, args.csv, args.json):
        if path and not os.path.isdir(os.path.dirname(os.path.abspath(path))):
            die(f"the folder for {path} does not exist")
    v6 = [":" in t for t in targets]
    if any(v6) and not all(v6):
        die("scan IPv4 and IPv6 targets in separate runs")
    args.ipv6 = any(v6)
    if args.full and args.ports and "U:" in args.ports and not is_root:
        die("UDP scanning (U: ports) needs sudo")
    if args.check_defaults_all:
        args.check_defaults = True                 # the broad mode includes the web-UI check
    if (args.cve or args.check_defaults) and not args.full:
        die("--cve and --check-defaults need --full (they run during the port/service scan)")


def parse_args():
    p = argparse.ArgumentParser(
        prog="netscan.py",
        description="Scan the local network(s) and report every device found, in plain English.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Only scan networks you own or are authorised to scan.")
    p.add_argument("targets", nargs="*",
                   help="what to scan: CIDR, IP, 1.2.3.4-20, hostname (default: all local IPv4 networks)")
    p.add_argument("--iface", action="append", default=[], help="only networks on this interface (repeatable)")
    p.add_argument("--full", action="store_true", help="port scan + service/version detection + OS detection + NSE scripts (slow)")
    p.add_argument("--top", type=positive_int, default=100, help="with --full: scan the N most common TCP ports (default 100)")
    p.add_argument("--ports", help="with --full: explicit nmap port spec, e.g. 22,80,443,1-1024 or T:22,U:53,U:161 (U: needs sudo)")
    p.add_argument("--no-osdetect", action="store_true", help="skip OS detection")
    p.add_argument("--scripts", help="comma separated NSE scripts (default: safe curated list; 'none' to disable)")
    p.add_argument("--no-audit", action="store_true", help="with --full: skip the security checks and findings")
    p.add_argument("--cve", action="store_true",
                   help="with --full: look up CVEs online (nmap vulners). Sends service names/versions to vulners.com")
    p.add_argument("--check-defaults", action="store_true",
                   help="with --full: try known vendor DEFAULT logins on web admin UIs (one request each, no brute force)")
    p.add_argument("--check-defaults-all", action="store_true",
                   help="with --full: INTRUSIVE. Also try default/common logins against SSH, Telnet, FTP, "
                        "SNMP and databases (nmap *-brute). Makes many login attempts and can lock accounts; "
                        "only use with authorisation. Implies --check-defaults.")
    p.add_argument("--full-output", action="store_true",
                   help="print the long per-device detail on screen (default screen output is the brief findings view)")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   help="exit with code 2 if any finding is at or above this severity (for cron/CI alerting)")
    p.add_argument("--client", metavar="NAME",
                   help="client name for the report header; report files are made readable by you only")
    p.add_argument("--no-dns", action="store_true", help="skip extra reverse/forward DNS lookups")
    p.add_argument("--no-arp", action="store_true", help="do not read the local ARP/neighbour cache")
    p.add_argument("--no-ping", action="store_true", help="treat every probed host as up (-Pn)")
    p.add_argument("--exclude", action="append", default=[], help="IP or CIDR that must not be scanned or reported (repeatable)")
    p.add_argument("--oui", action="append", default=[], help="extra MAC vendor file (repeatable)")
    p.add_argument("--traceroute", action="store_true", help="pass --traceroute to nmap")
    p.add_argument("--host-timeout", help="nmap --host-timeout, e.g. 30m")
    p.add_argument("--rate", type=positive_int, help="nmap --min-rate, e.g. 1000")
    p.add_argument("--timing", default="4", choices=list("012345"), help="nmap timing template -T0..-T5 (default 4)")
    p.add_argument("--json", metavar="FILE", help="also dump machine readable JSON")
    p.add_argument("--csv", metavar="FILE", help="also dump a spreadsheet friendly CSV")
    p.add_argument("--out", metavar="FILE", help="also write the plain text report to a file")
    p.add_argument("-v", "--verbose", action="store_true", help="show nmap's own output while scanning")
    p.add_argument("--no-progress", action="store_true",
                   help="no progress bar while scanning (it is only shown on a terminal anyway)")
    p.add_argument("--no-color", action="store_true", help="disable colours")
    return p.parse_args()


def main():
    args = parse_args()
    global USE_COLOR
    if args.no_color:
        USE_COLOR = False

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    nmap = find_nmap()
    hostname = socket.gethostname()

    local = local_addresses(args)
    gateways = set(default_gateways())
    local_ips = {a["ip"] for a in local}

    if args.targets:
        targets = list(args.targets)
    else:
        nets = {}
        for a in local:
            nets.setdefault(a["net"], set()).add(a["iface"])
        if not nets:
            die("No locally connected IPv4 network found.\n"
                "Give me something to scan, e.g.:  sudo python3 netscan.py 192.168.1.0/24")
        targets = [str(n) for n in nets]

    check_args(args, targets, is_root)

    public = [str(n) for n in target_networks(targets) if n.is_global]
    if public:
        warn(f"public address(es) in targets: {', '.join(public)} - make sure you have permission.")

    if not is_root:
        warn("not running as root: nmap must use TCP connect scanning, so MAC addresses and\n"
             "     OS detection will be missing.  Re-run with sudo for the full picture.")
    if args.cve:
        warn("--cve sends detected service names and versions to vulners.com over the internet.")
    if args.check_defaults_all:
        warn("--check-defaults-all is INTRUSIVE: it attempts default/common logins against SSH, Telnet,\n"
             "     FTP, SNMP and databases. This can lock accounts and is logged. Only run it against\n"
             "     networks you are authorised to test.")

    print(f"{bold('[i]')} scanning: {', '.join(targets)}"
          f"  ({'full: ports+services+OS' if args.full else 'quick: host discovery'})", file=sys.stderr)

    t0 = time.time()
    with tempfile.TemporaryDirectory() as td:
        xml_path = os.path.join(td, "scan.xml")
        run_nmap(nmap, targets, args, is_root, xml_path)
        devices = parse_nmap_xml(xml_path)

    devices = merge_devices(devices)

    enrich_from_cache(devices, not args.no_arp, target_networks(targets))
    blocked = target_networks(args.exclude)
    devices = [d for d in devices if not in_networks(d.ip, blocked)]
    mark_local(devices, local)
    enrich_names(devices, not args.no_dns)
    enrich_ipv6(devices)
    enrich_vendors(devices, load_oui(args.oui))
    if args.full:
        enrich_latency(devices)

    classify(devices, gateways, local_ips, args.full)
    audit = args.full and not args.no_audit
    if audit:
        for d in devices:
            d.findings = audit_device(d)

    meta = {
        "when": time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "hostname": hostname,
        "local_ips": local_ips,
        "targets": ", ".join(targets),
        "nmap_version": nmap_version(nmap),
        "scan_type": "ping scan" if not args.full else "TCP port scan + service/version/OS/NSE",
        "duration": f"{time.time() - t0:.1f}s",
        "gateways": gateways,
        "full": args.full,
        "audit": audit,
        "client": args.client or "",
        "cve": args.cve,
        "check_defaults": args.check_defaults,
        "check_defaults_all": args.check_defaults_all,
    }

    full_report = render(devices, meta, brief=False)
    screen_report = full_report if args.full_output else render(devices, meta, brief=True)
    print(screen_report)

    existed = {p for p in (args.out, args.csv, args.json) if p and os.path.lexists(p)}

    if args.client:
        # create/tighten the files first so client data is never world-readable
        for path in (args.out, args.csv, args.json):
            if path:
                os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
                os.chmod(path, 0o600)

    if args.out:
        with open(args.out, "w") as fh:
            fh.write(strip_ansi(full_report) + "\n")
        print(dim(f"\n[i] text report written to {args.out}"), file=sys.stderr)

    if args.csv:
        write_csv(args.csv, devices)
        print(dim(f"[i] CSV written to {args.csv}"), file=sys.stderr)

    if args.json:
        data = []
        for d in devices:
            data.append({
                "ip": d.ip, "other_ips": sorted(d.extra_ips, key=ip_sort_key), "mac": d.mac,
                "mac_vendor": d.vendor, "hostnames": sorted(d.hostnames),
                "interfaces": sorted(d.ifaces), "ipv6": sorted(d.ipv6),
                "state": d.state, "state_reason": d.state_reason, "ttl": d.ttl,
                "os_matches": [{"name": n, "accuracy": a} for n, a in d.osmatches],
                "os_classes": d.osclasses,
                "open_ports": [{"proto": p.proto, "port": p.portid, "state": p.state,
                                "service": p.name, "product": p.product,
                                "version": p.version, "extrainfo": p.extrainfo,
                                "scripts": {sid: out for sid, out in p.scripts}}
                               for p in sorted(d.open_ports,
                                               key=lambda p: int(p.portid) if p.portid.isdigit() else 0)],
                "host_scripts": {sid: out for sid, out in d.scripts},
                "looks_like": d.kind, "tcp_latency": d.latency,
                "sources": sorted(d.sources),
                "findings": [asdict(f) for f in d.findings],
            })
        with open(args.json, "w") as fh:
            json.dump({"scan": {k: (sorted(v) if isinstance(v, (set, list)) else str(v))
                                for k, v in meta.items()},
                       "devices": data}, fh, indent=2)
        print(dim(f"[i] JSON written to {args.json}"), file=sys.stderr)

    for path in (args.out, args.csv, args.json):
        if path and path not in existed:
            give_to_invoking_user(path)

    if args.fail_on:
        if not audit:
            warn("--fail-on has no effect without the security audit (needs --full without --no-audit).")
        elif at_or_above(args.fail_on.upper(), devices):
            worst = max_severity(devices)
            print(dim(f"[i] exit 2: findings at or above {args.fail_on.upper()} (worst: {worst})"),
                  file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except KeyboardInterrupt:
        print("\n[i] interrupted", file=sys.stderr)
        sys.exit(130)

