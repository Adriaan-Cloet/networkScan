"""Tests for netscan's security audit logic.

Run from the project root with:  pytest        (or: python3 -m pytest)

The audit is pure logic over Device/Port objects, so these tests need no
network and no nmap.
"""
import os
import sys

import pytest

# import netscan.py from the project root without writing .pyc files
sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import netscan as ns  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def issues(device):
    """The set of (severity, issue-text) pairs the audit produced."""
    return {(f.severity, f.issue) for f in ns.audit_device(device)}


def severities(device):
    return [f.severity for f in ns.audit_device(device)]


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("version,minimum,expected", [
    ("6.6.1p1", (8, 0), True),
    ("10.0p2", (8, 0), False),
    ("8.0", (8, 0), False),
    ("7.9", (8, 0), True),
    ("", (8, 0), False),            # unparseable -> not flagged
    ("3.1.8", (3, 1, 12), True),
    ("3.1.12", (3, 1, 12), False),
])
def test_older_than(version, minimum, expected):
    assert ns.older_than(version, minimum) is expected


def test_findings_sorted_worst_first():
    d = ns.Device(ip="10.0.0.5", ports=[
        ns.Port("tcp", "9100", "open", "jetdirect"),            # LOW
        ns.Port("tcp", "23", "open", "telnet"),                 # HIGH
    ])
    sevs = severities(d)
    assert sevs == sorted(sevs, key=ns.SEVERITIES.index)
    assert sevs[0] == "HIGH"


# --------------------------------------------------------------------------- #
# individual rules
# --------------------------------------------------------------------------- #
def test_telnet_is_high():
    d = ns.Device(ip="x", ports=[ns.Port("tcp", "23", "open", "telnet")])
    assert any(sev == "HIGH" and "Telnet" in issue for sev, issue in issues(d))


def test_anonymous_ftp_is_high():
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "21", "open", "ftp",
        scripts=[("ftp-anon", "Anonymous FTP login allowed (FTP code 230)")])])
    assert ("HIGH", "FTP allows anonymous login (no password).") in issues(d)


def test_mqtt_anonymous_subscribe_is_critical():
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "1883", "open", "mqtt",
        scripts=[("mqtt-subscribe", "Topic: home/sensor  payload: 21.4")])])
    sevs = severities(d)
    assert "CRITICAL" in sevs and "MEDIUM" in sevs     # broker reachable + anon leak


def test_mqtt_without_leak_is_only_medium():
    d = ns.Device(ip="x", ports=[ns.Port("tcp", "1883", "open", "mqtt")])
    assert severities(d) == ["MEDIUM"]


def test_upnp_igd_flagged():
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "1900", "open", "upnp",
        scripts=[("upnp-info", "System/1.0 UPnP/1.0 IGD/1.0")])])
    assert any("UPnP" in issue for _, issue in issues(d))


def test_cleartext_imap_flagged_but_tls_smtp_is_not():
    plain = ns.Device(ip="x", ports=[ns.Port("tcp", "143", "open", "imap")])
    assert any("Mail service" in issue for _, issue in issues(plain))

    tls = ns.Device(ip="x", ports=[ns.Port("tcp", "465", "open", "smtp", tunnel="ssl")])
    assert not any("Mail service" in issue for _, issue in issues(tls))


def test_implicit_tls_mail_port_not_flagged():
    # 993 = imaps, 995 = pop3s: implicit TLS, should not be called cleartext
    d = ns.Device(ip="x", ports=[ns.Port("tcp", "993", "open", "imap")])
    assert not any("Mail service" in issue for _, issue in issues(d))


def test_smbv1_from_host_script():
    d = ns.Device(ip="x", ports=[ns.Port("tcp", "445", "open", "microsoft-ds")],
                  scripts=[("smb-protocols", "dialects:\n  NT LM 0.12 (SMBv1) [dangerous]")])
    assert ("HIGH", "SMBv1 is enabled (the protocol abused by WannaCry).") in issues(d)


def test_confirmed_vuln_script_is_critical():
    out = "\n  VULNERABLE:\n  Remote Code Execution (ms17-010)\n    State: VULNERABLE\n"
    d = ns.Device(ip="x", ports=[ns.Port("tcp", "445", "open", "microsoft-ds")],
                  scripts=[("smb-vuln-ms17-010", out)])
    assert any(sev == "CRITICAL" and "ms17-010" in issue for sev, issue in issues(d))


def test_vulners_cve_parsing_and_severity():
    out = ("cpe:/a:openbsd:openssh:6.6.1p1:\n"
           "    CVE-2023-38408   9.8   https://vulners.com/cve/CVE-2023-38408   *EXPLOIT*\n"
           "    CVE-2016-6210    4.3   https://vulners.com/cve/CVE-2016-6210")
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "22", "open", "ssh", product="OpenSSH", version="6.6.1p1",
        scripts=[("vulners", out)])])
    cve = [f for f in ns.audit_device(d) if "known vulnerabilities" in f.issue]
    assert len(cve) == 1
    assert cve[0].severity == "CRITICAL"            # worst CVSS 9.8
    assert "public exploit listed" in cve[0].issue


def test_default_credentials_is_critical():
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "80", "open", "http", method="probed",
        scripts=[("http-default-accounts", "[Cacti] credentials found -> admin:admin Path:/cacti/")])])
    assert any(sev == "CRITICAL" and "Default login" in issue for sev, issue in issues(d))


def test_brute_default_credentials_is_critical():
    out = ("Accounts: \n    root:toor - Valid credentials\n"
           "  Statistics: Performed 120 guesses in 5 seconds")
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "22", "open", "ssh", method="probed",
        scripts=[("ssh-brute", out)])])
    found = issues(d)
    assert any(sev == "CRITICAL" and "SSH login works" in issue and "root:toor" in issue
               for sev, issue in found)


def test_brute_script_without_valid_credentials_is_quiet():
    # a brute script that found nothing must not raise a credential finding
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "3306", "open", "mysql", method="probed",
        scripts=[("mysql-brute", "No valid accounts found")])])
    assert not any("login works" in issue for _, issue in issues(d))


def test_clean_host_has_no_findings():
    d = ns.Device(ip="x", ports=[ns.Port(
        "tcp", "22", "open", "ssh", product="OpenSSH", version="10.0p2")])
    assert ns.audit_device(d) == []


# --------------------------------------------------------------------------- #
# fail-on threshold helpers
# --------------------------------------------------------------------------- #
def test_max_severity_and_threshold():
    high = ns.Device(ip="a", ports=[ns.Port("tcp", "23", "open", "telnet")])
    low = ns.Device(ip="b", ports=[ns.Port("tcp", "9100", "open", "jetdirect")])
    clean = ns.Device(ip="c", ports=[ns.Port("tcp", "22", "open", "ssh",
                                             product="OpenSSH", version="10.0p2")])
    for d in (high, low, clean):
        d.findings = ns.audit_device(d)

    assert ns.max_severity([clean]) is None
    assert ns.max_severity([low]) == "LOW"
    assert ns.max_severity([high, low, clean]) == "HIGH"

    assert ns.at_or_above("HIGH", [high, low]) is True
    assert ns.at_or_above("HIGH", [low, clean]) is False     # only LOW present
    assert ns.at_or_above("LOW", [low]) is True
    assert ns.at_or_above("CRITICAL", [high]) is False


# --------------------------------------------------------------------------- #
# end-to-end: parse real nmap XML, then audit
# --------------------------------------------------------------------------- #
def test_parse_and_audit_fixture():
    devices = ns.merge_devices(ns.parse_nmap_xml(os.path.join(FIXTURES, "sample_scan.xml")))
    for d in devices:
        d.findings = ns.audit_device(d)
    by_ip = {d.ip: d for d in devices}

    assert set(by_ip) == {"10.0.0.5", "10.0.0.1"}

    cam = by_ip["10.0.0.5"]
    cam_issues = {f.issue for f in cam.findings}
    assert cam.mac == "aa:bb:cc:00:00:05"
    assert any("Telnet" in i for i in cam_issues)
    assert any("anonymous login" in i for i in cam_issues)
    assert any("MQTT" in i for i in cam_issues)
    assert any("Mail service" in i for i in cam_issues)       # cleartext IMAP

    gw = by_ip["10.0.0.1"]
    gw_issues = {f.issue for f in gw.findings}
    assert any("UPnP" in i for i in gw_issues)
    assert not any("Mail service" in i for i in gw_issues)    # SMTP here is TLS (465)
    assert not any("SSH" in i for i in gw_issues)             # OpenSSH 10.0p2 is current

    # the camera's MQTT broker leaks messages anonymously -> CRITICAL overall
    assert ns.max_severity(devices) == "CRITICAL"
    assert ns.at_or_above("HIGH", devices) is True
