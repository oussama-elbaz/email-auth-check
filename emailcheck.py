#!/usr/bin/env python3
"""
email-auth-check: check SPF, DKIM, DMARC and MX records for a domain.

Pure Python 3, standard library only. Sends DNS queries over UDP,
so it works on any machine without installing anything.

Author: Oussama El Baz
License: MIT
"""

import argparse
import json
import random
import socket
import struct
import sys

QTYPE = {"A": 1, "MX": 15, "TXT": 16}

# Selectors commonly used by mail providers. DKIM selectors are not
# discoverable through DNS, so we probe the usual ones.
DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2",
    "mail", "dkim", "s1", "s2", "smtp", "mandrill", "mailjet",
]


def _encode_name(name):
    out = b""
    for part in name.rstrip(".").split("."):
        out += bytes([len(part)]) + part.encode("utf-8")
    return out + b"\x00"


def _read_name(data, offset):
    labels = []
    end = None
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:  # compression pointer
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            offset = pointer
            continue
        if length == 0:
            if end is None:
                end = offset + 1
            break
        labels.append(data[offset + 1:offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length
    return ".".join(labels), end


def dns_query(name, qtype, server, timeout=5):
    """Return a list of rdata strings for the given record type."""
    tid = random.randrange(0, 65536)
    # ARCOUNT=1 with an EDNS0 OPT record so large answers (many TXT records)
    # come back over UDP instead of being truncated.
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 1)
    question = _encode_name(name) + struct.pack(">HH", QTYPE[qtype], 1)
    opt = b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(header + question + opt, (server, 53))
        data, _ = sock.recvfrom(4096)
    finally:
        sock.close()

    _, _, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(data, offset)
        offset += 4

    results = []
    for _ in range(ancount):
        _, offset = _read_name(data, offset)
        rtype, _, _, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        if rtype == QTYPE["TXT"]:
            strings = []
            i = 0
            while i < len(rdata):
                slen = rdata[i]
                strings.append(rdata[i + 1:i + 1 + slen].decode("utf-8", "replace"))
                i += 1 + slen
            results.append("".join(strings))
        elif rtype == QTYPE["MX"]:
            pref = struct.unpack(">H", rdata[:2])[0]
            host, _ = _read_name(data, offset + 2)
            results.append((pref, host))
        elif rtype == QTYPE["A"] and rdlength == 4:
            results.append(socket.inet_ntoa(rdata))
        offset += rdlength
    return results


def get_resolver():
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "8.8.8.8"


def check_mx(domain, server):
    records = dns_query(domain, "MX", server)
    if not records:
        return [], [("FAIL", "no MX record: the domain cannot receive email")]
    hosts = sorted(records)
    if hosts == [(0, "")]:
        return hosts, [("OK", "null MX (.): this domain declares it accepts no email (RFC 7505)")]
    info = [("OK", "MX: %s (priority %d)" % (host or ".", pref)) for pref, host in hosts]
    return hosts, info


def check_spf(domain, server):
    txts = dns_query(domain, "TXT", server)
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf:
        return None, [("WARN", "no SPF record found")]
    if len(spf) > 1:
        return spf[0], [("FAIL", "more than one SPF record: SPF requires exactly one")]
    record = spf[0]
    findings = [("OK", "SPF: %s" % record)]
    tokens = record.split()
    lookups = sum(1 for t in tokens if t.startswith(("include:", "a", "mx", "ptr", "exists:", "redirect=")))
    if lookups > 10:
        findings.append(("FAIL", "SPF uses %d DNS lookups, the limit is 10" % lookups))
    tail = tokens[-1] if tokens else ""
    if tail == "-all":
        findings.append(("OK", "SPF ends with -all (fail): strict"))
    elif tail == "~all":
        findings.append(("INFO", "SPF ends with ~all (softfail): acceptable while testing"))
    elif tail in ("+all", "?all"):
        findings.append(("WARN", "SPF ends with %s: weak, any server can claim to send for this domain" % tail))
    return record, findings


def check_dmarc(domain, server):
    txts = dns_query("_dmarc." + domain, "TXT", server)
    dmarc = [t for t in txts if t.upper().startswith("V=DMARC1")]
    if not dmarc:
        return None, [("WARN", "no DMARC record found")]
    record = dmarc[0]
    findings = [("OK", "DMARC: %s" % record)]
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    policy = tags.get("p", "")
    if policy == "reject":
        findings.append(("OK", "DMARC policy p=reject: strongest protection"))
    elif policy == "quarantine":
        findings.append(("OK", "DMARC policy p=quarantine: good"))
    elif policy == "none":
        findings.append(("INFO", "DMARC policy p=none: monitoring only, no enforcement"))
    if "rua" not in tags:
        findings.append(("INFO", "no rua= address: no aggregate reports are collected"))
    return record, findings


def check_dkim(domain, server):
    found = []
    revoked = []
    for selector in DKIM_SELECTORS:
        txts = dns_query("%s._domainkey.%s" % (selector, domain), "TXT", server)
        for txt in txts:
            tags = {}
            for part in txt.split(";"):
                if "=" in part:
                    key, value = part.split("=", 1)
                    tags[key.strip().lower()] = value.strip()
            if "p" in tags:
                if tags["p"]:
                    found.append(selector)
                else:
                    revoked.append(selector)  # empty p= means the key was revoked
                break
    if not found and not revoked:
        return found, [("INFO", "no DKIM key found with common selectors (selectors are not public, this is normal)")]
    findings = []
    if found:
        findings.append(("OK", "DKIM key published for selector(s): %s" % ", ".join(found)))
    if revoked:
        findings.append(("INFO", "revoked (empty) DKIM key at selector(s): %s" % ", ".join(revoked)))
    return found, findings


def run_checks(domain, server):
    report = {"domain": domain, "resolver": server, "checks": {}}
    sections = {}
    mx_hosts, sections["MX"] = check_mx(domain, server)
    spf_record, sections["SPF"] = check_spf(domain, server)
    dmarc_record, sections["DMARC"] = check_dmarc(domain, server)
    dkim_found, sections["DKIM"] = check_dkim(domain, server)
    report["checks"] = {
        name: [{"level": level, "message": msg} for level, msg in items]
        for name, items in sections.items()
    }
    return sections, report


def print_report(domain, server, sections):
    print("email-auth-check report for %s" % domain)
    print("resolver: %s" % server)
    print("=" * 60)
    for name, items in sections.items():
        print("\n[%s]" % name)
        for level, msg in items:
            print("  %-5s %s" % (level, msg))
    print()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check SPF, DKIM, DMARC and MX records for a domain.")
    parser.add_argument("domain", help="domain to check, e.g. example.com")
    parser.add_argument("--server", default=None,
                        help="DNS resolver to query (default: system resolver)")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON instead of text")
    args = parser.parse_args(argv)

    server = args.server or get_resolver()
    try:
        sections, report = run_checks(args.domain, server)
    except (socket.timeout, OSError) as exc:
        print("error: DNS query failed (%s)" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(args.domain, server, sections)
    return 0


if __name__ == "__main__":
    sys.exit(main())
