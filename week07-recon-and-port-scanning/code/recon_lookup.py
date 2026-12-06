"""§1 Reconnaissance: who owns a domain and where does it point?

Three lookups, each labelled passive or active:
  1. DNS: resolve the name to its IP addresses (low-risk; goes to my DNS
     resolver, not to the target's servers)
  2. WHOIS: ask the registry who registered the domain, when, until when, and
     which nameservers it uses. Raw WHOIS protocol (TCP port 43) with no extra
     library: start at whois.iana.org and follow the "refer:" answers
     (passive: the target never sees it)
  3. IP owner and location from ipapi.co, the sheet's API (passive: a third
     party answers)

The sheet's script calls step 3 "WHOIS", but that is IP geolocation; step 2 is
the real WHOIS record.

Default target: example.com, a domain reserved for documentation and examples.

Usage:
    python3 recon_lookup.py [domain]
"""

import socket
import sys

import requests

WHOIS_FIELDS = ("domain name:", "domain:", "source:", "registrar:", "creation date", "created",
                "registry expiry date", "expires", "updated date", "name server",
                "nserver", "registrant organization", "registrant country", "dnssec",
                "organisation", "status")


def dns_lookup(domain):
    """All IPv4 and IPv6 addresses the name resolves to."""
    ipv4 = socket.gethostbyname(domain)                     # the sheet's call: one IPv4 only
    every = sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
    return ipv4, every


def whois_query(server, query):
    """One raw WHOIS request: connect to port 43, send the query, read until closed."""
    with socket.create_connection((server, 43), timeout=10) as s:
        s.sendall(query.encode() + b"\r\n")
        chunks = []
        while data := s.recv(4096):
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def whois_lookup(domain, max_hops=3):
    """Follow referrals from IANA down to the registry (and registrar if given)."""
    server, hops = "whois.iana.org", []
    for _ in range(max_hops):
        try:
            answer = whois_query(server, domain)
        except OSError as e:
            # Many registrars have switched off port 43 since WHOIS began to be
            # replaced by RDAP (WHOIS over HTTPS with JSON), so a referral can
            # point to a server that no longer exists.
            hops.append((server, f"status: no answer ({e.__class__.__name__}: {e})"))
            break
        hops.append((server, answer))
        refer = None
        for line in answer.splitlines():
            key = line.strip().lower()
            if key.startswith("refer:") or key.startswith("registrar whois server:"):
                refer = line.split(":", 1)[1].strip()
                # some registries give a URL ("http://whois.gandi.net"): keep the host name
                refer = refer.split("://")[-1].strip("/") or None
        if not refer or refer == server:
            break
        server = refer
    return hops


def interesting(answer):
    """Keep the lines an analyst reads first; drop legal text and blanks."""
    keep, per_field = [], {}
    for line in answer.splitlines():
        low = line.strip().lower()
        if low.startswith(WHOIS_FIELDS) and line.strip() not in keep:
            field = low.split(":", 1)[0]
            per_field[field] = per_field.get(field, 0) + 1
            if per_field[field] <= 2:            # at most 2 nameservers, statuses, etc.
                keep.append(line.strip())
    return keep


def ip_info(ip):
    """The sheet's ipapi.co lookup: owner (org/ASN) and location of an IP."""
    r = requests.get(f"https://ipapi.co/{ip}/json/", timeout=10,
                     headers={"User-Agent": "nss-lab7-student-script"})
    if r.status_code != 200:
        return {"error": f"HTTP {r.status_code} (free API limit?)"}
    data = r.json()
    if data.get("error"):
        return {"error": data.get("reason", "unknown error")}
    return {k: data.get(k) for k in ("ip", "org", "asn", "city", "region", "country_name")}


def main():
    domain = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(f"Target: {domain}\n")

    print("1) DNS lookup  [low-risk: asks my resolver, not the target]")
    ipv4, every = dns_lookup(domain)
    print(f"   gethostbyname (sheet): {ipv4}")
    print(f"   all addresses:         {', '.join(every)}\n")

    print("2) WHOIS over TCP port 43  [passive: asks the registries, not the target]")
    for server, answer in whois_lookup(domain):
        print(f"   -- {server}")
        for line in interesting(answer)[:12]:
            print(f"      {line}")
    print()

    print("3) IP owner and location from ipapi.co  [passive: a third party answers]")
    for key, value in ip_info(ipv4).items():
        print(f"   {key:<13} {value}")


if __name__ == "__main__":
    main()
