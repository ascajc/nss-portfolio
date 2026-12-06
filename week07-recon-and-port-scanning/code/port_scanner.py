"""§3 TCP connect port scanner, the sheet's version and an improved one.

The sheet's scanner tries ports 80, 443, 22 and 8080 one after another with
connect_ex(): 0 means the TCP handshake completed, so the port is open.

The improved scanner:
  - takes any port list or range ("1-1024", "22,80,8000-8100")
  - tells CLOSED (the host answered with a reset: refused) apart from FILTERED
    (no answer before the timeout, e.g. a firewall dropping packets)
  - scans many ports at once with threads, and times itself
  - only scans the loopback address, so it can't be pointed at anyone else

Usage:
    python3 port_scanner.py --sheet
    python3 port_scanner.py 1-10000 [--timeout 0.5] [--workers 200] [--json out.json]
"""

import argparse
import errno
import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor

HOST = "127.0.0.1"


def sheet_scan(host="127.0.0.1", ports=(80, 443, 22, 8080)):
    """The lab sheet's scanner, unchanged apart from the print format."""
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((host, port))
        print(f"   port {port:<5} {'open' if result == 0 else 'closed'}")
        sock.close()


def parse_ports(text):
    """'22,80,8000-8100' -> sorted list of ints."""
    ports = set()
    for part in text.split(","):
        if "-" in part:
            low, high = part.split("-")
            ports.update(range(int(low), int(high) + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def probe(port, timeout):
    """Return (port, state) for one TCP connect attempt."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((HOST, port))
    if result == 0:
        return port, "open"
    if result == errno.ECONNREFUSED:
        return port, "closed"
    return port, "filtered"            # timed out or another error: no clear answer


def scan(ports, timeout, workers):
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return dict(pool.map(lambda p: probe(p, timeout), ports))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ports", nargs="?", default="1-1024")
    parser.add_argument("--sheet", action="store_true", help="run the sheet's scanner")
    parser.add_argument("--timeout", type=float, default=0.5)
    parser.add_argument("--workers", type=int, default=200)
    parser.add_argument("--json", help="save open ports to a JSON file")
    args = parser.parse_args()

    if args.sheet:
        print(f"Sheet's scanner on {HOST}, ports 80, 443, 22, 8080 (1 s timeout, one at a time):")
        start = time.perf_counter()
        sheet_scan()
        print(f"   took {time.perf_counter() - start:.2f} s")
        return

    ports = parse_ports(args.ports)
    print(f"Improved scanner on {HOST}: {len(ports)} ports, "
          f"{args.workers} threads, {args.timeout} s timeout")
    start = time.perf_counter()
    states = scan(ports, args.timeout, args.workers)
    took = time.perf_counter() - start

    counts = {s: sum(1 for v in states.values() if v == s) for s in ("open", "closed", "filtered")}
    print(f"   took {took:.2f} s  ({len(ports) / took:,.0f} ports per second)")
    print(f"   open {counts['open']}, closed {counts['closed']}, filtered {counts['filtered']}")
    for port in sorted(p for p, s in states.items() if s == "open"):
        try:
            guess = socket.getservbyport(port)
        except OSError:
            guess = "unknown"
        print(f"   OPEN  {port:<6} (usual service for this port: {guess})")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(sorted(p for p, s in states.items() if s == "open"), f)


if __name__ == "__main__":
    main()
