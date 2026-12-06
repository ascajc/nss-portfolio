"""§4 Nmap from Python (python-nmap), compared with my own scanner.

python-nmap is only a wrapper: it runs the real nmap program and reads its
XML output. -sV adds service and version detection: Nmap connects to each open
port, reads what the service says (and sends probes if it says nothing), and
matches the reply against its database of known services.

Run without sudo, Nmap can't send raw packets, so it does a TCP connect scan
(-sT), the same technique as port_scanner.py. That makes the comparison fair.

Only the loopback address is scanned.

Usage:
    python3 nmap_scan.py --sheet              (the sheet's call: 127.0.0.1, ports 1-10)
    python3 nmap_scan.py 1-10000 --compare    (my lab ports + compare with port_scanner.py)
    python3 nmap_scan.py 1-10000 --no-version (same scan without -sV, for speed)
"""

import argparse
import time

import nmap

from port_scanner import parse_ports, scan as my_scan

HOST = "127.0.0.1"


def nmap_scan(host, port_range, arguments="-sV"):
    """The sheet's function: scan, then walk hosts -> protocols -> ports."""
    nm = nmap.PortScanner()
    nm.scan(host, port_range, arguments=arguments)
    rows = []
    for h in nm.all_hosts():
        for proto in nm[h].all_protocols():
            for port in sorted(nm[h][proto].keys()):
                info = nm[h][proto][port]
                version = " ".join(x for x in (info.get("product"), info.get("version"),
                                               info.get("extrainfo")) if x)
                rows.append((port, proto, info["state"], info.get("name", ""), version))
    return nm, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ports", nargs="?", default="1-10")
    parser.add_argument("--sheet", action="store_true", help="the sheet's example: ports 1-10")
    parser.add_argument("--compare", action="store_true", help="also run my scanner and compare")
    parser.add_argument("--no-version", action="store_true",
                        help="plain connect scan (-sT) without -sV, to compare speed fairly")
    args = parser.parse_args()
    ports = "1-10" if args.sheet else args.ports

    nm = nmap.PortScanner()
    print(f"Nmap {'.'.join(map(str, nm.nmap_version()))}, python-nmap {nmap.__version__}")
    start = time.perf_counter()
    nm, rows = nmap_scan(HOST, ports, "-sT" if args.no_version else "-sV")
    took = time.perf_counter() - start
    print(f"Command: {nm.command_line()}")
    print(f"Took {took:.2f} s\n")

    if not rows:
        print(f"No open ports reported on {HOST} {ports} (closed ports aren't listed).")
    else:
        print(f"{'PORT':<11}{'STATE':<9}{'SERVICE':<17}VERSION")
        for port, proto, state, name, version in rows:
            print(f"{f'{port}/{proto}':<11}{state:<9}{name:<17}{version}")

    if args.compare:
        nmap_open = {port for port, _, state, _, _ in rows if state == "open"}
        start = time.perf_counter()
        states = my_scan(parse_ports(ports), timeout=0.5, workers=200)
        mine_took = time.perf_counter() - start
        mine_open = {p for p, s in states.items() if s == "open"}
        print(f"\nMy scanner, same ports: open {sorted(mine_open)} in {mine_took:.2f} s")
        print(f"Same open ports as Nmap: {'yes' if mine_open == nmap_open else 'NO'}")
        if mine_open != nmap_open:
            print(f"   only Nmap: {sorted(nmap_open - mine_open)}; only mine: {sorted(mine_open - nmap_open)}")


if __name__ == "__main__":
    main()
