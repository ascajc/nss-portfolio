"""§2 Black-box recon: what does a web server say about itself?

For each URL it does the sheet's requests.head() call and prints the Server
and Content-Type headers, plus the headers that leak or protect information.
Then it does the same thing by hand with a raw socket (banner grabbing), to
show what requests does underneath.

Only my own local lab services are allowed as targets (127.0.0.1 / localhost).

Usage:
    python3 header_grab.py http://127.0.0.1:8000/ http://127.0.0.1:8081/
"""

import socket
import sys
from urllib.parse import urlparse

import requests

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
LEAKY = ("Server", "X-Powered-By", "Via")
PROTECTIVE = ("Strict-Transport-Security", "Content-Security-Policy",
              "X-Frame-Options", "X-Content-Type-Options")


def sheet_check(url):
    """The sheet's black-box check, kept as it is."""
    response = requests.head(url, timeout=5)
    return response.status_code, response.headers


def raw_banner(host, port):
    """Banner grab by hand: open TCP, send a minimal HEAD request, read the reply."""
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
        reply = s.recv(4096).decode(errors="replace")
    return reply.strip().splitlines()


def main():
    urls = sys.argv[1:] or ["http://127.0.0.1:8000/", "http://127.0.0.1:8081/"]
    for url in urls:
        parts = urlparse(url)
        if parts.hostname not in ALLOWED_HOSTS:
            sys.exit(f"Refusing {url}: only my own lab on 127.0.0.1 is in scope.")

        status, headers = sheet_check(url)
        print(f"== {url}  (HTTP {status})")
        print(f"   Server:       {headers.get('Server', 'Unknown')}")
        print(f"   Content-Type: {headers.get('Content-Type', 'Unknown')}")
        leaks = [f"{h}: {headers[h]}" for h in LEAKY if h in headers]
        missing = [h for h in PROTECTIVE if h not in headers]
        print(f"   Leaks:        {'; '.join(leaks) if leaks else 'nothing (software hidden)'}")
        print(f"   Missing:      {', '.join(missing) if missing else 'none'}")

        print("   Raw socket banner:")
        for line in raw_banner(parts.hostname, parts.port or 80):
            print(f"     | {line}")
        print()


if __name__ == "__main__":
    main()
