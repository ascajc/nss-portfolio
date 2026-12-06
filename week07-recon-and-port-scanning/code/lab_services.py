"""A tiny local test lab to scan, so nothing outside my own machine is touched.

Starts three services on 127.0.0.1 (loopback: reachable only from this
machine) and logs every connection, so I can see what a scan looks like from
the target's side:

  8000  normal Python web server (sends its real Server header)
  8081  web server that hides its Server header (sheet §2: "Server: Unknown")
  2222  fake SSH service that only sends a banner, claiming to be an old OpenSSH

The web servers serve an empty temporary folder, so no files are exposed.

Usage:
    python3 lab_services.py          (Ctrl+C to stop everything)
"""

import datetime
import os
import signal
import http.server
import socket
import socketserver
import tempfile
import threading

HOST = "127.0.0.1"
FAKE_SSH_BANNER = b"SSH-2.0-OpenSSH_7.4\r\n"   # a 2016 version with known CVEs: a lie on purpose


def log(service, client, note=""):
    now = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"{now}  {service:<12} connection from {client[0]}:{client[1]}  {note}", flush=True)


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    """Normal web server; logs one line per request in my own format."""
    service = "web:8000"

    def log_request(self, code="-", size="-"):
        # One line per request, with the status code the scanner got back.
        # Scanners send half-finished or non-HTTP requests, so the request
        # line may be missing; log whatever arrived instead of crashing.
        request = getattr(self, "requestline", "") or "(no valid HTTP request)"
        # Version probes contain binary bytes; show them as dots so the log stays readable.
        safe = "".join(c if " " <= c <= "~" else "." for c in request[:60])
        log(self.service, self.client_address, f"{safe}  -> {getattr(code, 'value', code)}")

    def log_error(self, fmt, *args):
        # The library calls this AND log_request for every error reply (404, 400...),
        # which printed each scanner probe twice. log_request already covers it.
        pass


class HiddenServerHandler(QuietHandler):
    """Same server, but never sends a Server header."""
    service = "hidden:8081"

    def send_header(self, keyword, value):
        if keyword.lower() == "server":
            return                      # drop it: the client learns nothing about the software
        super().send_header(keyword, value)


class FakeSSH(socketserver.BaseRequestHandler):
    """Sends an SSH-style banner and closes, like a very simple honeypot."""

    def handle(self):
        log("fake-ssh:2222", self.client_address, "sent banner")
        try:
            self.request.sendall(FAKE_SSH_BANNER)
        except OSError:
            pass                        # scanners often hang up first


class ThreadingTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        # A scanner hanging up mid-request is normal here: one line, no traceback.
        log("error", client_address, "client hung up or sent junk")


def web_server(port, handler, folder):
    def factory(*args, **kwargs):
        return handler(*args, directory=folder, **kwargs)
    return ThreadingTCP((HOST, port), factory)


def main():
    folder = tempfile.mkdtemp(prefix="nss-lab7-www-")
    servers = [
        web_server(8000, QuietHandler, folder),
        web_server(8081, HiddenServerHandler, folder),
        ThreadingTCP((HOST, 2222), FakeSSH),
    ]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("Lab services listening on 127.0.0.1 only:")
    print("  8000  web server (real Server header)")
    print("  8081  web server (Server header hidden)")
    print("  2222  fake SSH banner (claims OpenSSH 7.4)")
    print("Every connection is logged below. Ctrl+C to stop.\n", flush=True)
    signal.signal(signal.SIGTERM, stop_on_signal)    # `kill` stops it as cleanly as Ctrl+C
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
        os.rmdir(folder)                # remove the empty web folder: leave nothing behind


def stop_on_signal(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    main()
