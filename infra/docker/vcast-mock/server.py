#!/usr/bin/env python3
"""ViewSonic vCast CVE-2026-82988 mock: the plain TCP control service on 8121.

VCAST_MODE=vuln downloads the URL sent with "downloadapk", patched ignores the command.
"""
import os
import socketserver
import urllib.request

VULN = os.environ.get("VCAST_MODE", "patched") == "vuln"
PORT = int(os.environ.get("VCAST_PORT", "8121"))


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        lines = self.request.recv(4096).decode(errors="replace").split("\r\n")
        if VULN and len(lines) > 1 and lines[0] == "downloadapk" and lines[1].startswith("http://"):
            try:
                urllib.request.urlopen(lines[1], timeout=3).read()
            except OSError:
                pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
