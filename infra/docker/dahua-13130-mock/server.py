#!/usr/bin/env python3
"""Mock for CVE-2024-13130 — Dahua IPC web interface path traversal (CVSS 4.3).

Vuln mode serves the device account store when the request line carries the
verbatim `/../mtd/Config/Sha1Account1` (or `Account1`) traversal; every other
path, and the same files without the traversal prefix, answer 404. Patched mode
rejects everything. Routing uses the raw request line (http.server keeps it)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DAHUA_MODE", "patched") == "vuln"

_ACCOUNTS = ('{\n"1": {\n"Name" : "admin",\n"Password" : "6QNMIQGe",\n'
             '"SerialID" : "4B1C9A3F00112233",\n"Group" : "admin"\n}\n}\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VULN_MODE and self.path in ("/../mtd/Config/Sha1Account1",
                                       "/../mtd/Config/Account1"):
            self._send(200, _ACCOUNTS)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
