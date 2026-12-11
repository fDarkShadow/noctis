#!/usr/bin/env python3
"""F-Secure Internet Gatekeeper fssp.log disclosure mock (CVE-2011-0453).

FSECURE_MODE=vuln      /fsecure/log/fssp.log serves the platform log.
FSECURE_MODE=patched   the log answers 403.
FSECURE_MODE=reflect   any path is echoed back (banner only, no log lines).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FSECURE_MODE", "patched")
LOG = ("2011-02-14 09:12:01 F-Secure Security Platform 1.20 build 32 starting\n"
       "2011-02-14 09:12:02 Database version: 2011-02-13_01\n"
       "2011-02-14 09:12:03 Starting ArchiveScanner engine\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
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
        path = self.path.split("?")[0]
        if MODE == "reflect":
            self._send(200, "F-Secure Security Platform: you requested %s" % path)
        elif MODE == "vuln" and path == "/fsecure/log/fssp.log":
            self._send(200, LOG)
        elif path == "/fsecure/log/fssp.log":
            self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
