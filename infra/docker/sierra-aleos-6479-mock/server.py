#!/usr/bin/env python3
"""Sierra Wireless ALEOS AceManager filteredlogs.txt disclosure mock (CVE-2015-6479).

ALEOS_MODE:
  vuln     GET /filteredlogs.txt returns the event log without authentication
  patched  GET /filteredlogs.txt asks for a login (401)
  echo     catch-all honeypot: every path returns the log
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ALEOS_MODE", "patched")
LOG = ("ALEOS_EVENTS_2015-09-01 12:00:01 Link up\nALEOS_WAN_2015-09-01 12:00:02 IP 10.0.0.2\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo" or (MODE == "vuln" and path == "/filteredlogs.txt"):
            self._send(200, LOG)
        elif path == "/filteredlogs.txt":
            self._send(401, "Unauthorized")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
