#!/usr/bin/env python3
"""EasyVirt DCScope login mock (CVE-2024-57587). No real appliance was available: replies are assumed.

DCSCOPE_MODE: vuln (MySQL sleep executed), vuln_pg (PostgreSQL), patched, slow (every login is late),
              slowquote (a quote alone delays), nobanner (injectable but not DCScope)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("DCSCOPE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            title = "Portal" if MODE == "nobanner" else "DC Scope"
            return self._send(200, "<html><head><title>%s</title></head></html>" % title, "text/html")
        self._send(404, "{}")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/api/auth/login":
            return self._send(404, "{}")
        regex = {"vuln": r"SLEEP\((\d+)\)\)a", "nobanner": r"SLEEP\((\d+)\)\)a", "vuln_pg": r"pg_sleep\((\d+)\)"}.get(MODE)
        found = re.search(regex, data) if regex else None
        if found:
            time.sleep(min(int(found.group(1)), 10))
        elif MODE == "slow" or (MODE == "slowquote" and "'" in data):
            time.sleep(5.2)
        self._send(401, '{"message":"Bad credentials"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
