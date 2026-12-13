#!/usr/bin/env python3
"""Zabbix guest account mock.

ZBXGUEST_MODE:
  vuln     /zabbix.php?action=dashboard.view opens the dashboard as guest
  patched  the same URL redirects to the login page
  echo     honeypot: every path returns the guest dashboard
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ZBXGUEST_MODE", "patched")
DASH = ("<html><head><title>Dashboard</title></head><body><a href='index.php?reconnect=1' title=\"Sign out\">"
        "Sign out</a><p>Connected as 'guest'</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, DASH)
        if p == "/zabbix.php":
            if MODE == "vuln":
                return self._send(200, DASH)
            return self._send(302, "", {"Location": "index.php"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
