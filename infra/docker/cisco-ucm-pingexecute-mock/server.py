#!/usr/bin/env python3
"""Cisco Unified Communications Manager pingExecute mock (no CVE).

UCM_MODE:
  vuln     <dir>/pingExecute runs a simulated ping and returns its output
  patched  pingExecute requires login (302 to the login page)
  echo     catch-all that reflects the query string on every path (never the ping output)
UCM_DIR: folder of the application, default "" (web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("UCM_MODE", "patched")
DIR = os.environ.get("UCM_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "query: " + parts.query)
            return
        if parts.path != DIR + "/pingExecute":
            self._send(404, "Not Found")
            return
        if MODE == "patched":
            self._send(302, "", {"Location": "/login.do"})
            return
        host = parse_qs(parts.query).get("hostname", [""])[0]
        out = ("PING %s (%s) 12(40) bytes of data.\n20 bytes from %s: icmp_seq=1 ttl=64 time=0.041 ms\n\n"
               "--- %s ping statistics ---\n1 packets transmitted, 1 received, 0%% packet loss\n") % (host, host, host, host)
        self._send(200, out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
