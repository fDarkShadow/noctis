#!/usr/bin/env python3
"""Domoticz mock (HTTP 80 + HTTPS 443).

Env DOMOTICZ_MODE: vuln = anonymous getconfig answers the dashboard JSON; patched = 401.
DOMOTICZ_FLAVOR: normal (default) | echo (every path answers the dashboard JSON).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("DOMOTICZ_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("DOMOTICZ_FLAVOR", "normal")

CONFIG = ('{\n   "AllowWidgetOrdering" : true,\n   "DashboardType" : 0,\n   "Latitude" : "",\n'
          '   "MobileType" : 0,\n   "WindScale" : 1,\n   "status" : "OK",\n   "title" : "GetConfig"\n}\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if VULN and FLAVOR == "echo":
            self._send(200, CONFIG)
        elif path == "/json.htm" and "param=getconfig" in query:
            if VULN:
                self._send(200, CONFIG)
            else:
                self._send(401, "Unauthorized", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
