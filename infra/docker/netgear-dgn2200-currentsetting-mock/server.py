#!/usr/bin/env python3
"""NETGEAR DGN2200 currentsetting.htm exposure mock (no CVE).

DGN_MODE:
  vuln      GET / answers 401 with Basic realm "NETGEAR DGN2200"; /currentsetting.htm is served without auth.
  patched   /currentsetting.htm requires authentication (401).
  norealm   /currentsetting.htm is served but the realm is not NETGEAR DGN (feed must stay silent).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DGN_MODE", "patched")
PAGE = "Firmware=V1.0.0.36_7.0.37\nRegionTag=DGN2200_NA\nRegion=us\nModel=DGN2200\nInternetConnectionStatus=Up\nParentalControlSupported=1\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _challenge(self):
        realm = "Router" if MODE == "norealm" else "NETGEAR DGN2200"
        self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="%s"' % realm})

    def do_GET(self):
        if self.path == "/currentsetting.htm" and MODE != "patched":
            self._send(200, PAGE)
        else:
            self._challenge()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
