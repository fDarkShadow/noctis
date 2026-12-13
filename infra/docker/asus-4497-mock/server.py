#!/usr/bin/env python3
"""ASUS RT-N56U QIS wizard unauthenticated access mock (CVE-2011-4497).

ASUS4497_MODE:
  vuln     everything asks for Basic auth except /QIS_wizard.htm
  patched  everything asks for Basic auth, including /QIS_wizard.htm
  echo     honeypot: no authentication realm, every path answers the wizard page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ASUS4497_MODE", "patched")
PAGE = "<html><head><title>ASUS Wireless Router RT-N56U - Quickly Internet Setup</title></head><body>QIS</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/QIS_wizard.htm":
            return self._send(200, PAGE)
        self._send(401, "<html><body>401 Unauthorized</body></html>",
                   [("WWW-Authenticate", 'Basic realm="RT-N56U"')])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
