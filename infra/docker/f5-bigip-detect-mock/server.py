#!/usr/bin/env python3
"""F5 BIG-IP HTTP detection mock (no CVE).

F5BD_MODE:
  vuln     /: BIG-IP login page (title, F5 Networks, /tmui/ link)
  legacy   / 404, /tmui/login.jsp: Configuration Utility login page
  patched  404 everywhere
  echo     every path returns the BIG-IP page (control must suppress it)
  partial  / answers 200 with the title but without the other markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("F5BD_MODE", "patched")
ROOT = ('<html><head><title>BIG-IP&reg;- bigip1.example.com</title></head><body>'
        '<a href="/tmui/login.jsp">Configuration Utility</a><p>F5 Networks, Inc.</p></body></html>')
LEGACY = '<html><head><title>BIG-IP&reg;- bigip1.example.com</title></head><body>Configuration Utility login</body></html>'
PARTIAL = '<html><head><title>BIG-IP</title></head><body>Welcome</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, ROOT)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, ROOT)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        if path == "/tmui/login.jsp" and MODE == "legacy":
            return self._send(200, LEGACY)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
