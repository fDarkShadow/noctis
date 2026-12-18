#!/usr/bin/env python3
"""EFI Fiery WebTools detection mock (no CVE).

EFID_MODE:
  vuln     /wt4/home: WebTools page with the footer logo and printer name
  legacy   /wt4/home 404, /wt2parser.cgi?home_en: legacy Webtools page
  patched  404 everywhere
  echo     every path returns the WebTools page (control must suppress it)
  partial  /wt4/home answers 200 with the title but no footer logo
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EFID_MODE", "patched")
WT4 = ('<html><head><title>WebTools</title></head><body><table><tr><td class="printer-name">Fiery-Pro-C9</td></tr></table>'
       '<div id-footer-efi-logo="1" class="id-footer-efi-logo"></div></body></html>')
LEGACY = ('<html><head><title>Webtools</title></head><body><a href="wt2parser.cgi?status_en.htm">Status</a>'
          '<span class="footertext">&copy; EFI</span></body></html>')
PARTIAL = '<html><head><title>WebTools</title></head><body>Welcome</body></html>'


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
        query = urlsplit(self.path).query
        if MODE == "echo":
            return self._send(200, WT4)
        if path == "/wt4/home":
            if MODE == "vuln":
                return self._send(200, WT4)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        if path == "/wt2parser.cgi" and query == "home_en" and MODE == "legacy":
            return self._send(200, LEGACY)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
