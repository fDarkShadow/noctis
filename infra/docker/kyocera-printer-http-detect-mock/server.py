#!/usr/bin/env python3
"""Kyocera printer web interface detected mock (no CVE).

KYOPRN_MODE
  vuln     the start pages carry the product markers
  patched  nothing is served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 pages without the product markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("KYOPRN_MODE", "patched")
PAGES = {
    "/startwlm/Start_Wlm.htm": "<html><script>_pp.f_getPrinterModel = 'ECOSYS M2635dn';</script></html>",
    "/": "<html><head><title>Command Center RX ECOSYS M2635dn</title></head><body>KYOCERA Document Solutions</body></html>"
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, next(iter(PAGES.values())))
        if path in PAGES:
            if MODE == "vuln":
                return self._send(200, PAGES[path])
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
