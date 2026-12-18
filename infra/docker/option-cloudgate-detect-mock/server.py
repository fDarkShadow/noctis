#!/usr/bin/env python3
"""Option CloudGate web interface mock (no CVE).

OCG_MODE
  vuln     / serves the CloudGate login page (title + footer + js/cg.js)
  newui    / serves the replacement UI page (document.title + api/replacementui)
  patched  / 404 for every path
  partial  / serves a page with only the CloudGate title (FP guard)
  echo     / every path serves the CloudGate page (control must suppress it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OCG_MODE", "patched")
OLD = b'<html><head><title>CloudGate</title><script src="js/cg.js"></script></head><body>Powered by Cloudgate</body></html>'
NEW = b'<html><head><script>document.title = "CloudGate"; var u = "api/replacementui";</script></head><body></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        root = self.path in ("/", "/index.html")
        if MODE == "echo":
            self._send(200, OLD)
        elif root and MODE == "vuln":
            self._send(200, OLD)
        elif root and MODE == "newui":
            self._send(200, NEW)
        elif root and MODE == "partial":
            self._send(200, b"<html><head><title>CloudGate</title></head><body>hello</body></html>")
        else:
            self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
