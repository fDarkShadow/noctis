#!/usr/bin/env python3
"""D-Link DAP/DHP web interface detection mock (no CVE).

GET /, /index.php, /cgi-bin/webproc

DAPDET_MODE
  vuln     /index.php shows "<big>DAP-1665" with a D-Link title, / shows the copyright line
  patched  none of the pages is served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 pages naming the vendor but not a DAP/DHP model (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DAPDET_MODE", "patched")
ROOT = '<html><head><title>D-LINK SYSTEMS, INC. | WIRELESS ACCESS POINT</title></head><body>Product Page : <a href="http://support.dlink.com">DAP-1665</a><div>Copyright 2013 D-Link Corporation</div></body></html>'
INDEX = "<html><head><title>D-Link DAP-1665</title></head><body><big>DAP-1665</big></body></html>"
WEBPROC = '<html><body><a target=_blank>DAP-1665</a><div class="copyright">Copyright D-Link</div></body></html>'
PARTIAL = "<html><head><title>D-Link Router</title></head><body>Copyright D-Link <big>DIR-615</big></body></html>"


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
            return self._send(200, ROOT)
        pages = {"/": ROOT, "/index.php": INDEX, "/cgi-bin/webproc": WEBPROC}
        if path in pages:
            if MODE == "vuln":
                return self._send(200, pages[path])
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
