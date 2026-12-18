#!/usr/bin/env python3
"""HP printer embedded web server detection mock (no CVE).

HPPD_MODE
  vuln     "/" carries an HP LaserJet title
  devmgmt  only /DevMgmt/ProductConfigDyn.xml carries the MakeAndModel element
  server   only the Server header of / is "HP HTTP Server"
  patched  nothing printer-like (404)
  echo     every path returns the title page (control must suppress it)
  partial  200 pages with a generic title (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HPPD_MODE", "patched")
PAGE = "<html><head><title>HP LaserJet Pro M404n</title></head><body>Status</body></html>"
XML = '<?xml version="1.0"?><prdcfgdyn:ProductConfigDyn xmlns:dd="http://www.hp.com/schemas/imaging/con/dictionaries/1.0/"><dd:MakeAndModel>HP OfficeJet Pro 8710</dd:MakeAndModel></prdcfgdyn:ProductConfigDyn>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server=None):
        body = body.encode()
        self.send_response(code)
        if server:
            self.send_header("Server", server)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/":
            return self._send(200, PAGE)
        if MODE == "devmgmt" and path == "/DevMgmt/ProductConfigDyn.xml":
            return self._send(200, XML)
        if MODE == "server" and path == "/":
            return self._send(200, "<html>Welcome</html>", server="HP HTTP Server; HP LaserJet 4250 - CC495A")
        if MODE == "partial":
            return self._send(200, "<html><head><title>Printer Status</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
