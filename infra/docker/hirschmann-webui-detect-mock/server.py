#!/usr/bin/env python3
"""Hirschmann device web interface detection mock (no CVE).

GET /

HIRSCH_MODE
  vuln     the page carries the markers
  vuln_b   alternate (logo + session id) page
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HIRSCH_MODE", "patched")
PAGE_B = "<html><body><img src=\"img/hirschLogo.gif\"><script>var GAI.SESSIONID=1</script></body></html>"
PAGE = "<html><head><title>Hirschmann</title></head><body><applet><param NAME=\"productName\" VALUE=\"RS20-0800\"><param NAME=\"productVersion\" VALUE=\"05.3.04\"><param NAME=\"launchClass\" VALUE=\"com.hirschmann.products.apps.L2P\"></applet></body></html>"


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
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln_b":
                return self._send(200, PAGE_B)
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
