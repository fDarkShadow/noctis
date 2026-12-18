#!/usr/bin/env python3
"""Linksys device web interface detection mock (no CVE).

LINKSYS_MODE
  vuln       GET / answers 401 with a Basic realm "Linksys E1200"; POST /JNAP/ answers GetDeviceInfo
  title      GET / answers 200 with the Linksys page title and vendor tag (no JNAP)
  patched    nothing identifies a Linksys device (404)
  echo       every path answers the Linksys home page (the absent-path control must suppress it)
  partial    200 page without Linksys markers
  realm404   401 with a realm that is not Linksys
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LINKSYS_MODE", "patched")
HOME = "<html><head><title>Linksys E1200</title></head><body>Vendor:LINKSYS</body></html>"
JNAP = '{"result": "OK", "output": {"manufacturer": "Linksys", "modelNumber": "E1200", "firmwareVersion": "2.0.07"}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, HOME)
        if path == "/":
            if MODE == "vuln":
                return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Linksys E1200"'})
            if MODE == "title":
                return self._send(200, HOME)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
            if MODE == "realm404":
                return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Router"'})
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if MODE in ("vuln", "echo") and urlsplit(self.path).path == "/JNAP/":
            return self._send(200, JNAP, {"Content-Type": "application/json"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
