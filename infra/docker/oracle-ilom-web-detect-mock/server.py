#!/usr/bin/env python3
"""Sun/Oracle ILOM web interface detection mock (no CVE).

ILOM_MODE
  vuln     Server: Oracle-ILOM-Web-Server on every reply; /about/frame-content.asp shows the firmware version
  patched  generic Server header (not an ILOM)
  sun      Server: Sun-ILOM-Web-Server/1.0.0 (no about page)
  body     generic Server header but the body talks about ILOM (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ILOM_MODE", "patched")
ABOUT = '<html><body><div>Version 3.2.4.52</div></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "vuln":
            return "Oracle-ILOM-Web-Server/1.0"
        if MODE == "sun":
            return "Sun-ILOM-Web-Server/1.0.0"
        return "nginx"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/about/frame-content.asp" and MODE == "vuln":
            return self._send(200, ABOUT)
        if MODE == "body":
            return self._send(200, "<title>Integrated Lights Out Manager</title> Oracle-ILOM-Web-Server")
        if path == "/":
            return self._send(200, "<html><title>Integrated Lights Out Manager</title></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
