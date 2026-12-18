#!/usr/bin/env python3
"""SAP ICF /sap/bc/soap/rfc mock (no CVE).

SAPRFC_MODE
  vuln     /sap/bc/soap/rfc answers 401 with the logon-failed page
  patched  service not active: 404
  echo     every path answers the logon-failed page (control must suppress it)
  partial  /sap/bc/soap/rfc answers 401 with a generic page (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SAPRFC_MODE", "patched")
PAGE = "<html><head><title>Logon failed</title></head><body><h1>Logon failed</h1><form method=\"post\"><input type=\"hidden\" name=\"sap-system-login-oninputprocessing\" value=\"onLogin\"></form></body></html>"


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
            return self._send(401, PAGE)
        if path == "/sap/bc/soap/rfc":
            if MODE == "vuln":
                return self._send(401, PAGE)
            if MODE == "partial":
                return self._send(401, "<html><body>Unauthorized</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
