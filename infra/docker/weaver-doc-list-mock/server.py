#!/usr/bin/env python3
"""Mock of the E-cology document list and table count endpoints (CVE-2025-71434).

WEAVER_MODE: vuln, patched, other (a different product)."""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WEAVER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    KEY = "cube_0123456789abcdef0123456789abcdef"
    KEY_FALSE = "cube_fedcba9876543210fedcba9876543210"

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if MODE == "other" or url.path != "/api/doc/out/more/list":
            return self._send(404, "Not Found")
        names = set(urllib.parse.parse_qs(url.query))
        if MODE != "vuln" and not names <= {"elementmore", "__random__", "isNew"}:
            return self._send(200, '{"errorMsg":"securityIntercept"}', "application/json")
        key = self.KEY_FALSE if "%27000%27" in url.query else self.KEY
        self._send(200, '{"useType":"sql","sessionkey":"%s","status":true}' % key, "application/json")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if MODE == "other" or self.path != "/api/ec/dev/table/counts":
            return self._send(404, "Not Found")
        if data == "dataKey=" + self.KEY_FALSE and MODE == "vuln":
            return self._send(200, '{"count":0,"status":true}', "application/json")
        if data == "dataKey=" + self.KEY and MODE == "vuln":
            return self._send(200, '{"count":1,"status":true}', "application/json")
        self._send(200, '{"status":false,"errorCode":"005"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
