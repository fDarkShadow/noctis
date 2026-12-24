#!/usr/bin/env python3
"""Mock of PayU India behind WordPress (CVE-2025-31022).

PAYU_MODE: vuln, unconfigured (token route present, no gateway keys), version (affected readme, no
token route), patched (3.8.8: route removed),
first383 (3.8.3 as first released; the no-POST rule is checked by a unit test in runner.rs), noreadme (route open, no readme: not tested)."""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PAYU_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        url = urlsplit(self.path)
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == "/" and route == "/payu/v1/generate-user-token" and MODE in ("vuln", "unconfigured", "noreadme", "first383"):
            if MODE == "unconfigured":
                return self._send(500, '{"status":false,"data":[],"message":"Plugin configuration is missing."}',
                                  "application/json")
            email = json.loads(data or b"{}").get("email", "")
            return self._send(404, json.dumps({"status": False, "data": [],
                              "message": "Account does not exist for this email: " + email},
                              separators=(",", ":")), "application/json")
        self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request '
                        'method.","data":{"status":404}}', "application/json")

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/payu-india/readme.txt" and MODE != "noreadme":
            version = {"patched": "3.8.8", "first383": "3.8.3"}.get(MODE, "3.8.5")
            return self._send(200, "=== PayU CommercePro Plugin ===\nStable tag: %s\n" % version, "text/plain")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
