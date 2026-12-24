#!/usr/bin/env python3
"""HieCOR Payment Gateway (CVE-2025-52773): ping route, attribute mapping route and plugin readme.

HIECOR_MODE: vuln | patched | version (vulnerable release whose injection does not answer) | other (site without the plugin)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HIECOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._handle("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(self.rfile.read(length).decode("utf-8", "replace"))

    def _handle(self, body):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "other":
            self._send(200, "<html><body>Another site</body></html>")
            return
        if path == "/wp-content/plugins/hcv4-payment-gateway/readme.txt":
            self._send(200, "=== HieCOR Payment Gateway Plugin ===\nStable tag: %s\n" % ("2.0.0" if MODE == "patched" else "1.5.11"), "text/plain")
            return
        route = query.get("rest_route", [""])[0]
        if route == "/hiecor/v2/ping":
            self._send(200, '{"success":true}', "application/json")
            return
        if route.startswith("/hiecor/v2/attributeMappings/"):
            found = re.search(r'"hiecor_prod_id":"-1 AND 1=0 UNION SELECT 999999999\+SLEEP\((\d)\)"', body)
            if found and MODE == "vuln":
                time.sleep(int(found.group(1)))
            self._send(200, '{"success":true,"message":""}', "application/json")
            return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
