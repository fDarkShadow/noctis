#!/usr/bin/env python3
"""WooCommerce with Oceanpayment CreditCard Gateway (CVE-2025-11728).

OCP_MODE: vuln, refused (readme 6.0, handler not confirmed), patched (readme announces a later release, the handler still answers), absent
(WooCommerce without the plugin), catchall (every wc-api name answers 200 with an empty body).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OCP_MODE", "patched")
BASE = os.environ.get("OCP_BASE", "")
README = BASE + "/wp-content/plugins/oceanpayment-creditcard-gateway/readme.txt"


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

    def _wc_api(self):
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("wc-api", [""])[0]
        if url.path != BASE + "/" or not name:
            return False
        registered = MODE in ("vuln", "patched") and name == "notice_oceancreditcard"
        if registered or MODE == "catchall":
            self._send(200, "")
        else:
            self._send(400, "-1")
        return True

    def do_GET(self):
        if self.path == README and MODE in ("vuln", "refused", "patched"):
            version = "6.1" if MODE == "patched" else "6.0"
            self._send(200, f"=== Oceanpayment CreditCard Gateway ===\nStable tag: {version}\n", "text/plain")
        elif not self._wc_api():
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
