#!/usr/bin/env python3
"""Cost Calculator Builder mock for CVE-2025-62049.

CCB_MODE   vuln (anonymous get_cc_orders handler), patched, blocked (admin-ajax refused by a WAF),
           deny_all (every admin-ajax request answers 403 -1), other (another plugin's readme)
CCB_VERSION  version announced by the readme (default 3.5.32 in vuln mode, 3.5.33 otherwise)
CCB_PREFIX   optional WordPress directory, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CCB_MODE", "patched")
VERSION = os.environ.get("CCB_VERSION") or ("3.5.32" if MODE == "vuln" else "3.5.33")
PREFIX = os.environ.get("CCB_PREFIX", "")
NAME = "Some Other Plugin" if MODE == "other" else "Cost Calculator Builder"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?", 1)[0] == PREFIX + "/wp-content/plugins/cost-calculator-builder/readme.txt":
            self._send(200, f"=== {NAME} ===\nStable tag: {VERSION}\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(406, "Request blocked")
        action = parse_qs(body).get("action", [""])[0]
        if MODE == "deny_all" or (MODE == "vuln" and action == "get_cc_orders"):
            return self._send(403, "-1", "text/html")
        return self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
