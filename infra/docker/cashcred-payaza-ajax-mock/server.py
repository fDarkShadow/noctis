#!/usr/bin/env python3
"""myCred / Payaza admin-ajax mock (CVE-2025-12362, CVE-2025-12355).

AJAX_PRODUCT   mycred (default) or payaza
AJAX_MODE      vuln: the visitor handler is registered; patched: admin-ajax answers 400 "0"
AJAX_README    Stable tag of the plugin readme.txt ("" = no readme)
AJAX_CATCHALL  "1": every admin-ajax call gets the handler reply (a catch-all server)
AJAX_PREFIX    directory WordPress lives under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PRODUCT = os.environ.get("AJAX_PRODUCT", "mycred")
VULN = os.environ.get("AJAX_MODE", "patched") == "vuln"
VERSION = os.environ.get("AJAX_README", "")
CATCHALL = os.environ.get("AJAX_CATCHALL", "") == "1"
PREFIX = os.environ.get("AJAX_PREFIX", "")

ACTION, REPLY, TITLE = {
    "mycred": ("cashcred_pay_now",
               '{"status":false,"message":"Post id required","date":"","total":"","comments":"","log":""}',
               "myCred \u2013 Points Management System"),
    "payaza": ("update_order_status",
               '{"success":false,"data":{"message":"Invalid request"}}',
               "Payaza"),
}[PRODUCT]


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
        if VERSION and self.path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/readme.txt":
            self._send(200, f"=== {TITLE} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        action = parse_qs(body).get("action", [""])[0]
        if self.path != f"{PREFIX}/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif CATCHALL or (VULN and action == ACTION):
            self._send(200, REPLY, "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
