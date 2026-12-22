#!/usr/bin/env python3
"""Visa Acceptance Solutions 2.1.0 (vuln) / 2.2.2 (patched); no-handler: affected version with the gateway disabled."""
import os, time, re
from urllib.parse import unquote_plus, urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("VISA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and urlsplit(self.path).path == "/wp-content/plugins/visa-acceptance-solutions/readme.txt":
            v = "2.2.2" if MODE == "patched" else "2.1.0"
            self._send(200, f"=== Visa Acceptance Solutions ===\nStable tag: {v}\n")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "vuln" and urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and data == b"action=express_pay_for_order":
            self._send(200, '{"success":false,"data":{"message":"Product ID is required."}}', "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
