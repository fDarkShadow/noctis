#!/usr/bin/env python3
"""WordPress admin-ajax.php mock for the B Blocks registration handler (CVE-2025-8059).

vuln: action=rgfr_registration without a nonce is answered by the handler; any other action gets "0" (400).
patched: every action gets "0" (400). BBLOCKS_MODE=catchall answers the handler's reply to every action.
BBLOCKS_PREFIX mounts WordPress below a directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BBLOCKS_MODE", "patched")
PREFIX = os.environ.get("BBLOCKS_PREFIX", "")
REPLY = b'{"success":false,"data":"invalid request"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        if self.path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, b"Not found")
        action = parse_qs(data).get("action", [""])[0]
        if MODE == "catchall" or (MODE == "vuln" and action == "rgfr_registration"):
            return self._send(200, REPLY, "application/json")
        self._send(400, b"0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
