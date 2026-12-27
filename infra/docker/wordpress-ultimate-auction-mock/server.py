#!/usr/bin/env python3
"""Ultimate WordPress Auction readme and admin-ajax behaviour, as observed on the real releases.

UA_MODE: vuln (4.2.7) | old (4.2.5) | patched (4.2.8) | current (4.3.5) | trunk (before 4.0.5) | other | catchall
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("UA_MODE", "patched")
VERSIONS = {"vuln": "4.2.7", "old": "4.2.5", "patched": "4.2.8", "current": "4.3.5", "other": "4.2.7", "catchall": "4.2.7", "trunk": "trunk"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/wp-content/plugins/ultimate-auction/README.txt":
            title = "Another Auction" if MODE == "other" else "Ultimate Wordpress Auction"
            return self._send(200, "=== %s ===\nContributors: mock\nStable tag: %s\n" % (title, VERSIONS[MODE]))
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        action = parse_qs(self.rfile.read(length).decode(errors="replace")).get("action", [""])[0]
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._send(200, "")
        if action == "send_auction_email":
            if MODE in ("vuln", "old"):
                return self._send(200, "", "text/html; charset=UTF-8")
            if MODE == "patched":
                return self._send(200, '{"success":false,"data":"Unauthorized"}', "application/json")
        return self._send(400, "0", "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
