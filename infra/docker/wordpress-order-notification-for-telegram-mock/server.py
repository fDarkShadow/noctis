#!/usr/bin/env python3
"""Order Notification for Telegram readme: vuln (1.0.1), patched (a later release), other (another plugin)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ONT_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, method):
        form = ""
        if method == "POST":
            form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query, keep_blank_values=True)
        if path == "/wp-content/plugins/order-notification-for-telegram/readme.txt":
            name = "Another Plugin" if MODE == "other" else "Order Notification for Telegram"
            version = "1.0.2" if MODE == "patched" else "1.0.1"
            log = "== Changelog ==\n= " + version + " =\n* Release.\n= 1.0.0 =\n* First commit\n"
            return self._send(200, "=== " + name + " ===\nStable tag: trunk\n\n" + log, "text/plain")
        return self._send(404, "Not found")

    def do_GET(self): self._route("GET")

    def do_POST(self): self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
