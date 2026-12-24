#!/usr/bin/env python3
"""WPBookit README.txt and the add_new_customer route. vuln_old: old release with admin-ajax.php blocked; other: another plugin that accepts the request."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if self.path == "/wp-content/plugins/wpbookit/README.txt":
            name = "Some Other Plugin" if MODE == "other" else "WPBookit"
            v = "1.0.7" if MODE == "patched" else "1.0.6"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, v), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        data = self._body()
        if MODE == "vuln_old":
            return self._send(403, "Forbidden")
        if self.path != "/wp-admin/admin-ajax.php" or data != "action=wpb_ajax_post&route_name=add_new_customer":
            return self._send(400, "0")
        if MODE == "patched":
            return self._send(200, '{"status":false,"message":"Invalid nonce in request"}', "application/json")
        self._send(200, '{"status":"error","message":"Cannot create a user with an empty login name."}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
