#!/usr/bin/env python3
"""BuddyPress mock. BPS_MODE: vuln (14.3.4), patched (14.4.0), other (another plugin), catchall (the readme of
another plugin and the same page for every other request). BPS_MODE_VERSION overrides the announced version."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("BPS_MODE", "patched")
# BPS_MODE also: patched-old-readme (fixed route, old readme), closed (signup route absent, old readme).


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/buddypress/readme.txt":
            name = "Another Plugin" if MODE in ("other", "catchall") else "BuddyPress"
            version = os.environ.get("BPS_MODE_VERSION", "14.3.4" if MODE != "patched" else "14.4.0")
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        route = self.path.replace("/?rest_route=", "/wp-json", 1)
        if MODE == "catchall":
            return self._send(404, '{"code":"bp_rest_invalid_activation_key"}', "application/json")
        if MODE != "other" and self.command == "POST" and route.startswith("/wp-json/buddypress/v1/signup/activate/"):
            if MODE == "patched" or MODE == "patched-old-readme":
                return self._send(400, '{"code":"bp_rest_invalid_activation_key_format","data":{"status":400}}', "application/json")
            if MODE == "vuln":
                return self._send(404, '{"code":"bp_rest_invalid_activation_key","data":{"status":404}}', "application/json")
        if route.startswith("/wp-json/"):
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
