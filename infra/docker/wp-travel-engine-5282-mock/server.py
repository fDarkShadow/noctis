#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("WTE5282_MODE", "patched")  # vuln | patched | recent | old | other | blocked
DIR = os.environ.get("WTE5282_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        route = DIR + "/wp-json/wptravelengine/v2/trips/0/packages/0"
        if MODE in ("other", "blocked", "old") or self.path != route:
            self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}')
        elif MODE == "vuln":
            self._send(500, '{"code":"delete_package_failed","message":"Failed to delete the package. ","data":{"status":500}}')
        elif MODE == "recent":
            self._send(404, '{"code":"rest_post_not_found","message":"Trip not found.","data":{"status":404}}')
        else:
            self._send(401, '{"code":"rest_cannot_delete","message":"Sorry, you are not allowed to delete packages for this trip.","data":{"status":401}}')

    def do_GET(self):
        if MODE != "other" and self.path == DIR + "/wp-content/plugins/wp-travel-engine/README.txt":
            tag = {"patched": "6.5.2", "old": "6.0.5"}.get(MODE, "6.5.1")
            self._send(200, "=== WP Travel Engine - Tour Booking Plugin ===\nStable tag: %s\n" % tag, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
