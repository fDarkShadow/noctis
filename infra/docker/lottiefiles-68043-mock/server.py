#!/usr/bin/env python3
"""Mock of a WordPress site using LottieFiles (CVE-2025-68043). Modes: vuln (3.0.0, anonymous settings route),
patched (3.1.1, 401), subdir (under /blog), readme (3.0.0 with the REST API disabled), other (no plugin;
another plugin's readme and a JSON REST answer)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LF68043_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "3.1.1" if MODE == "patched" else "3.0.0"
TITLE = "=== Some Other Plugin ===" if MODE == "other" else (
    "=== LottieFiles ===" if MODE == "patched" else "=== LottieFiles - Lottie block for Gutenberg ===")
README = TITLE + "\nStable Tag: " + VERSION + "\n\n== Description ==\nPlugin.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        route = url.path == PREFIX + "/wp-json/lottiefiles/v1/settings/" or (
            url.path == PREFIX + "/index.php" and url.query == "rest_route=/lottiefiles/v1/settings/")
        if route and MODE in ("vuln", "subdir"):
            self._send(200, '{"is_block_logged_in":false}', "application/json")
        elif route and MODE == "patched":
            self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.",'
                       '"data":{"status":401}}', "application/json")
        elif route:
            self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        elif url.path == PREFIX + "/wp-content/plugins/lottiefiles/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
