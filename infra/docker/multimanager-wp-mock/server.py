#!/usr/bin/env python3
"""MultiManager WP mock (CVE-2024-11028).

MMWP_MODE: vuln (1.0.5), nossl (1.0.5 on a site where the route stays closed), patched (1.1.2),
disabled (1.1.0, route removed), catchall (every REST request answers 500).
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MMWP_MODE", "patched")
VERSION = {"vuln": "1.0.5", "nossl": "1.0.5", "catchall": "1.1.2", "disabled": "1.1.0"}.get(MODE, "1.1.2")
ADMIN = "siteowner"
README = ("=== MultiManager WP - Manage All Your WordPress Sites Easily ===\n"
          "Contributors: noctis\nStable tag: %s\nLicense: GPLv3\n\nPlugin.\n" % VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))  # as WordPress writes it
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _basic_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Basic "):
            return ""
        try:
            return base64.b64decode(auth[6:]).decode().split(":", 1)[0]
        except ValueError:
            return ""

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/multimanager-wp/README.txt":
            return self._send(200, README, "text/plain")
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if route == "/wp/v2/users":
            return self._send(200, [{"id": 1, "name": "Owner", "slug": ADMIN}])
        if route == "/multimanager-wp/v1/users/impersonate/token":
            error = {"code": "internal_server_error",
                     "message": "<p>There has been a critical error on this website.</p>"}
            if MODE == "catchall":
                return self._send(500, error)
            if MODE == "disabled":
                return self._send(404, {"code": "rest_no_route"})
            # The affected check trusts the Basic user name; the target user never exists in this test.
            if MODE == "vuln" and self._basic_user() == ADMIN:
                return self._send(500, error)
            return self._send(401, {"code": "rest_forbidden", "data": {"status": 401}})
        return self._send(404, {"code": "rest_no_route"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
