#!/usr/bin/env python3
"""Mock of three WordPress plugins (CVE-2026-27543, -28008, -28149).

LOT416_MODE: vuln, patched (fixed releases and token check), nopath (vulnerable
releases whose phone login route is absent), other (a site without these plugins)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT416_MODE", "patched")

# slug: (readme title, last affected version, fixed version)
PLUGINS = {
    "mstore-api": ("MStore API - Create Native Android & iOS Apps On The Cloud", "4.18.4", "4.21.1"),
    "miniorange-login-with-eve-online-google-facebook": ("OAuth Single Sign On - SSO (OAuth Client)", "7.0.0", "7.0.1"),
    "headless-single-sign-on": ("Headless SSO Plugin for WP", "1.6", "1.6.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE != "other":
            for slug, (title, affected, fixed) in PLUGINS.items():
                if path == "/wp-content/plugins/%s/readme.txt" % slug:
                    version = fixed if MODE == "patched" else affected
                    return self._send(200, "=== %s ===\r\nContributors: x\r\nStable tag: %s\r\n" % (title, version),
                                      "text/plain")
        if path == "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        query = parse_qs(urlsplit(self.path).query)
        if query.get("rest_route") == ["/api/flutter_user/firebase_sms"] and MODE in ("vuln", "patched"):
            if MODE == "vuln":  # old helper: claims compared, signature never checked
                return self._json(400, {"code": "invalid_login", "message": "id_token is invalid.",
                                        "data": {"status": 400}})
            return self._json(401, {"code": "firebase_auth_error",
                                    "message": "Token verification failed: \"kid\" invalid, unable to lookup correct key",
                                    "data": {"status": 401}})
        return self._json(404, {"code": "rest_no_route", "message": "No route was found", "data": {"status": 404}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
