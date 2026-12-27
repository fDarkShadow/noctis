#!/usr/bin/env python3
"""WP REST API FNS mock (CVE-2024-49328).
FNS_MODE = vuln | patched | guarded (old version announced, flaw blocked) | other (another site)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FNS_MODE", "patched")
NOT_FOUND = "Not found"
DIE = '<!DOCTYPE html><html><head><title>WordPress &rsaquo; Error</title></head><body id="error-page"><div class="wp-die-message">%s</div></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self):
        self.route("GET", {})

    def do_POST(self):
        self.route("POST", self._form())

    def route(self, method, form):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = url.path
        if MODE == "other":
            # catch-all site: every request gets the same page
            return self._send(200, "<html><body>Welcome to our site</body></html>")
        if path == "/wp-content/plugins/rest-api-fns/readme.txt":
            version = "1.2" if MODE == "patched" else "1.1"
            return self._send(200, "=== WP REST API FNS Plugin ===\nContributors: x\nStable tag: %s\n" % version, "text/plain")
        if query.get("rest_route") == "/api/v2/user/myProfile" and method == "POST":
            if MODE != "vuln":
                return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
            return self._send(200, '{"status":200,"message":"User Details","data":{"user_id":null,"user_email":null,'
                                   '"user_nicename":null,"user_fname":null,"user_lname":null,"profile_url":""}}', "application/json")
        return self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
