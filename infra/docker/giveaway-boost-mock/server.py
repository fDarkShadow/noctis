#!/usr/bin/env python3
"""Giveaway Boost mock (CVE-2024-49332).
GB_MODE = vuln | patched | guarded (old version announced, flaw blocked) | other (another site)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GB_MODE", "patched")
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
        if path == "/wp-content/plugins/giveaway-boost/readme.txt":
            version = "2.1.5" if MODE == "patched" else "2.1.4"
            return self._send(200, "=== Giveaway Boost ===\nContributors: x\nStable tag: %s\n" % version, "text/plain")
        if path == "/wp-sitemap-posts-gb_giveaway-1.xml":
            return self._send(200, "<urlset><url><loc>http://example.test/giveaway/win-a-bike/</loc></url></urlset>", "application/xml")
        if path == "/giveaway/win-a-bike/":
            cookie = self.headers.get("Cookie") or ""
            if MODE == "vuln" and "gb_tracking_18=O%3A" in cookie:
                return self._send(500, DIE % "There has been a critical error on this website.")
            return self._send(200, '<html><link href="/wp-content/plugins/giveaway-boost/components/x.css">'
                                   '<input type="hidden" name="gb_entry_18_nonce" value="abc"></html>')
        return self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
