#!/usr/bin/env python3
"""Plugins of CVE-2024-32716, -32719, -32727 and -32779. MOCK_PRODUCT picks one, MOCK_MODE vuln or patched."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "club")

# product: (plugin slug, readme file, readme title, vulnerable version, fixed version)
PRODUCTS = {
    "stream": ("streamweasels-twitch-integration", "README.txt", "StreamWeasels Twitch Integration", "1.7.7", "1.8.0"),
    "club": ("wp-club-manager", "readme.txt", "WP Club Manager - WordPress Sports Club Plugin", "2.2.11", "2.2.12"),
    "forms": ("romethemeform", "readme.txt", "RomethemeForm For Elementor", "1.1.2", "1.1.3"),
    "vision": ("vision", "readme.txt", "Vision - Image Map Builder", "1.7.1", "1.7.2"),
}
SLUG, FILE, TITLE, OLD, NEW = PRODUCTS[PRODUCT]
VERSION = os.environ.get("MOCK_VERSION") or (OLD if VULN else NEW)
AJAX = {"club": "item_sort", "forms": "rtformupdate"}.get(PRODUCT)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, body):
        self._send(code, body, "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == f"/wp-content/plugins/{SLUG}/{FILE}":
            return self._send(200, f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n\n== Changelog ==\n")
        if PRODUCT == "stream" and parse_qs(url.query).get("rest_route") == ["/streamweasels/v1/data/"]:
            if VULN and VERSION != "1.7.8":
                return self._json(200, '{"connectionStatus":"","connectionExpires":"","accessToken":"mocktoken",'
                                       '"accessTokenErrorCode":"","accessTokenErrorMessage":"","proStatus":false}')
            code = "rest_not_logged_in" if VERSION == "1.7.8" else "rest_forbidden"
            return self._json(401, '{"code":"%s","message":"Refused.","data":{"status":401}}' % code)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if os.environ.get("MOCK_BLOCK_AJAX") == "1":
            return self._send(403, "Forbidden")
        action = parse_qs(body).get("action", [""])[0]
        # MOCK_ANY_ACTION=1: an endpoint answering every action with an empty 200 is not a proof
        if os.environ.get("MOCK_ANY_ACTION") == "1" or (VULN and action == AJAX):
            return self._send(200, "")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
