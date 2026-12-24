#!/usr/bin/env python3
"""WordPress with Service Finder Bookings (CVE-2025-5947).

SFB_MODE: vuln, patched (the cookie alone is refused), anycookie (every switch-back answer sets a
login cookie, with or without the request cookie), noplugin (the plugin is not installed).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SFB_MODE", "patched")
LOGIN = "wordpress_logged_in_0123abcd=admin%7C1900000000%7Ctoken%7Chmac; path=/; HttpOnly"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=(), ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            asset = "" if MODE == "noplugin" else (
                '<script src="/wp-content/plugins/sf-booking/assets/js/custom.js?ver=6.9"></script>')
            return self._send(200, "<html><head>%s</head><body>Service Finder</body></html>" % asset)
        action = parse_qs(url.query).get("action", [""])[0]
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if action != "service_finder_switch_back" or MODE == "noplugin":
            return self._send(400, "0")
        has_cookie = "original_user_id=1" in self.headers.get("Cookie", "")
        if MODE == "anycookie" or (MODE == "vuln" and has_cookie):
            return self._send(302, "", [("Set-Cookie", LOGIN), ("Location", "/wp-admin/users.php")])
        self._send(403 if MODE == "patched" else 200, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
