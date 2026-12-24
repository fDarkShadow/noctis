#!/usr/bin/env python3
"""Mock of CoSchool LMS behind WordPress (CVE-2025-30973).

COSCHOOL_MODE: vuln (cart cookie rebuilt as PHP would), version (affected readme, no cart), patched
(a later release that starts a new cart), echo (another site that returns the cookie as sent)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("COSCHOOL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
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
        if url.path == "/wp-content/plugins/coschool/readme.txt" and MODE != "echo":
            version = "1.4.4" if MODE == "patched" else "1.4.3"
            return self._send(200, "=== CoSchool LMS ===\nStable tag: %s\n" % version, "text/plain")
        cookie = self.headers.get("Cookie", "")
        if url.path == "/" and url.query.startswith("enroll=") and cookie.startswith("coschool_cart="):
            course = url.query.split("=", 1)[1]
            sent = cookie.split("=", 1)[1]
            if MODE == "echo":
                return self._send(200, "ok", headers=[("Set-Cookie", "coschool_cart=" + sent)])
            if MODE in ("vuln", "patched"):
                cart = "a:1:{i:0;s:%d:\"%s\";}" % (len(course), course)
                probe = 'a:2:{i:7;i:1;i:7;a:1:{i:0;O:14:"NoctisProbe123":0:{}}}'
                if MODE == "vuln" and unquote(sent) == probe:
                    # PHP keeps the last value of the duplicate key, then appends the course.
                    cart = ('a:2:{i:7;a:1:{i:0;O:14:"NoctisProbe123":0:{}}i:8;s:%d:"%s";}'
                            % (len(course), course))
                return self._send(200, "ok", headers=[("Set-Cookie", "coschool_cart=" + quote(cart, safe=""))])
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
