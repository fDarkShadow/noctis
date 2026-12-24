#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2025 lot 2138 (Visitor Logic Lite, Extensive VC Addons, Redirection for CF7, Login Me Now).

LOT2138_MODE: vuln | patched | echo (a catch-all server that reflects what it receives).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT2138_MODE", "patched")
VULN = MODE == "vuln"
PREFIX = os.environ.get("LOT2138_PREFIX", "")

EVC_README = "=== Extensive VC Addons for WPBakery page builder ===\nStable tag: {}\n"
CF7R_README = (
    "=== Redirection for Contact Form 7 ===\nRequires at least: 5.0\nStable tag: {0}\n\n== Changelog ==\n\n= {0} =\n* Release.\n"
)
LMN_PAGE = (
    '<html><body class="login-me-now">\n\t<h1>{}</h1>\n\t<h4>Request a new access link in order to obtain dashboard access</h4>\n'
    "</body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX):
            return None, None
        return url.path[len(PREFIX):], parse_qs(url.query)

    def do_GET(self):
        path, query = self._route()
        if MODE == "echo":
            cookie = self.headers.get("Cookie", "").replace("lpblocks=", "lpview=")
            self._send(200, self.path, headers=[("Set-Cookie", cookie)] if cookie else ())
        elif path == "/wp-content/plugins/extensive-vc-addon/readme.txt":
            self._send(200, EVC_README.format("1.8.1" if VULN else "2.2.1"), "text/plain")
        elif path == "/wp-content/plugins/wpcf7-redirect/readme.txt":
            self._send(200, CF7R_README.format("3.2.7" if VULN else "3.2.8"), "text/plain")
        elif path == "/wp-admin/admin-ajax.php" and query.get("action") == ["lp_track"]:
            match = re.fullmatch(r"a:1:\{i:(\d+);i:(\d+);\}", unquote(self.headers.get("Cookie", "").removeprefix("lpblocks=")))
            if VULN and match and query.get("b") == [match[1]]:
                value = "a:1:{i:%s;i:%d;}" % (match[1], int(match[2]) + 1)
                self._send(200, "", headers=[("Set-Cookie", "lpview=" + quote(value, safe="") + "; Max-Age=31536000")])
            else:
                self._send(400, "0")
        elif path == "/" and "lmn" in query:
            self._send(200, LMN_PAGE.format("Invalid number" if VULN else "Invalid token"))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path, _ = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if MODE == "echo":
            self._send(200, self.path)
        elif path == "/wp-admin/admin-ajax.php" and form.get("action") == ["extensive_vc_init_shortcode_pagination"]:
            if VULN:
                self._send(200, '{"status":"success","message":"Items are loaded","data":""}')
            else:
                self._send(200, '{"status":"error","message":"Options are invalid","data":null,"redirect":""}')
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
