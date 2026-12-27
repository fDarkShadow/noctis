#!/usr/bin/env python3
"""WordPress mock of lot 5271: WP Affiliate Platform (CVE-2024-5281, -5282, -5283) and tagDiv Composer (CVE-2024-5212).

WAP_MODE     vuln (6.5.0, raw first name) | patched (6.5.1, escaped)
WAP_PREFIX   web root of the install, e.g. /wordpress
WAP_VARIANT  other     another plugin's readme in the same folder, no registration form
             noreadme  no readme, the registration form only
             echo      a page that reflects the raw post but has no registration form
             stale     the form escapes the field but the readme still announces 6.5.0
             tagdiv    Newspaper theme 12.6.5 (vuln) or 12.6.6 (patched) loading tagDiv Composer
             tagdiv-other  the same theme without tagDiv Composer
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import html
from urllib.parse import parse_qs
from mocklib import serve

VULN = os.environ.get("WAP_MODE") == "vuln"
PREFIX = os.environ.get("WAP_PREFIX", "")
VARIANT = os.environ.get("WAP_VARIANT", "")
BASE = f"{PREFIX}/wp-content/plugins/wp-affiliate-platform"


def form(value):
    return f'<form method="post"><input type="text" name="afirstname" value="{value}"></form>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if VARIANT.startswith("tagdiv"):
            self._tagdiv(path)
        elif path == f"{BASE}/readme.txt" and VARIANT != "noreadme":
            name = "Contact Widget" if VARIANT == "other" else "WP Affiliate Platform"
            self._send(200, f"=== {name} ===\nStable tag: {'6.5.0' if VULN or VARIANT == 'stale' else '6.5.1'}\n", "text/plain")
        elif path == f"{BASE}/affiliates/register.php" and VARIANT != "other":
            self._send(200, "<p>Nothing here</p>" if VARIANT == "echo" else form(""))
        else:
            self._send(404, "Not Found")

    def _tagdiv(self, path):
        plugin = "other-composer" if VARIANT == "tagdiv-other" else "td-composer"
        if path == f"{PREFIX}/":
            self._send(200, f'<script src="{PREFIX}/wp-content/plugins/{plugin}/legacy/a.js"></script>')
        elif path == f"{PREFIX}/wp-content/themes/Newspaper/style.css":
            version = "12.6.5" if VULN else "12.6.6"
            self._send(200, f"/*\nTheme Name: Newspaper\nTheme URI: https://tagdiv.com\nVersion: {version}\n*/\n", "text/css")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        value = data.get("afirstname", [""])[0]
        if self.path.split("?")[0] != f"{BASE}/affiliates/register.php" or VARIANT == "other":
            self._send(404, "Not Found")
        elif VARIANT == "echo":
            self._send(200, f'<input value="{value}">')
        else:
            # WordPress magic quotes, then no escaping (vuln) or attribute escaping (patched).
            slashed = value.replace("\\", "\\\\").replace('"', '\\"')
            self._send(200, form(slashed if VULN and VARIANT != "stale" else html.escape(value, quote=True)))

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
