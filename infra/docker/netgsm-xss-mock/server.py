#!/usr/bin/env python3
"""Netgsm registration form on a WooCommerce account page (CVE-2024-32544).

The submitted first_name is slashed like WordPress does, stripped of tags, and printed into value="...":
raw in vuln mode, HTML-escaped in patched mode. NETGSM_VARIANT: subdir (site under /blog), turkish
(account page at /hesabim/), noform (registration closed), other (no Netgsm readme), echo (every path
returns the raw request body, without any form).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

VULN = os.environ.get("NETGSM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("NETGSM_VARIANT", "")
PREFIX = "/blog" if VARIANT == "subdir" else ""
ACCOUNT = PREFIX + ("/hesabim/" if VARIANT == "turkish" else "/my-account/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, posted):
        path = urlsplit(self.path).path
        if VARIANT != "other" and path == PREFIX + "/wp-content/plugins/netgsm/readme.txt":
            self._send(200, "\ufeff=== Netgsm ===\nStable tag: 2.9.21\n", "text/plain; charset=utf-8")
        elif VARIANT == "echo":
            self._send(200, "<html>" + unquote_plus(posted) + "</html>")
        elif path == ACCOUNT:
            if VARIANT == "noform":
                self._send(200, '<html><form class="login"><input name="username"></form></html>')
                return
            value = parse_qs(posted).get("first_name", [""])[0]
            value = re.sub(r"<[^>]*>", "", value).replace("\\", "\\\\").replace('"', '\\"')
            if not VULN:
                value = html.escape(value)
            self._send(200, '<form class="register"><input type="text" name="first_name" id="first_name" '
                            f'class="input-text form-control"\n value="{value}" required/></form>')
        else:
            self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._page("")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._page(self.rfile.read(length).decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
