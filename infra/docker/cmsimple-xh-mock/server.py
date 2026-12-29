#!/usr/bin/env python3
"""CMSimple_XH login page and start page for CVE-2025-63588 and CVE-2025-63589.

CMSXH_MODE: vuln (raw request URL printed), patched (encoded) or echo (unrelated server repeating the request).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CMSXH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, f"<p>You asked for {self.path}</p>")
        enc = str if MODE == "vuln" else html.escape
        script, _, query = self.path.partition("?")
        if script != "/" and script != "/index.php" and not script.startswith("/index.php/"):
            return self._send(404, "Not found")
        parts = query.split("&")
        if "login" in parts:
            su = "" if "=" in parts[0] else parts[0]
            return self._send(200, '<body class="xh_login"><div class="xh_login"><form id="login" name="login" '
                              f'action="{enc(script)}?{enc(su)}" method="post"><input type="password" name="keycut">'
                              "</form></div></body>")
        return self._send(200, f'<form id="searchbox" action="{enc(script)}" method="get"></form>'
                          f'<a class="xh_printlink" href="{enc(script)}?&amp;print">Print view</a>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
