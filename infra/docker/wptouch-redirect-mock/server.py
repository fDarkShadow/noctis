#!/usr/bin/env python3
"""WPtouch open-redirect mock. WT_MODE: vuln (wptouch_redirect copied into Location), patched (parameter ignored),
echo (every request with any parameter redirects to its value -> unrelated-parameter control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl
from mocklib import serve

MODE = os.environ.get("WT_MODE", "patched")
CSS = "#wptouch-head-title{} .wptouch-pages{} #wptouch-head-links{}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wordpress/wp-content/plugins/wptouch/admin-css/wptouch-admin.css":
            return self._send(200, CSS)
        if u.path in ("/wordpress/", "/wordpress"):
            q = dict(parse_qsl(u.query, keep_blank_values=True))
            if q.get("wptouch_view") == "normal":
                target = q.get("wptouch_redirect")
                if MODE == "echo":
                    target = target or q.get("noctis_param")
                if MODE in ("vuln", "echo") and target:
                    return self._send(302, "", [("Location", target), ("Set-Cookie", "wptouch_switch_toggle=normal; path=/")])
            return self._send(200, "<html><body>blog</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
