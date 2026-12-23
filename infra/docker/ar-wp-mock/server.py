#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("AR_MODE", "patched")

SLUG = os.environ.get("AR_SLUG", "ar-for-wordpress")
PAYLOAD = "Tk9DVElTTk9DVElTSVYxNjo6MytQTlZlZWU4K0NsUmRPdkhQeldPdTdqWEt6aDJRWE5pcnhtdlRRUkJjOD0="

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_POST(self):
        form = parse_qs(self._body())
        action = form.get("action", [""])[0]
        if MODE == "other" or self.path != "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        if action == "ar_get_fresh_nonce":
            return self._send(200, '{"success":true,"data":{"nonce":"0123456789","timestamp":"2026-01-01 00:00:00"}}',
                              "application/json")
        if action == "ar_process_user_image" and form.get("_wpnonce") == ["0123456789"]:
            url = ("http:\\/\\/%s\\/wp-content\\/plugins\\/%s\\/includes\\/ar-gallery.php?url=x&_wpnonce=abcdef0123"
                   % (self.headers.get("Host"), SLUG))
            return self._send(200, '{"success":true,"data":{"gallery_url":"%s"}}' % url, "application/json")
        self._send(200, '{"success":false}', "application/json")

    def do_GET(self):
        prefix = "/wp-content/plugins/%s/includes/ar-secure-download.php?" % SLUG
        if MODE == "other" or not self.path.startswith(prefix):
            return self._send(404, "not found")
        query = parse_qs(self.path[len(prefix):])
        referer = self.headers.get("Referer", "")
        if (MODE == "vuln" and query.get("file") == [PAYLOAD] and query.get("_wpnonce") == ["abcdef0123"]
                and referer.endswith("%s/" % self.headers.get("Host"))):
            return self._send(200, "<?php\n$wp_version = '6.8.1';\n", "application/octet-stream")
        # 8.41 uses another nonce action and a random secret.
        self._send(500, "<html><body>Security check failed.</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
