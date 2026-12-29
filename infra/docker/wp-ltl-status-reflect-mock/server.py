#!/usr/bin/env python3
"""LTL Freight Quotes (Unishippers / Worldwide Express) shipping rule status action.

LTL_MODE    vuln: anonymous status action echoes is_active raw, served as text/html.
            patched: the action answers [] (capability and nonce check).
            none: no such action (plugin inactive), only the readme is served.
            echo: a catch-all that echoes every POST body (not WordPress).
LTL_ACTION  admin-ajax action name
LTL_SLUG    plugin directory name
LTL_README  readme.txt body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("LTL_MODE", "patched")
ACTION = os.environ.get("LTL_ACTION", "")
SLUG = os.environ.get("LTL_SLUG", "")
README = os.environ.get("LTL_README", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?", 1)[0] == f"/wp-content/plugins/{SLUG}/readme.txt" and README:
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, raw)
        form = parse_qs(raw, keep_blank_values=True)
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if form.get("action", [""])[0] != ACTION or MODE == "none":
            return self._send(400, "0")
        if MODE != "vuln":
            return self._send(200, "[]")
        value = form.get("is_active", [""])[0].replace("\\", "\\\\").replace('"', '\\"').replace("/", "\\/")
        self._send(200, '{"id":"","is_active":"' + value + '","update_qry":0}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
