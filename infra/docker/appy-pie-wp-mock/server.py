#!/usr/bin/env python3
"""Appy Pie Connect for WooCommerce mock for CVE-2025-9286.
Modes (APPYPIE_MODE): vuln (1.1.2), plain (vuln without pretty permalinks), noapi (1.1.0, REST blocked),
prefixed (tag written v1.1.1), untagged (1.0 readme without a Stable tag),
patched (1.1.3, the route requires a login), other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("APPYPIE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path.startswith("/wp-json/"):
            return url.path, url.path[len("/wp-json"):], query
        return url.path, query.get("rest_route", [""])[0], query

    def do_GET(self):
        path, _, _ = self._route()
        if path == "/wp-content/plugins/appy-pie-connect-for-woocommerce/readme.txt":
            if MODE == "other":
                self._send(200, "=== Other Connector ===\nStable tag: 1.0.0\n", "text/plain")
                return
            version = {"patched": "1.1.3", "noapi": "1.1.0"}.get(MODE, "1.1.2")
            tag = {"prefixed": "Stable tag: v1.1.1\n", "untagged": ""}.get(MODE, "Stable tag: %s\n" % version)
            self._send(200, "=== Appy Pie Connect for WooCommerce ===\n" + tag, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path, route, _ = self._route()
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if route != "/wc/v3/customer/reset_password" or (MODE == "plain" and path.startswith("/wp-json/")) \
                or MODE == "noapi":
            self._send(404, "Not found", "text/plain")
        elif MODE == "patched":
            self._send(401, '{"code":"rest_forbidden","message":"You must be logged in to access this endpoint.",'
                            '"data":{"status":401}}')
        elif "user_id" not in form:
            self._send(400, '{"code":"error","message":"user_id can not be blank.","data":{"status":400}}')
        else:
            self._send(400, '{"code":"error","message":"Sorry wrong user_id","data":{"status":400}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
