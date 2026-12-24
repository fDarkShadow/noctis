#!/usr/bin/env python3
"""RestroPress WordPress mock for CVE-2025-9209.
Modes (RESTROPRESS_MODE): vuln (3.1.9.2, empty key fields), keys (3.1.9.2, generated keys), plain (vuln without
pretty permalinks), noapi (3.0.0, user listing refused), patched (3.2.3.6, no key fields), before (2.9.8),
hardened (3.1.9.2, fields removed from the listing), other (another plugin's readme)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RESTROPRESS_MODE", "patched")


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
        path, route, _ = self._route()
        if path == "/wp-content/plugins/restropress/readme.txt":
            if MODE == "other":
                self._send(200, "=== Other Food Menu ===\nStable tag: 3.1.0\n", "text/plain")
                return
            version = {"patched": "3.2.3.6", "before": "2.9.8", "noapi": "3.0.0"}.get(MODE, "3.1.9.2")
            self._send(200, "=== RestroPress - Online Food Ordering System ===\nStable tag: %s\n" % version, "text/plain")
        elif route == "/wp/v2/users" and not (MODE == "plain" and path.startswith("/wp-json/")):
            if MODE == "noapi":
                self._send(401, '{"code":"rest_user_cannot_view","message":"Sorry","data":{"status":401}}')
                return
            meta = '{"_rp_api_user_private_key":"","_rp_api_user_public_key":"","_rp_api_user_token_key":""}'
            if MODE == "keys":
                meta = ('{"_rp_api_user_private_key":"$2y$10$mockmockmockmockmockmu",'
                        '"_rp_api_user_public_key":"0123456789abcdef0123456789abcdef","_rp_api_user_token_key":""}')
            if MODE in ("patched", "hardened", "other"):
                meta = "[]"
            self._send(200, "[" + '{"id":1,"name":"admin","url":"","description":"","link":"http://shop.example/author/admin/","slug":"admin","avatar_urls":{"24":"https://secure.gravatar.com/avatar/0?s=24"},"meta":%s,"_links":{}}' % meta + "]")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
