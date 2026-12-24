#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected release, injectable; patched: fixed behaviour; version: affected release without the injectable answer; other: another product;
# echo: every URL answers 200 and repeats the request.
MODE = os.environ.get("MSL_MODE", "patched")
VERSION = "2.5.2" if MODE == "patched" else "2.5.1"
README = "=== WP Multi Store Locator ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "%s %s" % (self.path, form))
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/wp-multi-store-locator/readme.txt":
            return self._send(200, README % VERSION, "text/plain")
        if url.path == "/wp-admin/admin-ajax.php" and form.get("action") == ["make_search_request"]:
            radius = form.get("store_locatore_search_radius", [""])[0]
            rows = ""
            if MODE == "vuln" and radius == "-1 UNION SELECT 1337*3,2,CHAR(39),1337*3":
                rows = '{"lat":"4011","lng":"2","infowindow":"<div class=\\"wpsl-distance\\">4,011.00 mile<\\/div>"}'
            return self._send(200, '<script>var locations = {"center":{"lat":"1","lng":"1"},"locations":[%s]};</script>' % rows)

        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
