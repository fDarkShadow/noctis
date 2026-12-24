#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected release, injectable; patched: fixed behaviour; version: affected release without the injectable answer; other: another product;
# echo: every URL answers 200 and repeats the request.
MODE = os.environ.get("WWE_MODE", "patched")
VERSION = "5.2.19" if MODE == "patched" else "5.2.18"
README = "=== Small Package Quotes - Worldwide Express Edition ===\nStable tag: %s\n"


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
        if url.path == "/wp-content/plugins/small-package-quotes-wwe-edition/readme.txt":
            return self._send(200, README % VERSION, "text/plain")
        if url.path == "/wp-admin/admin-ajax.php" and form.get("action") == ["en_wwe_small_wd_edit_warehouse"]:
            if MODE == "patched":
                return self._send(200, '{"error":true,"message":"Unauthorized Access"}', "application/json")
            edit_id = form.get("edit_id", [""])[0]
            if MODE == "vuln" and edit_id.startswith("1 AND 1=0 UNION SELECT 1337*3,2,") and edit_id.count(",") == 21:
                return self._send(200, '[{"id":"4011","city":"2","state":"3","address":"4"}]', "application/json")
            return self._send(200, "[]", "application/json")

        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
