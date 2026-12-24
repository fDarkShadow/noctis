#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected release, injectable; patched: fixed behaviour; version: affected release without the injectable answer; other: another product;
# echo: every URL answers 200 and repeats the request.
MODE = os.environ.get("EQ_MODE", "patched")
VERSION = "1.2.3" if MODE == "patched" else "1.2.2"
README = "=== Easy Quotes ===\nStable tag: %s\n"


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
        if url.path == "/wp-content/plugins/easy-quotes/readme.txt":
            return self._send(200, README % VERSION, "text/plain")
        if url.path == "/index.php" and query.get("rest_route") == ["/layart/v1/font-variants"]:
            family = query.get("family", [""])[0]
            if MODE == "vuln" and family == "x' OR '7'='7":
                return self._send(200, '[{"label":"regular","value":"1"},{"label":"italic","value":"2"}]', "application/json")
            return self._send(200, "[]", "application/json")

        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
