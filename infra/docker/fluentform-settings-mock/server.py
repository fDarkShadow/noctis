#!/usr/bin/env python3
"""Fluent Forms global-settings REST route (CVE-2024-2782). Modes: vuln (5.1.16), patched (5.1.17), plain (vulnerable
site without pretty permalinks), catchall (every REST call answers an empty list)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FF_SETTINGS_MODE", "patched")
DENIED = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        if MODE != "plain" and url.path == "/wp-json/fluentform/v1/global-settings":
            return True
        return url.path == "/" and parse_qs(url.query).get("rest_route") == ["/fluentform/v1/global-settings"]

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, "[]", "application/json")
        elif self._route():
            self._send(401, DENIED, "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            self._send(200, "[]", "application/json")
        elif not self._route():
            self._send(404, "Not found")
        elif MODE == "patched":
            self._send(401, DENIED, "application/json")
        else:
            self._send(200, "[]", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
