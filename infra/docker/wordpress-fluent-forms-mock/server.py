#!/usr/bin/env python3
"""Fluent Forms manager REST routes (CVE-2024-2771). Modes (FLUENTFORMS_MODE): vuln (5.1.16), patched (5.1.17),
plain (vulnerable site without pretty permalinks), catchall (every REST call answers a bare message),
forbidden_all (a firewall refusing every method with the WordPress error)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FLUENTFORMS_MODE", "patched")
DENIED = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
NOBODY = '{"message":"Associate user could not be found"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        if MODE != "plain" and url.path == "/wp-json/fluentform/v1/managers":
            return True
        return url.path == "/" and parse_qs(url.query).get("rest_route") == ["/fluentform/v1/managers"]

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, '{"message":"OK"}')
        elif self._route():
            self._send(401, DENIED)
        else:
            self._send(404, "Not found", "text/html")

    def do_DELETE(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            self._send(200, '{"message":"OK"}')
        elif not self._route():
            self._send(404, "Not found", "text/html")
        elif MODE in ("patched", "forbidden_all"):
            self._send(401, DENIED)
        else:
            self._send(200, NOBODY)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
