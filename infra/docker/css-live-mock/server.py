#!/usr/bin/env python3
"""WordPress + Live css (css-live) mock, CVE-2025-27295.

CSSLIVE_MODE: vuln (1.3, open route) | patched (1.4, route needs a login) | plain (vuln, REST only
through ?rest_route=) | version_only (vuln readme, plugin inactive: no route) | catchall (every
request answers 200 with an empty body, except the readme of the plugin: no active proof). Nothing is ever stored.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CSSLIVE_MODE", "patched")
VERSION = "1.4" if MODE == "patched" else "1.3"
README = (
    "=== Live css ===\nContributors: wpion\nStable tag: " + VERSION +
    "\n\n== Changelog ==\n\n= " + VERSION + " =\n* Changes.\n"
)
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found.","data":{"status":404}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/css-live/readme.txt":
            return self._send(200, README, "text/plain")
        self._send(200 if MODE == "catchall" else 404, "" if MODE == "catchall" else "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, "")
        route = None
        if url.path.startswith("/wp-json/") and MODE != "plain":
            route = url.path[len("/wp-json"):]
        elif url.path == "/":
            route = parse_qs(url.query).get("rest_route", [None])[0]
        if route != "/tdw/save_css/" or MODE == "version_only":
            return self._send(404, NO_ROUTE)
        if MODE == "patched":
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}')
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
