#!/usr/bin/env python3
"""WordPress with Team 118GROUP Agent (CVE-2025-23512).

T118_MODE: vuln (1.6.0, open REST route), patched (route requires a login, readme 1.6.1),
catchall (every path returns the plugin reply), readme (route filtered, readme 1.6.0)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("T118_MODE", "patched")
README = "=== Team 118GROUP Agent ===\nTags: gravity forms\nStable tag: trunk\nStable tag: %s\n"
EMPTY = '{"status":"error","message":"No entried found"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0] or url.path.removeprefix("/wp-json")
        if MODE == "catchall":
            self._send(404, EMPTY, "application/json")
        elif url.path == "/wp-content/plugins/team-118group-agent/readme.txt":
            self._send(200, README % ("1.6.1" if MODE == "patched" else "1.6.0"))
        elif route == "/alog/v1/date/01-01-2999" and MODE == "vuln":
            self._send(404, EMPTY, "application/json")
        elif route.startswith("/alog/"):
            self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}', "application/json")
        else:
            self._send(404, '{"code":"rest_no_route","message":"No route was found."}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
