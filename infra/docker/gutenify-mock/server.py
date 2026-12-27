#!/usr/bin/env python3
"""Gutenify mock (CVE-2024-35165).

GUTENIFY_MODE: vuln (readme 1.4.0, settings answered), patched (readme 1.9.7, 401),
restoff (readme 1.4.0, REST API refused), other (another plugin's readme),
catchall (every path answers the settings reply, readme included).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GUTENIFY_MODE", "patched")
VERSION = "1.9.7" if MODE == "patched" else "1.4.0"
README = (
    "=== Gutenify - Visual Site Builder Blocks & Site Templates. ===\n"
    "Contributors: codeyatri\n"
    f"Stable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Release.\n"
)
if MODE == "other":
    README = "=== Some Other Blocks ===\nContributors: someoneelse\nStable tag: 1.4.0\n"
SETTINGS = '{"success":true,"response":{"active_post_types":["post","page"],"skip_gutenburg_post_type":["attachment"]}}'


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
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == "/wp-content/plugins/gutenify/readme.txt":
            return self._send(200, SETTINGS if MODE == "catchall" else README, "text/plain")
        if MODE == "catchall":
            return self._send(200, SETTINGS)
        if route == "/gutenify/v1/get_settings/" and MODE != "other":
            if MODE == "vuln":
                return self._send(200, SETTINGS)
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}')
        if route:
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}')
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
