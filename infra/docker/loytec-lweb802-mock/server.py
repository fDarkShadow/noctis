#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("LWEB802_MODE", "patched") == "vuln"
# "preinstalled" serves /lweb802_pre/, "user" serves /lweb802/, "other" is another web app with a manifest
VARIANT = os.environ.get("LWEB802_VARIANT", "preinstalled")

MANIFEST = "CACHE MANIFEST\n# 70016653/%s - 2026-05-18T10:04:15.493Z\n# only used for version check of installed lweb app\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "other" and path.endswith("/lweb802.appcache"):
            return self._send(200, "CACHE MANIFEST\n# v1.0.0 - other application\n", "text/cache-manifest")
        folder = "/lweb802_pre" if VARIANT == "preinstalled" else "/lweb802"
        if VARIANT != "other" and path == folder + "/lweb802.appcache":
            return self._send(200, MANIFEST % ("5.0.6" if VULN_MODE else "5.0.8"), "text/cache-manifest")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
