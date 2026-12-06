#!/usr/bin/env python3
"""Magnolia CMS public instance mock — CVE-2013-4621.

GET adminCentral.html: Magnolia login page (product markers).
installedModulesList.html: anonymous -> login page (no module list); a POST carrying
mgnlUserId/mgnlUserPSWD returns the "Installed modules" table in vuln mode and the login
page again in patched mode.

MAGNOLIA4621_MODE: vuln | patched | public (module list served to everyone ->
anonymous control already shows it -> must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MAGNOLIA4621_MODE", "patched")
BASE = "/magnoliaPublic/.magnolia/pages/"

LOGIN = ("<html><head><title>Magnolia</title></head><body><form method=\"post\">"
         "<h1>Magnolia</h1><input name=\"mgnlUserId\"><input name=\"mgnlUserPSWD\" type=\"password\">"
         "<p>&copy; <a>Magnolia International Ltd</a></p></form></body></html>")
MODULES = ("<html><head><title>Magnolia</title></head><body><h2>Installed modules</h2>"
           "<table><tr><th>Name</th><th>Version</th><th>Description</th></tr>"
           "<tr><td>core</td><td>4.5.8</td><td>Magnolia core</td></tr></table>"
           "<p>Magnolia International Ltd</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, post_body):
        path = self.path.split("?")[0].strip()
        if path == BASE + "adminCentral.html":
            return self._send(200, LOGIN)
        if path == BASE + "installedModulesList.html":
            if MODE == "public":
                return self._send(200, MODULES)
            if MODE == "vuln" and "mgnlUserId=" in post_body:
                return self._send(200, MODULES)
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    def do_GET(self):
        self._route("")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        self._route(self.rfile.read(n).decode(errors="replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
