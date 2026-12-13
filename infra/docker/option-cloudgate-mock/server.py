#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# CG_MODE: vuln (partials served without login), patched (login required), catchall (every path returns the template)
MODE = os.environ.get("CG_MODE", "patched")
PARTIAL = ("<div><h1>{{ 'navigation.firewall' | i18n }}</h1><p>{{ 'firewall.defaultPolicies' | i18n }}</p>"
           "<p>{{ 'firewall.rebootChanges' | i18n }}</p><p>{{ 'firewall.staticRouting.editStaticRouting' | i18n }}</p></div>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, PARTIAL)
        if p == "/partials/firewall.html":
            if MODE == "vuln":
                return self._send(200, PARTIAL)
            return self._send(302, "", {"Location": "/login"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
