#!/usr/bin/env python3
"""Cisco Prime Collaboration Provisioning detection mock (no CVE).

CPCP_DETECT_MODE
  vuln     / redirects to /cupm/Login, properties file names the product + version
  patched  other web server (200 on /)
  noredir  properties file served but / is a 200 (gate must hold)
  nofile   / redirects to /cupm/Login but the properties file is absent (404)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CPCP_DETECT_MODE", "patched")
PROPS = 'var appProps = { product: "Cisco Prime Collaboration Provisioning", file_version: "Version 12.6.0.1234", };'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            if MODE in ("vuln", "nofile"):
                return self._send(302, "", {"Location": "/cupm/Login"})
            return self._send(200, "<html><body>It works</body></html>")
        if path == "/dfcweb/lib/cupm/nls/applicationproperties.js" and MODE in ("vuln", "noredir"):
            return self._send(200, PROPS)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
