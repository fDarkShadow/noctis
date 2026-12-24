#!/usr/bin/env python3
"""WSO2 API Manager DCR (CVE-2025-9152). WSO2_MODE: vuln | patched | other | catchall | newer"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WSO2_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "WSO2 Carbon Server" if MODE != "other" else "nginx"

    def log_message(self, *args):
        pass

    def version_string(self):
        return self.server_version

    def _send(self, code, body="", ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(415)
        if self.path == "/services/Version" and MODE != "other":
            return self._send(200, "<ns:getVersionResponse><return>WSO2 API Manager-%s</return></ns:getVersionResponse>" % ("4.6.0" if MODE == "newer" else "4.0.0"),
                              "application/xml")
        if self.path == "/keymanager-operations/dcr/register" and self.command == "POST":
            return self._send(401)
        if self.path.startswith("/keymanager-operations/dcr/register/") and self.command == "PUT":
            return self._send(401 if MODE == "patched" else 415)  # newer: 415 but outside the range
        self._send(404)

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self._reply()

    def do_PUT(self):
        self._reply()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
