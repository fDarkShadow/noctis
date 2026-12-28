#!/usr/bin/env python3
"""Conquest DICOM Server Ladle webserver (CVE-2026-160550).

vuln: /app/luiz/*rest is joined to the webroot without rejecting ".." (< 1.5.0h).
patched: the 1.5.0h 403. catchall: every path answers the configuration text,
without the Ladle server header."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("CONQUEST_MODE", "patched")
INI = ("# This file contains configuration information for the DICOM server\n\n"
       "[sscscp]\nMicroPACS                = sscscp\nWebServerFor             = 127.0.0.1\n")
FILES = {"app/luiz/index.html": "<title>Conquest viewer</title>", "app/newweb/dicom.ini": INI}


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "nginx" if MODE == "catchall" else "Ladle"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall":
            return self._send(200, INI, "text/plain")
        if not path.startswith("/app/luiz/"):
            return self._send(404, "Not found!\n\nLadle web server\r\n", "text/plain")
        rel = path[1:]
        if MODE != "vuln" and ".." in rel:
            return self._send(403, "403 Forbidden\n\nLadle web server\r\n", "text/plain")
        body = FILES.get(posixpath.normpath(rel))
        if body is None:
            return self._send(404, "Not found!\n\nLadle web server\r\n", "text/plain")
        self._send(200, body, "application/octet-stream")

if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
