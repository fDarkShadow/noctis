#!/usr/bin/env python3
"""Cloudera Manager mock — GET /cmf/services/<id>/client-config.

CM_MODE:
  vuln     numeric service ids 1-3 return a zip attachment without a login
  patched  the URL redirects to the login page (302)
  always   every /cmf/services/*/client-config returns a zip attachment (echo/honeypot, must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CM_MODE", "patched")
ZIP = b"PK\x03\x04noctis-mock-archive"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _zip(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", "attachment; filename=\"hdfs-clientconfig.zip\"")
        self.send_header("Content-Length", str(len(ZIP)))
        self.end_headers()
        self.wfile.write(ZIP)

    def do_GET(self):
        p = urlsplit(self.path).path
        m = re.fullmatch(r"/cmf/services/([^/]+)/client-config", p)
        if m and MODE == "always":
            return self._zip()
        if m and MODE == "vuln" and m.group(1) in ("1", "2", "3"):
            return self._zip()
        if m and MODE == "patched":
            self.send_response(302)
            self.send_header("Location", "/cmf/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"Not found"
        self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
