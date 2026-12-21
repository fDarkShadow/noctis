#!/usr/bin/env python3
"""Tapflow relay mock — static file path traversal (CVE-2026-155382).

TAPFLOW_MODE:
  vuln      the dashboard files are served from a public directory by joining the raw request path, so dot segments climb out of it
            (the real relay's path.join); /etc/passwd answers with canned lines, any other unknown file falls back to the dashboard page
  patched   the request path is confined to the public directory (unknown files fall back to the dashboard page)
  catchall  every unknown path answers with a passwd line (false-positive trap: the control request must drop it)
  nobanner  the traversal works but the landing page is not the Tapflow dashboard
No real file is ever read: the file contents are canned.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TAPFLOW_MODE", "patched")
PUBLIC = "/app/packages/relay/public"
PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def index():
    title = "Other app" if MODE == "nobanner" else "tapflow"
    return ("<!doctype html><html><head><title>%s</title></head><body><div id=\"root\"></div></body></html>" % title).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall" and path != "/":
            return self._send(200, PASSWD)
        if MODE in ("vuln", "nobanner"):
            target = posixpath.normpath(PUBLIC + "/" + path.lstrip("/"))
        else:
            target = posixpath.normpath(PUBLIC + posixpath.normpath("/" + path))
        if target == "/etc/passwd":
            return self._send(200, PASSWD)
        self._send(200, index())

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
