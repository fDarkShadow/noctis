#!/usr/bin/env python3
"""Synology BeeStation (BSM) web interface mock (no CVE).

SBSD_MODE
  vuln     / carries the BeeStation login page (the SessionData API does not answer)
  patched  nothing recognisable (404)
  api      / is not the page, only the SessionData API script answers (second detection branch)
  echo     every path returns the BeeStation page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SBSD_MODE", "patched")
PAGE = ('<!DOCTYPE html><html><head><meta name="application-name" content="BeeStation">'
        '<title>BeeStation - Synology</title></head><body>Synology BeeStation OS</body></html>')
API = 'window.SYNO_session = {"bsm_login_enabled" : true, "app": "bee-AdminCenter"};'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, PAGE)
        if u.path == "/" and MODE == "vuln":
            return self._send(200, PAGE)
        if u.path == "/" and MODE == "partial":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if u.path == "/webapi/entry.cgi" and "SessionData" in u.query and MODE == "api":
            return self._send(200, API, "text/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
