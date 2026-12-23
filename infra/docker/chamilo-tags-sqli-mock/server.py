#!/usr/bin/env python3
"""Chamilo LMS extra_field.ajax.php SQL injection mock (CVE-2021-48021).

CHAMILO_MODE
  vuln     the injected sub-query is evaluated (two rows raise Chamilo's error page, one row returns [])
  patched  values are escaped: both requests return []
  nofield  no session tag field: the list is always empty
  errors   every ajax request raises the error page (broken install, control must reject it)
CHAMILO_VERSION  version of the first changelog heading (default 1.11.14)
CHAMILO_HOME     "other" serves another product's home page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CHAMILO_MODE", "patched")
VERSION = os.environ.get("CHAMILO_VERSION", "1.11.14")
OTHER = os.environ.get("CHAMILO_HOME", "") == "other"
AJAX = "/main/inc/ajax/extra_field.ajax.php"
ERROR = "<!DOCTYPE html><html><body>An error has occured. Please contact your system administrator.</body></html>"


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
        if u.path == "/index.php":
            name = "Moodle" if OTHER else "Chamilo"
            return self._send(200, f'<html><head><meta name="generator" content="{name}" /></head><body>Powered by {name}</body></html>')
        if u.path == "/documentation/changelog.html":
            return self._send(200, f"<html><body><h1>Chamilo&nbsp;Changelog</h1>\n<h1>Chamilo {VERSION} - Release, 01/01/2021</h1></body></html>")
        if u.path == AJAX:
            options = (parse_qs(u.query).get("options") or [""])[0]
            if MODE == "errors":
                return self._send(200, ERROR)
            if MODE == "vuln" and "SELECT 1 UNION SELECT 2)" in options:
                return self._send(200, ERROR)
            return self._send(200, "[]", "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
