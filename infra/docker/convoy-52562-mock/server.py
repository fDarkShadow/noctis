#!/usr/bin/env python3
"""Convoy panel translation endpoint mock (CVE-2025-52562).

CONVOY_MODE: vuln (4.4.0), patched (4.4.1, redirect on validation failure), catchall (returns the
configuration whatever the locale).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CONVOY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        locale = query.get("locale", [""])[0]
        namespace = query.get("namespace", [""])[0]
        if url.path != "/locales/locale.json":
            self._send(200, "<title>Convoy</title>")
            return
        if MODE == "patched" and (locale not in ("en", "en_US") or ".." in namespace):
            self._send(302, "", headers=[("Location", "/")])
            return
        data = "[]"
        if namespace == "config/convoy" and (MODE == "catchall" or locale == ".."):
            data = '{"guzzle":{"timeout":15,"connect_timeout":5}}'
        key = ".." if MODE == "catchall" else locale
        self._send(200, '{"%s":{"%s":%s}}' % (key, namespace.replace("/", "\\/"), data), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
