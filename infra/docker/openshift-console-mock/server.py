#!/usr/bin/env python3
"""OpenShift console mock: start page and /locales/resource.json (CVE-2026-75887).
CONSOLE_RELEASE sets the releaseVersion of the start page (CVE-2024-50312).

vuln    lng and ns are joined into the file path, so '..' is resolved
patched values with a path separator or a dot segment answer 400
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("CONSOLE_MODE", "patched") == "vuln"
# Cluster release shown in SERVER_FLAGS (CVE-2024-50312).
RELEASE = os.environ.get("CONSOLE_RELEASE", "")
FILES = {"/static/locales/en/public.json": '{\n  "None": "None",\n  "unknown": "unknown"\n}\n'}
INDEX = (
    "<!DOCTYPE html><html><head><title>Red Hat OpenShift</title></head><body><script>"
    'window.SERVER_FLAGS = {"consoleVersion":"v6.0.6-noctis","releaseVersion":"%s"};' % RELEASE
    + "</script></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if url.path != "/locales/resource.json":
            return self._send(404, "404 page not found\n")
        query = parse_qs(url.query)
        lang = query.get("lng", [""])[0]
        ns = query.get("ns", [""])[0]
        if not lang or not ns:
            return self._send(400, '{"error":"missing lng or ns"}', "application/json")
        if not VULN and not all(re.fullmatch(r"[A-Za-z0-9_-]+", v) for v in (lang, ns)):
            return self._send(400, '{"error":"invalid lng or ns"}', "application/json")
        path = posixpath.normpath(posixpath.join("/static/locales", lang, ns + ".json"))
        if path in FILES:
            return self._send(200, FILES[path], "application/json")
        return self._send(404, "404 page not found\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
