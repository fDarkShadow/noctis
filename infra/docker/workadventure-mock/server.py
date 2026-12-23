#!/usr/bin/env python3
"""WorkAdventure map-storage mock (CVE-2026-157911), replies copied from the 1.35.8 and 1.36.0 images.

MOCK_VARIANT=catchall answers every unknown path with the same "Cannot GET" page (no /maps index).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WA_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        self._send(404, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<title>Error</title>\n</head>\n<body>\n"
                        "<pre>Cannot GET %s</pre>\n</body>\n</html>\n" % self.path)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            return self._missing()
        if path == "/maps":
            return self._send(200, '{"version":"47df966dbd0340e41f4c0de7a41e81c4","maps":{}}',
                              "application/json; charset=utf-8")
        if path.startswith("/private/files/"):
            return self._send(403, "<!DOCTYPE html><html><head><title>Error</title></head><body><h1>Forbidden</h1></body></html>")
        if not VULN:
            if unquote(path).startswith("/private/"):
                return self._send(404, "Not Found", "text/plain; charset=utf-8")
            if "%2f" in path.lower():
                return self._send(400, "Bad Request", "text/plain; charset=utf-8")
        return self._missing()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
