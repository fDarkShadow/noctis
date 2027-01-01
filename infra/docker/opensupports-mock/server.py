#!/usr/bin/env python3
"""OpenSupports sites for the CVE-2025-10695 test.

OS_VERSION: vuln or patched (the mail tests require an administrator).
OS_MODE: "" (normal), noapi (only the page announcing 4.11.0), catchall (every path
         answers the same SMTP error), other (another application).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("OS_VERSION", "patched") == "vuln"
MODE = os.environ.get("OS_MODE", "")

PAGE = ("<!doctype html><html><head><title>OpenSupports</title></head><body><div id=\"app\"></div>"
        "<script>\n            opensupports_version = '4.11.0';\n</script></body></html>")


def fail(message):
    return '{"status":"fail","message":"%s","data":null}' % message


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other" or path == "/favicon.ico":
            return self._send(404, "Not found", "text/plain")
        if MODE == "catchall":
            return self._send(200, fail("SMTP_CONNECTION"))
        if path == "/":
            return self._send(200, PAGE, "text/html")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        path = urlsplit(self.path).path
        if MODE in ("noapi", "other") or MODE == "catchall":
            return self.do_GET()
        if path == "/api/system/installation-done":
            return self._send(200, '{"status":"success","data":1}')
        if path == "/api/system/get-api-keys":
            return self._send(200, fail("NO_PERMISSION"))
        if path == "/api/system/test-smtp":
            return self._send(200, fail("SMTP_CONNECTION" if VULN else "NO_PERMISSION"))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
