#!/usr/bin/env python3
"""Wampserver mock (CVE-2024-46547): home page and ?phpinfo=-1.

vuln: the parameter prints phpinfo(). patched: the home page ignores it.
catchall: every path prints phpinfo() (control must reject). other: phpinfo() without a Wampserver home page."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WAMP_MODE", "patched")
HOME = "<html><head><title>WAMPSERVER Homepage</title></head><body><h2>Server Configuration</h2></body></html>"
INFO = ("<!DOCTYPE html><html><head><title>PHP 8.2.0 - phpinfo()</title></head><body>"
        "<h1 class=\"p\">PHP Version 8.2.0</h1></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        info = "phpinfo=" in parts.query
        if MODE == "catchall" and info:
            return self._send(200, INFO)
        if parts.path in ("/", "/index.php"):
            if info and MODE in ("vuln", "other"):
                return self._send(200, INFO)
            return self._send(200, "<html><title>Welcome</title></html>" if MODE == "other" else HOME)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
