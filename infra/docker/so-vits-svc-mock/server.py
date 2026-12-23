#!/usr/bin/env python3
"""so-vits-svc /wav2wav route CVE-2026-65701: vuln, patched (route also takes GET), other (every path 405)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SOVITS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204 and self.command != "HEAD":
            self.wfile.write(body)

    PAGE405 = ("<!doctype html>\n<html lang=en>\n<title>405 Method Not Allowed</title>\n<h1>Method Not Allowed</h1>\n"
               "<p>The method is not allowed for the requested URL.</p>\n")

    def do_GET(self):
        if MODE == "vuln" and self.path == "/wav2wav":
            return self._send(405, self.PAGE405, headers={"Allow": "OPTIONS, POST"})
        if MODE == "other":
            # every path refuses GET: not a route of its own
            return self._send(405, self.PAGE405, headers={"Allow": "OPTIONS, POST"})
        if MODE == "patched" and self.path == "/wav2wav":
            return self._send(405, self.PAGE405, headers={"Allow": "OPTIONS, GET, POST"})
        self._send(404, "<!doctype html>\n<html lang=en>\n<title>404 Not Found</title>\n<h1>Not Found</h1>\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
