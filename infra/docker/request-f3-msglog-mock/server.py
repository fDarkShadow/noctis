#!/usr/bin/env python3
"""ReQuest F3 media server debug log page. Modes: vuln, patched, catchall (every path returns the log)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("REQUEST_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        log = "Oct 26 10:00:00 [debug] mediaman[pid 1234]: (mediaman.py/11576) Message Response (mrespgetdir)\n"
        if MODE == "catchall":
            return self._send(200, log, "text/plain")
        if path == "/message_log" and MODE == "vuln":
            return self._send(200, log, "text/plain")
        if path == "/message_log":
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
