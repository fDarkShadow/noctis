#!/usr/bin/env python3
"""xbtitFM shoutedit.php (CVE-2024-58309). Modes: vuln, patched, echo."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("XBTITFM_MODE", "patched")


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
        path, _, query = self.path.partition("?")
        if path != "/shoutedit.php":
            self._send(404, "Not found")
            return
        msgid = unquote_plus(query.partition("msgid=")[2])
        if MODE == "echo":
            self._send(200, f"No message with ID {msgid}.")
        elif MODE == "vuln" and msgid == "extractvalue(1,concat(0x7e,1337*3,0x7e))":
            self._send(200, "<h1>MySQL error</h1><b>XPATH syntax error: '~4011~'</b>")
        else:
            self._send(200, "No message with ID 0.Error")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
