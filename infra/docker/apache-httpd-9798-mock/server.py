#!/usr/bin/env python3
# Mock for CVE-2017-9798 (Optionsbleed) — OPTIONS replies with a corrupted
# Allow header on a fraction of requests.
#
# APACHE_MODE
#   vuln    : every 3rd OPTIONS reply carries "GET,HEAD,,,,POST,OPTIONS".
#   patched : always a well-formed Allow header.
#   noallow : 405 with no Allow header and a corrupted-looking body (clean).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")
COUNT = 0


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = "Apache/2.4.27 (Unix)"

    def log_message(self, *args):
        pass

    def _send(self, code, headers, body=b""):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        global COUNT
        COUNT += 1
        if MODE == "noallow":
            return self._send(405, [], b"Allow: GET,,,POST\n")
        allow = "GET,HEAD,POST,OPTIONS"
        if MODE == "vuln" and COUNT % 3 == 0:
            allow = "GET,HEAD,,,,POST,OPTIONS"
        self._send(200, [("Allow", allow)])

    def do_GET(self):
        self._send(200, [("Content-Type", "text/html")], b"<h1>It works!</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
