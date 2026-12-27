#!/usr/bin/env python3
"""Version-check mock: one WordPress readme.txt, or a Liferay-Portal response header.

MOCK_PATH / MOCK_BODY  serve MOCK_BODY at MOCK_PATH
MOCK_LIFERAY           send this Liferay-Portal header on / and /web/guest
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        data = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        banner = os.environ.get("MOCK_LIFERAY")
        if banner and path in ("/", "/web/guest"):
            return self._send(200, "page", {"Liferay-Portal": banner})
        if path == os.environ.get("MOCK_PATH"):
            return self._send(200, os.environ.get("MOCK_BODY", ""))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
