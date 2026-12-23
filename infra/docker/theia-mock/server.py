#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("THEIA_MODE", "patched") == "vuln"
# "other": an unrelated web application that answers 400 and serves a file under the same paths
OTHER = os.environ.get("MOCK_VARIANT") == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _authorised(self):
        return "theia-connection-token=mock-token" in self.headers.get("Cookie", "")

    def do_GET(self):
        if self.path == "/":
            if OTHER:
                self._send(200, "<html><title>Uploader</title></html>", "text/html")
            else:
                self._send(200, '<html><head><title>Theia</title></head><body><div class="theia-preload"></div></body></html>',
                           "text/html", {"Set-Cookie": "theia-connection-token=mock-token; Path=/; HttpOnly; SameSite=Strict"})
        elif self.path == "/file?file:///etc/passwd":
            if VULN or OTHER or self._authorised():
                self._send(200, "root:x:0:0:root:/root:/bin/bash\n")
            else:
                self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/file-upload":
            self._send(404, "Not found")
        elif VULN or OTHER or self._authorised():
            self._send(400, "Bad Request")
        else:
            self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
