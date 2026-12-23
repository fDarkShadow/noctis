#!/usr/bin/env python3
"""WordPress + Ezoic mock: the export status REST route."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("EZOIC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
HTML = "text/html; charset=UTF-8"
JSON = "application/json; charset=UTF-8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct=HTML, extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT != "other" and self.path == "/?rest_route=/ezoic-emote/v1/export/verify":
            if VULN:
                return self._send(200, '"{\\"emote_files.zip\\":\\"Does not exist\\",\\"wp_comments.csv\\":\\"Does not exist\\"}"', JSON)
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}', JSON)
        self._send(200, "<html>Welcome</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
