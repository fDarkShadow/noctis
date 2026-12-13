#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

# EZC_MODE: vuln (edit_admin form served without login), patched (redirected to the login), always (heading on every
#           admin.asp request)
MODE = os.environ.get("EZC_MODE", "patched")
DIR = os.environ.get("EZC_DIR", "/ezcourses").rstrip("/")
FORM = "<html><body><b>Edit Admin Profile</b><form></form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == DIR + "/admin/admin.asp":
            cmd = parse_qs(u.query).get("cmd", [""])[0]
            if MODE == "always":
                return self._send(200, FORM)
            if MODE == "vuln" and cmd == "edit_admin":
                return self._send(200, FORM)
            return self._send(200, "<html><body>Please log in</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
