#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("COCKPIT_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def _catchall(self):
        # Honeypot: the same passwd file for any request.
        if MODE == "catchall":
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            return True
        return False

    def do_GET(self):
        # "vuln": Linux, "windows": Windows host, "patched": realpath containment check.
        if self._catchall():
            return
        m = re.match(r"^/:\.\./storage/(?:\.\./)+(.*)$", self.path)
        if m and MODE == "vuln" and m.group(1) == "etc/passwd":
            return self._send(200, PASSWD, "text/plain")
        if m and MODE == "windows" and m.group(1) == "windows/win.ini":
            return self._send(200, WININI, "text/plain")
        self._send(404, '<html><head><title>File not found</title><link href="/modules/App/assets/css/app.css"></head><body>404</body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
