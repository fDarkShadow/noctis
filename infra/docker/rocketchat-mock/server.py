#!/usr/bin/env python3
# Rocket.Chat /custom-sounds/ path traversal (CVE-2026-56845), shaped on 8.1.0 (vuln) and 8.1.1.
# RC_MODE=other: a non-Rocket.Chat server that leaks the same file.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534::/:/usr/sbin/nologin\n"

    def do_GET(self):
        rc = [("X-Instance-ID", "86616ca2-9c75-4ee5-8c49-257494c46ebc")]
        leak = self.path.startswith("/custom-sounds/../") and self.path.endswith("/etc/passwd")
        if leak and MODE == "vuln":
            self._send(200, self.PASSWD, "application/octet-stream", rc)
        elif leak and MODE == "other":
            self._send(200, self.PASSWD, "text/plain")
        else:
            self._send(404, "Not found", headers=rc)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
