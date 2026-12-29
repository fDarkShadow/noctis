#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DKAM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", server=None):
        body = body.encode()
        self.send_response_only(code)
        self.send_header("Server", server or "mock")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"

    # CVE-2025-59100: the left-over database export, served whole whatever Range asks, with fake secrets.
    SQLITE = "SQLite format 3\x00\x10\x00" + "FAKE-PASSWORD-123|PIN=4711\n" * 4000

    def do_GET(self):
        server = "nginx" if MODE == "other" else "CompactWeb"
        if MODE == "sqlcatchall" or (self.path == "/database/Database.sqlite" and MODE in ("vuln", "other")):
            return self._send(200, self.SQLITE, "application/octet-stream", server)
        if MODE == "catchall":
            return self._send(200, self.PASSWD, server=server)
        if self.path == "/":
            return self._send(200, "<html><body>login</body></html>", "text/html", server)
        if ".." in self.path and MODE in ("vuln", "other") and self.path.endswith("/etc/passwd"):
            return self._send(200, self.PASSWD, "text/html", server)
        return self._send(404, "Not Found", server=server)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
