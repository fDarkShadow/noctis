#!/usr/bin/env python3
"""eyelock-nano-nxt mock. EYELOCK_MODE: vuln, patched (403), echo (catch-all returns the account list)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("EYELOCK_MODE", "patched")
PASSWD = b"root:x:0:0:root:/root:/bin/sh\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        for k, v in (headers or {"Content-Type": "text/html"}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        path = (q.get("path") or [""])[0]
        dl = {"Content-Type": "application/octet-stream",
              "Content-Disposition": "attachment; filename=" + (q.get("dlfilename") or ["log"])[0]}
        if MODE == "echo":
            return self._send(200, PASSWD, dl)
        if u.path != "/scripts/logdownload.php":
            return self._send(404, b"Not found")
        if MODE != "vuln":
            return self._send(403, b"Forbidden")
        self._send(200, PASSWD if path.endswith("/etc/passwd") else b"", dl)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
