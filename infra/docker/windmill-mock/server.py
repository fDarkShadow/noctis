#!/usr/bin/env python3
"""Windmill mock (CVE-2026-29059).

WINDMILL_MODE=vuln: 1.603.2, get_log_file reads ../ paths. patched: 1.603.3,
400 "Invalid path". proxied: 1.603.2 with traversal blocked by a proxy (version
branch). other: not Windmill, serves passwd for anything (honeypot)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("WINDMILL_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            return self._send(200, PASSWD)
        if path == "/api/version":
            return self._send(200, "CE v1.603.3" if MODE == "patched" else "CE v1.603.2")
        prefix = "/api/w/admins/jobs_u/get_log_file/"
        if path.startswith(prefix):
            target = unquote(path[len(prefix):])
            if ".." in target:
                if MODE == "patched":
                    return self._send(400, "Bad request: Invalid path")
                if MODE == "proxied":
                    return self._send(403, "Forbidden")
                if target.endswith("/etc/passwd") and "noctis-absent" not in target:
                    return self._send(200, PASSWD)
            return self._send(404, "Not found: File not found on server logs volume")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
