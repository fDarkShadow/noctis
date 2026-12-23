#!/usr/bin/env python3
"""Marmite dev server mock (CVE-2026-102810). vuln: traversal reads files; patched: refuses it;
catchall: returns passwd for every path; other: not a Marmite site."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("MARMITE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?")[0])
        if MODE == "catchall":
            if path == "/marmite.json":
                return self._send(200, '{"marmite_version": "0.4.2"}', "application/json")
            return self._send(200, PASSWD, "text/plain")
        if path == "/marmite.json" and MODE != "other":
            return self._send(200, '{\n  "marmite_version": "0.4.2",\n  "posts": []\n}', "application/json")
        if MODE in ("vuln", "other") and ".." in path and path.endswith("/etc/passwd"):
            return self._send(200, PASSWD, "text/plain")
        return self._send(404, "<h1>Not found</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
