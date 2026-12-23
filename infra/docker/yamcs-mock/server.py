#!/usr/bin/env python3
"""Yamcs mock for CVE-2026-55552.
YAMCS_MODE: vuln (5.11.10), patched (5.11.13), windows (5.11.10, no /etc/passwd),
catchall (5.11.13, every path returns a passwd file), auth (5.11.10, API needs a login), other (another product serving passwd)."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("YAMCS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # self.path has its leading "//" collapsed by http.server: read the request line.
        path = self.requestline.split()[1]
        passwd = "root:x:0:0:root:/root:/bin/bash\n"
        if MODE == "auth":
            if path == "/api/":
                return self._send(401, "Missing authentication")
            if path == "/auth":
                return self._send(200, json.dumps({"requireAuthentication": True}, indent=2), "application/json")
            if path == "/":
                return self._send(200, '<html><meta name="application-name" content="Yamcs"></html>', "text/html")
        if path == "/api/" and MODE != "other":
            version = "5.11.13" if MODE in ("patched", "catchall") else "5.11.10"
            return self._send(200, json.dumps({"yamcsVersion": version, "serverId": "mock"}, indent=2),
                              "application/json")
        if MODE == "catchall" or (path == "//etc/passwd" and MODE in ("vuln", "other", "auth")):
            return self._send(200, passwd)
        self._send(200, "<html><title>Yamcs</title></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
