#!/usr/bin/env python3
"""SWE-agent trajectory inspector.

SWE_MODE: vuln (opens any path; a non-trajectory file drops the connection), patched ('..' refused with 403),
waf (every /etc path is dropped, the missing one too: no difference, so not reported),
catchall (every path answers the same HTML page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SWE_MODE", "patched")
EXISTING = {"/etc/passwd", "/etc/group"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", reason=None):
        body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, "<html><body>app</body></html>")
        elif self.path == "/directory_info":
            self._send(200, '{"directory": "/srv/trajectories"}', "application/json")
        elif self.path == "/":
            self._send(200, "<html>\n<head>\n    <title>Trajectory Viewer</title>\n</head><body></body></html>")
        elif self.path.startswith("/trajectory/"):
            name = self.path[len("/trajectory/"):]
            target = "/" + name.replace("../", "").lstrip("/")
            if MODE == "patched" and ".." in name:
                self._send(403, "Forbidden")
            elif MODE == "waf" and target.startswith("/etc/"):
                self.close_connection = True
            elif target in EXISTING:
                self.close_connection = True
            else:
                self._send(404, "not found", reason=f"File {name} not found")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
