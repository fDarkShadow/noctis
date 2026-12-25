#!/usr/bin/env python3
"""ORY Oathkeeper mock for CVE-2026-33494: /public/ is open, /admin is denied. Modes: vuln (rules
matched on the raw path), patched (path cleaned first), catchall (one page for every public path)."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OATHKEEPER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "patched":
            path = posixpath.normpath(path) + ("/" if path.endswith("/") else "")
        if path.startswith("/public/"):
            if MODE == "catchall":
                self._send(200, "<html><body>App</body></html>", "text/html")
                return
            target = posixpath.normpath(path)
            if target == "/admin":
                self._send(200, "<html><body>Admin console</body></html>", "text/html")
            else:
                self._send(404, "<html><body>404</body></html>", "text/html")
        elif path.startswith("/admin"):
            self._send(403, '{"error":{"code":403,"status":"Forbidden",'
                       '"message":"The requested action was forbidden"}}', "application/json")
        else:
            self._send(404, '{"error":{"code":404,"status":"Not Found",'
                       '"message":"Requested url does not match any rule"}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
