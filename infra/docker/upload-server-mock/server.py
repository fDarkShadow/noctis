#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("UPLOADSERVER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"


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
        if VARIANT == "other":
            return self._send(200, "[]", "application/json")
        page = '<!doctype html><html><head><title>Upload server</title></head><body><app-root></app-root></body></html>'
        protected = self.path.startswith(("/api/command-executor/", "/api/log-watcher/"))
        if self.path == "/api/config":
            admin = "true" if VARIANT == "admin" else "false"
            return self._send(200, '{"isInAdminMode":%s,"logFile":"upload-server.log"}' % admin, "application/json")
        # The patched mock is the same application behind a front end that asks for a password.
        if protected and not VULN:
            return self._send(401, "")
        if VARIANT == "logs-only" and self.path == "/api/command-executor/command":
            return self._send(401, "")
        if self.path == "/api/command-executor/command":
            return self._send(200, "[]", "application/json")
        if self.path == "/api/log-watcher/log":
            return self._send(200, "[]", "application/json")
        self._send(200, page)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
