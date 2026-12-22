#!/usr/bin/env python3
# Mock for the HTTP allowed-methods enumeration feed.
#
#   METHODS_MODE=vuln          : PUT stores the body, GET returns it, DELETE removes it; TRACE and CONNECT answer 200.
#   METHODS_MODE=vuln_listed   : PUT/DELETE answer 403 and store nothing (methods listed, no write); TRACE 200.
#   METHODS_MODE=echo          : every method, even an invented one, answers 200 (catch-all server).
#   METHODS_MODE=patched       : PUT, DELETE, TRACE and CONNECT answer 405; an invented method answers 501.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("METHODS_MODE", "patched")
STORE = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(n) if n else b""

    def _any(self):
        self._body()
        self._send(200, "ok")

    def do_GET(self):
        if MODE == "echo": return self._any()
        if self.path in STORE:
            return self._send(200, STORE[self.path])
        if self.path == "/":
            return self._send(200, "<html><body>home</body></html>", "text/html")
        self._send(404, "Not found")

    do_HEAD = do_GET

    def do_POST(self):
        self._body()
        self._send(200, "ok")

    def do_OPTIONS(self):
        self._body()
        self._send(200, "")

    def do_PUT(self):
        body = self._body()
        if MODE == "echo": return self._send(200, "ok")
        if MODE == "vuln":
            STORE[self.path] = body
            return self._send(201, "created")
        self._send(403 if MODE == "vuln_listed" else 405, "denied")

    def do_DELETE(self):
        self._body()
        if MODE == "echo": return self._send(200, "ok")
        if MODE == "vuln" and STORE.pop(self.path, None) is not None:
            return self._send(204, "")
        self._send(403 if MODE == "vuln_listed" else 405, "denied")

    def do_TRACE(self):
        self._body()
        self._send(405 if MODE == "patched" else 200, "TRACE " + self.path)

    def do_CONNECT(self):
        self._body()
        self._send(405 if MODE in ("patched", "vuln_listed") else 200, "connect")

    def __getattr__(self, name):
        # an invented method: echo servers answer it, the others refuse it
        if name.startswith("do_") and MODE == "echo":
            return self._any
        raise AttributeError(name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
