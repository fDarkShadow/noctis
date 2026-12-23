#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("OPENREMOTE_MODE", "patched") == "vuln"
# "other": a different API exposing /api/master/info
VARIANT = os.environ.get("OPENREMOTE_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/api/master/info":
            if VARIANT == "other":
                return self._send(200, '{"version":"1.0.0","name":"other"}', "application/json")
            version = os.environ.get("OPENREMOTE_VERSION") or ("1.26.1" if VULN_MODE else "1.26.2")
            return self._send(200, '{"version":"%s","authServerUrl":"/auth"}' % version, "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if urlsplit(self.path).path != "/api/master/console/register" or VARIANT:
            return self._send(404, "Not found")
        if VULN_MODE:
            return self._send(500, "jakarta.validation.ConstraintViolationException: id: ID must be a valid BASE-62 encoded UUID (22 characters long)", "text/plain")
        self._send(409, "Request failed with HTTP error status: 409 Conflict", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
