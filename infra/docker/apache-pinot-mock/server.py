#!/usr/bin/env python3
"""Apache Pinot controller mock (CVE-2024-56325). Replies follow apachepinot/pinot 1.2.0 and 1.3.0.

PINOT_MODE: vuln (auth skipped on "version;."), patched (403), noauth (no access control at all),
            nobanner (not Pinot), catchall (401 then the same JSON on every other path)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PINOT_MODE", "patched")
VERSIONS = '{"pinot-protobuf":"1.2.0-cc33ac502a02e2fe830fe21e556234ee99351a7a"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            title = "Other" if MODE == "nobanner" else "Apache Pinot"
            return self._send(200, "<!doctype html><html><head><title>%s</title></head></html>" % title, "text/html")
        denied = '{"code":403,"error":"Permission is denied for READ \'%s\'"}' % self.path
        if self.path == "/version":
            return self._send(200, VERSIONS) if MODE == "noauth" else self._send(403, denied)
        if self.path == "/version;.":
            if MODE in ("vuln", "nobanner", "noauth"):
                return self._send(200, VERSIONS)
            return self._send(403, denied)
        if MODE == "catchall":
            return self._send(200, "<html>ok</html>", "text/html")
        self._send(404, '{"code":404,"error":"HTTP 404 Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
