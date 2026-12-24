#!/usr/bin/env python3
"""H2O-3 REST API: vuln accepts any JDBC URL, patched rejects dangerous parameters, other is not H2O."""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("H2O_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, body):
        headers = [] if MODE == "other" else [("X-h2o-build-project-version", "3.46.0.4" if MODE == "vuln" else "3.46.0.6")]
        self._send(code, body, "application/json", headers)

    def do_GET(self):
        if self.path == "/3/Cloud":
            return self._json(200, '{"__meta":{"schema_version":3,"schema_name":"CloudV3"},"version":"3.46.0.4"}')
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        url = form.get("connection_url", [""])[0]
        if self.path != "/99/ImportSQLTable" or not url:
            return self._send(404, "Not found")
        if MODE == "patched" and "autodeserialize=" in url.lower():
            return self._json(400, '{"__meta":{"schema_version":3,"schema_name":"H2OErrorV3"},"msg":"Potentially dangerous JDBC parameter found: autoDeserialize."}')
        self._json(200, '{"__meta":{"schema_version":3,"schema_name":"JobV3","schema_type":"Job"},"key":{"name":"$0301_noctis"},"description":"Import SQL Table","status":"RUNNING"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
