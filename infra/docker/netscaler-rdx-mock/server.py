#!/usr/bin/env python3
"""NetScaler gateway static file mock. Modes: vuln (14.1-56.74), vuln131 (13.1-61.23), patched (a build
newer than the fingerprint table), other (an HTML page on the same path)."""
import os
import gzip
import io
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NETSCALER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        stamps = {"vuln": 1762655407, "vuln131": 1762663520, "patched": 1783000000}
        if self.path != "/vpn/js/rdx/core/lang/rdx_en.json.gz":
            self._send(404, "Not found")
        elif MODE not in stamps:
            self._send(200, "<html><title>Welcome</title></html>", "text/html")
        else:
            buf = io.BytesIO()
            with gzip.GzipFile(filename="rdx_en.json", mode="wb", fileobj=buf, mtime=stamps[MODE]) as out:
                out.write(b'{"lang": "en"}' * 2000)
            self._send(200, buf.getvalue(), "application/x-gzip")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
