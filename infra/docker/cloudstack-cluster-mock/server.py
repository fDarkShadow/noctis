#!/usr/bin/env python3
# Apache CloudStack cluster service mock (CVE-2024-38346).
# CSCLUSTER_MODE: vuln (anonymous POST /clusterservice), patched (drops clients without a certificate),
# catchall (true for everything), other (another product).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("CSCLUSTER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if MODE == "patched":
            self.close_connection = True
            return
        if MODE == "catchall":
            return self._send(200, "true")
        if MODE == "other" or self.path != "/clusterservice":
            return self._send(404 if MODE == "other" else 501, "")
        if form.get("method") == ["4"]:
            return self._send(200, "true")
        self._send(400, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
