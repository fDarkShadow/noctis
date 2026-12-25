#!/usr/bin/env python3
"""Pimp My Log configurator. Modes: vuln, patched (configurator behind HTTP auth), other (generic JSON API)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PAGE = ('<html><head><title>Pimp my Log</title></head><body>'
        '<script src="../js/pml.min.js"></script><script src="../js/configure.min.js"></script></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, '{"reload":false,"next":false}', "application/json")
        if self.path.split("?")[0] != "/inc/configure.php":
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(401, "Authorization Required")
        return self._send(200, PAGE)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        if MODE == "vuln" and self.path == "/inc/configure.php" and "s=authsave" in body:
            return self._send(200, '{"reload":false,"next":false}', "application/json")
        return self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
