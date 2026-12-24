#!/usr/bin/env python3
"""Intelbras RX router mock. Modes: vuln (export without session), patched (login page instead), otherproduct (no Intelbras marker), catchall (any script returns a file)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("INTELBRAS_RX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    CFG = "#The following line must not be removed.\nDefault\nUSER_PASSWORD=mock-secret\n"

    def do_GET(self):
        if self.path == "/":
            brand = "Generic Router" if MODE == "otherproduct" else "Intelbras RX 1500"
            return self._send(200, "<html><head><title>%s</title></head></html>" % brand)
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        file_headers = (("Content-Disposition", 'attachment; filename="RX1500_settings.cfg"'),)
        if MODE == "catchall":
            return self._send(200, self.CFG, "application/octet-stream", file_headers)
        if self.path == "/cgi-bin/ExportSettings.sh":
            if MODE in ("vuln", "otherproduct"):
                return self._send(200, self.CFG, "application/octet-stream", file_headers)
            return self._send(200, "<html><script>location.href='/login.html'</script></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
