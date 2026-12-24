#!/usr/bin/env python3
# Mock of the KAYSUS KS-WR3600 /cgi-bin/system-tool endpoint (CVE-2025-68717).
# KSWR_MODE: vuln (a user is logged in) | gzip (vuln, no Content-Disposition) | patched | catchall (archive everywhere)
import gzip, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KSWR_MODE", "patched")
ARCHIVE = gzip.compress(b"NOCTIS mock configuration archive")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        backup = self.path == "/cgi-bin/system-tool?section=system_configBackup"
        if MODE == "catchall" or (backup and MODE in ("vuln", "gzip")):
            headers = [] if MODE == "gzip" else [("Content-Disposition", 'attachment; filename="backup.tar.gz"')]
            return self._send(200, ARCHIVE, "application/octet-stream", headers)
        if self.path.startswith("/cgi-bin/system-tool"):
            return self._send(403 if backup else 200, b'{"error":"invalid session"}', "application/json")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
