#!/usr/bin/env python3
"""Typemill restricted media download (CVE-2026-71518). Modes: vuln, patched, public (unrestricted file),
catchall (any path serves a file), other (same behaviour, not Typemill)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TYPEMILL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _page(self, code, body, ct="text/html", extra=None):
        headers = dict(extra or {})
        if MODE != "other":
            headers["X-Powered-By"] = "Typemill"
        self._send(code, body, ct, headers)

    def _file(self):
        self._page(200, "%PDF-1.4 noctis", "application/pdf",
                   {"Content-Disposition": 'attachment; filename="report.pdf"'})

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            return self._page(200, '<html><head><meta name="generator" content="TYPEMILL"></head><body>'
                              '<a href="/media/files/report.pdf">report</a></body></html>')
        if path == "/tm/login":
            return self._page(200, "<html><title>Login</title></html>")
        if MODE == "catchall":
            return self._file()
        if path == "/media/files/report.pdf":
            if MODE == "public":
                return self._file()
            return self._page(302, "", extra={"Location": "/tm/login"})
        if path == "/media/files//report.pdf":
            if MODE in ("vuln", "public", "other"):
                return self._file()
            return self._page(302, "", extra={"Location": "/tm/login"})
        self._page(404, "the requested file does not exist.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
