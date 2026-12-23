#!/usr/bin/env python3
"""DeepTutor book API (CVE-2026-51876). Modes: vuln, patched (authentication enabled), guarded (only the write is refused), other."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DEEPTUTOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = json.dumps(body, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            self._send(404, {"detail": "Not Found"})
        elif MODE == "patched":
            self._send(401, {"detail": "Not authenticated"})
        elif self.path == "/api/v1/book/health":  # vuln and guarded
            self._send(200, {"status": "healthy", "service": "book"})
        else:
            self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "guarded":
            return self._send(401, {"detail": "Not authenticated"})
        if MODE != "vuln" or self.path != "/api/v1/book/books/confirm-proposal":
            return self.do_GET()
        book_id = json.loads(raw or b"{}").get("book_id", "")
        self._send(404, {"detail": f"Book {book_id} not found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
