#!/usr/bin/env python3
"""FalkorDB Browser 1.9.3 (vuln) / 1.9.4 (patched) login page and upload route; other: another application."""
import os, time, re
from urllib.parse import unquote_plus, urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("FALKOR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/login":
            title = "Other App" if MODE == "other" else "FalkorDB Browser"
            self._send(200, f"<html><head><title>{title}</title></head></html>", "text/html")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if urlsplit(self.path).path != "/api/upload":
            return self._send(404, "Not Found")
        if MODE == "patched":
            return self._send(401, '{"message":"Not authenticated"}', "application/json")
        if b'name="file"' in data:
            return self._send(500, "mock refuses files")
        self._send(400, '{"error":"No files received."}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
