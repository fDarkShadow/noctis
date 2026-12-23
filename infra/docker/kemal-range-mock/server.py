#!/usr/bin/env python3
"""Kemal static file byte ranges (CVE-2026-151760).

KEMAL_MODE: vuln (1.12: serves every range), patched (1.13: 16 ranges at most, else the whole
file), other (another server that serves every range with its own boundary).
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KEMAL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    CSS = b"body { margin: 0; color: #222 }\n"

    def do_GET(self):
        if self.path == "/":
            return self._send(200, '<html><link rel="stylesheet" href="/assets/site.css"></html>', "text/html")
        if self.path != "/assets/site.css":
            return self._send(404, "Not found")
        header = self.headers.get("Range", "")
        ranges = [r.split("-") for r in header[6:].split(",")] if header.startswith("bytes=") else []
        if not ranges or (MODE == "patched" and len(ranges) > 16):
            return self._send(200, self.CSS, "text/css")
        boundary = ("part-" if MODE == "other" else "kemal-") + secrets.token_hex(16)
        body = b""
        for start, end in ranges:
            body += (f"--{boundary}\r\nContent-Type: text/css\r\n"
                     f"Content-Range: bytes {start}-{end}/{len(self.CSS)}\r\n\r\n").encode()
            body += self.CSS[int(start):int(end) + 1] + b"\r\n"
        body += f"--{boundary}--\r\n".encode()
        self._send(206, body, f"multipart/byteranges; boundary={boundary}")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
