#!/usr/bin/env python3
"""ZeewaysCMS createPDF.php arbitrary file read mock.

ZEEWAYS_MODE:
  vuln     //createPDF.php embeds the file named by targeturl: /etc/passwd gives a PDF with an image
           (BitsPerComponent) and CreationDate, a missing file gives an empty PDF
  patched  createPDF.php refuses paths outside its folder (403)
  echo     honeypot: createPDF.php returns the same image-bearing PDF whatever targeturl is
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ZEEWAYS_MODE", "patched")
FULL = b"%PDF-1.4\n1 0 obj << /Type /XObject /BitsPerComponent 8 >> endobj\n/CreationDate (D:20160101000000)\n%%EOF"
EMPTY = b"%PDF-1.4\n/CreationDate (D:20160101000000)\n%%EOF"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _pdf(self, body):
        self._send(200, body, "application/pdf", {"Content-Disposition": 'inline; filename="download.pdf"'})

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path.lstrip("/") != "createPDF.php":
            return self._send(404, b"Not found")
        if MODE == "echo":
            return self._pdf(FULL)
        if MODE == "patched":
            return self._send(403, b"Forbidden")
        raw = parse_qs(query).get("targeturl", [""])[0]
        try:
            target = base64.b64decode(raw).decode("latin-1")
        except Exception:
            target = ""
        self._pdf(FULL if target.endswith("/etc/passwd") else EMPTY)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
