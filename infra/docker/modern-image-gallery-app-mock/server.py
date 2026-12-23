#!/usr/bin/env python3
"""Modern Image Gallery App (CVE-2025-70457). Modes (MIGA_MODE): vuln, patched (extension checked), noexec (PHP stored but
never run), other (a different gallery)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MIGA_MODE", "patched")

FILE = "6943a1b2c3d4e_1766040000.php"
ROWS = {1: "nature_1.jpg"}
FILES = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html><title>Photo Gallery</title><form action=\"upload.php\"></form></html>")
        elif self.path == "/image-gallery-app/index.php":
            rows = "".join("<button onclick=\"deleteImage(%d, '%s')\"></button>" % r for r in sorted(ROWS.items()))
            self._send(200, "<title>Modern Image Gallery</title><form action=\"upload.php\"></form>" + rows)
        elif self.path == "/image-gallery-app/images/" + FILE and FILE in FILES:
            if MODE == "noexec":
                self._send(200, "<?php echo 'NOCTIS'.(71*73).'END'; ?>", "text/plain")
                return
            FILES.discard(FILE)
            self._send(200, "NOCTIS5183END")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        if MODE == "other":
            self._send(404, "Not found")
        elif self.path == "/image-gallery-app/upload.php":
            if MODE in ("vuln", "noexec") and 'filename="noctis.php"' in body and "Content-Type: image/jpeg" in body:
                ROWS[12] = FILE
                FILES.add(FILE)
                self._send(200, '{"success":true,"message":"Image uploaded successfully!","filename":"%s"}' % FILE)
            else:
                self._send(200, '{"success":false,"message":"Only JPG, PNG, GIF, and WebP images are allowed."}')
        elif self.path == "/image-gallery-app/delete.php":
            form = parse_qs(body)
            row = int(form.get("id", ["0"])[0])
            if ROWS.get(row) == form.get("filename", [""])[0] and row != 1:
                del ROWS[row]
                self._send(200, '{"success":true,"message":"Image deleted successfully!"}')
            else:
                self._send(200, '{"success":false}')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
