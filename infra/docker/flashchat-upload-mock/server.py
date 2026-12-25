#!/usr/bin/env python3
"""FlashChat upload.php mock (CVE-2013-10038).

FC_MODE:
  vuln     6.0.7: upload.php stores any file in temp/ and PHP files run
  noexec   6.0.7: the file is stored but served as text
  blocked  affected version, upload.php refuses the request
  patched  6.0.9
  other    another chat application with the same upload.php"""
import os
import re

from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("FC_MODE", "patched")

def part(raw, field):
    """(file name, content) of one multipart file field, or None."""
    m = re.search(rb'name="' + re.escape(field) + rb'"; filename="([^"]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', raw, re.S)
    return (m.group(1).decode(), m.group(2)) if m else None


def run_php(data):
    """What the uploaded test script would print."""
    return b"NOCTIS21993" if b"echo 'NOCTIS'.(7331*3)" in data else b""

FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/chat/":
            title = {"patched": "FlashChat v6.0.9", "other": "Chat v6.0.7"}.get(MODE, "FlashChat v6.0.7")
            return self._send(200, "<html><head><title>" + title + "</title></head><body></body></html>")
        name = path.rsplit("/", 1)[-1]
        if path.startswith("/chat/temp/") and name in FILES:
            if MODE == "vuln":
                return self._send(200, run_php(FILES.pop(name)))
            return self._send(200, FILES[name], "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        upload = part(self._body(), b"file")
        if urlsplit(self.path).path != "/chat/upload.php" or not upload:
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        FILES[upload[0]] = upload[1]
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
