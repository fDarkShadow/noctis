#!/usr/bin/env python3
"""Havalite CMS upload handler mock (CVE-2013-10055).

HV_MODE:
  vuln     1.1.7: havalite/upload.php stores any file in havalite/tmp/files and PHP files run
  noexec   1.1.7: the file is stored but served as text; DELETE removes it
  blocked  affected version, upload.php refuses the request
  patched  1.2.0
  other    another application printing a myVersion script variable"""
import os
import re

from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HV_MODE", "patched")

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
        if path == "/havalite/":
            product = "Another CMS" if MODE == "other" else "Havalite CMS"
            version = "1.2.0" if MODE == "patched" else "1.1.7"
            page = ("<html><head><title>" + product + "</title><script>var myVersion = '" + version
                    + "';</script></head><body><form id='login'></form></body></html>")
            return self._send(302, page, headers=[("Location", "login.php")])
        name = path.rsplit("/", 1)[-1]
        if path.startswith("/havalite/tmp/files/") and name in FILES:
            if MODE == "vuln":
                return self._send(200, run_php(FILES.pop(name)))
            return self._send(200, FILES[name], "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        upload = part(self._body(), b"files[]")
        if urlsplit(self.path).path != "/havalite/upload.php" or not upload:
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        FILES[upload[0]] = upload[1]
        self._send(302, "[]", "application/json", [("Location", "login.php")])

    def do_DELETE(self):
        url = urlsplit(self.path)
        if url.path != "/havalite/upload.php":
            return self._send(404, "Not found")
        FILES.pop(parse_qs(url.query).get("file", [""])[0], None)
        self._send(200, "true", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
