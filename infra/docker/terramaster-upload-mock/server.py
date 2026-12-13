#!/usr/bin/env python3
"""TerraMaster TOS /include/upload.php unauthenticated upload into the web root (mock, no disk I/O).

TMUP_MODE:
  vuln       the cookie kod_name=1 is enough: the multipart file lands in targetDir (the web root) and a
             PHP file is run (a tiny emulation of echo "<text>".(a*b); unlink(__FILE__);) when fetched
  rawsource  the upload works but the web server hands PHP files out as plain text (not executed)
  patched    the upload is refused
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("TMUP_MODE", "patched")
FILES = {}
OK = '{"jsonrpc" : "2.0", "result" : null, "id" : "id"}'
PHP = re.compile(r'<\?php\s+echo\s+"([^"]*)"\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)\s*;\s*unlink\(__FILE__\);\s*\?>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        body = FILES.get(path)
        if body is None:
            return self._send(404, "<html><body>Not Found</body></html>")
        if path.endswith(".php") and MODE == "vuln":
            FILES.pop(path, None)
            m = PHP.search(body)
            return self._send(200, (m.group(1) + str(int(m.group(2)) * int(m.group(3)))) if m else "")
        return self._send(200, body, "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        u = urlsplit(self.path)
        if u.path != "/include/upload.php" or MODE == "patched" or "kod_name=1" not in (self.headers.get("Cookie") or ""):
            return self._send(404, "<html><body>Not Found</body></html>")
        target = parse_qs(u.query).get("targetDir", [""])[0]
        m = re.search(r'filename="([^"/]+)"\r?\n(?:[^\r\n]*\r?\n)*?\r?\n(.*?)\r?\n--', raw, re.S)
        if m and target == "/usr/www/":
            FILES["/" + m.group(1)] = m.group(2)
        return self._send(200, OK, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
