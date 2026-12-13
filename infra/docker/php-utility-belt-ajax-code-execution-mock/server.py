#!/usr/bin/env python3
"""PHP Utility Belt ajax.php mock: the posted `code` is evaluated for the one shape the feed sends (echo A*B;).

PUB_MODE
  vuln     ajax.php evaluates `echo A*B;` and prints the result
  patched  ajax.php demands authentication (403)
  echo     honeypot: answers 200 with the posted code text, executes nothing
PUB_DIR    install folder, default "" (web root); other paths answer 404
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("PUB_MODE", "patched")
DIR = os.environ.get("PUB_DIR", "")
CODE = re.compile(r"^\s*echo\s+(\d+)\s*\*\s*(\d+)\s*;\s*$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        if self.path != DIR + "/ajax.php":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        code = form.get("code", [""])[0]
        if MODE == "patched":
            return self._send(403, "Forbidden")
        if MODE == "echo":
            return self._send(200, "Result: " + code)
        m = CODE.match(code)
        self._send(200, str(int(m.group(1)) * int(m.group(2))) if m else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
