#!/usr/bin/env python3
"""mySCADA myPRO Manager mock (CVE-2024-47407, CVE-2024-52034).

MYPRO_MODE:
  vuln     1.2: anonymous getSettings, testEmail runs "&&curl <url>"
  patched  1.3: every command needs a login (401)
  fixed    1.3 bundle, getSettings still anonymous, testEmail not injectable
  ambiguous  1.3 with a library constant "1.1" before the version (must stay clean)
  other    1.2-looking bundle of another product, no getSettings (must stay clean)
"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MYPRO_MODE", "patched")
VERSION = "1.2" if MODE in ("vuln", "other") else "1.3"
SETTINGS = {"smtp": {"host": "mail.example.test", "port": 25, "auth": "login",
                     "user": "alerts@example.test", "pass": "NOCTIS-mock-secret"}}
PAGE = ('<!doctype html><html><head><title>myPRO Manager</title>'
        '<script type="module" crossorigin src="/assets/index-Noct1s.js"></script></head></html>')
BUNDLE = ('const tm="1.7.2";const v="%s",q={command:"getSettings"},w={command:"testEmail"};' % VERSION)

if MODE == "ambiguous":
    BUNDLE = 'const xv="1.1";' + BUNDLE


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            return self._send(200, PAGE, "text/html")
        if self.path == "/assets/index-Noct1s.js":
            return self._send(200, BUNDLE, "application/javascript")
        self._send(404, {"error": "not found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        if self.path != "/get" or MODE == "other":
            return self._send(404, {"error": "not found"})
        if MODE == "patched":
            return self._send(401, {"error": "unauthorized"})
        try:
            req = json.loads(raw)
            command = req.get("command")
        except (ValueError, AttributeError):
            return self._send(400, {"error": "bad request"})
        if command == "getSettings":
            return self._send(200, SETTINGS)
        if command == "testEmail":
            m = re.search(r"&&curl (http://[^\s#]+)", str(req.get("email", "")))
            if MODE == "vuln" and m:
                try:
                    urllib.request.urlopen(m.group(1), timeout=5).read()
                except OSError:
                    pass
            return self._send(200, {"status": "ok"})
        self._send(400, {"error": "unknown command"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
