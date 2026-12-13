#!/usr/bin/env python3
"""InterWorx NodeWorx form validator XSS mock (CVE-2014-2035).

IWX_MODE:
  vuln     <dir>/xhr.php?i={...ctrl...} returns the ctrl value raw (first letter of the handler capitalised, as the product does)
  patched  the value is HTML-encoded
  echo     catch-all: every path with an i parameter returns the value raw; <dir>/ is the login page
IWX_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("IWX_MODE", "patched")
DIR = os.environ.get("IWX_DIR", "").rstrip("/")
NOT_FOUND = "<html><body><h1>Not Found</h1></body></html>"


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
        parts = urlsplit(self.path)
        if parts.path == DIR + "/":
            self._send(200, "<html><head><title>InterWorx-CP</title></head><body>Login</body></html>")
            return
        if MODE != "echo" and parts.path != DIR + "/xhr.php":
            self._send(404, NOT_FOUND)
            return
        try:
            ctrl = str(json.loads(parse_qs(parts.query).get("i", ["{}"])[0])["i"]["ctrl"])
        except (ValueError, KeyError, TypeError):
            self._send(200, '{"ok":true}', "application/json")
            return
        if MODE == "patched":
            ctrl = html.escape(ctrl)
        else:
            ctrl = ctrl.replace("onerror", "Onerror")
        self._send(200, json.dumps({"r": "Form_InputValidator", "err": "Unknown control " + ctrl}, ensure_ascii=False)
                   .replace("\\u003c", "<"), "application/json")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
