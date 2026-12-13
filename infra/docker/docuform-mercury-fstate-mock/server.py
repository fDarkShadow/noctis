#!/usr/bin/env python3
"""docuFORM Mercury web application f_state.php mock (no CVE).

GET  /Mercury/login.php     login page (<title>Mercury</title>)
POST /Mercury/f_state.php   aa_sfunc echoed into the reply

DFM_MODE
  vuln     aa_sfunc is written into the reply unencoded
  patched  aa_sfunc is HTML-encoded
  echo     honeypot: every path returns the login page and the unencoded aa_sfunc
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DFM_MODE", "patched")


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
        if MODE == "echo" or self.path.split("?")[0] == "/Mercury/login.php":
            return self._send(200, "<html><head><title>Mercury</title></head><body>Login</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        val = (form.get("aa_sfunc") or [""])[0]
        if MODE == "echo" or (self.path.split("?")[0] == "/Mercury/f_state.php" and MODE == "vuln"):
            return self._send(200, "<html><body>Unknown function: " + val + "</body></html>")
        if self.path.split("?")[0] == "/Mercury/f_state.php":
            return self._send(200, "<html><body>Unknown function: " + html.escape(val) + "</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
