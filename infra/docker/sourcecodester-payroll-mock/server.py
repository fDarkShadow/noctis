#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# vuln: Payroll Management System 1.0 (no fixed release exists). patched: another payroll application.
MODE = os.environ.get("PAYROLL_MODE", "patched")
TITLE = "Admin | Employee's Payroll Management System" if MODE == "vuln" else "Payroll Portal - Sign in"
PAGE = ("<!DOCTYPE html><html><head>\n  <title>" + TITLE + "</title>\n</head><body><form id=\"login-form\"></form>"
        "<script>$.ajax({url:'ajax.php?action=login'})</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self):
        if self.path == "/login.php":
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
