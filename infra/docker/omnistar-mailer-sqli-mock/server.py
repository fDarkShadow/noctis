#!/usr/bin/env python3
"""Omnistar Mailer mock. OM_MODE: vuln (a quote in nav_id gives the SQL error box), patched (nav_id cast),
alwayserror (every register.php request prints the error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("OM_MODE", "patched")
ADMIN = b"<html><head><title>OmniStar Mailer Admin</title></head><body><h1>Email Marketing Software</h1></body></html>"
FORM = b"<form onsubmit=\"return smtp_validation(this)\">register.php </form>"
ERR = (b"<html><body><div>SQL error: You have an error in your SQL syntax; check the manual that corresponds to your "
       b"MySQL server version for the right syntax to use near ''''' at line 1</div>" + FORM + b"</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/admin/index.php":
            return self._send(200, ADMIN)
        if u.path == "/users/register.php":
            v = (parse_qs(u.query).get("nav_id") or [""])[0]
            if MODE == "alwayserror" or (MODE == "vuln" and "'" in v):
                return self._send(200, ERR)
            return self._send(200, b"<html><body>Register" + FORM + b"</body></html>")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
