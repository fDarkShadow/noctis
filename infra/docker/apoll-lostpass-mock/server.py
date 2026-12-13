#!/usr/bin/env python3
"""Apoll admin/lost-pass.php mock (served under /apoll only).

APOLL_LP_MODE: vuln (a quote in username makes the page print a MySQL error) |
patched (the quote is escaped, no error) |
blanket (honeypot: every POST prints a MySQL error)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("APOLL_LP_MODE", "patched")
FORM = ("<html><body><form method=post><input name=username><input name=email>"
        "<input type=submit></form></body></html>")
ERR = ("<br />You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '\\'' at line 1")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.9"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == "/apoll/admin/lost-pass.php":
            self._send(200, FORM)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace") if n else ""
        if urlsplit(self.path).path != "/apoll/admin/lost-pass.php":
            return self._send(404, "Not found")
        user = (parse_qs(raw, keep_blank_values=True).get("username") or [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and "'" in user):
            return self._send(200, FORM + ERR)
        self._send(200, FORM + "No such user")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
