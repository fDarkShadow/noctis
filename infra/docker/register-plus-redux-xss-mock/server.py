#!/usr/bin/env python3
"""WordPress Register Plus Redux registration form XSS mock.

RPR_MODE:
  vuln     POST <RPR_DIR>/wp-login.php?action=register echoes the decoded fields unencoded in the form
  patched  the fields are HTML-encoded
  echo     every .php path echoes the fields unencoded (control must suppress)
RPR_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("RPR_MODE", "patched")
BASE = os.environ.get("RPR_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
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
        self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        ok = u.path == BASE + "/wp-login.php" and parse_qs(u.query).get("action") == ["register"]
        if ok or (MODE == "echo" and u.path.endswith(".php")):
            def val(k):
                v = form.get(k, [""])[0]
                return html.escape(v) if MODE == "patched" else v
            self._send(200, "<html><body><form method=post>"
                       "<input name=user_login value=\"%s\"><input name=user_email value=\"%s\">"
                       "<input name=first_name value=\"%s\"><input name=last_name value=\"%s\">"
                       "</form></body></html>" % (val("user_login"), val("user_email"), val("first_name"), val("last_name")))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
