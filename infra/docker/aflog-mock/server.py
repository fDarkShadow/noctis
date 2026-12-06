#!/usr/bin/env python3
"""aflog 1.01 mock — CVE-2008-4784 (aflog_auth_a cookie authentication bypass).

AFLOG_MODE:
  vuln     edit_*.php trust the aflog_auth_a cookie ("A" or "O" = admin).
  patched  edit_*.php always refuse (server-side session needed).
AFLOG_DIR: install prefix (default /aflog; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("AFLOG_MODE", "patched") == "vuln"
DIR = os.environ.get("AFLOG_DIR", "/aflog").rstrip("/")

DENIED = ("<center><b><img src='img/x.png'>&nbsp;ERROR!</b><br>You do not have access to this page. "
          "You must be Signed In as an Admin.</center><br>"
          "<center><a href='index.php' class='c'>Home</a> | "
          "<a href='login.php?do=form' class='c'>Sign In</a></center>")
ADMIN = ("<html><head><title>aflog - Edit categories</title></head><body>"
         "<form method='post' action='edit_cat.php'><b>Categories</b>"
         "<input type='text' name='cat_name'><input type='submit' value='Save'></form></body></html>")
EDIT_PAGES = ("edit_cat.php", "edit_delete.php", "edit_lock.php", "edit_form.php")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookie(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "aflog_auth_a":
                return v
        return ""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith(DIR + "/") and path[len(DIR) + 1:] in EDIT_PAGES:
            if VULN_MODE and self._cookie() in ("A", "O"):
                self._send(200, ADMIN)
            else:
                self._send(200, DENIED)
        elif path == DIR + "/Readme.txt":
            self._send(200, "Aflog v1.01\n", "text/plain")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
