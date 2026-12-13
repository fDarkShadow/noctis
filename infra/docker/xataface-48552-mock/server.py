#!/usr/bin/env python3
# Mock for Xataface WebAuction / Librarian DB index.php: -lang file inclusion, -table SQL injection, -lang XSS.
#
# XATA_MODE
#   vuln     : -lang is included as a path (after a %00 cut) and printed; a quote in -table prints the MySQL error;
#              -lang is reflected unescaped.
#   patched  : fixed page, nothing reflected, no file read, no error text.
#   blanket  : prints /etc/passwd, win.ini and the MySQL error on every request (the controls must stop it).
#   honeypot : prints a fake /etc/passwd for any -lang ending in etc/passwd.
# XATA_OS    linux (default): /etc/passwd exists; windows: only /windows/win.ini.
# XATA_DIR   install folder, default "/webauction" ("" = web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("XATA_MODE", "patched")
OS = os.environ.get("XATA_OS", "linux")
DIR = os.environ.get("XATA_DIR", "/webauction")
INDEX = DIR + "/index.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
ERROR = "<div>The mysql error returned was: You have an error in your SQL syntax</div>"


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

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != INDEX:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        lang, table = q.get("-lang"), q.get("-table")
        page = "<html><head><title>Books - Dataface Application</title></head><body><h1>WebAuction</h1>%s</body></html>"
        if MODE == "blanket":
            self._send(200, page % (PASSWD + WIN_INI + ERROR))
        elif MODE == "honeypot":
            extra = PASSWD if lang and lang.split("\x00")[0].endswith("etc/passwd") else ""
            self._send(200, page % extra)
        elif MODE == "vuln":
            extra = ""
            if lang is not None:
                path = lang.split("\x00")
                if len(path) > 1:
                    extra += FILES.get(posixpath.normpath("/" + path[0].lstrip("./")), "")
                else:
                    extra += '<input value="%s">' % lang
            if table and "'" in table:
                extra += ERROR
            self._send(200, page % extra)
        else:
            self._send(200, page % "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
