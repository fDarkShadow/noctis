#!/usr/bin/env python3
# Mock for the Arkeia Appliance <= 10.0.10 lang cookie directory traversal ("Cookie: lang=../../etc/passwd%00").
#
# ARKEIA_MODE
#   vuln     : the front page includes the file named by the lang cookie (after a %00 cut) and prints it.
#   patched  : the lang cookie is ignored.
#   blanket  : prints /etc/passwd and win.ini on every request (the absent-file control must stop it).
#   honeypot : prints a fake /etc/passwd for any lang ending in etc/passwd.
#   other    : not an Arkeia page (no product mention), otherwise vuln behaviour.
# ARKEIA_OS   linux (default): /etc/passwd exists; windows: only /windows/win.ini.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie

from mocklib import serve

MODE = os.environ.get("ARKEIA_MODE", "patched")
OS = os.environ.get("ARKEIA_OS", "linux")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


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
        if self.path.split("?")[0] != "/":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lang = ""
        raw = self.headers.get("Cookie")
        if raw:
            c = SimpleCookie()
            try:
                c.load(raw)
                lang = c["lang"].value if "lang" in c else ""
            except Exception:
                lang = raw.split("lang=", 1)[1].split(";")[0] if "lang=" in raw else ""
        title = "Login" if MODE == "other" else "Arkeia Appliance"
        page = "<html><head><title>%s</title></head><body>%%s</body></html>" % title
        if MODE == "blanket":
            self._send(200, page % (PASSWD + WIN_INI))
        elif MODE == "honeypot":
            self._send(200, page % (PASSWD if lang.split("%00")[0].endswith("etc/passwd") else ""))
        elif MODE in ("vuln", "other") and lang:
            path = lang.split("%00")[0].split("\x00")[0]
            self._send(200, page % FILES.get(posixpath.normpath("/" + path.lstrip("./")), ""))
        else:
            self._send(200, page % "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
