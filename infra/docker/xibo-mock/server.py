#!/usr/bin/env python3
# Mock for CVE-2013-5979 — Xibo 1.2.2 / 1.4.1 index.php?p= directory traversal.
#
# XIBO_MODE
#   vuln    : p=<../ x N><file>%00index includes the file (NUL truncates the
#             ".php"-style suffix); an absent file gives a PHP-style warning page.
#   patched : p is only a page name; unknown pages show the login page.
#   blanket : tarpit returning /etc/passwd for every request carrying p=.
# XIBO_OS   linux (default) : /etc/passwd exists.  windows : windows/win.ini exists.
# XIBO_DIR  install path, default "" (use "/xibo" to prove the second candidate).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("XIBO_MODE", "patched")
OS = os.environ.get("XIBO_OS", "linux")
DIR = os.environ.get("XIBO_DIR", "")
ROOT = "/var/www/xibo"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
LOGIN = "<html><head><title>Xibo Admin - Please Login</title></head><body>Login</body></html>\n"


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
        u = urlsplit(self.path)
        if u.path != DIR + "/index.php":
            self._send(404, "Not found")
            return
        p = parse_qs(u.query, keep_blank_values=True).get("p", [None])[0]
        if p is None or MODE == "patched":
            self._send(200, LOGIN)
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        p = unquote(p).split("\x00")[0]
        target = posixpath.normpath(ROOT + "/lib/pages/" + p)
        content = FILES.get(target)
        if content is None:
            self._send(200, "<b>Warning</b>: include(%s): failed to open stream: No such file or directory\n" % p)
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
