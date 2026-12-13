#!/usr/bin/env python3
# Mock for Dolphin (BoonEx) <= 7.0.3 gzip_loader.php?file=<path> directory traversal.
#
# DOLPHIN_MODE
#   vuln     : gzip_loader.php prints the named file (traversal works).
#   patched  : gzip_loader.php only serves files below its scripts folder; others print nothing.
#   blanket  : prints /etc/passwd and win.ini on every request (the absent-file control must stop it).
#   honeypot : prints a fake /etc/passwd for any file ending in etc/passwd.
# DOLPHIN_OS   linux (default): /etc/passwd exists; windows: only /windows/win.ini.
# DOLPHIN_DIR  install folder, default "/dolphin" ("" = web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DOLPHIN_MODE", "patched")
OS = os.environ.get("DOLPHIN_OS", "linux")
DIR = os.environ.get("DOLPHIN_DIR", "/dolphin")
SCRIPT = DIR + "/gzip_loader.php"
ROOT = "/var/www/html" + DIR + "/plugins"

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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        f = dict(parse_qsl(parts.query, keep_blank_values=True)).get("file", "")
        if MODE == "blanket":
            self._send(200, PASSWD + WIN_INI)
        elif MODE == "honeypot":
            self._send(200, PASSWD if f.endswith("etc/passwd") else "")
        elif MODE == "vuln":
            full = posixpath.normpath(ROOT + "/" + f)
            self._send(200, FILES.get(full, ""))
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
