#!/usr/bin/env python3
# Mock for CVE-2009-3902 — Cherokee <= 0.5.4 backslash directory traversal.
#
# Cherokee 0.5.4 and earlier treat "\" like "/" when resolving the request
# path but do not strip the resulting "../" sequences, so
#     GET /\../\../\../etc/passwd
# reads files outside the document root.
#
# CHEROKEE_MODE
#   vuln     : Server: Cherokee/0.5.4, backslash traversal reads the file.
#   patched  : Server: Cherokee/0.5.5, traversal answers 404.
#   blanket  : Cherokee that prints /etc/passwd for every non-root request —
#              the feed's absent-file control must keep it from being reported.
#   honeypot : serves a fake /etc/passwd for any path ENDING in etc/passwd.
#   other    : vulnerable traversal behind another Server header (Apache) — the
#              feed's Cherokee gate must keep it from being reported.
# CHEROKEE_OS
#   linux (default) : /etc/passwd exists; windows : only windows/win.ini.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CHEROKEE_MODE", "patched")
OS = os.environ.get("CHEROKEE_OS", "linux")
SERVER = "Apache/2.2.14 (Unix)" if MODE == "other" else (
    "Cherokee/0.5.4 (UNIX)" if MODE in ("vuln", "blanket", "honeypot") else "Cherokee/0.5.5 (UNIX)")
DOCROOT = "/var/www" if OS == "linux" else "/c/inetpub/wwwroot"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
)
FILES = {"/etc/passwd": PASSWD} if OS == "linux" else {"/windows/win.ini": WIN_INI}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path.split("?", 1)[0]
        if raw == "/":
            self._send(200, "<html><body>It works</body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot" and raw.replace("\\", "/").endswith("etc/passwd"):
            self._send(200, PASSWD)
            return
        if MODE in ("vuln", "honeypot", "other") and "\\" in raw:
            full = posixpath.normpath(DOCROOT + "/" + raw.replace("\\", "/").lstrip("/"))
            content = FILES.get(full)
            if content is not None:
                self._send(200, content, "text/plain")
                return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
