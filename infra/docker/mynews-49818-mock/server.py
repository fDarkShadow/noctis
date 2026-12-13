#!/usr/bin/env python3
# Mock for MyNews <= 1.2 filemanager ZipFileImpl.php?basepath=/<file>%00 local file inclusion.
#
# MYNEWS_MODE
#   vuln     : basepath is included unfiltered (file printed as-is); without it the script prints nothing.
#   patched  : basepath is ignored.
#   blanket  : prints /etc/passwd and win.ini on every request (the absent-file control must stop it).
#   honeypot : prints a fake /etc/passwd for any basepath ending in etc/passwd.
# MYNEWS_OS   linux (default): /etc/passwd exists; windows: only /windows/win.ini.
# MYNEWS_DIR  install folder, default "/mynews" ("" = web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MYNEWS_MODE", "patched")
OS = os.environ.get("MYNEWS_OS", "linux")
DIR = os.environ.get("MYNEWS_DIR", "/mynews")
CONFIG = DIR + "/includes/tiny_mce/plugins/filemanager/classes/FileManager/FileSystems/ZipFileImpl.php"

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
        if parts.path != CONFIG:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        target = dict(parse_qsl(parts.query, keep_blank_values=True)).get("basepath")
        if MODE == "blanket":
            self._send(200, PASSWD + WIN_INI)
        elif MODE == "honeypot":
            self._send(200, PASSWD if target and target.split("\x00")[0].endswith("etc/passwd") else "")
        elif MODE == "vuln" and target is not None:
            path = target.split("\x00")[0]
            self._send(200, FILES.get(posixpath.normpath("/" + path.lstrip("/")), ""))
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
