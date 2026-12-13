#!/usr/bin/env python3
# Mock for Wili-CMS <= 0.4.0 index.php?npage=-1&content_dir=/<file>%00 local file inclusion.
#
# WILI_MODE
#   vuln     : content_dir is included unfiltered (file printed as-is).
#   patched  : content_dir is ignored.
#   blanket  : prints /etc/passwd and win.ini on every request (the absent-file control must stop it).
#   honeypot : prints a fake /etc/passwd for any content_dir ending in etc/passwd.
#   other    : not Wili-CMS (no product marker on the front page), otherwise vuln behaviour.
# WILI_OS    linux (default): /etc/passwd exists; windows: only /windows/win.ini.
# WILI_DIR   install folder, default "" (web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WILI_MODE", "patched")
OS = os.environ.get("WILI_OS", "linux")
DIR = os.environ.get("WILI_DIR", "")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def page(inner):
    title = "Wili-CMS" if MODE != "other" else "Some CMS"
    return ("<html><head><title>%s</title></head><body><h1>%s</h1>\n%s\n</body></html>\n"
            % (title, title, inner))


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
        if parts.path not in (DIR + "/", DIR + "/index.php", DIR or "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        raw = dict(parse_qsl(parts.query, keep_blank_values=True))
        target = raw.get("content_dir")
        if MODE == "blanket":
            self._send(200, page(PASSWD + WIN_INI))
            return
        if MODE == "honeypot":
            self._send(200, page(PASSWD if target and target.split("\x00")[0].endswith("etc/passwd") else ""))
            return
        if MODE == "patched" or target is None:
            self._send(200, page("<p>Welcome</p>"))
            return
        path = target.split("\x00")[0]
        content = FILES.get(posixpath.normpath("/" + path.lstrip("/")))
        self._send(200, page("<div id=\"content\">" + (content or "") + "</div>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
