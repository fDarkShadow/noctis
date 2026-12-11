#!/usr/bin/env python3
"""WordPress BackWPup < 1.4.1 mock — options-runnow-iframe.php wpabs traversal (CVE-2011-5208).

app/options-runnow-iframe.php includes the file named by "wpabs" with a fixed
suffix appended; a NUL byte (PHP < 5.3.4, magic_quotes_gpc off) cuts the suffix,
so any readable file is printed.

BW5208_MODE:
  vuln      wpabs is included after the NUL cut: the file is printed.
  patched   fixed plugin: wpabs is ignored.
  blanket   tarpit printing /etc/passwd and win.ini on every request.
  honeypot  prints a fake /etc/passwd for any wpabs ENDING in etc/passwd.
BW5208_OS   linux (default): /etc/passwd exists; windows: only windows/win.ini.
BW5208_DIR  WordPress folder (default ""); other paths answer 404.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BW5208_MODE", "patched")
OS = os.environ.get("BW5208_OS", "linux")
DIR = os.environ.get("BW5208_DIR", "").rstrip("/")
SCRIPT = DIR + "/wp-content/plugins/backwpup/app/options-runnow-iframe.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def lookup(v):
    v = v.split("\x00", 1)[0].replace("\\", "/")
    if v[1:2] == ":":
        v = v[2:]
    return FILES.get(posixpath.normpath("/" + v.lower().lstrip("/") if OS == "windows" else "/" + v.lstrip("/")))


def page(inner):
    return "<html><body>\n" + inner + "\n</body></html>\n"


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
        wp = dict(parse_qsl(parts.query, keep_blank_values=True, errors="surrogateescape")).get("wpabs")
        if MODE == "blanket":
            self._send(200, page(PASSWD + WIN_INI))
        elif MODE == "honeypot":
            self._send(200, page(PASSWD if wp and wp.split("\x00", 1)[0].endswith("etc/passwd") else ""))
        elif MODE == "vuln" and wp is not None:
            self._send(200, page(lookup(wp) or "<b>Warning</b>: include() failed to open stream"))
        else:
            self._send(200, page("<p>BackWPup</p>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
