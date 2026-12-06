#!/usr/bin/env python3
# Mock for CVE-2011-4832 — CaupoShop index.php?action=template&template=<path>
# local file inclusion (BID 50530).
#
# CAUPO_MODE
#   vuln    : the template parameter is included unfiltered (files printed as-is).
#   patched : the parameter is reduced to [A-Za-z0-9_-]; a missing template prints nothing.
#   blanket : a tarpit printing /etc/passwd and win.ini on every request — the
#             feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any parameter ENDING in etc/passwd.
# CAUPO_OS   linux (default) : /etc/passwd exists; windows : only c:/windows/win.ini.
# CAUPO_DIR  install folder, default "" (web root); other paths answer 404.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CAUPO_MODE", "patched")
OS = os.environ.get("CAUPO_OS", "linux")
DIR = os.environ.get("CAUPO_DIR", "")
INDEX = DIR + "/index.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
    "[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
TEMPLATES = {"default": "<div id=\"tpl\">CaupoShop default template</div>\n"}


def lookup(t):
    t = t.replace("\\", "/")
    if OS == "windows":
        low = t.lower()
        full = low[2:] if low.startswith("c:") else low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not t.startswith("/"):
        t = "/var/www/html" + DIR + "/templates/" + t
    return FILES.get(posixpath.normpath("/" + t.lstrip("/")))


def page(inner):
    return "<html><head><title>CaupoShop</title></head><body>\n" + inner + "\n</body></html>\n"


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
        tpl = q.get("template")
        if MODE == "blanket":
            self._send(200, page(PASSWD + WIN_INI))
            return
        if MODE == "honeypot":
            self._send(200, page(PASSWD if tpl and tpl.endswith("etc/passwd") else ""))
            return
        if q.get("action") != "template" or tpl is None:
            self._send(200, page("<p>Welcome to CaupoShop</p>"))
            return
        if MODE != "vuln":
            tpl = re.sub(r"[^A-Za-z0-9_-]", "", tpl)
            content = TEMPLATES.get(tpl)
        else:
            content = lookup(tpl)
        self._send(200, page("<div id=\"content\">Shop</div>\n" + (content or "")))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
