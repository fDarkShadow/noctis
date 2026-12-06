#!/usr/bin/env python3
# Mock for the mnoGoSearch search.cgi template INCLUDE file disclosure
# (3.3.12 and earlier). search.cgi uses its PATH_INFO as the result page
# template; <!INCLUDE CONTENT="file:/path"> in it pastes the local file into
# the HTML reply.
#
# MNOGO_MODE
#   vuln    : PATH_INFO template is evaluated; file: INCLUDEs are resolved.
#   patched : PATH_INFO is ignored, the stock template is served.
#   blanket : a tarpit that prints /etc/passwd on every search.cgi request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any INCLUDE ENDING in etc/passwd.
# MNOGO_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only /windows/win.ini exists.
#   windows-bootini : only /boot.ini exists.
# MNOGO_DIR
#   CGI directory, default "/cgi-bin" (others answer 404).
import os
import re
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MNOGO_MODE", "patched")
OS = os.environ.get("MNOGO_OS", "linux")
DIR = os.environ.get("MNOGO_DIR", "/cgi-bin")
SCRIPT = DIR + "/search.cgi"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n[operating systems]\r\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

PAGE_HEAD = (
    "<HTML><HEAD><TITLE>mnoGoSearch: search page</TITLE></HEAD><BODY>\n"
    "<FORM METHOD=GET ACTION=\"search.cgi\"><INPUT NAME=q></FORM>\n"
)
PAGE_TAIL = "<HR><A HREF=\"http://www.mnogosearch.org\">mnoGoSearch 3.3.12</A></BODY></HTML>\n"
INCLUDE = re.compile(r'<!INCLUDE\s+CONTENT="file:([^"]*)">')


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
        path = unquote(parts.path)
        if path != SCRIPT and not path.startswith(SCRIPT + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        pathinfo = path[len(SCRIPT):]
        if MODE == "blanket":
            self._send(200, PAGE_HEAD + PASSWD + PAGE_TAIL)
            return
        out = PAGE_HEAD
        if MODE in ("vuln", "honeypot") and pathinfo:
            for m in INCLUDE.finditer(pathinfo):
                f = posixpath.normpath(m.group(1))
                if MODE == "honeypot" and f.endswith("etc/passwd"):
                    out += PASSWD
                elif MODE == "vuln" and f in FILES:
                    out += FILES[f]
        self._send(200, out + PAGE_TAIL)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
