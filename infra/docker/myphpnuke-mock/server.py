#!/usr/bin/env python3
# Mock for CVE-2002-1913 — myPHPNuke phptonuke.php arbitrary file read.
#
# The real phptonuke.php opens the file named by the "filnavn" parameter and
# prints it, with no check on the path (an absolute path is accepted).
#
# MPN_MODE
#   vuln    : raw read of the named file, as above.
#   patched : phptonuke.php refuses any filnavn outside its own directory.
#   blanket : tarpit printing /etc/passwd for every phptonuke.php request.
#   honeypot: fake /etc/passwd for any filnavn ENDING in etc/passwd.
# MPN_OS   linux (default) | windows (only c:/windows/win.ini exists)
# MPN_DIR  install folder, default ""; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MPN_MODE", "patched")
OS = os.environ.get("MPN_OS", "linux")
DIR = os.environ.get("MPN_DIR", "")
SCRIPT = DIR + "/phptonuke.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
PAGE = "<html><head><title>myPHPNuke</title></head><body><pre>%s</pre></body></html>"


def lookup(name):
    p = name.replace("\\", "/")
    if OS == "windows":
        full = "c:" + posixpath.normpath("/" + p.split(":", 1)[-1].lstrip("/")).lower()
    else:
        full = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(full)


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
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        name = q.get("filnavn", "")
        if MODE == "blanket":
            return self._send(200, PAGE % PASSWD)
        if MODE == "honeypot":
            hit = name.replace("\\", "/").endswith("etc/passwd")
            return self._send(200, PAGE % (PASSWD if hit else ""))
        if MODE != "vuln":
            return self._send(200, PAGE % "Error: invalid file name")
        content = lookup(name)
        self._send(200, PAGE % (content if content is not None else ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
