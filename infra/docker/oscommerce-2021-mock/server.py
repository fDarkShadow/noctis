#!/usr/bin/env python3
# Mock for CVE-2004-2021 — osCommerce admin/file_manager.php directory traversal.
#
# The real file manager (osCommerce 2.1/2.2 milestone) reads the file named by
# the "filename" request parameter relative to the catalog root with no check
# on "../" sequences and prints it inside a <textarea>.
#
# OSC_MODE
#   vuln    : raw traversal read, as above.
#   patched : the file manager rejects any filename holding "..".
#   blanket : tarpit printing /etc/passwd for every file_manager.php request.
#   honeypot: fake /etc/passwd for any filename ENDING in etc/passwd.
# OSC_OS   linux (default) | windows (only c:/windows/win.ini exists)
# OSC_DIR  shop folder, default "/catalog"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("OSC_MODE", "patched")
OS = os.environ.get("OSC_OS", "linux")
DIR = os.environ.get("OSC_DIR", "/catalog")
SCRIPT = DIR + "/admin/file_manager.php"
BASE = ("c:/inetpub/wwwroot" if OS == "windows" else "/var/www/html") + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
PAGE = ("<html><head><title>osCommerce Administration</title></head><body>"
        "<td class=\"pageHeading\">File Manager</td>%s</body></html>")


def lookup(name):
    p = name.replace("\\", "/")
    if OS == "windows":
        full = "c:" + posixpath.normpath(BASE[2:] + "/" + p).lower()
    else:
        full = posixpath.normpath(BASE + "/" + p)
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
        name = q.get("filename", "")
        if MODE == "blanket":
            return self._send(200, PAGE % ("<textarea>" + PASSWD + "</textarea>"))
        if MODE == "honeypot":
            hit = name.replace("\\", "/").endswith("etc/passwd")
            return self._send(200, PAGE % ("<textarea>" + PASSWD + "</textarea>" if hit else ""))
        if q.get("action") != "read":
            return self._send(200, PAGE % "")
        if MODE != "vuln" and ".." in name:
            return self._send(200, PAGE % "<span>Error: invalid file name</span>")
        content = lookup(name)
        if content is None:
            return self._send(200, PAGE % "<span>Error: file not found</span>")
        self._send(200, PAGE % ("<textarea name=\"file_contents\">" + content + "</textarea>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
