#!/usr/bin/env python3
# Mock for CVE-2002-1559 — ion-p / ion-p.exe "page" directory traversal.
#
# The CGI uses the "page" parameter as a file name: "../" sequences (Unix) and
# absolute drive paths (Windows) read any file the web server can open.
#
# ION_MODE
#   vuln    : traversal works.
#   patched : parameter reduced to a base name — nothing read, error page.
#   blanket : prints the file content on every request to the script.
#   honeypot: fake file for any page ENDING in etc/passwd or win.ini.
# ION_SCRIPT
#   URL path of the script, default "/cgi-bin/ion-p"; other paths 404.
# ION_OS
#   linux (default): /etc/passwd is readable; windows: c:\windows\win.ini.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ION_MODE", "patched")
SCRIPT = os.environ.get("ION_SCRIPT", "/cgi-bin/ion-p")
TARGET_OS = os.environ.get("ION_OS", "linux")
DOCROOT = "/usr/local/ion-p/pages"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/etc/passwd": PASSWD, "c:/windows/win.ini": WININI}
PAGE_ERR = "<html><body>Page not found.</body></html>\n"
CONTENT = PASSWD if TARGET_OS == "linux" else WININI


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
        raw = self.path
        path, _, query = raw.partition("?")
        if path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        page = ""
        for k, v in parse_qsl(query, keep_blank_values=True):
            if k == "page":
                page = v
        if MODE == "blanket":
            self._send(200, CONTENT)
            return
        norm = page.replace("\\", "/").lower()
        if MODE == "honeypot":
            if norm.endswith("etc/passwd") or norm.endswith("win.ini"):
                self._send(200, CONTENT)
            else:
                self._send(200, PAGE_ERR)
            return
        content = None
        if page:
            if MODE == "patched":
                page = posixpath.basename(norm)
                full = DOCROOT + "/" + page
            elif TARGET_OS == "windows" and len(norm) > 1 and norm[1] == ":":
                full = norm
            else:
                full = DOCROOT + "/" + norm
            content = FILES.get(posixpath.normpath(full))
        self._send(200, PAGE_ERR if content is None else content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
