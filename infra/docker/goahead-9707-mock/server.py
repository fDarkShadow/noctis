#!/usr/bin/env python3
# Mock for CVE-2014-9707 — Embedthis GoAhead 3.x < 3.4.2 websNormalizeUriPath
# directory traversal.
#
# GOAHEAD_MODE
#   vuln    : "../" segments combined with ".x/" segments climb out of the web
#             root; any existing file is returned with 200.
#   patched : 3.4.2 — the path is confined to the web root, a traversal gives 404.
#   blanket : honeypot returning /etc/passwd for every request — the feed's
#             absent-file control must keep it from being reported.
# GOAHEAD_SERVER
#   Server header value, default "GoAhead-Webs". Any other value models a web
#   server that is not GoAhead (the feed must not test it).
# GOAHEAD_OS
#   linux (default) serves /etc/passwd; windows serves /windows/win.ini.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GOAHEAD_MODE", "patched")
SERVER = os.environ.get("GOAHEAD_SERVER", "GoAhead-Webs")
WEBROOT = "/var/www"
PASSWD = (
    "root:$1$y3G5XwYe$LKmGfzS0EjX4k1yTq3rZ9/:0:0:root:/root:/bin/sh\n"
    "nobody:x:99:99:nobody:/:/bin/false\n"
)
INDEX = "<html><head><title>GoAhead</title></head><body>Device management</body></html>\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
if os.environ.get("GOAHEAD_OS", "linux") == "windows":
    FILES = {"/windows/win.ini": WININI, WEBROOT + "/index.html": INDEX}
else:
    FILES = {"/etc/passwd": PASSWD, WEBROOT + "/index.html": INDEX}
NOT_FOUND = "<html><body><h2>Access Error: Page Not Found</h2></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return SERVER

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if path in ("/", "/index.html"):
            self._send(200, INDEX)
        elif MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
        elif MODE == "vuln":
            segs = [s for s in path.split("/") if s != ".x"]
            self._file(posixpath.normpath(WEBROOT + "/" + "/".join(segs)))
        else:
            self._file(WEBROOT + posixpath.normpath("/" + path))

    def _file(self, target):
        content = FILES.get(target)
        if content is None:
            self._send(404, NOT_FOUND)
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
