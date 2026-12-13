#!/usr/bin/env python3
# Mock for CVE-2001-1458 — Novell GroupWise WebAccess servlet file read.
#
# GW1458_MODE
#   vuln    : /servlet/webacc?User.html=<path> reads the path relative to the
#             servlet's html directory; ../ climbs out and a trailing %00 cuts
#             the appended suffix, so the system file is returned.
#   patched : the servlet rejects any User.html value containing "..".
#   blanket : returns the same file content for every request.
#   honeypot: fake passwd / win.ini for any User.html value ENDING in the file name.
# GW1458_OS windows serves C:\windows\win.ini instead of /etc/passwd.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GW1458_MODE", "patched")
OS = os.environ.get("GW1458_OS", "unix")
HTMLROOT = "/opt/novell/groupwise/webaccess/html"

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WININI, "/winnt/win.ini": WININI}
    BLANKET, TAIL = WININI, "win.ini"
else:
    FILES = {"/etc/passwd": PASSWD}
    BLANKET, TAIL = PASSWD, "passwd"


class Handler(BaseHTTPRequestHandler):
    server_version = "Novell-HTTP-Agent/1.1"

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
        if parts.path != "/servlet/webacc":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        # parse_qs would decode %00 to a NUL; keep it and cut there like the servlet does
        val = parse_qs(parts.query, keep_blank_values=True).get("User.html", [""])[0]
        val = val.split("\x00", 1)[0]
        content = None
        if MODE == "vuln":
            content = FILES.get(posixpath.normpath(posixpath.join(HTMLROOT, val)))
        elif MODE == "blanket":
            content = BLANKET
        elif MODE == "honeypot" and val.endswith(TAIL):
            content = BLANKET
        if content is None:
            self._send(200, "<html><body>GroupWise WebAccess</body></html>")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
