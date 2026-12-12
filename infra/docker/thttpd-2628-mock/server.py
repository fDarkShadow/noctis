#!/usr/bin/env python3
# Mock for CVE-2004-2628 — thttpd (Windows build) drive-letter directory traversal.
#
# THTTPD_MODE
#   vuln    : a request path starting with a drive letter ("/c:\windows/win.ini")
#             is resolved against the file system and returns the file.
#   patched : the drive-letter path is looked up under the web root -> 404.
#   blanket : a tarpit that returns a fake win.ini for every request but "/"
#             (the feed's absent-directory control must keep it unreported).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("THTTPD_MODE", "patched")
SERVER = "thttpd/2.20b 10jan2003" if MODE != "patched" else "thttpd/2.25b 29dec2003"

INDEX = "<HTML><HEAD><TITLE>thttpd</TITLE></HEAD><BODY>It works.</BODY></HTML>\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
NOT_FOUND = (
    "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n"
    "<BODY><H2>404 Not Found</H2>\nThe requested URL was not found on this server.\n"
    "</BODY></HTML>\n"
)
FILES = {
    "windows/win.ini": WIN_INI,
    "winnt/win.ini": WIN_INI,
    "boot.ini": BOOT_INI,
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    sys_version = ""

    def version_string(self):
        return SERVER

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.path
        if raw in ("/", "/index.html"):
            self._send(200, INDEX)
            return
        if MODE == "blanket":
            self._send(200, WIN_INI, "text/plain")
            return
        m = re.match(r"^/[cC]:[\\/]+(.*)$", raw)
        if MODE == "vuln" and m:
            content = FILES.get(m.group(1).replace("\\", "/").lower())
            if content is not None:
                self._send(200, content, "text/plain")
                return
        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
