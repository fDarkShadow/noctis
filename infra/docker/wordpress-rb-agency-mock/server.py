#!/usr/bin/env python3
# Mock for the WordPress RB Agency plugin forcedownload.php arbitrary file read.
#
# RBA_MODE
#   vuln     : wp-content/plugins/rb-agency/ext/forcedownload.php?file=<path> returns the file the ../ path reaches.
#   patched  : the script refuses the path (403, no file content).
#   blanket  : prints /etc/passwd for every request of forcedownload.php — the absent-file control must keep it from being reported.
#   honeypot : fake /etc/passwd for any file ENDING in etc/passwd — the control path ends with the same file.
# RBA_OS  : linux (default) | windows (only windows/win.ini exists) | bootini (only boot.ini exists)
# RBA_DIR : WordPress folder, default "" (web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("RBA_MODE", "patched")
OS = os.environ.get("RBA_OS", "linux")
DIR = os.environ.get("RBA_DIR", "")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
FILES = {
    "linux": {"/etc/passwd": PASSWD},
    "windows": {"/windows/win.ini": WIN_INI},
    "bootini": {"/boot.ini": BOOT_INI},
}[OS]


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
        if parts.path != DIR + "/wp-content/plugins/rb-agency/ext/forcedownload.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        f = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "file":
                f = v
        if MODE == "blanket":
            self._send(200, PASSWD, "application/octet-stream")
        elif MODE == "honeypot" and f is not None and f.endswith("etc/passwd"):
            self._send(200, PASSWD, "application/octet-stream")
        elif MODE in ("vuln", "honeypot") and f is not None:
            content = FILES.get(posixpath.normpath("/" + f))
            if content is None:
                self._send(404, "File not found")
            else:
                self._send(200, content, "application/octet-stream")
        else:
            self._send(403, "Forbidden")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
