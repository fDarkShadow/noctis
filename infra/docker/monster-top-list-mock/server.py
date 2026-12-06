#!/usr/bin/env python3
# Mock for CVE-2006-1781 — Monster Top List sources/functions.php root_path inclusion.
# Quoted sink: include $root_path . "sources/func_output.php" (register_globals on).
# On PHP < 5.3.4 with magic_quotes_gpc off, "%00" cuts the suffix, so the file named
# by root_path is included and printed as-is when it holds no PHP.
#
# MTL_MODE
#   vuln    : the include above.
#   patched : root_path ignored, the page prints nothing from the file.
#   blanket : prints /proc/version on every request (control must keep it unreported).
#   honeypot: fakes /proc/version for any root_path ENDING in proc/version.
# MTL_OS  : linux (default) or windows (only /windows/win.ini exists).
# MTL_DIR : install folder, default "" (web root); other paths answer 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

OS = os.environ.get("MTL_OS", "linux")
MODE = os.environ.get("MTL_MODE", "patched")
DIR = os.environ.get("MTL_DIR", "")
SCRIPT = DIR + "/sources/functions.php"
VERSION = (
    "Linux version 2.6.18-194.el5 (mockbuild@builder10.centos.org) "
    "(gcc version 4.1.2 20080704 (Red Hat 4.1.2-48)) #1 SMP Fri Apr 2 14:58:14 EDT 2010\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/proc/version": VERSION}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != SCRIPT:
            return self._send(404, "Not found")
        rp = parse_qs(u.query, keep_blank_values=True).get("root_path", [""])[0]
        rp = rp.split("\0", 1)[0]
        if MODE == "blanket":
            return self._send(200, VERSION)
        if MODE == "honeypot" and rp.endswith("proc/version"):
            return self._send(200, VERSION)
        if MODE == "vuln":
            if rp in FILES:
                return self._send(200, FILES[rp])
            return self._send(
                200,
                "<br />\n<b>Warning</b>: main(%ssources/func_output.php): failed to open stream: "
                "No such file or directory in <b>/var/www/html/sources/functions.php</b> on line 12\n" % rp,
            )
        self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
