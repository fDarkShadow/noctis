#!/usr/bin/env python3
# Mock for CVE-2013-6827 — PineApp Mail-SeCure admin/viewmsg.php absolute path traversal.
#
# viewmsg.php reads the file named by the msg parameter without restriction.
#
# PINEAPP_MODE
#   vuln    : /admin/viewmsg.php?msg=<absolute path> returns that file when it exists.
#   patched : the msg parameter is restricted to the mail spool; system files are refused.
#   blanket : a tarpit that returns /etc/passwd for every viewmsg.php request.
# PINEAPP_OS
#   linux (default) : only /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# PINEAPP_BRAND
#   "PineApp" (default); "other" simulates another application with the same flaw
#   (the feed's front-page gate must keep it from being reported).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PINEAPP_MODE", "patched")
OS = os.environ.get("PINEAPP_OS", "linux")
BRAND = os.environ.get("PINEAPP_BRAND", "PineApp")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
FILES = {}
if OS == "windows":
    FILES["/windows/win.ini"] = WIN_INI
elif OS == "windows-bootini":
    FILES["/boot.ini"] = BOOT_INI
else:
    FILES["/etc/passwd"] = PASSWD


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
        url = urlsplit(self.path)
        if url.path == "/":
            title = "PineApp Mail-SeCure" if BRAND == "PineApp" else "Mail Gateway"
            self._send(200, "<html><head><title>%s</title></head><body>Login</body></html>" % title)
            return
        if url.path == "/admin/viewmsg.php":
            msg = parse_qs(url.query).get("msg", [""])[0]
            if MODE == "blanket":
                self._send(200, "<pre>" + PASSWD + "</pre>")
            elif MODE == "vuln" and msg in FILES:
                self._send(200, "<pre>" + FILES[msg] + "</pre>")
            else:
                self._send(200, "<html><body>Message not found</body></html>")
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
