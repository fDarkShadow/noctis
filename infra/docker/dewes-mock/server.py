#!/usr/bin/env python3
# Mock for CVE-2013-4900 — DeWeS web server (Twilight CMS) <= 0.4.2
# directory traversal through backslash sequences in the request path.
#
# DEWES_MODE
#   vuln    : "..\" sequences (sent as ..%5c) climb out of the document root and
#             existing files are returned; a missing one gives 404.
#   patched : the resolved path must stay inside the document root.
#   blanket : tarpit returning /etc/passwd for every path except "/".
# DEWES_OS
#   linux (default) : /etc/passwd exists.   windows : windows/win.ini exists.
#   bootini         : only c:/boot.ini exists.
# DEWES_SERVER
#   Server header, default "DeWeS/0.4.2" (use another value to prove the gate).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DEWES_MODE", "patched")
OS = os.environ.get("DEWES_OS", "linux")
SERVER = os.environ.get("DEWES_SERVER", "DeWeS/0.4.2")
ROOT = "/srv/dewes/www"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
if OS == "windows":
    FILES = {"/windows/win.ini": WIN_INI}
elif OS == "bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
FILES[ROOT + "/index.html"] = "<html><body>Twilight CMS</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = urlsplit(self.path).path
        if MODE == "blanket" and raw != "/":
            self._send(200, PASSWD, "text/plain")
            return
        p = unquote(raw).replace("\\", "/")
        target = posixpath.normpath(ROOT + "/" + p.lstrip("/"))
        if MODE != "vuln" and not (target == ROOT or target.startswith(ROOT + "/")):
            self._send(404, "Not found")
            return
        if target == ROOT:
            target = ROOT + "/index.html"
        content = FILES.get(target)
        if content is None:
            self._send(404, "Not found")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
