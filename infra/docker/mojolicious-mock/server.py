#!/usr/bin/env python3
# Mock for CVE-2011-1589 — Mojolicious < 1.16 static file directory traversal.
#
# MOJO_MODE
#   vuln    : the static handler URL-decodes the path ("..%2f" -> "../") and
#             serves any existing file under the filesystem root.
#   patched : decoded ".." segments are rejected (404).
#   blanket : a tarpit that returns /etc/passwd for every path other than "/".
# MOJO_OS
#   linux (default) : only /etc/passwd exists.
#   windows         : only /windows/win.ini exists.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MOJO_MODE", "patched")
OS = os.environ.get("MOJO_OS", "linux")
PUBLIC = "/srv/app/public"

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"windows": {"/windows/win.ini": WIN_INI}}.get(OS, {"/etc/passwd": PASSWD})
FILES[PUBLIC + "/index.html"] = "<html><body>Mojolicious</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Mojolicious (Perl)"
    sys_version = ""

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
        if MODE == "blanket" and self.path != "/":
            self._send(200, PASSWD, "text/plain")
            return
        decoded = unquote(self.path.split("?")[0])
        if decoded == "/":
            decoded = "/index.html"
        target = posixpath.normpath(PUBLIC + "/" + decoded.lstrip("/"))
        if MODE != "vuln" and (".." in decoded.split("/") or not target.startswith(PUBLIC + "/")):
            target = None
        content = FILES.get(target) if target else None
        if content is None:
            self._send(404, "<html><body>Not Found</body></html>")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
