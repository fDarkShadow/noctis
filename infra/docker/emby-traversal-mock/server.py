#!/usr/bin/env python3
# Mock for the Emby Server swagger-ui directory traversal (Linux and Windows variants).
#
# EMBY_MODE
#   vuln    : decodes the path (including %2f) and joins it onto the swagger-ui
#             directory without removing "..", so the request climbs to the root.
#   patched : rejects any path that still contains ".." after decoding (404).
#   blanket : returns the same file content for every request.
#   honeypot: fake passwd / win.ini for any path ENDING in passwd / win.ini.
# EMBY_OS windows serves C:\Windows\win.ini instead of /etc/passwd.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EMBY_MODE", "patched")
OS = os.environ.get("EMBY_OS", "unix")

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "emby:x:1000:1000::/var/lib/emby:/bin/false\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WININI}
    BLANKET, TAIL = WININI, "win.ini"
else:
    FILES = {"/etc/passwd": PASSWD}
    BLANKET, TAIL = PASSWD, "passwd"


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-NetCore/2.0"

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
        raw = self.path.split("?", 1)[0]
        decoded = unquote(raw).replace("\\", "/")
        content = None
        if MODE == "vuln" and decoded.startswith("//emby/swagger-ui/"):
            content = FILES.get(posixpath.normpath("/" + decoded.lstrip("/")))
        elif MODE == "blanket":
            content = BLANKET
        elif MODE == "honeypot" and decoded.endswith(TAIL):
            content = BLANKET
        if content is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, content, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
