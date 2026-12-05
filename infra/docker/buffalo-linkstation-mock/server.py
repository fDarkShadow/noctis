#!/usr/bin/env python3
# Mock for CVE-2025-26167 — Buffalo LinkStation LS520D (firmware 4.53)
# unauthenticated arbitrary file read in the web UI's /rpc/cat endpoint.
#
# The real webaxs_rpc module maps /rpc/cat/<path> onto the user's shares,
# except when the `inter` parameter is set: the path is then joined to "/"
# and read as-is, with no login. A missing file gives
# 404 "No such file or directory".
#
# LINKSTATION_MODE
#   vuln    : inter=1 reads from the root of the (fake) file system.
#   patched : inter is ignored (firmware 4.54); the path always maps onto the
#             shares, so /etc/passwd is not found (404).
#   blanket : a tarpit that returns /etc/passwd for every request — the feed's
#             absent-file control must keep it from being reported.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LINKSTATION_MODE", "patched")

PASSWD = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
    "admin:x:52:52:admin:/home:/bin/false\n"
    "nobody:x:99:99:nobody:/home:/bin/false\n"
)
FILES = {
    "/etc/passwd": PASSWD,
    "/etc/shadow": "root:$1$noctis$mockmockmockmockmockmo:19000:0:99999:7:::\n",
    "/mnt/array1/share/readme.txt": "hello\n",
}
INDEX = (
    "<html><head><title>LinkStation</title></head><body>"
    "<div id=\"webaxs\">BUFFALO LinkStation LS520D Web Settings</div></body></html>"
)
SHARES_ROOT = "/mnt/array1"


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
        path = unquote(parts.path)
        query = parse_qs(parts.query)
        if path in ("/", "/index.html"):
            self._send(200, INDEX)
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        prefix = "/rpc/cat/"
        if not path.startswith(prefix):
            self._send(404, "Not found", "text/plain")
            return
        rel = path[len(prefix):]
        if MODE == "vuln" and query.get("inter", [""])[0]:
            # Fault: fullpath = os.path.join('/', path) — no share mapping, no login.
            fullpath = posixpath.normpath(posixpath.join("/", rel))
        else:
            # Share mapping (_virpath2path): confined to the shares.
            fullpath = SHARES_ROOT + posixpath.normpath("/" + rel)
        content = FILES.get(fullpath)
        if content is None:
            self._send(404, "No such file or directory", "text/plain")
        else:
            self._send(200, content, "application/octet-stream")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
