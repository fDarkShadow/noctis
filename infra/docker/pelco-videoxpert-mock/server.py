#!/usr/bin/env python3
# Mock for CVE-2017-9965 — Pelco VideoXpert Core admin portal directory
# traversal (Jetty 9.2 on Windows).
#
# The real portal maps /portal/<path> onto its web directory. Jetty does not
# treat "\" as a path separator, so "..\" segments pass its alias checks, and
# Windows then resolves them while opening the file: a request such as
#   /portal//..\\\..\\\..\\\..\\\windows\win.ini
# reads c:\windows\win.ini. VideoXpert 2.1 rejects such paths (404).
#
# VXP_MODE
#   vuln    : backslash ".." segments are resolved, files outside the web
#             directory are served.
#   patched : any path leaving the web directory answers 404.
#   blanket : a tarpit that returns win.ini for every /portal/ request —
#             the feed's absent-file control must keep it from being reported.
# VXP_WEBDIR
#   Windows path of the portal directory below c:, default
#   "/program files/pelco/core/portal" (four levels, the NASL depth). Set a
#   deeper directory to exercise the feed's second, deeper traversal.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("VXP_MODE", "patched")
WEBDIR = os.environ.get("VXP_WEBDIR", "/program files/pelco/core/portal").lower().rstrip("/")

WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
INDEX = (
    "<!DOCTYPE html><html><head><title>VideoXpert Admin Portal</title></head>"
    "<body><div id=\"app\">VideoXpert</div></body></html>\r\n"
)
FILES = {
    "/windows/win.ini": WIN_INI,
    WEBDIR + "/index.html": INDEX,
}


def resolve(rel):
    """Resolve a portal-relative path the way Windows opens it."""
    p = unquote(rel).replace("\\", "/").lower()
    return posixpath.normpath(WEBDIR + "/" + p)


class Handler(BaseHTTPRequestHandler):
    server_version = "Jetty(9.2.6.v20141205)"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # Route on the raw request line: http.server keeps the backslashes,
        # but a leading "//" would be collapsed in self.path.
        raw = self.requestline.split(" ")[1] if " " in self.requestline else self.path
        path = raw.split("?", 1)[0]
        if path in ("/", "/portal", "/portal/"):
            self._send(200, INDEX)
            return
        if not path.startswith("/portal/"):
            self._send(404, "<html><body><h2>HTTP ERROR 404</h2></body></html>")
            return
        if MODE == "blanket":
            self._send(200, WIN_INI)
            return
        target = resolve(path[len("/portal/"):])
        if MODE != "vuln" and not target.startswith(WEBDIR + "/"):
            content = None  # fixed: paths leaving the portal directory are refused
        else:
            content = FILES.get(target)
        if content is None:
            self._send(404, "<html><body><h2>HTTP ERROR 404</h2></body></html>")
        else:
            self._send(200, content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
