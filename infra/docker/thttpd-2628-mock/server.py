#!/usr/bin/env python3
# thttpd 2.07 beta 0.4 on Windows — directory traversal (CVE-2004-2628).
#
# The Windows build of thttpd did not reject a request path that names another
# drive ("c:\windows/win.ini") or that climbs out of the web root with a
# hex-encoded backslash ("/%5c..%5c..%5cwindows/win.ini").
#
# THTTPD_MODE
#   vuln    : both vectors read files outside the web root.
#   drive   : only the drive-letter vector works.
#   dotdot  : only the "%5c.." vector works.
#   patched : both are refused (404).
#   blanket : returns a win.ini for every request but / — the absent-file
#             control must keep the feed from reporting it.
# THTTPD_SYSDIR
#   Windows directory that holds win.ini: "windows" (default) or "winnt".
# THTTPD_SERVER
#   Server header, default "thttpd/2.07 beta 0.4"; a value without "thttpd"
#   models another web server (the feed must not test it).
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("THTTPD_MODE", "patched")
SYSDIR = os.environ.get("THTTPD_SYSDIR", "windows")
SERVER = os.environ.get("THTTPD_SERVER", "thttpd/2.07 beta 0.4")
WEBROOT = "c:/thttpd/www"

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
INDEX = "<HTML><HEAD><TITLE>thttpd</TITLE></HEAD><BODY>It works.</BODY></HTML>\n"
FILES = {
    "c:/%s/win.ini" % SYSDIR: WININI,
    WEBROOT + "/index.html": INDEX,
}
NOT_FOUND = (
    "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n"
    "<BODY><H2>404 Not Found</H2>\nThe requested URL was not found on this server.\n"
    "</BODY></HTML>\n"
)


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
        raw = self.path.split("?", 1)[0]
        if raw in ("/", "/index.html"):
            self._send(200, INDEX)
            return
        if MODE == "blanket":
            self._send(200, WININI, "text/plain")
            return
        decoded = unquote(raw).replace("\\", "/")
        drive = re.match(r"^/?[A-Za-z]:/", decoded) is not None
        dotdot = ".." in decoded and "\\" in unquote(raw)
        if (drive and MODE in ("vuln", "drive")) or (dotdot and MODE in ("vuln", "dotdot")):
            if drive:
                target = posixpath.normpath(decoded.lstrip("/").lower())
            else:
                target = "c:" + posixpath.normpath("/thttpd/www/" + decoded.lstrip("/")).lower()
            content = FILES.get(target)
            if content is not None:
                self._send(200, content, "text/plain")
                return
        elif not drive and not dotdot:
            content = FILES.get(posixpath.normpath(WEBROOT + decoded))
            if content is not None:
                self._send(200, content)
                return
        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
