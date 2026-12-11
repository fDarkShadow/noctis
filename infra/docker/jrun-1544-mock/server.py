#!/usr/bin/env python3
# Mock for CVE-2001-1544 — Allaire / Macromedia JRun web server directory traversal
# (MPSB01-17). JRun 2.3.3, 3.0 and 3.1 resolve "/../" and "/..\" sequences in the
# request path against the filesystem, so system files outside the web root are served.
#
# JRUN1544_MODE
#   vuln    : the request path is resolved with "../" (and "..\") allowed to climb out of
#             the document root.
#   patched : the path is confined to the document root, a traversal answers 404.
#   blanket : a tarpit that answers every request with win.ini content — the feed's
#             control request (absent directory + same file) must keep it from being reported.
# JRUN1544_OS
#   linux (default) : /etc/passwd exists.
#   windows         : c:/windows/win.ini exists.
#   winnt           : c:/winnt/win.ini exists.
#   bootini         : c:/boot.ini exists.
# JRUN1544_SEP
#   both (default) : "/" and "\" separators both traverse.
#   backslash      : only "\" traverses (forward-slash "../" is normalised by the server),
#                    so the feed's second prefix must fire.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("JRUN1544_MODE", "patched")
OS = os.environ.get("JRUN1544_OS", "linux")
SEP = os.environ.get("JRUN1544_SEP", "both")
DOCROOT = "/jrun/servers/default/default-app"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "jrun:x:1000:1000:JRun:/opt/jrun:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
FILES = {
    "linux": {"/etc/passwd": PASSWD},
    "windows": {"/windows/win.ini": WIN_INI},
    "winnt": {"/winnt/win.ini": WIN_INI},
    "bootini": {"/boot.ini": BOOT_INI},
}[OS]
FILES[DOCROOT + "/index.html"] = "<html><body>JRun Web Server</body></html>\n"


def resolve(raw):
    """Resolve the request path the way the vulnerable server does."""
    p = unquote(raw.split("?")[0])
    if SEP == "backslash" and "\\" not in p:
        # forward-slash dot-dot is collapsed by the server before the file lookup
        return posixpath.normpath(DOCROOT + "/" + posixpath.normpath("/" + p).lstrip("/"))
    stack = [c for c in DOCROOT.split("/") if c]
    for comp in p.replace("\\", "/").split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            if stack:
                stack.pop()
        else:
            stack.append(comp)
    return "/" + "/".join(stack)


class Handler(BaseHTTPRequestHandler):
    server_version = "JRun Web Server"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "blanket":
            return self._send(200, WIN_INI)
        target = resolve(self.path)
        if MODE == "vuln":
            content = FILES.get(target)
        else:
            content = FILES.get(target) if target.startswith(DOCROOT + "/") else None
        if content is None:
            return self._send(404, "<html><body><h1>404 File Not Found</h1></body></html>", "text/html")
        self._send(200, content)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
