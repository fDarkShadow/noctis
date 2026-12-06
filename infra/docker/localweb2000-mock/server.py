#!/usr/bin/env python3
# Mock for LocalWEB2000 (Intranet-Server) — directory traversal (CVE-2001-0189)
# and "/./" protected-file bypass (CVE-2002-0897).
#
# The real server is a Windows HTTP server that announces itself in the
# Server header. Version 1.1 resolves "../" segments of the URL path against
# its publishing directory without confining the result, so files anywhere
# on the drive are served.
#
# LOCALWEB_MODE
#   vuln    : "../" in the path escapes the publishing directory.
#   patched : the path is confined to the publishing directory (traversal →
#             404), as a server without the flaw behaves.
#   blanket : a tarpit returning win.ini for every request — the feed's
#             absent-file control must keep the traversal from being reported.
# LOCALWEB_OS
#   windows (default) : only c:/windows/win.ini exists.
#   winnt             : only c:/winnt/win.ini exists (Windows 2000).
#   bootini           : only c:/boot.ini exists — the feed's last fallback.
# LOCALWEB_SERVER
#   Server header value, default "LocalWEB2000/2.1.0". Another value (e.g.
#   "Apache") makes a traversable non-LocalWEB2000 server: the feed's product
#   gate must keep it clean.
#
# The page body always carries the decoy line "Server: LocalWEB2000/2.1.0",
# so a host whose Server header names another product proves the gate reads
# the header block only.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("LOCALWEB_MODE", "patched")
OS = os.environ.get("LOCALWEB_OS", "windows")
SERVER = os.environ.get("LOCALWEB_SERVER", "LocalWEB2000/2.1.0")
WEBROOT = "/program files/localweb2000/htdocs"

WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Microsoft Windows 2000 Server\" /fastdetect\r\n"
)
INDEX = (
    "<html><head><title>Welcome</title></head><body>\r\n"
    "<p>Powered by LocalWEB2000 HTTP Server</p>\r\n"
    "Server: LocalWEB2000/2.1.0\r\n"
    "</body></html>\r\n"
)
if OS == "winnt":
    FILES = {"/winnt/win.ini": WIN_INI}
elif OS == "bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/windows/win.ini": WIN_INI}
FILES[WEBROOT + "/index.htm"] = INDEX


def resolve(raw):
    """Join the raw request path to the publishing directory, then collapse
    "." and ".." the way a Windows path API does (".." at the root stays at
    the root)."""
    p = unquote(raw.split("?", 1)[0]).replace("\\", "/").lower()
    if p in ("", "/"):
        p = "/index.htm"
    return posixpath.normpath(WEBROOT + "/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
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
        # Route on the raw request line: http.server keeps "../" in self.path,
        # but read it from requestline to be explicit.
        raw = self.requestline.split(" ")[1] if " " in self.requestline else self.path
        if MODE == "blanket" and raw not in ("/", "/index.htm"):
            self._send(200, WIN_INI, "text/plain")
            return
        target = resolve(raw)
        if MODE != "vuln" and not target.startswith(WEBROOT + "/"):
            content = None  # confined to the publishing directory
        else:
            content = FILES.get(target)
        if content is None:
            self._send(404, "<html><body><h1>404 File not found</h1><p>LocalWEB2000</p></body></html>")
        else:
            ct = "text/html" if target.endswith(".htm") else "text/plain"
            self._send(200, content, ct)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
