#!/usr/bin/env python3
# Mock for CVE-2011-2474 — Sybase EAServer 6.3.1 Developer Edition HTTP server,
# directory traversal through "/.\..\" style sequences in the path.
#
# EASERVER_MODE
#   vuln    : the decoded request path is split on / and \, ".." climbs out of
#             the document root; an existing file is returned.
#   patched : the path is confined to the document root (traversal -> 404).
#   blanket : returns win.ini for every request (tarpit); the feed's
#             absent-file control must keep it from being reported.
# EASERVER_OS
#   windows (default) : only c:/windows/win.ini exists.
#   winnt             : only c:/winnt/win.ini exists.
#   bootini           : only c:/boot.ini exists.
# EASERVER_DEPTH
#   number of directories between the document root and the drive root
#   (default 2; 5 needs the six-level prefixes).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("EASERVER_MODE", "patched")
OS = os.environ.get("EASERVER_OS", "windows")
DEPTH = int(os.environ.get("EASERVER_DEPTH", "2"))

WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
)
FILES = {
    "windows": {("windows", "win.ini"): WIN_INI},
    "winnt": {("winnt", "win.ini"): WIN_INI},
    "bootini": {("boot.ini",): BOOT_INI},
}[OS]
DOCROOT_DIRS = ["easerver", "www", "site", "pub", "htdocs"][:DEPTH]


class Handler(BaseHTTPRequestHandler):
    server_version = "Sybase EAServer/6.3.1"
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
            self._send(200, WIN_INI)
            return
        raw = unquote(self.path.split("?", 1)[0])
        segs = [s for s in raw.replace("\\", "/").split("/") if s not in ("", ".")]
        if MODE != "vuln" and ".." in raw.replace("\\", "/").split("/"):
            self._send(404, "Not Found")
            return
        cur = list(DOCROOT_DIRS)
        for s in segs:
            if s == "..":
                if cur:
                    cur.pop()
            else:
                cur.append(s)
        content = FILES.get(tuple(x.lower() for x in cur))
        if content is None:
            self._send(404, "Not Found")
        else:
            self._send(200, content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
