#!/usr/bin/env python3
# Mock for CVE-2013-5301 — TrustPort WebFilter help.php directory traversal.
#
# The real web console (default port 4849) serves /help.php?hf=<base64 path>,
# returning the help file the decoded path names. Up to 5.5.0.2232 the decoded
# path is joined to the help directory without any check, so a base64-encoded
# "../" path reads any file on the Windows server.
#
# TRUSTPORT_MODE
#   vuln    : hf decoded and resolved against the help directory, "../"
#             allowed; an existing file is returned, a missing one gives 404.
#   patched : the decoded path must stay inside the help directory; a
#             traversal gives the same 404 as a missing file.
#   blanket : a tarpit that returns win.ini for every help.php request — the
#             feed's absent-file control must keep it from being reported.
# TRUSTPORT_OS
#   windows (default) : only c:/windows/win.ini exists.
#   winnt             : only c:/winnt/win.ini exists (Windows 2000).
#   bootini           : only c:/boot.ini exists — the feed's last fallback.
import base64
import binascii
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TRUSTPORT_MODE", "patched")
OS = os.environ.get("TRUSTPORT_OS", "windows")
HELPDIR = "/program files/trustport/webfilter/web/help"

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
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "winnt":
    FILES = {"/winnt/win.ini": WIN_INI}
elif OS == "bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/windows/win.ini": WIN_INI}
FILES[HELPDIR + "/index.htm"] = "<html><body><h1>TrustPort WebFilter Help</h1></body></html>\r\n"

INDEX = (
    "<html><head><title>TrustPort WebFilter - Administration</title></head><body>\r\n"
    "<a href=\"help.php?hf=aW5kZXguaHRt\">Help</a>\r\n"
    "</body></html>\r\n"
)
NOT_FOUND = "<html><body><h1>404 Not Found</h1></body></html>"


def resolve(name):
    """Resolve the decoded hf path against the help directory (Windows-style)."""
    p = name.replace("\\", "/").lower()
    if p.startswith("c:"):
        p = p[2:]
    elif not p.startswith("/"):
        p = HELPDIR + "/" + p
    return posixpath.normpath("/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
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
        parts = urlsplit(self.path)
        if parts.path in ("/", "/index1.php"):
            self._send(200, INDEX)
            return
        if parts.path != "/help.php":
            self._send(404, NOT_FOUND)
            return
        if MODE == "blanket":
            self._send(200, WIN_INI)
            return
        hf = parse_qs(parts.query).get("hf", [""])[0]
        try:
            name = base64.b64decode(hf, validate=True).decode("latin-1")
        except (binascii.Error, ValueError):
            self._send(404, NOT_FOUND)
            return
        target = resolve(name)
        if MODE != "vuln" and not target.startswith(HELPDIR + "/"):
            content = None  # fixed: hf confined to the help directory
        else:
            content = FILES.get(target)
        if content is None:
            self._send(404, NOT_FOUND)
        else:
            self._send(200, content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
