#!/usr/bin/env python3
# Mock for CVE-2014-5359 — SafeNet Authentication Service (SAS) Outlook Web
# Access Agent GetFile directory traversal.
#
# The agent hooks the Exchange /owa/owa handler: with Application=Exchange and
# a GetFile parameter it returns one of its own resource files. Before
# 1.03.30109 GetFile is resolved against the agent directory without checking
# that the result stays inside it, so "..\" sequences read any file.
#
# SAFENET_MODE
#   vuln    : GetFile resolved relative to the agent directory, ".." allowed;
#             an existing file is returned (200), a missing one gives 404.
#   patched : GetFile must stay inside the agent directory; a traversal gives
#             the same 404 as a missing file.
#   blanket : a tarpit that returns win.ini for every /owa/owa request — the
#             feed's absent-file control must keep it from being reported.
# SAFENET_OS
#   windows (default) : only c:/windows/win.ini exists.
#   winnt             : only c:/winnt/win.ini exists (Windows 2000).
#   bootini           : only c:/boot.ini exists — the feed's last fallback.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SAFENET_MODE", "patched")
OS = os.environ.get("SAFENET_OS", "windows")
AGENTDIR = "/program files/safenet/authentication/owa agent/resources"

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
FILES[AGENTDIR + "/logo.gif"] = "GIF89a\x01\x00\x01\x00\x00\x00\x00;"

LOGON = (
    "<html><head><title>Outlook Web App</title></head><body>\r\n"
    "<form action=\"/owa/auth.owa\" method=\"POST\">SafeNet Authentication Service"
    "</form></body></html>\r\n"
)
NOT_FOUND = (
    "<html><head><title>404 - File or directory not found.</title></head>"
    "<body><h2>404 - File or directory not found.</h2></body></html>"
)


def resolve(name):
    """Resolve GetFile against the agent directory (Windows-style paths)."""
    p = name.replace("\\", "/").lower()
    if p.startswith("c:"):
        p = p[2:]
    elif not p.startswith("/"):
        p = AGENTDIR + "/" + p
    return posixpath.normpath("/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/7.5"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "ASP.NET")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path.lower()
        if path == "/owa/auth/logon.aspx":
            self._send(200, LOGON)
            return
        if path not in ("/owa/owa", "/owa/"):
            self._send(404, NOT_FOUND)
            return
        if MODE == "blanket":
            self._send(200, WIN_INI, "application/octet-stream")
            return
        q = {k.lower(): v[0] for k, v in parse_qs(parts.query).items()}
        name = q.get("getfile")
        if path != "/owa/owa" or q.get("application", "").lower() != "exchange" or not name:
            self._send(302, "", extra={"Location": "/owa/auth/logon.aspx?url=/owa/"})
            return
        target = resolve(name)
        if MODE != "vuln" and not target.startswith(AGENTDIR + "/"):
            content = None  # fixed: GetFile confined to the agent directory
        else:
            content = FILES.get(target)
        if content is None:
            self._send(404, NOT_FOUND)
        else:
            self._send(200, content, "application/octet-stream")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
