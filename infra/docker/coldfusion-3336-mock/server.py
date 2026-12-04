#!/usr/bin/env python3
# Mock for CVE-2013-3336 — Adobe ColdFusion 9/10 (pre-APSB13-13) arbitrary file
# read through /CFIDE/adminapi/customtags/l10n.cfm including the administrator
# mail/download.cfm template.
#
# COLDFUSION_MODE
#   vuln    : l10n.cfm with attributes.file=../../administrator/mail/download.cfm
#             streams the file named by `filename`, resolved WITHOUT
#             canonicalisation against the mail spool directory (so ../ escapes).
#             A missing file gives a ColdFusion error page (HTTP 500) that echoes
#             the requested path (like the real one), never file content.
#   patched : l10n.cfm no longer includes templates from outside its own
#             directory — returns an empty 200 (the generated tag content),
#             never file content.
#   blanket : a tarpit that returns /etc/passwd for every l10n.cfm request —
#             the feed's absent-file control must keep it from being reported.
# COLDFUSION_OS
#   linux (default) : spool /opt/coldfusion10/cfusion/Mail/Undelivr, serves
#                     /etc/passwd.
#   windows         : spool C:\ColdFusion10\cfusion\Mail\Undelivr, serves
#                     C:\Windows\win.ini (no /etc/passwd, no boot.ini).
#   windows-bootini : same spool, serves only C:\boot.ini — exercises the
#                     feed's boot.ini fallback branch.
import ntpath
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("COLDFUSION_MODE", "patched")
OS = os.environ.get("COLDFUSION_OS", "linux")
WINDOWS = OS.startswith("windows")

L10N = "/CFIDE/adminapi/customtags/l10n.cfm"
DOWNLOAD_INCLUDE = "../../administrator/mail/download.cfm"

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "cfuser:x:1000:1000:ColdFusion:/opt/coldfusion10:/bin/false\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)

LINUX_FILES = {"/etc/passwd": PASSWD}
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows-bootini":
    WINDOWS_FILES = {"c:\\boot.ini": BOOT_INI}
else:
    WINDOWS_FILES = {"c:\\windows\\win.ini": WIN_INI}


def resolve(filename):
    """Join `filename` onto the mail spool like the vulnerable template does."""
    if WINDOWS:
        p = ntpath.normpath(ntpath.join("C:\\ColdFusion10\\cfusion\\Mail\\Undelivr", filename))
        return WINDOWS_FILES.get(p.lower())
    p = posixpath.normpath(posixpath.join("/opt/coldfusion10/cfusion/Mail/Undelivr", filename))
    # normpath keeps a leading "//"; collapse it as the OS would.
    p = "/" + p.lstrip("/")
    return LINUX_FILES.get(p)


def error_page(filename):
    return (
        "<html><head><title>Error Occurred While Processing Request</title></head><body>"
        "<h1>Error Occurred While Processing Request</h1>"
        "<p>The file specified in contentfile attribute ../../../Mail/Undelivr/"
        + filename
        + " does not exist.</p></body></html>"
    )


class Handler(BaseHTTPRequestHandler):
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
        parts = urlsplit(self.path)
        if parts.path != L10N:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = parse_qs(parts.query, keep_blank_values=True)
        included = q.get("attributes.file", [""])[0]
        filename = q.get("filename", [""])[0]

        if MODE == "blanket":
            self._send(200, PASSWD, ct="text/plain")
            return
        if MODE == "vuln" and included == DOWNLOAD_INCLUDE and filename:
            content = resolve(filename)
            if content is None:
                self._send(500, error_page(filename))
            else:
                self._send(200, content, ct="application/x-unknown")
            return
        # patched (or any other l10n.cfm call): only the generated tag content.
        self._send(200, "")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
