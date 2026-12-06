#!/usr/bin/env python3
# Mock for CVE-2006-2009 — phpMyAgenda 3.0 Final rootagenda file inclusion.
#
# agenda.php3 / infoevent.php3 build an include path from the "rootagenda"
# parameter ("<rootagenda>lang/lang.<xx>.php3"-style suffix), unchecked. An
# absolute file name plus a NUL byte (%00, cuts the suffix on PHP < 5.3.4)
# includes that file and prints it as-is.
#
# PHPMYAGENDA_MODE
#   vuln    : rootagenda is used verbatim (NUL cuts the suffix).
#   patched : the parameter is ignored, the normal page comes back.
#   blanket : tarpit printing /etc/passwd for every infoevent.php3 request.
#   honeypot: fake passwd for any rootagenda ENDING in etc/passwd.
# PHPMYAGENDA_OS : linux (default) | windows (only c:/windows/win.ini)
# PHPMYAGENDA_DIR: folder of the app, default "/phpmyagenda"
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPMYAGENDA_MODE", "patched")
OS = os.environ.get("PHPMYAGENDA_OS", "linux")
DIR = os.environ.get("PHPMYAGENDA_DIR", "/phpmyagenda")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}

AGENDA = (
    "<html><head><title>phpMyAgenda</title></head><body>\n"
    "<a href=\"agenda.php3?modeagenda=calendar&amp;month=12\">Calendar</a>\n"
    "</body></html>\n"
)
INFOEVENT = "<html><body>No event selected.</body></html>\n"


def include(path):
    p = path.replace("\\", "/")
    key = posixpath.normpath(p) if OS != "windows" else posixpath.normpath(p).lower()
    return FILES.get(key)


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
        if parts.path == DIR + "/agenda.php3":
            self._send(200, AGENDA)
            return
        if parts.path != DIR + "/infoevent.php3":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        root = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "rootagenda":
                root = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            ok = root is not None and root.split("\0")[0].endswith("etc/passwd")
            self._send(200, PASSWD if ok else INFOEVENT)
            return
        if MODE == "vuln" and root is not None:
            path = (root + "lang/lang.en.php3").split("\0")[0]
            content = include(path)
            if content is not None:
                self._send(200, content)
                return
        self._send(200, INFOEVENT)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
