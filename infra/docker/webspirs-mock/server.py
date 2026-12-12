#!/usr/bin/env python3
# Mock for CVE-2001-0211 — WebSPIRS webspirs.cgi "sp.nextform" file read.
#
# WEBSPIRS_MODE
#   vuln    : sp.nextform is opened relative to the template dir, ../ allowed.
#   patched : parameter reduced to a base name — nothing read.
#   blanket : prints /etc/passwd on every webspirs.cgi request.
#   honeypot: fake /etc/passwd for any value ENDING in etc/passwd.
# WEBSPIRS_SCRIPT : URL path of the script, default "/cgi-bin/webspirs.cgi".
# WEBSPIRS_OS     : "linux" (default) or "windows" (serves win.ini).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBSPIRS_MODE", "patched")
SCRIPT = os.environ.get("WEBSPIRS_SCRIPT", "/cgi-bin/webspirs.cgi")
OS = os.environ.get("WEBSPIRS_OS", "linux")
ROOT = "/opt/webspirs/templates"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n"
FILES = {"/etc/passwd": PASSWD} if OS == "linux" else {"/windows/win.ini": WININI}
PAGE_ERR = "<html><body>Unable to open form.</body></html>\n"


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        val = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "sp.nextform":
                val = v
        if MODE == "blanket":
            self._send(200, next(iter(FILES.values())))
            return
        if MODE == "honeypot":
            if val.endswith("etc/passwd") or val.endswith("win.ini"):
                self._send(200, next(iter(FILES.values())))
            else:
                self._send(200, PAGE_ERR)
            return
        content = None
        if val:
            if MODE == "patched":
                val = posixpath.basename(val)
            content = FILES.get(posixpath.normpath(ROOT + "/" + val))
        self._send(200, PAGE_ERR if content is None else content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
