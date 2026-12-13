#!/usr/bin/env python3
"""Icinga Web 2 /static/img directory traversal mock (CVE-2020-24368).

ICINGA_MODE: vuln (file parameter joined to the module image directory, ../ resolved) | patched
(../ rejected with 404) | blanket (honeypot: every request answers 200 with passwd and win.ini content)
ICINGA_OS: linux (default, /etc/passwd readable) | windows (/windows/win.ini readable)
ICINGA_BASE: install folder, default "" (web root)
ICINGA_MODULE: module name that has an image directory, default "director"
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ICINGA_MODE", "patched")
HOST_OS = os.environ.get("ICINGA_OS", "linux")
BASE = os.environ.get("ICINGA_BASE", "").rstrip("/")
MODULE = os.environ.get("ICINGA_MODULE", "director")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"
FILES = {"/windows/win.ini": WININI} if HOST_OS == "windows" else {"/etc/passwd": PASSWD}
IMGDIR = "/usr/share/icingaweb2/modules/%s/public/img"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "blanket":
            self._send(200, PASSWD + WININI)
            return
        if parts.path != BASE + "/static/img":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>", "text/html")
            return
        q = parse_qs(parts.query)
        module = (q.get("module_name") or [""])[0]
        name = (q.get("file") or [""])[0]
        if module != MODULE:
            self._send(404, "Not Found")
            return
        if MODE != "vuln" and ".." in name:
            self._send(404, "Not Found")
            return
        full = posixpath.normpath((IMGDIR % module) + "/" + name)
        body = FILES.get(full)
        if body is None:
            self._send(404, "Not Found")
        else:
            self._send(200, body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
