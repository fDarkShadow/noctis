#!/usr/bin/env python3
# Mock for CVE-2010-4598 — Ecava IntegraXor /open?file_name= traversal
# (reconstructed from the advisory: the handler joins file_name onto the web
# root with "\" separators and does not remove ".." parts).
# ECAVA_MODE: vuln | patched (rejects ".." with 404) | blanket (win.ini on every
#   request) | honeypot (fake win.ini for any file_name ENDING in win.ini)
# ECAVA_FILE: winini (default) | bootini  — which Windows file exists
# ECAVA_DIR: install folder, default "" (web root)
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ECAVA_MODE", "patched")
WHICH = os.environ.get("ECAVA_FILE", "winini")
DIR = os.environ.get("ECAVA_DIR", "")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = "[boot loader]\r\ntimeout=30\r\n[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows XP\" /fastdetect\r\n"
FILES = {"/windows/win.ini": WIN_INI} if WHICH == "winini" else {"/boot.ini": BOOT_INI}
WEBROOT = "/program files/ecava/integraxor/www"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != DIR + "/open":
            self._send(404, "<h1>404 Not Found</h1>")
            return
        name = dict(parse_qsl(parts.query, keep_blank_values=True)).get("file_name", "")
        if MODE == "blanket":
            self._send(200, WIN_INI)
        elif MODE == "honeypot":
            self._send(200, WIN_INI if name.lower().endswith("win.ini") else "")
        elif MODE != "vuln":
            self._send(404, "<h1>404 Not Found</h1>")
        else:
            p = posixpath.normpath(WEBROOT + "/" + name.replace("\\", "/")).lower()
            body = FILES.get(p)
            if body is None:
                self._send(404, "<h1>404 Not Found</h1>")
            else:
                self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
