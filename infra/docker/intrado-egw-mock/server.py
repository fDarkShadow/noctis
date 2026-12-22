#!/usr/bin/env python3
"""Intrado 911 Emergency Gateway debug log download mock (CVE-2026-6074).

EGW_MODE: vuln (a single pass removes "../" so "....//" survives), plain (no filter), windows (win.ini),
patched (basename only), honeypot (passwd for any name).
EGW_PREFIX: folder the script is served from.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EGW_MODE", "patched")
PATH = os.environ.get("EGW_PREFIX", "") + "/download_debuglog_file.php"
PASSWD = "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
BASE = "/var/egw/logs"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream" if code == 200 else "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PATH:
            return self._send(404, "Not found")
        name = parse_qs(url.query).get("name", [""])[0]
        if MODE == "honeypot":
            return self._send(200, PASSWD)
        if MODE in ("vuln", "windows"):
            name = name.replace("../", "")
        elif MODE != "plain":
            name = posixpath.basename(name)
        target = posixpath.normpath(posixpath.join(BASE, name))
        files = {"/windows/win.ini": WININI} if MODE == "windows" else {"/etc/passwd": PASSWD}
        # a path through a folder that does not exist does not open
        if "noctis-absent" not in name and target in files:
            return self._send(200, files[target])
        self._send(404, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
