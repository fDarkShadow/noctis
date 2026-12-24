#!/usr/bin/env python3
"""Eventin proxy_image() mock (CVE-2025-3419).

EVENTIN_MODE: vuln (4.0.26), patched (4.0.27), blocked (4.0.26, proxy refused), passwd-everywhere (catch-all),
windows (4.0.26 on Windows).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EVENTIN_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n"
PAGE = "<!DOCTYPE html>\n<html><head><title>Blog</title></head><body>Hello</body></html>\n"
VERSION = "4.0.27" if MODE == "patched" else "4.0.26"
README = f"=== Eventin - Events Calendar ===\nContributors: themewinter\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "passwd-everywhere":
            return self._send(200, PASSWD, "text/plain")
        if url.path == "/wp-content/plugins/wp-event-solution/readme.txt":
            return self._send(200, README, "text/plain")
        if url.path == "/" and query.get("action") == ["proxy_image"]:
            target = query.get("url", [""])[0]
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            files = {"C:/Windows/win.ini": WIN_INI} if MODE == "windows" else {"/etc/passwd": PASSWD}
            if MODE == "patched":
                files = {}
            return self._send(200, files.get(target, "") + PAGE, "text/plain")
        self._send(404, "Not found")

    def do_HEAD(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
