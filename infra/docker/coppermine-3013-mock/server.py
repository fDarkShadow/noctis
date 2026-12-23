#!/usr/bin/env python3
"""Coppermine Photo Gallery lang_check.php path traversal mock (CVE-2026-3013).

COPPERMINE_MODE:
  vuln      lang_check.php?act=cks&lang=../…/etc/passwd prints the file (1.6.27)
  windows   same, only windows/win.ini exists
  patched   lang is reduced to its base name (1.6.28)
  catchall  every lang_check.php request prints a passwd file, whatever lang holds
  other     no Coppermine: every path answers 200 with a passwd file
COPPERMINE_DIR: install folder, default "/coppermine".
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("COPPERMINE_MODE", "patched")
DIR = os.environ.get("COPPERMINE_DIR", "/coppermine")
TITLE = "<title>Language File Check for Coppermine Photo Gallery</title>"
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>\n" + PASSWD)
        if parts.path != DIR + "/lang_check.php":
            return self._send(404, "Not Found")
        q = parse_qs(parts.query)
        page = "<!DOCTYPE html>\n<html><head>\n" + TITLE + "\n</head><body>\n"
        if MODE == "catchall":
            return self._send(200, page + "</div><br />" + PASSWD)
        if q.get("act", [""])[0] != "cks":
            return self._send(200, page + "</body></html>")
        lang = q.get("lang", [""])[0]
        if MODE == "patched":
            lang = posixpath.basename(lang)
        target = posixpath.normpath("/var/www/html/lang/" + lang)
        files = {"/windows/win.ini": WININI} if MODE == "windows" else {"/etc/passwd": PASSWD}
        if target in files:
            return self._send(200, page + "</div><br />" + files[target] + "\n<div><h2>Language file</h2></div>")
        self._send(200, page + "<b>Fatal error</b>: Failed opening required 'lang/%s'" % lang.replace("<", ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
