#!/usr/bin/env python3
"""Newsletters public "themebyname" method (answers copied from a real 4.10 / 4.11 run).

NLT_MODE:    vuln (4.10) | patched (4.11)
NLT_VARIANT: "" | off (method unreachable, readme only) | catchall (sample page for any name) |
             oldtitle (method unreachable, readme of an old release) |
             other (readme of another plugin, method unknown)
NLT_PREFIX:  WordPress sub-directory
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("NLT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("NLT_VARIANT", "")
PREFIX = os.environ.get("NLT_PREFIX", "")
VERSION = "4.10" if VULN else "4.11"
NAME = {"other": "Other Plugin", "oldtitle": "Tribulant Newsletters"}.get(VARIANT, "Newsletters")
SAMPLE = ('<title>CKEditor Sample</title>\n<nav class="navigation-a"><ul>'
          '<li><a href="https://ckeditor.com/ckeditor-4/">Project Homepage</a></li></ul></nav>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == PREFIX + "/wp-content/plugins/newsletters-lite/readme.txt":
            return self._send(200, "=== %s ===\r\nStable tag: %s\r\n" % (NAME, VERSION), "text/plain")
        if url.path != PREFIX + "/":
            return self._send(404, "Not found", "text/plain")
        name = query.get("name", [""])[0]
        if query.get("wpmlmethod") != ["themebyname"] or not name or VARIANT in ("off", "other", "oldtitle"):
            return self._send(200, "<html><body>Home</body></html>")
        if VARIANT == "catchall":
            return self._send(200, SAMPLE)
        if VULN:
            # includes/themes/<name>/index.html
            target = posixpath.normpath("includes/themes/" + name)
            return self._send(200, SAMPLE if target == "js/ckeditor/samples" or target == "../js/ckeditor/samples" else "")
        if posixpath.basename(name) in ("snazzy", "pronews"):
            return self._send(200, "<title>[newsletters_subject]</title>")
        return self._send(403, "<!DOCTYPE html><html><body><p>Theme not found or access denied.</p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
