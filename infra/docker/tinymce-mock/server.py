#!/usr/bin/env python3
"""Sites serving the TinyMCE editor (CVE-2024-21908 / 21910 / 21911).

TINYMCE_VERSION  release written in the served tinymce.min.js
TINYMCE_MODE     default: the home page links /lib/editor/tinymce.min.js, a folder only the crawl finds
                 wordpress: only the copy bundled with WordPress, under /wp-includes/
                 other: a site without TinyMCE whose script uses the same version keys
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("TINYMCE_VERSION", "5.5.1")
MODE = os.environ.get("TINYMCE_MODE", "default")
SCRIPT = "/wp-includes/js/tinymce/tinymce.min.js" if MODE == "wordpress" else "/lib/editor/tinymce.min.js"
PAGE = '<!DOCTYPE html><html><head><title>Editor</title><script src="%s"></script></head><body></body></html>' % SCRIPT


def build():
    major, rest = VERSION.split(".", 1)
    if MODE == "other":
        return 'var app={majorVersion:"1",minorVersion:"0.0"};'
    return ('!function(){"use strict";window.tinymce={majorVersion:"%s",minorVersion:"%s",'
            'releaseDate:"2020-01-01"}}();' % (major, rest))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, PAGE)
        elif path == SCRIPT:
            self._send(200, build(), "application/javascript")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
