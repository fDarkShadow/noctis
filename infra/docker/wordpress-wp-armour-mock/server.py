#!/usr/bin/env python3
"""WordPress with the WP Armour plugin: readme.txt and the Divi form field reflection (CVE-2024-29091).

WPA_MODE      vuln (plugin 2.1.13, field name written back raw) or patched (2.1.14, escaped)
WPA_PREFIX    directory WordPress lives under (default "")
WPA_REFLECT   "0" turns the reflection off (affected version, request filtered in front of the site)
WPA_NAME      plugin name shown in the readme
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

VULN = os.environ.get("WPA_MODE", "patched") == "vuln"
PREFIX = os.environ.get("WPA_PREFIX", "")
REFLECT = os.environ.get("WPA_REFLECT", "1") == "1"
NAME = os.environ.get("WPA_NAME", "WP Armour - Honeypot Anti Spam")
README = PREFIX + "/wp-content/plugins/honeypot/readme.txt"
MARK = "et_pb_contactform_submit"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?", 1)[0] == README:
            version = "2.1.13" if VULN else "2.1.14"
            self._send(200, f"=== {NAME} ===\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        for pair in self.rfile.read(length).decode("utf-8", "replace").split("&"):
            name = unquote_plus(pair.split("=", 1)[0])
            if REFLECT and name.startswith(MARK) and self.path.startswith(PREFIX + "/"):
                suffix = name[len(MARK):]
                if not VULN:
                    suffix = html.escape(suffix, quote=True)
                self._send(200, f"<div id='et_pb_contact_form{suffix}'><p> Spamming or your Javascript is disabled !!</p><div></div></div>")
                return
        self._send(200, "<html><head><title>Mock site</title></head><body></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
