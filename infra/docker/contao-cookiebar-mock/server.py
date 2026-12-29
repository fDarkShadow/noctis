#!/usr/bin/env python3
"""Contao Cookiebar /cookiebar/block/<locale>/<id> (CVE-2024-47069). Only cookie 2 exists.

CCB_MODE  vuln     1.16.2: any locale is printed in <html lang>
          strict   2.1.2 on a current Symfony: markup in the locale makes the translator fail (500)
          patched  2.1.3: a text that is not a locale is refused
          other    a site without the extension
"""
import re
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("CCB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):

        parts = self.path.split("?")[0].split("/")
        if MODE == "other" or len(parts) != 5 or parts[1:3] != ["cookiebar", "block"]:
            return self._send(404, "<html><body>Not found</body></html>")
        locale = unquote(parts[3])
        if parts[4] != "2" or not self.headers.get("Referer"):
            return self._send(404, "<html><title>Not Found</title></html>")
        if MODE == "patched" and not re.fullmatch(r"[a-z]{2,3}(_[A-Z]{2})?", locale):
            return self._send(400, "The URL must contain a valid locale.")
        if MODE == "strict" and not re.fullmatch(r"[a-zA-Z0-9@_.\-]*", locale):
            return self._send(500, "<html><title>An Error Occurred</title></html>")
        self._send(200, '<!DOCTYPE html>\n<html lang="%s">\n<body><div class="ccb-element-blocker iframe">'
                   '<button class="cc-btn">Accept and show</button></div></body></html>' % locale)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
