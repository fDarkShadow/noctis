#!/usr/bin/env python3
"""MaxSite CMS login page as it reacts to the maxsite_comuser cookie (CVE-2026-70554).

MAXSITE_MODE: vuln (cookie unserialized with any class), patched (classes refused, 109.6),
ignore (cookie never read), legacy (vulnerable, login page of the older releases),
other (not MaxSite, though its pages react to the cookies the same way). A serialized object used as an array is a PHP fatal
error: the reply keeps status 200 with an empty body, as a production install does.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("MAXSITE_MODE", "patched")

LOGIN = (b'<!DOCTYPE HTML>\n<html class="loginform"><head>\n<meta charset="UTF-8">\n'
         b'<meta name="generator" content="MaxSite CMS">\n<title>MaxSite CMS</title>\n</head><body></body></html>\n')

LEGACY = (b'<html>\n<head>\n<meta name="generator" content="MaxSite CMS">\n</head>\n<body>\n'
          b'<div id="login">\n</div></body></html>\n')
OTHER = b'<html><body class="loginform">Welcome</body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/index.php/admin":
            return self._send(404, b"Not found")
        value = ""
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, raw = part.strip().partition("=")
            if name == "maxsite_comuser":
                value = unquote(raw)
        is_object = value.startswith(("O:", "C:"))
        array_like = value.startswith('C:11:"ArrayObject"')
        if MODE in ("vuln", "legacy", "other") and is_object and not array_like:
            return self._send(200, b"")
        if MODE == "patched" and is_object:
            return self._send(200, b"")
        return self._send(200, {"legacy": LEGACY, "other": OTHER}.get(MODE, LOGIN))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
