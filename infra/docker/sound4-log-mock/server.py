#!/usr/bin/env python3
"""SOUND4 log directory mock (CVE-2022-50788).

vuln      /log/ is listed without a login.
patched   /log/ answers 403.
other     open /log/ listing on a product that is not SOUND4 (must stay clean).
listall   a server that lists every path (must stay clean).
empty     /log/ is listed but holds nothing (must stay clean).
"""
import os
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SOUND4_LOG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        brand = "Studio console" if MODE == "other" else "SOUND4 IMPACT"
        if self.path in ("/", "/index.php"):
            return self._send(200, "<html><head><title>%s</title></head></html>" % brand)
        if MODE == "listall" or (self.path == "/log/" and MODE != "patched"):
            entry = "" if MODE == "empty" else '<li><a href="system.log">system.log</a></li>'
            return self._send(200, "<html><head><title>Index of %s</title></head><body><h1>Index of %s</h1><ul>"
                              '<li><a href="/">Parent Directory</a></li>%s</ul></body></html>'
                              % (self.path.rstrip("/"), self.path.rstrip("/"), entry))
        if self.path == "/log/":
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
