#!/usr/bin/env python3
"""ZendTo mock (CVE-2021-47667): footer of templates/footer.tpl.

vuln      version 6.10-4 on /.
patched   version 6.10-7.
old       version 5.24-2, below the affected range.
first     version 5.24-3 under /zendto/ only.
fixed615  version 6.15-8.
other     the same version line without ZendTo.
"""
import os
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZENDTO_MODE", "patched")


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
        version = {"vuln": "6.10-4", "patched": "6.10-7", "old": "5.24-2", "first": "5.24-3", "fixed615": "6.15-8",
                   "other": "6.10-4"}.get(MODE, "6.10-7")
        path = "/zendto/" if MODE == "first" else "/"
        if self.path != path:
            return self._send(404, "Not found")
        name = "FileSender" if MODE == "other" else "ZendTo"
        link = "http://example.org/" if MODE == "other" else "http://zend.to/"
        self._send(200, '<div id="footer">\n  <span style="white-space: nowrap">Version %s&nbsp;|&nbsp;Copyright &copy; 2024 '
                   '%s&nbsp;|&nbsp;<a href="about.php">About this service</a></span>\n  <br/>\n  <span>This service is powered '
                   'by a copy of <a href="%s" target="_blank">%s</a></span>\n</div>' % (version, name, link, name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
