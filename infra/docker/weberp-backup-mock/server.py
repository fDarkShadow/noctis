#!/usr/bin/env python3
"""webERP backup exposure mock (CVE-2020-37082). WEBERP_MODE: vuln | patched (folder not listed) | other."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WEBERP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        title = "Other login" if MODE == "other" else "WebERP Login screen"
        if self.path == "/index.php":
            return self._send(200, '<html><head><title>%s</title></head><body><select name="CompanyNameField" id="CompanyNameField">'
                                   '<option selected="selected" value="weberpdemo">Demo</option></select></body></html>' % title)
        if self.path == "/companies/weberpdemo/":
            if MODE == "patched":
                return self._send(403, "Forbidden")
            return self._send(200, '<html><head><title>Index of /companies/weberpdemo</title></head><body>'
                                   '<a href="logo.png">logo.png</a> <a href="Backup_2020-05-01-16-55-35.sql.gz">Backup</a></body></html>')
        if self.path == "/companies/weberpdemo/Backup_2020-05-01-16-55-35.sql.gz" and MODE != "patched":
            return self._send(200, "mock-archive", "application/gzip")
        self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
