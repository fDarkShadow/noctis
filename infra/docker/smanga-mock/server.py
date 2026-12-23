#!/usr/bin/env python3
"""Smanga account list (CVE-2025-70833).

vuln: the posted userId is the identity (user 1 is the administrator). patched: a token is required.
CVE-2025-70831: vuln runs the substitution placed in mediaId of /php/path/scan.php (simulated as one GET).
SM_CATCHALL=1 answers the list to every request.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("SM_MODE", "patched") == "vuln"
CATCHALL = os.environ.get("SM_CATCHALL", "") == "1"
LIST = ('{"code":0,"list":[{"userId":"1","userName":"smanga","registerTime":null,"editMedia":"1",'
        '"editUser":"1","mediaLimit":null}],"count":"1","test":"1"}')
REFUSED = '{"code":1,"message":"\\u7528\\u6237\\u4fe1\\u606f\\u9519\\u8bef"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, "<html><head><title>smanga</title></head></html>")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if self.path == "/php/path/scan.php":
            found = re.search(r"\$\(curl -sm5 (\S+) ", form.get("mediaId", [""])[0])
            if VULN and found:
                try:
                    urllib.request.urlopen(found.group(1), timeout=5).close()
                except (OSError, ValueError):
                    pass
            return self._send(200, '{"code":0,"message":"scan started"}')
        if self.path != "/php/account/get.php":
            return self._send(404, "Not found")
        if CATCHALL or (VULN and form.get("userId") == ["1"]):
            return self._send(200, LIST)
        self._send(200, REFUSED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
