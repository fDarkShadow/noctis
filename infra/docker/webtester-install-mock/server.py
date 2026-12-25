#!/usr/bin/env python3
"""WebTester 5 installer mock (CVE-2013-10037, time based).

WT_MODE:
  vuln     install2.php runs cpusername in a shell: `;sleep N #` delays the reply by 3 x N seconds (install2.php runs it three times)
  patched  install2.php has been removed
  escaped  install2.php is still there but the field is escaped (only the version can be reported)
  other    another application with an install2.php"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WT_MODE", "patched")

INDEX = ("<html><head><title>WebTester</title></head><body><h1>Online Testing</h1>"
         "<p>Eppler Software WebTester Online Testing - v5.1.20101016</p></body></html>")
INSTALL = "<html><head><title>WebTester Install</title></head><body><h1>WebTester Install</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/webtester/", "/webtester/index.php"):
            return self._send(200, INDEX if MODE != "other" else "<html><body>Another application v5.1</body></html>")
        if path == "/webtester/install2.php" and MODE != "patched":
            return self._send(200, INSTALL)
        self._send(404, "Not found")

    def do_POST(self):
        fields = parse_qs(self._body().decode(errors="replace"))
        if urlsplit(self.path).path != "/webtester/install2.php" or MODE == "patched":
            return self._send(404, "Not found")
        m = re.search(r"^';sleep (\d+) #$", fields.get("cpusername", [""])[0])
        if MODE == "vuln" and m:
            time.sleep(min(3 * int(m.group(1)), 15))
        self._send(200, INSTALL + "<p>Could not connect to the database.</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
