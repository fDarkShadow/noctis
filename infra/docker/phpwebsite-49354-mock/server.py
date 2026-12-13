#!/usr/bin/env python3
# Mock for phpWebSite Publisher mod.php?mod=publisher&op=allmedia&artid UNION SELECT SQL injection.
#
# PHPWS_MODE
#   vuln     : artid "-1 union select 0x<hex>" prints the decoded constant in the page.
#   patched  : artid is sanitised, a fixed page is returned.
#   blanket  : the same page, with a fixed marker, for every request.
#   echo     : reflects the request URL (as received) in the page.
# PHPWS_DIR  install folder, default "/phpwebsite" ("" = web root); other paths answer 404.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit, parse_qsl

from mocklib import serve

MODE = os.environ.get("PHPWS_MODE", "patched")
DIR = os.environ.get("PHPWS_DIR", "/phpwebsite")
PAGE = DIR + "/mod.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != PAGE:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if q.get("mod") != "publisher" or q.get("op") != "allmedia":
            self._send(200, "<html><body>phpWebSite</body></html>")
            return
        body = "<html><body><h1>Media</h1>%s</body></html>"
        if MODE == "blanket":
            self._send(200, body % "NOCTISdeadbeefdeadbeef")
        elif MODE == "echo":
            self._send(200, body % unquote(self.path))
        elif MODE == "vuln":
            m = re.search(r"union\s+select\s+0x([0-9a-fA-F]+)", q.get("artid", ""), re.I)
            out = bytes.fromhex(m.group(1)).decode("latin-1") if m and len(m.group(1)) % 2 == 0 else ""
            self._send(200, body % out)
        else:
            self._send(200, body % "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
