#!/usr/bin/env python3
"""Seeyon A6 OA downloadAtt.jsp (CVE-2015-20122).

vuln: md5(n) in an injected UNION SELECT is evaluated. patched: attach_ids must be numeric.
echo: the parameter is reflected back and nothing is evaluated."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SEEYON_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/yyoa/ext/trafaxserver/downloadAtt.jsp":
            self._send(404, "Not found")
            return
        ids = parse_qs(url.query).get("attach_ids", [""])[0]
        injected = re.search(r"union select .*md5\((\d+)\)", ids)
        if MODE == "echo":
            self._send(200, "<p>No attachment %s</p>" % ids.replace("<", "&lt;"))
        elif MODE == "vuln" and injected:
            self._send(200, "<a>%s</a>" % hashlib.md5(injected.group(1).encode()).hexdigest())
        else:
            self._send(200, "<p>No attachment</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
