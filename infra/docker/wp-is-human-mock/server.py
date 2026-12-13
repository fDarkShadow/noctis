#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

BASE = os.environ.get("ISHUMAN_BASE", "")
PATH = BASE + "/wp-content/plugins/is-human/engine.php"
# What the vulnerable plugin effectively evaluates: the type value is spliced into PHP code.
CODE = re.compile(r"^ih_options\(\);print\((\d+)\*(\d+)\);exit;error$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        vuln = os.environ.get("ISHUMAN_MODE", "patched") == "vuln"
        u = urlsplit(self.path)
        if u.path != PATH:
            self._send(404, "<html><body>Not Found</body></html>")
            return
        q = parse_qs(u.query)
        if q.get("action") == ["log-reset"]:
            m = CODE.match(q.get("type", [""])[0])
            if vuln and m:
                self._send(200, str(int(m.group(1)) * int(m.group(2))))
                return
        self._send(200, "<html><body>log reset</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
