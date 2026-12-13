#!/usr/bin/env python3
"""Xenon viewstory.php mock. XEN_MODE: vuln (UNION in id returns the hex literal decoded),
patched (id cast), echo (page prints the raw query string -> hex stays undecoded, no token)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("XEN_MODE", "patched")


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
        u = urlsplit(self.path)
        if u.path != "/xenon/viewstory.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % q)
        m = re.search(r"union select 0,1,2,0x([0-9a-fA-F]+),4", q, re.I)
        if MODE == "vuln" and "union" in q.lower() and m:
            return self._send(200, "<html><body>Xenon story<br>%s<br></body></html>" % bytes.fromhex(m.group(1)).decode("latin-1"))
        self._send(200, "<html><body>Xenon story</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
