#!/usr/bin/env python3
"""OpenSNS weibo/Share/shareBox code injection mock (CVE-2021-48025).

OPENSNS_MODE
  vuln     print(md5(N)) in the query is evaluated
  patched  the request shows the normal share box
  echo     reflects the whole request line (must not be reported)
OPENSNS_PAGE "other": the home page names no OpenSNS
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENSNS_MODE", "patched")
OTHER = os.environ.get("OPENSNS_PAGE", "") == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/index.php":
            return self._send(404, "Not found")
        name = "Forum" if OTHER else "OpenSNS"
        query = unquote(u.query)
        if "s=weibo/Share/shareBox" not in query:
            return self._send(200, f"<html><title>{name}</title><body>Powered by {name}</body></html>")
        if MODE == "echo":
            return self._send(200, "<html>" + query + "</html>")
        m = re.search(r"cmd=print\(md5\((\d+)\)\)", query)
        if MODE == "vuln" and m:
            return self._send(200, hashlib.md5(m.group(1).encode()).hexdigest())
        self._send(200, "<html><body>share box</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
