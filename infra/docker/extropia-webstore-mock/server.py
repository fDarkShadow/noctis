#!/usr/bin/env python3
# Mock for CVE-2000-1005 — eXtropia Web Store web_store.cgi file retrieval.
#
# EXTROPIA_MODE
#   vuln    : /cgi-bin/Web_Store/web_store.cgi?page=../..<file>%00.html returns
#             the file when it exists (here /etc/passwd only); absent files 404.
#   patched : the page parameter is restricted to store pages — traversal gets 404.
#   blanket : every request answers with a passwd-like body.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EXTROPIA_MODE", "patched")
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
BASE = "/cgi-bin/Web_Store/web_store.cgi?page="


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
        path = self.path
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "vuln" and path.startswith(BASE):
            page = path[len(BASE):]
            if page.endswith("%00.html"):
                f = page[:-len("%00.html")]
                if f.endswith("/etc/passwd") and "noctis-absent" not in f:
                    self._send(200, PASSWD)
                    return
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
