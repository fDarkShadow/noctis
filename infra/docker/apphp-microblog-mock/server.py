#!/usr/bin/env python3
"""ApPHP MicroBlog: index.php evaluates injected PHP statements found in the query string.

APPHP_MODE:
  vuln     the injected print(md5(A*B)) is evaluated and its output lands in the page
  patched  the query string is never evaluated
  echo     the page prints the raw query string back (control: no hash may be reported)
APPHP_DIR  application folder, default "" (web root).
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("APPHP_MODE", "patched")
DIR = os.environ.get("APPHP_DIR", "")
PAGE = "<html><head><title>My Blog</title></head><body><h1>Latest posts</h1><p>Powered by ApPHP MicroBlog</p>%s</body></html>"
EXPR = re.compile(r"b\);print\(md5\((\d+)\*(\d+)\)\);")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != DIR + "/index.php":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        query = unquote(parts.query)
        if MODE == "echo":
            return self._send(200, PAGE % ("<pre>" + query + "</pre>"))
        out = ""
        if MODE == "vuln":
            m = EXPR.search(query)
            if m:
                out = hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
        self._send(200, PAGE % ("<p>" + out + "</p>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
