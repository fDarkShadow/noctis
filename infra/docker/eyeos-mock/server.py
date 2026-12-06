#!/usr/bin/env python3
"""eyeOS 0.8.x mock — desktop.php with the query-string session overwrite (CVE-2006-0636).

desktop.php shows ">Welcome to eyeOS v. 0.8.9" and, in vuln mode, lets _SESSION[...] in the
query string overwrite the session; the wrapup code of the application is then evaluated.
The mock evaluates only print(<int>*<int>); and system(id); style calls are not run.
EYEOS_MODE: vuln | patched | echo (always echoes the query string: no finding).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("EYEOS_MODE", "patched")
PAGE = "<html><body><h1>Welcome to eyeOS v. 0.8.9</h1></body></html>"
WRAP = re.compile(r"\[wrapup\]=print\((\d+)\*(\d+)\);")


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
        u = urlsplit(self.path)
        if u.path != "/desktop.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "echo":
            return self._send(200, PAGE + "<!-- " + q + " -->")
        m = WRAP.search(q)
        if MODE == "vuln" and m and "_SESSION[usr]=root" in q:
            return self._send(200, PAGE + str(int(m.group(1)) * int(m.group(2))))
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
