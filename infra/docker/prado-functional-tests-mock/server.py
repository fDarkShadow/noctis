#!/usr/bin/env python3
"""Mock for the PRADO functional_tests.php sr directory traversal.

PRADO_MODE
  vuln    : functional_tests.php reads the file named by sr (NUL truncates).
  patched : the parameter is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PRADO_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
PAGE = "<html><head><title>PRADO</title></head><body>ok</body></html>"
HOME = ("<html><head><title>PRADO Framework for PHP</title></head>"
        "<body><a>PRADO QuickStart Tutorial</a><p>>PRADO Blog<</p></body></html>")
ROOT = "/var/www/prado/tests/test_tools/"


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
        path, _, query = self.path.partition("?")
        if path in ("/prado/", "/"):
            self._send(200, HOME)
            return
        if MODE == "blanket":
            self._send(200, FILES["/etc/passwd"])
            return
        if path != "/prado/tests/test_tools/functional_tests.php":
            self._send(404, "not found")
            return
        page = parse_qs(query).get("sr", [None])[0]
        if MODE == "vuln" and page:
            page = page.split("\x00")[0]
            target = posixpath.normpath(ROOT + page)
            if target in FILES:
                self._send(200, PAGE + FILES[target])
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
