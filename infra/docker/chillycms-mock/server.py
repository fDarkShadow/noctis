#!/usr/bin/env python3
"""Mock for the chillyCMS admin/media.site.php unauthenticated file upload.

CHILLY_MODE
  vuln    : the upload is stored under /chillyCMS/tmp/ and the PHP file "runs"
            (the mock evaluates the echo/multiplication, then deletes it).
  patched : the upload answers 403 and nothing is stored.
  blanket : every GET answers 200 with the last posted body (source reflection).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CHILLY_MODE", "patched")
INDEX = '<html><body><a href="http://example.org/">chillyCMS</a> <a href="x">">chillyCMS</a></body></html>'
STORE = {}
LAST = {"body": b""}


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
        path = self.path.partition("?")[0]
        if MODE == "blanket":
            self._send(200, INDEX + LAST["body"].decode("latin-1"))
            return
        if path == "/chillyCMS/index.php":
            self._send(200, INDEX)
            return
        m = re.fullmatch(r"/chillyCMS/tmp/([A-Za-z0-9]+\.php)", path)
        if m and m.group(1) in STORE:
            src = STORE.pop(m.group(1))
            e = re.search(r'echo "([^"]*)" \. \((\d+)\*(\d+)\)', src)
            out = e.group(1) + str(int(e.group(2)) * int(e.group(3))) if e else src
            self._send(200, out)
            return
        self._send(404, "not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        LAST["body"] = body
        if self.path.partition("?")[0] != "/chillyCMS/admin/media.site.php":
            self._send(404, "not found")
            return
        if MODE != "vuln":
            self._send(403, "forbidden")
            return
        m = re.search(rb'filename="([A-Za-z0-9]+\.php)"[^\n]*\r\n[^\n]*\r\n\r\n(.*?)\r\n------x--', body, re.S)
        if m:
            STORE[m.group(1).decode()] = m.group(2).decode("latin-1")
        self._send(200, "ok")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
