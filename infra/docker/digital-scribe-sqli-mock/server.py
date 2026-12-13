#!/usr/bin/env python3
"""Digital Scribe stuworkdisplay.php ID SQL injection mock (no CVE).

DSCRIBE_MODE
  vuln      /DigitalScribe/stuworkdisplay.php?ID=-1) UNION ALL SELECT CONCAT(0x4e4f43544953,A*B),2,... shows the computed value
  patched   the ID is cast to an integer, no injected output
  catchall  every path answers with a fixed page (no computation)
"""
import os
import re
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DSCRIBE_MODE", "patched")
UNION = re.compile(r"UNION\s+ALL\s+SELECT\s+CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\),2,3,4,5,6,7,8,9,10,11#?$", re.I)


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
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, "<html><h1>Student Work</h1></html>")
        elif u.path == "/DigitalScribe/stuworkdisplay.php":
            page = "<html><h1>Student Work</h1>%s</html>"
            q = unquote(u.query)
            m = UNION.search(q) if MODE == "vuln" else None
            if m:
                self._send(200, page % ("<td>NOCTIS%d</td>" % (int(m.group(1)) * int(m.group(2)))))
            else:
                self._send(200, page % "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
