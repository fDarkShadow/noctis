#!/usr/bin/env python3
"""Joomla Minitek FAQ Book category id SQL injection mock (no CVE).

FAQ_MODE
  vuln      /index.php?option=com_faqbook&view=category&id=-7 union select 1..8,CONCAT_WS(0x3a,0x4e4f43544953,A*B),10..26 shows the computed value
  patched   the id is cast to an integer, no injected output
  catchall  every path answers with a fixed page (no computation)
"""
import os
import re
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FAQ_MODE", "patched")
UNION = re.compile(r"^-7 union select 1,2,3,4,5,6,7,8,CONCAT_WS\(0x3a,0x4e4f43544953,(\d+)\*(\d+)\),10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26$", re.I)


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
            self._send(200, "<html><h1>FAQ Book</h1></html>")
        elif u.path == "/index.php":
            q = parse_qs(u.query)
            page = "<html><h1>FAQ Book</h1>%s</html>"
            m = UNION.match(q.get("id", [""])[0]) if MODE == "vuln" else None
            if m:
                self._send(200, page % ("<td>NOCTIS:%d</td>" % (int(m.group(1)) * int(m.group(2)))))
            else:
                self._send(200, page % "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
