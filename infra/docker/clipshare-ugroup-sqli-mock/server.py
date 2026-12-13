#!/usr/bin/env python3
"""ClipShare ugroup_videos.php urlkey SQL injection mock (no CVE).

CS_MODE
  vuln      urlkey=1' or (select if(A=B,0,3))-- 3='3 : "or 0" lists no group, "or 3" lists every group
  patched   the urlkey value is escaped, always "no such group"
  catchall  every path answers a ClipShare page that changes on every request
"""
import os
import random
import re
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CS_MODE", "patched")
COND = re.compile(r"^1' or \(select if\((\d+)=(\d+),0,3\)\)-- 3='3$")


def page(body):
    return "<html><head><title>x</title></head><body><a href=\"/\">>ClipShare<</a>%s</body></html>" % body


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
            self._send(200, page("<p>%d</p>" % random.randint(0, 10**9)))
        elif u.path == "/clipshare/index.php":
            self._send(200, page("<p>Welcome</p>"))
        elif u.path == "/clipshare/ugroup_videos.php":
            key = parse_qs(u.query).get("urlkey", [""])[0]
            m = COND.match(key) if MODE == "vuln" else None
            if m and m.group(1) != m.group(2):
                self._send(200, page("<ul><li>Group one</li><li>Group two</li></ul>"))
            else:
                self._send(200, page("<p>No such group</p>"))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
