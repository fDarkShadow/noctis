#!/usr/bin/env python3
"""EasySiteEdit mock. EASY_MODE: vuln (sublink.php langval includes any file), patched (langval checked),
honeypot (every langval returns a passwd line)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("EASY_MODE", "patched")
FILES = {"/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\n",
         "/windows/win.ini": b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"}
HOME = b"<html><body>Welcome. All rights reserved. Privacy policy | Terms of use</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/esev2/":
            return self._send(200, HOME)
        if u.path != "/esev2/sublink.php":
            return self._send(404, b"Not found")
        v = (parse_qs(u.query).get("langval") or [""])[0]
        if MODE == "honeypot":
            return self._send(200, FILES["/etc/passwd"])
        if MODE == "vuln":
            if v in FILES:
                return self._send(200, FILES[v])
            return self._send(200, b"<b>Warning</b>: include(" + v.encode() + b"): failed to open stream")
        self._send(200, HOME)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
