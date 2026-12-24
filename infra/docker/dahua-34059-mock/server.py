#!/usr/bin/env python3
# Mock of the Dahua Smart Cloud Gateway registration platform login (CVE-2025-34059).
# The "database" only knows md5('<string>') inside updatexml and reports it like MySQL does (32 characters).
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("DAHUA_MODE", "patched")
TITLE = "智能云网关注册管理平台"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        title = "Login" if MODE == "other" else TITLE
        self._send(200, '<html><head><meta charset="utf-8"><title>%s</title></head><body></body></html>' % title)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        user = parse_qs(raw).get("username", [""])[0]
        if MODE == "reflect":
            self._send(200, "<pre>invalid user ~%s</pre>" % user)
            return
        m = re.search(r"updatexml\(1,concat\(0x7e,md5\('([^']*)'\)\),1\)", user)
        if MODE == "vuln" and self.path == "/index.php/User/doLogin" and m:
            err = ("~" + hashlib.md5(m.group(1).encode()).hexdigest())[:32]
            self._send(500, "<h1>1105:XPATH syntax error: '%s'</h1>" % err)
            return
        self._send(200, '{"status":0,"info":"wrong user name or password"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
