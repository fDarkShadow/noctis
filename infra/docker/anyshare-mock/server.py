#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ANYSHARE_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")

    def do_POST(self):
        self._body()
        record = '[{"loginName":"mock","directDeptInfo":{},"password":"x","createTime":0}]'
        if MODE == "echo" or (MODE == "vuln" and self.path == "/api/ShareMgnt/Usrm_GetAllUsers"):
            self._send(200, record, "application/json")
        else:
            self._send(401, '{"errMsg":"unauthorized"}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
