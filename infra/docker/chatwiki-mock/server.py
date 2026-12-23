#!/usr/bin/env python3
"""ChatWiki mock for CVE-2026-124027.

CHATWIKI_MODE     vuln: the document route runs without a login; patched: it answers 401
CHATWIKI_VARIANT  "" | catchall (every path answers "file has been deleted") | other (every path answers 401)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("CHATWIKI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CHATWIKI_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, res, msg):
        body = json.dumps({"res": res, "msg": msg, "data": {}}, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            self._send(200, 1, "文件已被删除")
        elif VARIANT == "other":
            self._send(401, 401, "Unauthorized")
        elif path == "/manage/getLibRawFileOnePage" and VULN:
            self._send(200, 1, "文件已被删除")
        elif path in ("/manage/getLibRawFileOnePage", "/manage/checkLogin"):
            self._send(401, 401, "账号未获取登录信息")
        else:
            self._send(404, 1, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
