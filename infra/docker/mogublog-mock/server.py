#!/usr/bin/env python3
"""MoguBlog comment API mock for CVE-2026-89262.

MOGU_MODE: vuln, patched (deletion needs a login), empty (no comment), other (not MoguBlog).
MOGU_BASE prefixes the API (/mogu-web behind the gateway).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("MOGU_MODE", "patched")
BASE = os.environ.get("MOGU_BASE", "")
COMMENT = {"uid": "0123456789abcdef0123456789abcdef", "status": 1, "userUid": "f" * 32, "content": "hi"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        except ValueError:
            body = {}
        if MODE == "other":
            return self._send(200, {"code": "success", "data": "ok"})
        if self.path == BASE + "/web/comment/getList":
            records = [] if MODE == "empty" or body.get("source") != "BLOG_INFO" else [COMMENT]
            return self._send(200, {"code": "success", "data": {"records": records, "total": len(records)}})
        if self.path == BASE + "/web/comment/delete":
            if MODE == "patched":
                return self._send(401, {"code": "error", "data": "token is required"})
            if body.get("uid") != COMMENT["uid"]:
                return self._send(200, {"code": "error", "data": "system error"})
            if body.get("userUid") != COMMENT["userUid"]:
                return self._send(200, {"code": "error", "data": "该数据无权限访问"})
            return self._send(200, {"code": "success", "data": "deleted"})
        self._send(404, {"code": "error", "data": "not found"})


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
