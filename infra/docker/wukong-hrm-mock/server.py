#!/usr/bin/env python3
"""Wukong HRM API. WUKONG_MODE: vuln, patched (token required) or other (not Wukong)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WUKONG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        if MODE == "other":
            # A generic API that wraps everything in the same success envelope.
            self._json(200, {"code": 0, "msg": "success", "data": {}})
        elif self.path != "/hrmDashboard/toDoRemind":
            self._json(404, {"status": 404, "error": "Not Found"})
        elif MODE == "vuln":
            self._json(200, {"code": 0, "msg": "success", "data": {
                "toSalaryExamine": 0, "toLeave": 0, "toExpireContract": 0,
                "toCorrect": 0, "toIn": 0, "toBirthday": 0}})
        else:
            self._json(200, {"code": 302, "msg": "请先登录！"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
