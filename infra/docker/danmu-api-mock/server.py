#!/usr/bin/env python3
"""danmu_api configuration routes, as observed on the real 1.21.6 and 1.21.7 images."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DANMU_MODE", "patched") == "vuln"
# danmu | custom-token (TOKEN changed: everything needs it) | other (answers like the probe on any path)
VARIANT = os.environ.get("DANMU_VARIANT", "danmu")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "custom-token":
            return self._send(401, {"errorCode": 401, "success": False, "errorMessage": "Unauthorized"})
        if VARIANT == "danmu" and self.path == "/api/config":
            return self._send(200, {"message": "Welcome to the LogVar Danmu API server", "version": "1.21.6" if VULN_MODE else "1.21.7"})
        self._send(404, {"message": "Not found"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        missing = {"success": False, "message": "缺少环境变量名称"}
        if VARIANT == "other":
            return self._send(400, missing)
        if VARIANT == "custom-token" or self.path != "/api/env/del":
            return self._send(401, {"errorCode": 401, "success": False, "errorMessage": "Unauthorized"})
        if VULN_MODE:
            return self._send(400, missing)
        self._send(401, {"errorCode": 401, "success": False, "errorMessage": "Unauthorized: 系统管理接口需要先设置 ADMIN_TOKEN"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
