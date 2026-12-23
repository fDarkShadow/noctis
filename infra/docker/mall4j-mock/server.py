#!/usr/bin/env python3
"""mall4j storefront API; replies captured from builds before and after the fix."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MALL4J_MODE", "patched")


def reply(code, msg):
    return json.dumps({"code": code, "data": None, "fail": True, "msg": msg, "sign": None, "success": False,
                       "timestamp": None, "version": "mall4j.v230424"}, ensure_ascii=False, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, reply("A00001", "No static resource."))

    def do_PUT(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, reply("A00001", "%s 无法获取用户信息" % data))
        if self.path != "/user/updatePwd":
            return self._send(200, reply("A00001", "No static resource %s." % self.path.lstrip("/")))
        if MODE == "vuln":
            return self._send(200, reply("A00001", "无法获取用户信息"))
        if MODE == "gateway":
            return self._send(200, reply("A00004", "Unauthorized"))
        return self._send(200, reply("A00001", "No static resource user/updatePwd for request '/user/updatePwd'."))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
