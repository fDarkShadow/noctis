#!/usr/bin/env python3
"""yii2-starter-kit mock for CVE-2026-103475.

YSK_MODE: vuln (debugger open), patched (403), plainyii (another Yii application with an open debugger),
other (not Yii). YSK_BASE is the web root prefix.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("YSK_MODE", "patched")
BASE = os.environ.get("YSK_BASE", "")
TAG = "66a1b2c3d4e5f"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html>Yii2 Starter Kit tutorial - Yii Debugger</html>")
        if self.path == BASE + "/":
            return self._send(200, "<html>Home</html>", headers=[("X-Debug-Tag", TAG)])
        if self.path == BASE + "/debug/default/view?tag=%s&panel=config" % TAG:
            if MODE == "patched":
                return self._send(403, "You are not allowed to access this page.")
            packages = "Yii2 Starter Kit trntv/yii2-command-bus trntv/yii2-glide" if MODE == "vuln" else "yiisoft/yii2"
            return self._send(200, "<html><title>Yii Debugger</title>%s</html>" % packages)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
