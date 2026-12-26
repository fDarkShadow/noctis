#!/usr/bin/env python3
"""Wechat Social login: vuln (1.3.0), patched (hypothetical 1.3.1), readme blocked, other plugin."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WECHAT_MODE", "patched")
BASE = os.environ.get("WECHAT_BASE", "")
DIR = BASE + "/wp-content/plugins/wechat-social-login"
VERSION = "1.3.1" if MODE == "patched" else "1.3.0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == DIR + "/readme.txt" and MODE != "noreadme":
            title = "Contact Form" if MODE == "other" else "Wechat Social login 微信QQ钉钉登录插件"
            return self._send(200, "\ufeff=== %s===\nStable tag: 1.0\n\n== Changelog ==\n= v%s （2020-07-20）\n* fix\n= v1.2.9 （2019-05-05）\n" % (title, VERSION), "text/plain; charset=UTF-8")
        if self.path == BASE + "/" and MODE != "other":
            return self._send(200, "<link rel='stylesheet' href='http://x%s/assets/css/social.css?ver=%s' media='all' />" % (DIR, VERSION))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
