#!/usr/bin/env python3
"""springboot-project seller console mock (CVE-2026-79571).

SELL_MODE: vuln (login check disabled) or patched (check restored: redirect to the login).
SELL_VARIANT: other (different application), catchall (every seller path returns the order list).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SELL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("SELL_VARIANT", "")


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
        path = urlsplit(self.path).path
        page = ('<html><head><title>卖家后端管理系统</title></head><body><a href="#">卖家管理系统</a>'
                '<a href="/sell/seller/product/list">列表</a><table><tr><th>订单id</th><th>姓名</th>'
                '<th>手机号</th><th>地址</th></tr></table></body></html>')
        if VARIANT == "other":
            self._send(200, "<html><title>Shop</title><body>Welcome</body></html>")
        elif VARIANT == "catchall" and path.startswith("/sell/seller/"):
            self._send(200, page)
        elif path == "/sell/seller/order/list":
            if VULN:
                self._send(200, page)
            else:
                self.send_response(302)
                self.send_header("Location", "/sell/wechat/qrAuthorize")
                self.send_header("Content-Length", "0")
                self.end_headers()
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
