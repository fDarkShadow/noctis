#!/usr/bin/env python3
"""PHPOK api.php project listing. Modes (PHPOK_MODE): vuln (sort reaches ORDER BY), patched (5.4.081
format check), broken (every sort fails), echo (every sort lists). Like PHPOK, a Host with a port is rejected."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("PHPOK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path != "/api.php":
            return self._send(404, "Not found")
        if ":" in (self.headers.get("Host") or ""):
            return self._send(200, "无法获取网站域名信息")
        sort = parse_qs(url.query).get("sort", [""])[0]
        if MODE == "patched":
            return self._send(200, '{"info":"\\u53c2\\u6570\\u683c\\u5f0f\\u4e0d\\u6b63\\u786e","status":0}', "application/json")
        if MODE == "broken" or (MODE == "vuln" and sort == "if(1=2,1,(select 1 union select 2))"):
            return self._send(200, '{"status":false,"info":"SQL执行错误，请检查"}', "application/json")
        self._send(200, '{"info":{"page_rs":{"entitle":"News"},"rslist":[]},"status":true}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
