#!/usr/bin/env python3
"""Baidu SEO plugin: readme.txt and command 47 of the data channel. BAIDU_NOREADME=1 hides the readme."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER", "") == "1"  # another product: nothing may be reported

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

from urllib.parse import parse_qs
NOREADME = os.environ.get("BAIDU_NOREADME", "") == "1"
VERSION = "2.0.6" if VULN else "2.0.7"

class Baidu(Handler):
    def do_GET(self):
        if self.path == "/wp-content/plugins/baiduseo/readme.txt" and not NOREADME:
            name = "Another Plugin" if OTHER else "百度站长SEO合集(支持百度/神马/Bing/头条推送)"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, VERSION), "text/plain; charset=utf-8")
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        command = parse_qs(data).get("data", [""])[0]
        if not OTHER and '"BaiduSEO":47' in command:
            return self._send(200, '{"code":0,"version":"%s"}' % VERSION)
        self._send(200, "<html><body>Welcome</body></html>")

if __name__ == "__main__":
    serve(Baidu, HTTPServer)
