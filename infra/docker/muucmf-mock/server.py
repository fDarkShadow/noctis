#!/usr/bin/env python3
"""MuuCMF T6 search mock (CVE-2026-36962).

Modes: vuln (1.9.6, injectable), patched (1.9.7, bound parameters), broken (1.9.6 whose search page always
fails), other (another product).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
VERSION = "1.9.7.20260314" if MODE == "patched" else "1.9.6.20260313"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, '<link href="/css/main.min.css?v=1.0.0"><title>Another site</title>')
        head = '<link href="/static/common/css/main.min.css?v=%s_release" rel="stylesheet"/>' % VERSION
        if url.path == "/":
            return self._send(200, "<html><head><title>MuuCmf T6</title>" + head + "</head></html>")
        if url.path != "/index/search/index.html":
            return self._send(404, "Not Found")
        if MODE == "broken":
            return self._send(500, "<title>Error</title>")
        keyword = parse_qs(url.query).get("keyword", [""])[0]
        if len(keyword) > 90:  # search log column
            return self._send(500, "<title>Error</title>")
        probe = re.fullmatch(r'"\)AND\(IF\((\d+)\+(\d+)=(\d+),1,\(SELECT\(1\)UNION\(SELECT\(2\)\)\)\)\)AND\("1', keyword)
        if probe and MODE == "vuln" and int(probe.group(1)) + int(probe.group(2)) != int(probe.group(3)):
            return self._send(500, "<title>Error</title>")
        self._send(200, "<html><head>" + head + "</head><body>no result</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
