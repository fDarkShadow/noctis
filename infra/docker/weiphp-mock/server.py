#!/usr/bin/env python3
"""WeiPHP 5.0 picture downloader mock (CVE-2025-34045).

WEIPHP_MODE: vuln, subsequent (README already copied once, newer pictures listed first), patched (login required),
marker-everywhere (catch-all).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEIPHP_MODE", "patched")

README = "WeiPHP5.0\n\nhttps://www.weiphp.cn/doc.html\n"
PICTURES = {}
if MODE == "subsequent":
    PICTURES["/public/uploads/picture/2026-01-01/1700000000aaaa.jpg"] = README
    for i in range(3):
        PICTURES[f"/public/uploads/picture/2026-02-01/170000000{i}bbbb.jpg"] = "JPEG"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _list(self):
        host = self.headers.get("Host", "localhost")
        items = "".join(
            f'<li class="upload-pre-item22" data-id="{i}"><img src="http://{host}{path}" width="100" height="100"/></li>'
            for i, path in enumerate(reversed(list(PICTURES)), 1)
        )
        self._send(200, f'<ul class="upload_piclist">\n\t\t{items}\n    </ul>')

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "marker-everywhere":
            return self._send(200, '<ul class="upload_piclist"><img src="/public/uploads/picture/2026-01-01/1aaaa.jpg" /></ul>' + README)
        if url.path == "/public/index.php/home/file/user_pics":
            return self._list()
        if url.path in PICTURES:
            return self._send(200, PICTURES[url.path], "image/jpeg")
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if url.path != "/public/index.php/material/Material/_download_imgage":
            return self.do_GET()
        if MODE == "patched":
            return self._send(302, "Login required")
        if parse_qs(url.query).get("picUrl") == ["./../README.md"] and README not in PICTURES.values():
            PICTURES["/public/uploads/picture/2026-12-24/17981005586b2cd64ee54b7.jpg"] = README
        self._send(200, "")

    def do_HEAD(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
