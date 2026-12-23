#!/usr/bin/env python3
"""Yonyou U8 Cloud FileManageServlet, H3C CVM upload and WordPress Augmented Reality elFinder connector.

L645_PRODUCT: u8c | h3c | ar
L645_MODE:    vuln | patched
L645_VARIANT: "" | other (u8c: vulnerable sink behind another product's home page)
              | catchall (ar: the listing answers every path) | readonly (ar: folder not writable)
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L645_PRODUCT", "u8c")
VULN = os.environ.get("L645_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L645_VARIANT", "")

SERVLET = "/servlet/~uap/nc.impl.pub.filesystem.FileManageServlet"
UPLOAD_PREFIX = "/../../../../../var/lib/tomcat8/webapps/cas/js/lib/buttons/"
CONNECTOR = "/wp-content/plugins/augmented-reality/vendor/elfinder/php/connector.minimal.php"
UPLOADED = {}


def callback_url(obj):
    """URL held by a serialized java.net.URL used with InvokerTransformer("openStream")."""
    start = obj.find(b"xp\xff\xff\xff\xff")
    if not obj.startswith(b"\xac\xed\x00\x05") or b"openStream" not in obj or start < 0:
        return None
    pos = start + 10  # hashCode and port
    strings = []
    for _ in range(2):  # authority, file
        if obj[pos:pos + 1] != b"t":
            return None
        size = int.from_bytes(obj[pos + 1:pos + 3], "big")
        strings.append(obj[pos + 3:pos + 3 + size].decode())
        pos += 3 + size
    return "http://" + "".join(strings)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "u8c" and url.path == "/":
            name = "Portal" if VARIANT == "other" else "开启U8 cloud云端之旅"
            return self._send(200, "<html><title>%s</title></html>" % name)
        if PRODUCT == "h3c":
            if url.path == "/cas/":
                return self._send(200, '<link rel="stylesheet" href="cas.css"><title>H3C CAS</title>')
            name = url.path.rsplit("/", 1)[-1]
            if url.path.startswith("/cas/js/lib/buttons/") and name in UPLOADED:
                return self._send(200, UPLOADED[name], "text/plain")
        if PRODUCT == "ar" and (url.path == CONNECTOR or VARIANT == "catchall"):
            if VULN or VARIANT == "catchall":
                cwd = {"mime": "directory", "read": 1, "write": 0 if VARIANT == "readonly" else 1,
                       "hash": "l1_Lw", "name": "file_manager",
                       "options": {"uploadMime": {"allow": ["image/png", "text/x-php"]}}}
                body = json.dumps({"cwd": cwd}, separators=(",", ":")).replace("/", "\\/")
                return self._send(200, body, "application/json")
            return self._send(200, '{"error":["errAccess"]}', "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if PRODUCT == "u8c" and url.path == SERVLET:
            target = callback_url(body) if VULN else None
            if target:
                try:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(target, timeout=5).read()
                except OSError:
                    pass
            return self._send(200)
        if PRODUCT == "h3c" and url.path == "/cas/fileUpload/upload":
            token = parse_qs(url.query).get("token", [""])[0]
            if VULN and token.startswith(UPLOAD_PREFIX):
                UPLOADED[token[len(UPLOAD_PREFIX):]] = body.decode()
                return self._send(200, '{"success":true}', "application/json")
            return self._send(403, "Forbidden")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
