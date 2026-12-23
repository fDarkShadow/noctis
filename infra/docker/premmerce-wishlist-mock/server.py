#!/usr/bin/env python3
"""Premmerce Wishlist popup mock (CVE-2026-54849).

PW_MODE: vuln (1.1.11, the injected UNION row is listed) | patched (1.1.12, keys are bound).
PW_DIR: WordPress folder ("" = web root).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("PW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route")
        if url.path != os.environ.get("PW_DIR", "") + "/" or route != ["/premmerce/wishlist/add/popup"]:
            return self._send(404, "Not found", "text/plain")
        rows = ""
        m = re.search(r"premmerce_wishlist=([^;]*)", self.headers.get("Cookie", ""))
        if MODE == "vuln" and m:
            keys = json.loads(unquote(m.group(1)))
            hit = re.search(r'"\) UNION SELECT 1,2,CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\),4,5,6,7,0-- -$', keys[0])
            if hit:
                value = bytes.fromhex(hit.group(1)).decode() + str(int(hit.group(2)) * int(hit.group(3)))
                rows = '<span class="wl-form__checkbox-title">' + value + "</span>"
        html = '<div class="wl-modal wl-modal--sm"><form>' + rows + "</form></div>"
        return self._send(200, json.dumps(html), "application/json; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
