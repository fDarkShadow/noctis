#!/usr/bin/env python3
"""Feed KuantoKusta for WooCommerce mock: GET /?feed=kuantokusta&sku=...

KK_MODE: vuln (5.3, sleeps when the sku carries UNION SELECT SLEEP(n)) | patched (5.3.1,
sku is a quoted value) | slow (not the plugin's flaw: every reply takes the same 3 s).
KK_DIR: WordPress folder ("" = web root).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KK_MODE", "patched")
DIR = os.environ.get("KK_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path != DIR + "/" or q.get("feed") != ["kuantokusta"]:
            return self._send(404, "Not found", "text/plain")
        m = re.fullmatch(r"x'\) UNION SELECT SLEEP\((\d)\)-- -", q.get("sku", [""])[0])
        if MODE == "slow":
            time.sleep(3)
        elif MODE == "vuln" and m:
            time.sleep(int(m.group(1)))
        return self._send(200, '<?xml version="1.0" encoding="UTF-8"?>\n<products>\n</products>\n')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
