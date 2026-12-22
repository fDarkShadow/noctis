#!/usr/bin/env python3
"""Magento storefront with Mirasvit Full Page Cache Warmer (CVE-2026-45247).

The vulnerable mode parses the serialized Monolog object of the CacheWarmer cookie, checks every s:<len> prefix it
reads and "runs" only an echo of a shell arithmetic product; nothing is ever executed.

MIRASVIT_MODE: vuln | patched | other (a site that echoes request headers).
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MIRASVIT_MODE", "patched")
PAGE = "<html><head><title>Home Page</title></head><body data-mage-init>storefront</body></html>"


def run_cookie(cookie):
    m = re.search(r"CacheWarmer=CacheWarmer:([A-Za-z0-9+/=]+)", cookie)
    if not m:
        return ""
    try:
        data = base64.b64decode(m.group(1), validate=True)
    except ValueError:
        return ""
    if not data.startswith(b'O:37:"Monolog\\Handler\\FingersCrossedHandler":4:{') or b's:6:"system";' not in data:
        return ""
    cmd = re.search(rb'i:0;a:2:\{i:0;s:(\d+):"(echo NOCTIS\$\(\((\d+)\*(\d+)\)\))";s:5:"level"', data)
    if not cmd or int(cmd.group(1)) != len(cmd.group(2)):
        return ""
    return "NOCTIS%d\n" % (int(cmd.group(3)) * int(cmd.group(4)))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = PAGE
        if MODE == "vuln" and self.path == "/cache_warmer/track/":
            body = run_cookie(self.headers.get("Cookie", "")) or PAGE
        elif MODE == "other":
            body = "<html><pre>Cookie: %s</pre></html>" % self.headers.get("Cookie", "")
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
