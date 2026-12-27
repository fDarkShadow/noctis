#!/usr/bin/env python3
"""Home page of a WordPress site running Multilevel Referral Affiliate Plugin for WooCommerce (CVE-2024-53742).

MLR_MODE  vuln     2.27: title/content/image written raw into meta tags (quotes backslash-escaped, as WordPress does)
          patched  2.28: the parameters are stripped of tags and written as bare text
          echo     a catch-all page that repeats the decoded title without the plugin's meta tags
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MLR_MODE", "patched")
SHARE = "57ba23b78c1fd7c8ac4bf325f6f40d9a"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if url.path != "/":
            return self._send(404, "Not found")
        head = ""
        if MODE == "echo":
            head = q.get("title", "")
        elif q.get("share") == SHARE and MODE == "vuln":
            for name in ("title", "content", "image"):
                value = q.get(name, "").replace("\\", "\\\\").replace('"', '\\"')
                head += '<meta property="og:%s" content="%s" >' % ("description" if name == "content" else name, value)
        elif q.get("share") == SHARE:
            head = escape(re.sub(r"<[^>]*>", "", q.get("title", "")), quote=False)
        self._send(200, "<!DOCTYPE html><html><head><title>Shop</title>" + head + "</head><body>Shop</body></html>")

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
