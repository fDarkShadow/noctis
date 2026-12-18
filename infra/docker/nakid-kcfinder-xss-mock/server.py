#!/usr/bin/env python3
"""Nakid CMS mock — /nakid/ page and /nakid/assets/addons/kcfinder/browse.php?CKEditorFuncNum=<value>.

NKX_MODE:
  vuln     the value is printed raw inside a JavaScript call
  patched  the value is reduced to digits
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("NKX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "always":
            return self._send(200, "<html><body>Nakid CMS %s</body></html>" % self.path)
        u = urlsplit(self.path)
        if u.path in ("/nakid/", "/nakid"):
            return self._send(200, "<html><body>Powered by Nakid CMS</body></html>")
        if u.path == "/nakid/assets/addons/kcfinder/browse.php":
            v = ""
            for kv in u.query.split("&"):
                if kv.startswith("CKEditorFuncNum="):
                    v = unquote(kv[16:])
            if MODE != "vuln":
                v = re.sub(r"[^0-9]", "", v)
            return self._send(200, "<html><script>window.opener.CKEDITOR.tools.callFunction(%s, 'x');</script></html>" % v)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
