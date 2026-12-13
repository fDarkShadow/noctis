#!/usr/bin/env python3
"""Spicy Blogroll mock — /wordpress/wp-content/plugins/spicy-blogroll/spicy-blogroll-ajax.php?var2=<scrambled name> local file inclusion.

WPSB_MODE:
  vuln     one of the four known scrambled names returns the passwd content, others a failed-open warning
  patched  the var2 parameter is ignored (blank page)
  always   any request returns passwd content (echo/honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("WPSB_MODE", "patched")
KNOWN = ("CG-grec-r_uqjyb", "CG-dmqmr0gpgc", "CG-ygpulv-ygap,klkk", "CG-ygpxbquu-tygp,kalk")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:99:99:nobody:/:/bin/false\n"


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
        u = urlsplit(self.path)
        if u.path != "/wordpress/wp-content/plugins/spicy-blogroll/spicy-blogroll-ajax.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        if MODE == "always":
            return self._send(200, PASSWD)
        if MODE == "vuln" and q.startswith("var2="):
            v = q[5:]
            if v in KNOWN:
                return self._send(200, PASSWD)
            return self._send(200, "Warning: file(%s): failed to open stream" % v)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
