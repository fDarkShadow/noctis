#!/usr/bin/env python3
"""CubeCart cart.php Referer header reflected XSS mock (no CVE).

CC_MODE
  vuln      /cubecart/cart.php?act=cart prints the Referer header unescaped
  patched   the Referer is HTML-escaped
  catchall  every path prints the Referer header unescaped (the other-path control must keep it clean)
"""
import html
import os
from urllib.parse import urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CC_MODE", "patched")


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

    def _page(self, ref):
        return ("<html><body><a href=\"%s\">back</a>Powered by CubeCart 3.0.20"
                "<br>Devellion Limited</body></html>" % ref)

    def do_GET(self):
        u = urlsplit(self.path)
        ref = self.headers.get("Referer", "")
        if MODE == "catchall":
            self._send(200, self._page(ref))
        elif u.path == "/cubecart/cart.php":
            self._send(200, self._page(ref if MODE == "vuln" else html.escape(ref)))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
