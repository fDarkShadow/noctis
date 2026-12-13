#!/usr/bin/env python3
"""IBSng show_multistr.php str XSS mock.

IBSNG_MODE:
  vuln     /IBSng/util/show_multistr.php?str=<value> echoes the value unencoded
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("IBSNG_MODE", "patched")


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
        path = unquote(self.path)
        pre = "/IBSng/util/show_multistr.php"
        if path.startswith(pre):
            val = path[len(pre):].lstrip("?")
            if val.startswith("str="):
                val = val[4:]
            else:
                val = ""
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(200, "<html><head><title>IBSng</title></head><body>%s</body></html>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
