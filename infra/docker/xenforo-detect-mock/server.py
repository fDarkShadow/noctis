#!/usr/bin/env python3
"""XenForo detection mock (no CVE).

XFD_MODE
  vuln     /forum/index.php carries the footer credit
  ctx      /xf/ (directory URL only; index.php is 404) carries the inline script marker
  patched  nothing served (404)
  echo     every path returns the footer-credit page (the absent-page control must suppress it)
  partial  /forum/index.php: 200 page without any marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("XFD_MODE", "patched")
FRONT = "<html><body><footer><a href=\"https://xenforo.com\" class=\"u-concealed\">Forum software by XenForo</a></footer></body></html>"
INLINE = "<html><body><script>jQuery.extend(true, XenForo, {\"visitor\": 0});</script></body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, FRONT)
        if MODE == "vuln" and path == "/forum/index.php":
            return self._send(200, FRONT.replace("Forum software by XenForo", "Forum software by XenForo&reg;"))
        if MODE == "ctx" and path == "/xf/":
            return self._send(200, INLINE)
        if MODE == "partial" and path == "/forum/index.php":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
