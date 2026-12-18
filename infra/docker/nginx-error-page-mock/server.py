#!/usr/bin/env python3
"""nginx error-page mock (no CVE).

NGINXEP_MODE
  vuln     / answers 200 with a page, unknown paths answer nginx's own 404 page ("nginx/1.18.0" footer)
  patched  unknown paths answer a different server's 404 page (no nginx footer)
  partial  centred footer without the nginx name (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NGINXEP_MODE", "patched")

NGINX_404 = (
    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
    "<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.18.0</center>\r\n</body>\r\n</html>\r\n"
)
OTHER_404 = (
    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
    "<center><h1>404 Not Found</h1></center>\r\n<hr><center>lighttpd</center>\r\n</body>\r\n</html>\r\n"
)
HOME = "<html><head><title>Welcome</title></head><body>Hello</body></html>"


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
        if self.path == "/":
            return self._send(200, HOME)
        if MODE == "vuln":
            return self._send(404, NGINX_404)
        if MODE == "partial":
            return self._send(404, OTHER_404.replace("lighttpd", "web"))
        return self._send(404, OTHER_404)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
