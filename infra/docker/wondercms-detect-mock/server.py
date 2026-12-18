#!/usr/bin/env python3
"""WonderCMS detection mock (no CVE).

WCD_MODE:
  vuln     /wondercms/nonexistent.php: 404 page of WonderCMS
  patched  generic 404 everywhere
  echo     every path answers 200 with a generic page (must stay clean)
  partial  /wondercms/nonexistent.php: 404 page without the WonderCMS name (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("WCD_MODE", "patched")
PAGE = '<html><head><meta name="robots" content="404"><title>404</title></head><body><h1>Sorry, page not found. :(</h1><footer>Powered by WonderCMS</footer></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "<html><body>Hello %s</body></html>" % path
        elif path == "/wondercms/nonexistent.php" and MODE == "vuln":
            code, body = 404, PAGE
        elif path == "/wondercms/nonexistent.php" and MODE == "partial":
            code, body = 404, PAGE.replace("WonderCMS", "Site")
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
