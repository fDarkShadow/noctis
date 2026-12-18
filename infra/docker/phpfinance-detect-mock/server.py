#!/usr/bin/env python3
"""PHPFinance detection mock.

PFD_MODE:
  vuln     /phpfinance/index.php: page titled PHPFinance with the project link and a version line
  patched  /phpfinance/index.php: generic page
  echo     every path answers 200 and reflects the path (no title: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("PFD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            code, body = 200, "PHPFinance phpfinance.sourceforge.net %s" % path
        elif path == "/phpfinance/index.php" and MODE == "vuln":
            code, body = 200, ("<html><head><title>PHPFinance</title></head><body>"
                               "<a href=\"http://phpfinance.sourceforge.net\">PHPFinance</a> <b>Version : 0.7.1</b></body></html>")
        elif path == "/phpfinance/index.php":
            code, body = 200, "<html><head><title>Welcome</title></head><body>It works</body></html>"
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
