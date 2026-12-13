#!/usr/bin/env python3
"""NaviCOPA Web Server banner mock.

NAVICOPA_MODE:
  vuln     Server: InterVations NaviCOPA Version 3.01 (2008)
  patched  Server: InterVations NaviCOPA Version 3.02 (2010)
  echo     look-alike: version 3.01 but dated 2010 (not before 2009)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NAVICOPA_MODE", "patched")
BANNERS = {
    "vuln": "InterVations NaviCOPA Web Server Version 3.01 (2008)",
    "patched": "InterVations NaviCOPA Web Server Version 3.02 (2010)",
    "echo": "InterVations NaviCOPA Web Server Version 3.01 (2010)",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>NaviCOPA</body></html>"
        self.send_response(200)
        self.send_header("Server", BANNERS.get(MODE, BANNERS["patched"]))
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
