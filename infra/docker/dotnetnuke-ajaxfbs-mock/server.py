#!/usr/bin/env python3
"""DotNetNuke ajaxfbs file browser mock (no CVE).

DNN_MODE
  vuln      /DesktopModules/FlashSlide/ajaxfbs/browser.html returns the file browser page
  patched   the page is removed (404)
  catchall  every path answers 200 with the file browser text
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DNN_MODE", "patched")
PAGE = "<html><body>Select a folder or type the name and click to create the folder</body></html>"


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
        path = self.path.split("?", 1)[0]
        if MODE == "catchall" or (MODE == "vuln" and path == "/DesktopModules/FlashSlide/ajaxfbs/browser.html"):
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
