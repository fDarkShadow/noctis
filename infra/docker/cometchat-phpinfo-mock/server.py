#!/usr/bin/env python3
"""CometChat chatrooms phpinfo mock (no CVE).

COMET_MODE
  vuln      /cometchat/modules/chatrooms/chatrooms.php?action=phpinfo returns the phpinfo page
  patched   the action is gone (404)
  catchall  every path returns the phpinfo page with a CometChat title (the unknown-action control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("COMET_MODE", "patched")
HOME = "<html><head><title>CometChat</title></head><body>chat</body></html>"
INFO = "<html><head><title>phpinfo()</title></head><body>PHP Version 5.3.10</body></html>"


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
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            self._send(200, HOME if path.endswith("index.html") else INFO)
        elif path == "/cometchat/index.html":
            self._send(200, HOME)
        elif path == "/cometchat/modules/chatrooms/chatrooms.php" and query == "action=phpinfo" and MODE == "vuln":
            self._send(200, INFO)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
