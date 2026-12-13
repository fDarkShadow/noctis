#!/usr/bin/env python3
"""Mock for the Zingiri Tickets plugin log.txt disclosure.

ZINGIRI_TICKETS_MODE
  vuln    : /wordpress/wp-content/plugins/zingiri-tickets/log.txt serves the log.
  patched : the log is not served (404).
  blanket : the log content for every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZINGIRI_TICKETS_MODE", "patched")
LOG = "Array\n(\n    [id] => 1\n    [group_id] => 2\n    [dept_id] => 1\n    [email] => user@example.test\n    [passwd] => 5f4dcc3b5aa765d61d8327deb882cf99\n)\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "blanket":
            self._send(200, LOG)
        elif MODE == "vuln" and self.path == "/wordpress/wp-content/plugins/zingiri-tickets/log.txt":
            self._send(200, LOG)
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
