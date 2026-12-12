#!/usr/bin/env python3
"""WordPress wp-cron.php — target for wordpress/CVE-2023-22622.

CRON_MODE:
  vuln      /wp-cron.php answers 200 text/html with an empty body; other paths 404.
  patched   wp-cron.php blocked: 403; other paths 404.
  catchall  every path answers 200 text/html with an empty body (control must suppress it).
  nonempty  wp-cron.php answers 200 text/html with a page body (not a live cron runner).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CRON_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _any(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, "")
        elif MODE == "vuln" and path == "/wp-cron.php":
            self._send(200, "")
        elif MODE == "nonempty" and path == "/wp-cron.php":
            self._send(200, "<html><body>Welcome</body></html>")
        elif MODE == "patched" and path == "/wp-cron.php":
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    do_GET = _any
    do_POST = _any
    do_HEAD = _any


if __name__ == "__main__":
    serve(Handler, HTTPServer)
