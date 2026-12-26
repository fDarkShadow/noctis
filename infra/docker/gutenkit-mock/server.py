#!/usr/bin/env python3
"""GutenKit install-active-plugin route: vuln (2.1.0), patched (2.1.1), catch-all, other site."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("GUTENKIT_MODE", "patched")
BASE = os.environ.get("GUTENKIT_BASE", "")
ROUTE = "/gutenkit/v1/install-active-plugin"
VULN = '{"success":false,"data":"Failed to download plugin. Error: No URL Provided."}'
FIXED = '{"success":false,"data":"You do not have permission to install plugins."}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        url = urlsplit(self.path)
        plain = url.path == BASE + "/" and url.query == "rest_route=" + ROUTE
        pretty = url.path == BASE + "/wp-json" + ROUTE
        if MODE == "catchall":  # echoes the request inside a page
            return self._send(200, "<html>%s Failed to download plugin. Error: x</html>" % self.path, "text/html")
        if MODE == "plain" and plain or MODE == "vuln" and (plain or pretty):
            return self._send(200, VULN)
        if MODE == "patched" and (plain or pretty):
            return self._send(200, FIXED)
        self._send(404, '{"code":"rest_no_route","message":"No route was found"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
