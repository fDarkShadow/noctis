#!/usr/bin/env python3
"""ECoder edit.php mode XSS mock.

ECODER_MODE:
  vuln     /edit.php?editor=&mode=<value> echoes the value unencoded
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ECODER_MODE", "patched")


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
        path = unquote(self.path)
        if path == "/":
            return self._send(200, "<html><head><title>ecoder</title></head></html>")
        pre = "/edit.php?editor=&mode="
        if path.startswith(pre):
            val = path[len(pre):]
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(200, "<html><form><input name=\"mode\" value=\"%s\"></form></html>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
