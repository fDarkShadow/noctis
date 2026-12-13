#!/usr/bin/env python3
"""Advanced Image Hosting report.php img_id XSS mock.

AIH_MODE:
  vuln     /report.php?img_id=<value> echoes the value unencoded
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("AIH_MODE", "patched")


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
        if path.split("?")[0] == "/index.php":
            return self._send(200, "<html><title>Image Hosting</title><p>Powered by: <a href=\"#\">AIH Pro</a> >AIH</p></html>")
        if path.startswith("/report.php?img_id="):
            val = path[len("/report.php?img_id="):]
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(200, "<html><form><input name=\"img_id\" value=\"%s\"></form></html>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
