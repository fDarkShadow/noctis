#!/usr/bin/env python3
"""BlackCat CMS cattranslate.php msg XSS mock.

BLACKCAT_MODE:
  vuln     cattranslate.php?msg=<value> echoes the decoded value unencoded inside <data>
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("BLACKCAT_MODE", "patched")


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
        if self.path == "/backend/start/index.php":
            return self._send(200, "<html><title>Admin</title><div>Welcome to >Black Cat CMS</div></html>")
        pre = "/modules/lib_jquery/plugins/cattranslate/cattranslate.php?msg="
        if self.path.startswith(pre):
            val = unquote(self.path[len(pre):])
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(200, "<data>%s</data>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
