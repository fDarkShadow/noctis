#!/usr/bin/env python3
"""WordPress IWantOneButton updateAJAX.php post_id XSS mock (no CVE).

WIB_MODE
  vuln      updateAJAX.php of the plugin (also under /wordpress) reflects post_id unescaped; other pages do not reflect it
  patched   post_id is HTML-escaped
  catchall  every request reflects post_id unescaped (the absent-page control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WIB_MODE", "patched")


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
        u = urlsplit(self.path)
        name = parse_qs(u.query).get("post_id", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>" + name + "</html>")
        if u.path in ("/wp-content/plugins/iwant-one-ihave-one/updateAJAX.php", "/wordpress/wp-content/plugins/iwant-one-ihave-one/updateAJAX.php"):
            shown = name if MODE == "vuln" else html.escape(name)
            return self._send(200, "<html>" + shown + "</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
