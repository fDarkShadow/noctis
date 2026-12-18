#!/usr/bin/env python3
"""UPB mock — /upb/index.php page and /upb/chat/send.php?css=<value>.

UPC_MODE:
  vuln     css is printed raw into the result page
  patched  css is HTML-escaped
  always   every request returns a page mirroring the raw request line (echo/honeypot, must stay clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("UPC_MODE", "patched")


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
        if MODE == "always":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        u = urlsplit(self.path)
        if u.path == "/upb/index.php":
            return self._send(200, "<html><body>Powered by UPB</body></html>")
        if u.path == "/upb/chat/send.php":
            v = ""
            for kv in u.query.split("&"):
                if kv.startswith("css="):
                    v = unquote(kv[4:])
            if MODE != "vuln":
                v = html.escape(v)
            return self._send(200, "<html><body>chat: %s</body></html>" % v)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
