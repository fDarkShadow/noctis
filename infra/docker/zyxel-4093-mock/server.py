#!/usr/bin/env python3
"""ZyXEL RomPager /Forms/rpAuth_1 reflected XSS mock.

ZYXEL4093_MODE:
  vuln     Server: RomPager; /Forms/rpAuth_1 prints the query string unencoded in a "Message" page
  patched  the query is HTML-encoded
  echo     honeypot: every path prints the query unencoded (the witness request must suppress it)
  other    like vuln but the Server header is not RomPager
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ZYXEL4093_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Apache" if MODE == "other" else "RomPager/4.07 UPnP/1.0"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        query = unquote(parts.query)
        page = "<HTML><BODY><TABLE><TR><TD> Message </TD></TR><TR><TD>%s</TD></TR></TABLE></BODY></HTML>"
        if MODE == "echo":
            self._send(200, page % query)
            return
        if parts.path == "/":
            self._send(200, "<html><body>ZyXEL</body></html>")
        elif parts.path == "/Forms/rpAuth_1":
            self._send(200, page % (html.escape(query) if MODE == "patched" else query))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
