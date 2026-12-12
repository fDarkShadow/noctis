#!/usr/bin/env python3
"""SonicWALL SOHO URL XSS mock (CVE-2005-1006).

SW_MODE:
  vuln     every unknown path answers a 200 SonicWALL page printing the decoded path raw
  patched  the path is HTML-encoded
  echo     honeypot: prints the decoded path raw but with no SonicWALL wording
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        p = unquote(self.path)
        if MODE == "patched":
            p = html.escape(p)
        brand = "" if MODE == "echo" else "SonicWALL "
        body = ("<html><head><title>%sInternet Security Appliance</title></head><body>"
                "<p>Page not found: %s</p></body></html>" % (brand, p)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
