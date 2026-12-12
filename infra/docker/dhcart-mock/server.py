#!/usr/bin/env python3
"""DHCart mock — order.php reflected XSS (domain parameter).

Environment:
  DHCART_MODE   vuln | patched (domain HTML-encoded) | echo (TN: echoes the raw request line)
  DHCART_DIR    install path ("" = web root by default)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("DHCART_MODE", "patched")
DIR = os.environ.get("DHCART_DIR", "").rstrip("/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            # TN: answers every request 200 and echoes the raw (decoded) request line
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % unquote(self.path))
        u = urlsplit(self.path)
        if u.path != DIR + "/order.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        dom = q.get("domain", [""])[0]
        shown = dom if MODE == "vuln" else html.escape(dom)
        self._send(200, "<html><body><h1>Order</h1><p>Domain check: %s</p>"
                        "</body></html>" % shown)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
