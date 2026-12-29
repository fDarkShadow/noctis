#!/usr/bin/env python3
# Mock of Quiter Gateway VerFacturaPDF (CVE-2025-40719, CVE-2025-40720), built from the advisory.
# QUITER_MODE: vuln | linked (customer-named application linked from the home page) | patched (escaped) | echo (every page reflects the query)
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("QUITER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        app = "/AcmeFacturaE" if MODE == "linked" else "/FacturaE"
        echo = "".join(q.values())
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % echo)
        if url.path == "/":
            link = '<a href="%s/">Invoices</a>' % app if MODE == "linked" else ""
            return self._send(200, "<html><body>%s</body></html>" % link)
        if url.path == app + "/VerFacturaPDF":
            if MODE == "patched":
                echo = html.escape(echo)
            return self._send(200, '<html><body><input type="hidden" value="%s"></body></html>' % echo)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
