#!/usr/bin/env python3
"""ManageEngine SupportCenter Plus HomePage.do fromCustomer script injection mock.

SCP_XSS_MODE:
  vuln     /HomePage.do writes fromCustomer unescaped into an inline script
  patched  fromCustomer is HTML/JS-escaped
  echo     honeypot: any path answers 200 with a SupportCenter Plus page and reflects the parameter
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SCP_XSS_MODE", "patched")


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

    @staticmethod
    def _page(q):
        return ("<html><head><title>ManageEngine SupportCenter Plus</title></head><body>"
                "<h1 class=\"t\">ManageEngine SupportCenter Plus</h1>"
                "<script>var fromCustomer = '%s';</script></body></html>" % q)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("fromCustomer", [""])[0]
        if MODE == "echo":
            return self._send(200, self._page(q))
        if u.path != "/HomePage.do":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, self._page(q))
        self._send(200, self._page(html.escape(q)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
