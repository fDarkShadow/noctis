#!/usr/bin/env python3
"""ManageEngine ServiceDesk Plus MSP web interface detected mock (no CVE).

SDPMSP_MODE
  vuln     login page with the version in the header link and a build number in a static resource
  vuln2    login page with the version in the JavaScript form only
  nover    login page without any version or build number (both read unknown)
  patched  nothing answers (404)
  echo     every path answers with the login page (honeypot; the control must suppress it)
  partial  200 page with the title but without the j_security_check form (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SDPMSP_MODE", "patched")
TITLE = "<title>ManageEngine ServiceDesk Plus - MSP</title>"
FORM = '<form action="j_security_check" method="post"></form>'
PAGE = ("<html><head>" + TITLE + '<link href="/styles/style.css?9306" rel="stylesheet"></head><body>' + FORM +
        "<a href=\"#\">ManageEngine ServiceDesk Plus - MSP</a><span>&nbsp;&nbsp;|&nbsp;&nbsp;9.3</span></body></html>")
PAGE2 = ("<html><head>" + TITLE + "</head><body>" + FORM +
         "<script>show('ManageEngine ServiceDesk Plus - MSP','https://www.manageengine.com/products','9.4');</script></body></html>")
NOVER = "<html><head>" + TITLE + "</head><body>" + FORM + "</body></html>"
PARTIAL = "<html><head>" + TITLE + "</head><body>Welcome</body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            pages = {"vuln": PAGE, "vuln2": PAGE2, "nover": NOVER, "partial": PARTIAL}
            if MODE in pages:
                return self._send(200, pages[MODE])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
