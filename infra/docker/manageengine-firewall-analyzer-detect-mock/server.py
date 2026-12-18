#!/usr/bin/env python3
"""ManageEngine Firewall Analyzer detection mock (no CVE).

MEFA_MODE
  vuln     / carries the ">Firewall Analyzer<" heading and a cachestart build
  login    / only the login page /apiclient/ember/Login.jsp carries the product markers
  patched  / nothing identifies the product (404)
  echo     / every path answers the home page (the absent-path control must suppress it)
  partial  / login page names the product but lacks the tag line and copyright
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MEFA_MODE", "patched")
HOME = '<html><head><script src="/cachestart/12300/cacheend/app.js"></script></head><body><h1>>Firewall Analyzer<</h1></body></html>'
LOGIN = ('<html><head><title>Firewall Analyzer</title></head>\n<body>\n<p>Firewall Log Analytics Software from ManageEngine</p>\n'
         '<div>Copyright &copy; 2022, ZOHO Corp.</div>\n</body></html>')
PARTIAL = "<html><head><title>Firewall Analyzer</title></head><body>Welcome</body></html>"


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
            return self._send(200, HOME)
        if path == "/" and MODE == "vuln":
            return self._send(200, HOME)
        if path == "/apiclient/ember/Login.jsp":
            if MODE in ("vuln", "login"):
                return self._send(200, LOGIN)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
