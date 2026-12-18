#!/usr/bin/env python3
"""D-Link DSL router web interface mock (no CVE).

DLINKDSLD_MODE
  vuln     GET / -> 200, Server: Boa, "<title>D-Link DSL-2750B</title>" + firmware version
  webproc  only GET /cgi-bin/webproc answers: 401 Basic realm="DSL-2640B", Server: micro_httpd
  webaccess  GET / -> 200, Server: Linux, WEBACCESS/1.0, DSL-2640U + D-Link page
  login    GET / redirects to /page/login/login.html ("DSL Router" page + D-Link Systems copyright)
  patched  nothing recognisable (404)
  echo     every path returns the vuln page (the control request must suppress it)
  partial  Server: Boa, 200 page without a D-Link DSL fingerprint
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DLINKDSLD_MODE", "patched")
HOME = ("<html><head><title>D-Link DSL-2750B</title></head><body>"
        "Product Page: DSL-2750B Firmware Version : EU_1.05</body></html>")
LOGIN = ("<html><head><title>Login</title></head><body>DSL Router"
         "<div>Copyright 2012 D-Link Systems, Inc.</div></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, server="Boa/0.94.14rc21", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Server", server)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, HOME)
        if MODE == "vuln" and path == "/":
            return self._send(200, HOME)
        if MODE == "webproc" and path == "/cgi-bin/webproc":
            return self._send(401, "Unauthorized", "micro_httpd",
                              [("WWW-Authenticate", 'Basic realm="DSL-2640B"')])
        if MODE == "webaccess" and path == "/":
            return self._send(200, "<html><body>D-Link</body></html>", "Linux, WEBACCESS/1.0, DSL-2640U")
        if MODE == "login":
            if path == "/":
                return self._send(302, "", extra=[("Location", "/page/login/login.html")])
            if path == "/page/login/login.html":
                return self._send(200, LOGIN)
        if MODE == "partial" and path == "/":
            return self._send(200, "<html><head><title>Router</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
