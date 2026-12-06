#!/usr/bin/env python3
"""Mock Advantech B+B SmartWorx MESR901 web interface — CVE-2017-7909.

  vuln    : /network.html is served to anonymous clients (login enforced only by
            page JavaScript), carrying the network settings form.
  patched : the same request is redirected to /login.html (server-side check).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MESR901_MODE", "patched") == "vuln"

NETWORK_PAGE = (
    "<html><head><title>MESR901 Network</title></head><body>"
    '<form action="/cgi-bin/network.cgi" onsubmit="return validateIPAddrAndGateway(this)">'
    '<input type="radio" name="dhcp" value="1"> I want DHCP to setup the network<br>'
    'Default gateway: <INPUT NAME="default_gateway" TYPE="text" VALUE="192.168.1.1" CLASS="in">'
    "</form></body></html>"
)
LOGIN_PAGE = "<html><body><form action='/login.cgi'>Password: <input type='password'></form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/network.html":
            if VULN_MODE:
                self._send(200, NETWORK_PAGE)
            else:
                self._send(302, "", headers=[("Location", "/login.html")])
        elif self.path == "/login.html":
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
