#!/usr/bin/env python3
"""Mock for the IBM WebSphere Portal WCM login page XSS (CVE-2010-0714).

Modes (IBM_WCM_0714_MODE):
  vuln     the query string is written back raw into login.jsp.
  echo     reflector: login.jsp raw AND every other path echoes the query (TN: witness).
  patched  the query string is HTML-encoded.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IBM_WCM_0714_MODE", "patched")
LOGIN = "/wps/wcm/webinterface/login/login.jsp"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.unquote(u.query)
        if u.path == LOGIN:
            shown = q if MODE in ("vuln", "echo") else html.escape(q)
            self._send(200, "<html><head><title>IBM Web Content Management - Login</title></head>"
                       f'<body><form action="{LOGIN}?{shown}">Log in</form></body></html>')
        elif MODE == "echo":
            self._send(200, "<html><body>" + q + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
