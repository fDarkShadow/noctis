#!/usr/bin/env python3
"""Apache OFBiz forgotPassword/<view> override (CVE-2024-45195) mock.

vuln:    /webtools/control/forgotPassword/xmldsdump renders the login-protected
         "XML Data Export" screen for an anonymous request (title from
         PageTitleEntityExport, body replaced by the webtools decorator's
         "Web Tools Permission Error" label), like OFBiz < 18.12.16.
         A request carrying entityName (a data dump) gets a 500 instead, so a
         feed that regresses to writing a dump fails its TP.
patched: 18.12.16 checks the view's security first and answers with an error
         page ("An active login is required for view with name [xmldsdump]").
The direct /webtools/control/xmldsdump (no override) always serves the login page.
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("OFBIZ_45195_MODE", "patched") == "vuln"

EXPORT_PAGE = """<!DOCTYPE html>
<html lang="en"><head>
    <title>OFBiz: Web Tools: XML Data Export</title>
</head><body>
<div id="content-main-section">
<h3>Web Tools Permission Error</h3>
</div>
</body></html>"""

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head>
    <title>OFBiz: Web Tools: Login</title>
</head><body>
<form method="post" action="/webtools/control/login" name="loginform">
<input type="text" name="USERNAME"/><input type="password" name="PASSWORD"/>
</form></body></html>"""

ERROR_PAGE = """<html><head><title>OFBiz: Web Tools: Error</title></head><body>
<p>org.apache.ofbiz.webapp.control.RequestHandlerException: An active login is required for view with name [xmldsdump]</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/html;charset=UTF-8", location=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def _route(self, params):
        path = self.path.split("?")[0]
        if path == "/webtools/control/forgotPassword/xmldsdump":
            if not VULN_MODE:
                self._send(500, ERROR_PAGE)
            elif params.get("entityName"):
                self._send(500, "dump requested: this mock never writes a dump", "text/plain")
            else:
                self._send(200, EXPORT_PAGE)
        elif path.startswith("/webtools/control/"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, b"Not found", "text/plain")

    def do_GET(self):
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        self._route(parse_qs(query))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length > 0 else b""
        self._route(parse_qs(raw.decode("latin-1")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
