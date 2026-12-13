#!/usr/bin/env python3
# Mock for IBM Web Content Manager (WebSphere Portal) CVE-2013-6735: the
# /wps/wcm/connect/<library> path segment is placed in an XPath predicate.
# Vuln mode:    a segment of the form  ' or 'A'='B  is evaluated: a true
#               predicate answers 302 -> /wps/wcm/webinterface/login/login.jsp,
#               a false one (and any other unknown library) answers 404.
# Patched mode: the segment is treated as a literal library name -> always 404.
# Redirect mode: false-positive guard — EVERY /wps/wcm/connect/ path answers 302
#               to the login page (the false-predicate request must be 404).
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IBM_WCM_6735_MODE", "patched")
PREFIX = "/wps/wcm/connect/"
LOGIN = "/wps/wcm/webinterface/login/login.jsp"
INJ = re.compile(r"^' or '([^']*)'='([^']*)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self):
        self._send(302, "", {"Location": LOGIN})

    def do_GET(self):
        raw = self.path.split("?")[0]
        if not raw.startswith(PREFIX):
            return self._send(404, "Not found")
        seg = urllib.parse.unquote(raw[len(PREFIX):])
        if MODE == "redirect":
            return self._login()
        if MODE == "vuln":
            m = INJ.match(seg)
            if m and m.group(1) == m.group(2):
                return self._login()
        self._send(404, "<html><body>Content not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
