#!/usr/bin/env python3
"""Outlook Web Access 2003 mock — CVE-2005-0420 (owalogon.asp 'url' injection).

/exchweb/bin/auth/owalogon.asp copies the url parameter into the hidden
"destination" field of the logon form posted to owaauth.dll. The user is sent
to that destination after logging in.

OWA_MODE:
  vuln     the url value is written into the form unchanged.
  patched  the url value is HTML-encoded and restricted to local paths: an
           absolute URL is replaced by the default destination.
"""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("OWA_MODE", "patched") == "vuln"

PAGE = ('<HTML><HEAD><TITLE>Microsoft Outlook Web Access</TITLE></HEAD><BODY>'
        '<FORM action="/exchweb/bin/auth/owaauth.dll" method="post" name="logonForm">'
        '<INPUT type="hidden" name="destination" value="%s">'
        '<INPUT type="text" name="username"><INPUT type="password" name="password">'
        '</FORM></BODY></HTML>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/exchweb/bin/auth/owalogon.asp":
            url = parse_qs(u.query).get("url", ["/exchange/"])[0]
            if not VULN:
                url = "/exchange/" if "://" in url else escape(url)
            return self._send(200, PAGE % url)
        return self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
