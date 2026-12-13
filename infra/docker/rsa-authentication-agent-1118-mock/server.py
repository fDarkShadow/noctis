#!/usr/bin/env python3
"""RSA Authentication Agent for Web IISWebAgentIF.dll XSS mock (CVE-2005-1118).

RSA1118_MODE:
  vuln     /WebID/IISWebAgentIF.dll prints the postdata parameter unencoded in the SecurID page
  patched  the value is HTML-encoded
  echo     honeypot: every path prints every query value unencoded and the SecurID title (the witness must suppress it)
  other    not an RSA agent: the page lacks the SecurID title
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("RSA1118_MODE", "patched")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<HTML><TITLE>RSA SecurID Web Agent</TITLE><BODY>%s</BODY></HTML>" % " ".join(params.values()))
            return
        if parts.path != "/WebID/IISWebAgentIF.dll":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        val = params.get("postdata", "")
        if MODE == "patched":
            val = html.escape(val)
        title = "Welcome" if MODE == "other" else "RSA SecurID Web Agent"
        self._send(200, "<HTML><TITLE>%s</TITLE><BODY><form><input type=hidden name=postdata value=\"%s\"></form></BODY></HTML>" % (title, val))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
