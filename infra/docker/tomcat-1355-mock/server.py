#!/usr/bin/env python3
"""Tomcat jsp-examples snoop.jsp request URI XSS mock (CVE-2007-1355).

TOMCAT1355_MODE:
  vuln       /jsp-examples/snp/snoop.jsp prints the request URI unencoded ("Request URI: ...")
  patched    the request URI is HTML-escaped
  echo       honeypot: every path prints the raw request line (no snoop page)
Any other path answers 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TOMCAT1355_MODE", "patched")
PAGE = ("<html><body><h1> Request Information </h1><font size=\"4\"> JSP Request Method: GET "
        "<br> Request URI: %s <br></font></body></html>")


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
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % self.path)
            return
        if self.path.split(";")[0] != "/jsp-examples/snp/snoop.jsp":
            self._send(404, "<html><body><h1>HTTP Status 404</h1></body></html>")
            return
        uri = self.path
        if MODE != "vuln":
            uri = html.escape(uri)
        self._send(200, PAGE % uri)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
