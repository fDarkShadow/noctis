#!/usr/bin/env python3
"""Mock for the Websense Triton certificateDone.jsp%22 source disclosure.

TRITON_MODE
  vuln    : /triton/login/pages/certificateDone.jsp%22 returns the JSP source.
  patched : the page is executed (HTML output) / the quote is refused.
  blanket : JSP source for every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TRITON_MODE", "patched")
SOURCE = '<%@page import="com.websense.java.eip.client.login.BBLogin"%>\n<html><body><%= BBLogin.status() %></body></html>\n'
HTML = "<html><body>Certificate installed</body></html>"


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
        if MODE == "blanket":
            self._send(200, SOURCE, "text/plain")
        elif MODE == "vuln" and self.path == "/triton/login/pages/certificateDone.jsp%22":
            self._send(200, SOURCE, "text/plain")
        elif self.path == "/triton/login/pages/certificateDone.jsp":
            self._send(200, HTML)
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
