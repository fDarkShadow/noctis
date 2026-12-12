#!/usr/bin/env python3
"""Servlet container '/WEB-INF./' trailing-dot disclosure mock.

vuln    — serves the web.xml descriptor for /WEB-INF./web.xml and /web-inf./web.xml on the
          root context; plain /WEB-INF/web.xml is refused (404), as on a real container.
patched — every WEB-INF request (plain or trailing-dot) is refused with 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WEBINFDOT_MODE", "patched") == "vuln"

WEBXML_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<web-app xmlns="http://java.sun.com/xml/ns/j2ee" version="2.4">\n'
    '  <servlet>\n'
    '    <servlet-name>default</servlet-name>\n'
    '    <servlet-class>example.DefaultServlet</servlet-class>\n'
    '  </servlet>\n'
    '</web-app>\n'
)

LEAKY_PATHS = ("/WEB-INF./web.xml", "/web-inf./web.xml")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VULN_MODE and self.path in LEAKY_PATHS:
            self._send(200, WEBXML_BODY, "application/xml")
        elif self.path == "/":
            self._send(200, "<html><body>Application server</body></html>", "text/html")
        else:
            self._send(404, "<html><body><h2>404 Not Found</h2></body></html>", "text/html")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
