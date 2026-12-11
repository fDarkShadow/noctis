#!/usr/bin/env python3
"""Caucho Resin ';/WEB-INF/' resin-web.xml disclosure mock (CVE-2021-44138).

vuln           — /;/WEB-INF/resin-web.xml and /resin-doc/;/WEB-INF/resin-web.xml return the descriptor.
patched        — every WEB-INF request answers 404.
catch_all (container_env) — any path returns a descriptor (honeypot) → must stay clean.
plain_exposure (container_env) — /WEB-INF/resin-web.xml and the ';' variants are served → must stay clean.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RESIN_MODE", "patched")

WEBXML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<web-app xmlns="http://java.sun.com/xml/ns/j2ee" version="2.4">\n'
    '  <servlet>\n'
    '    <servlet-name>demo</servlet-name>\n'
    '    <servlet-class>example.Demo</servlet-class>\n'
    '  </servlet>\n'
    '</web-app>\n'
)
NOT_FOUND = "<html><body><h1>404 Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        if MODE == "catch_all":
            self._send(200, WEBXML, "application/xml")
        elif MODE == "plain_exposure" and path in (
                "/WEB-INF/resin-web.xml", "/;/WEB-INF/resin-web.xml"):
            self._send(200, WEBXML, "application/xml")
        elif MODE == "vuln" and path in (
                "/;/WEB-INF/resin-web.xml", "/resin-doc/;/WEB-INF/resin-web.xml"):
            self._send(200, WEBXML, "application/xml")
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
