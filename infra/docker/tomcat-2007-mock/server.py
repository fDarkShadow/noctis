#!/usr/bin/env python3
"""Apache Tomcat 3.2.x examples source.jsp mock (CVE-2002-2007).

TOMCAT_2007_MODE:
  vuln       /examples/jsp/source.jsp with a malformed query answers a directory listing
  patched    examples webapp removed: 404
  reflector  honeypot: every path answers the directory listing, so the absent-page
             control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOMCAT_2007_MODE", "patched")

LISTING = ("<html><head><title>Directory Listing</title></head><body>"
           "<h1>Directory Listing For /</h1><ul>"
           "<li>file: WEB-INF/</li><li>file: jsp/</li><li>file: index.html</li>"
           "</ul></body></html>")

SOURCE = "<html><body><pre>&lt;%@ page language=\"java\" %&gt;</pre></body></html>"

NOT_FOUND = ("<html><head><title>Apache Tomcat/3.2.4 - Error report</title></head><body>"
             "<h1>HTTP Status 404 - Not found</h1></body></html>")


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
        uri, _, query = self.path.partition("?")
        if MODE == "reflector":
            self._send(200, LISTING)
        elif MODE == "vuln" and uri == "/examples/jsp/source.jsp":
            if query in ("?", "/jsp/"):
                self._send(200, LISTING)
            else:
                self._send(200, SOURCE)
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
