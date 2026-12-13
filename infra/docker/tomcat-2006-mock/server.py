#!/usr/bin/env python3
"""Apache Tomcat TroubleShooter example servlet mock (CVE-2002-2006).

TOMCAT_2006_MODE:
  vuln       /examples/servlet/TroubleShooter answers the example servlet page
  patched    examples webapp removed: 404
  reflector  honeypot: every path answers the TroubleShooter page, so the absent-servlet
             control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOMCAT_2006_MODE", "patched")

PAGE = ("<html><head><title>TroubleShooter Servlet Output</title></head><body>"
        "<h1>TroubleShooter Servlet Output</h1>"
        "<form action=\"TroubleShooter\" method=\"POST\">"
        "<input type=\"hidden\" name=\"hiddenValue\" value=\"This is a hidden value\">"
        "<input type=\"submit\" value=\"Submit\"></form>"
        "<p>Server name: localhost<br>Servlet path: /servlet/TroubleShooter</p></body></html>")

NOT_FOUND = ("<html><head><title>Apache Tomcat/4.0.3 - Error report</title></head><body>"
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
        uri = self.path.split("?", 1)[0]
        if MODE == "reflector" or (MODE == "vuln" and uri == "/examples/servlet/TroubleShooter"):
            self._send(200, PAGE)
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
