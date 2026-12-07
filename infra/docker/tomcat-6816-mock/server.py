#!/usr/bin/env python3
# Apache Tomcat mock for CVE-2016-6816.
# Vulnerable Tomcat (7.0.0-7.0.72, 8.0.0-8.0.38, 8.5.0-8.5.6, 9.0.0.M1-M11) accepts the
# invalid characters '{' and '}' in the request line and answers normally (200 for /).
# Patched Tomcat rejects the request line with a 400 error report page.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("TOMCAT_6816_MODE", "patched") == "vuln"

WELCOME = (
    "<!DOCTYPE html><html><head><title>Apache Tomcat/8.0.36</title></head><body>"
    "<h2>If you're seeing this, you've successfully installed Tomcat. Congratulations!</h2>"
    "<img src=\"tomcat.gif\" alt=\"\"/><p>Apache Software Foundation "
    "<a href=\"http://tomcat.apache.org/\">tomcat.apache.org</a></p></body></html>\n"
)
BAD_REQUEST = (
    "<!DOCTYPE html><html><head><title>Apache Tomcat/8.0.39 - Error report</title></head>"
    "<body><h1>HTTP Status 400 - Bad Request</h1><hr/>"
    "<h3>Apache Tomcat/8.0.39</h3></body></html>\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline
        if ("{" in raw or "}" in raw) and not VULN_MODE:
            self._send(400, BAD_REQUEST)
        elif self.path.split("?", 1)[0] == "/":
            self._send(200, WELCOME)
        else:
            self._send(404, "<html><body><h1>HTTP Status 404</h1><h3>Apache Tomcat/8.0.36</h3></body></html>\n")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
