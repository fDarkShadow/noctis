#!/usr/bin/env python3
"""Caucho Resin for Windows CVE-2007-2440 mock: '/%20..\\WEB-INF/web.xml' disclosure.

RESIN_MODE:
  vuln        both '/%20..\\WEB-INF/web.xml' and '/%20..\\web-inf/web.xml' serve the descriptor
  vuln_lower  only the lower-case '/%20..\\web-inf/web.xml' variant serves it
  plain       plain /WEB-INF/web.xml is served too (plain exposure, not the bypass → no finding)
  blanket     any URL containing "web.xml" serves the descriptor (honeypot: control suppresses)
  patched     404 whose error page quotes a web.xml example
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RESIN_MODE", "patched")

WEB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://java.sun.com/xml/ns/javaee" version="2.5">
  <context-param><param-name>secret</param-name><param-value>NOCTIS_SECRET_MUST_NOT_LEAK</param-value></context-param>
  <servlet>
    <servlet-name>main</servlet-name>
    <servlet-class>example.Main</servlet-class>
  </servlet>
</web-app>
"""

NOT_FOUND = """<html><body><h1>404 Not Found</h1>
<pre>
<web-app>
  <servlet>example</servlet>
</web-app>
</pre></body></html>
"""

UPPER = "/%20..\\WEB-INF/web.xml"
LOWER = "/%20..\\web-inf/web.xml"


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
        # raw request target: http.server keeps it verbatim (backslash, %20)
        p = self.path
        if (
            (MODE == "vuln" and p in (UPPER, LOWER))
            or (MODE == "vuln_lower" and p == LOWER)
            or (MODE == "plain" and p in ("/WEB-INF/web.xml", UPPER, LOWER))
            or (MODE == "blanket" and "web.xml" in p.lower())
        ):
            self._send(200, WEB_XML, "text/xml")
        elif p == "/":
            self._send(200, "<html><body>Resin</body></html>")
        else:
            self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
