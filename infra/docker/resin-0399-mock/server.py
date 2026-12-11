#!/usr/bin/env python3
"""Caucho Resin '/.jsp/WEB-INF/web.xml' disclosure mock (CVE-2001-0399).

RESIN_MODE:
  vuln        /.jsp/WEB-INF/web.xml serves the descriptor
  vuln_lower  only /.jsp/web-inf/web.xml serves it (case-insensitive FS shape)
  plain       /WEB-INF/web.xml is served directly (webapp dir published): the
              bypass is not what leaks it, so no finding
  blanket     any URL containing ".jsp/" and "web-inf/web.xml" (any case) gets the
              descriptor, plain /WEB-INF/web.xml stays 404:
              the absent-file control must suppress the finding
  patched     WEB-INF protected: 404 whose error page quotes XML
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RESIN_MODE", "patched")

WEB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">
  <context-param>
    <param-name>db.password</param-name>
    <param-value>NOCTIS_SECRET_MUST_NOT_LEAK</param-value>
  </context-param>
  <servlet>
    <servlet-name>main</servlet-name>
    <servlet-class>com.example.MainServlet</servlet-class>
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
        path = self.path.split("?", 1)[0]
        hit = False
        if MODE == "vuln":
            hit = path == "/.jsp/WEB-INF/web.xml"
        elif MODE == "vuln_lower":
            hit = path == "/.jsp/web-inf/web.xml"
        elif MODE == "plain":
            hit = path in ("/WEB-INF/web.xml", "/.jsp/WEB-INF/web.xml")
        elif MODE == "blanket":
            hit = ".jsp/" in path.lower() and "web-inf/web.xml" in path.lower()
        if hit:
            self._send(200, WEB_XML, "application/xml")
        else:
            self._send(404, NOT_FOUND)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
