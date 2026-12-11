#!/usr/bin/env python3
"""Jenkins lower-case /web-inf/web.xml disclosure mock (CVE-2018-1000068).

JENKINS_MODE:
  vuln       /web-inf/web.xml (lower case) serves the descriptor, /WEB-INF/web.xml is 404
  plain      both spellings serve it (plain exposure, not the case bypass)
  blanket    any URL containing "web-inf/web.xml" in any case gets the descriptor
  patched    every spelling answers 404 with an error page quoting XML
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JENKINS_MODE", "patched")

WEB_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\r\n'
    '<web-app xmlns="http://java.sun.com/xml/ns/javaee" version="2.5">\r\n'
    "  <display-name>Jenkins v2.89.3</display-name>\r\n"
    "  <servlet>\r\n"
    "    <servlet-name>Stapler</servlet-name>\r\n"
    "    <servlet-class>org.kohsuke.stapler.Stapler</servlet-class>\r\n"
    "  </servlet>\r\n"
    "</web-app>\r\n"
)
NOT_FOUND = "<html><body><h1>404</h1><pre>\n<web-app>\n  <servlet>x</servlet>\n</web-app>\n</pre></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Jenkins", "2.89.3")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        lower = path == "/web-inf/web.xml"
        upper = path == "/WEB-INF/web.xml"
        if (MODE == "vuln" and lower) or (MODE == "plain" and (lower or upper)) or (
            MODE == "blanket" and "web-inf/web.xml" in path.lower()
        ):
            self._send(200, WEB_XML, "application/xml")
        elif path == "/":
            self._send(200, "<html><body>Jenkins</body></html>")
        else:
            self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
