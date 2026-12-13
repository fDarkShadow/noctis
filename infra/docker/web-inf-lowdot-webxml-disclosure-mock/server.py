#!/usr/bin/env python3
"""WEB-INf. (mixed case, trailing dot) web.xml disclosure mock.

WEBINF_MODE:
  vuln     /WEB-INf./web.xml returns the deployment descriptor, /WEB-INF/web.xml is hidden (404)
  patched  neither path returns the descriptor
  echo     honeypot: every path returns a web.xml
  blanket  every path except /WEB-INF/web.xml (404) returns a web.xml, so the control request catches it
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WEBINF_MODE", "patched")
XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>\r\n'
    b'<web-app xmlns="http://java.sun.com/xml/ns/javaee" version="3.0">\r\n'
    b"  <servlet>\r\n    <servlet-name>app</servlet-name>\r\n  </servlet>\r\n"
    b"</web-app>\r\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo" or (MODE == "blanket" and path != "/WEB-INF/web.xml"):
            return self._send(200, XML, "text/xml")
        if MODE == "vuln" and path == "/WEB-INf./web.xml":
            return self._send(200, XML, "text/xml")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
