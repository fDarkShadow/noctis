#!/usr/bin/env python3
"""Oracle 9iAS OJSP demo mock — generated servlet source under _pages (CVE-2002-0565).

ORACLE_MODE:
  vuln      the demo JSP and the Java source generated from it are both served
  patched   the demo JSP is served, the generated source is not (404)
  absent    no OJSP demos installed (404 everywhere)
  catchall  every path answers 200 with a page that carries both markers
            (honeypot / soft-404; no finding expected)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ORACLE_MODE", "patched")
SERVER = "Oracle9iAS/9.0.2 Oracle HTTP Server OJSP/1.1.2"
JSP = "/demo/ojspext/events/index.jsp"
JAVA = "/demo/ojspext/events/_pages/_demo/_ojspext/_events/_index.java"

JSP_BODY = "<html><body><h1>Events</h1>This page has been accessed 12 times.</body></html>"
JAVA_BODY = """package _demo._ojspext._events;

import oracle.jsp.runtime.*;
import javax.servlet.*;
import javax.servlet.http.*;

public class _index extends oracle.jsp.runtime.HttpJsp {
  public void _jspService(HttpServletRequest request, HttpServletResponse response)
      throws java.io.IOException, ServletException {
    out.write("This page has been accessed ");
  }
}
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", SERVER)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, JSP_BODY + "\n" + JAVA_BODY)
        elif MODE == "absent":
            self._send(404, "Not found")
        elif path == JSP:
            self._send(200, JSP_BODY)
        elif MODE == "vuln" and path == JAVA:
            self._send(200, JAVA_BODY, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
